use async_trait::async_trait;
use chrono::{DateTime, Utc};
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use uuid::Uuid;

use crate::{
    domain::{ContentProfile, Interest, InterestOrigin},
    errors::{ContentError, ContentResult},
    ports::{InterestDecayOutcome, ProfileRepository},
};

use super::SqliteDatabase;

/// SQLite-backed personalization profile repository.
#[derive(Debug, Clone)]
pub struct SqliteProfileRepository {
    database: SqliteDatabase,
}

impl SqliteProfileRepository {
    pub fn new(database: SqliteDatabase) -> Self {
        Self { database }
    }
}

#[async_trait]
impl ProfileRepository for SqliteProfileRepository {
    async fn get(&self, profile_id: Uuid) -> ContentResult<Option<ContentProfile>> {
        let database = self.database.clone();
        tokio::task::spawn_blocking(move || {
            let connection = database.lock()?;
            let profile = connection.query_row(
                "SELECT id, personalization_enabled, exploration_enabled, updated_at
                 FROM content_profiles WHERE id = ?1",
                [profile_id.to_string()],
                decode_profile,
            ).optional().map_err(repository_error)?;

            let Some(mut profile) = profile else {
                return Ok(None);
            };
            profile.interests = load_interests(&connection, profile_id)?;
            Ok(Some(profile))
        })
        .await
        .map_err(task_error)?
    }

    async fn save(&self, profile: &ContentProfile) -> ContentResult<()> {
        for interest in &profile.interests {
            interest.validate().map_err(|error| ContentError::InvalidContent(error.into()))?;
            u64_to_sqlite(interest.positive_evidence_count)?;
            u64_to_sqlite(interest.negative_evidence_count)?;
        }

        let database = self.database.clone();
        let profile = profile.clone();
        tokio::task::spawn_blocking(move || {
            let mut connection = database.lock()?;
            let transaction = connection.transaction().map_err(repository_error)?;

            transaction.execute(
                "INSERT INTO content_profiles
                    (id, personalization_enabled, exploration_enabled, updated_at)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(id) DO UPDATE SET
                    personalization_enabled = excluded.personalization_enabled,
                    exploration_enabled = excluded.exploration_enabled,
                    updated_at = excluded.updated_at",
                params![
                    profile.id.to_string(),
                    bool_to_db(profile.personalization_enabled),
                    bool_to_db(profile.exploration_enabled),
                    profile.updated_at.to_rfc3339(),
                ],
            ).map_err(repository_error)?;

            let retained_ids = profile.interests.iter().map(|interest| interest.id.to_string()).collect::<Vec<_>>();
            let existing_ids = {
                let mut statement = transaction.prepare(
                    "SELECT id FROM content_interests WHERE profile_id = ?1"
                ).map_err(repository_error)?;
                statement.query_map([profile.id.to_string()], |row| row.get::<_, String>(0))
                    .map_err(repository_error)?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(repository_error)?
            };

            for existing_id in existing_ids {
                if !retained_ids.iter().any(|id| id == &existing_id) {
                    transaction.execute(
                        "DELETE FROM content_interests WHERE id = ?1 AND profile_id = ?2",
                        params![existing_id, profile.id.to_string()],
                    ).map_err(repository_error)?;
                }
            }

            for interest in &profile.interests {
                let origin = serde_json::to_string(&interest.origin)
                    .map_err(|error| ContentError::Repository(format!("failed to serialize interest origin: {error}")))?;
                transaction.execute(
                    "INSERT INTO content_interests
                        (id, profile_id, description, confidence, origin_json,
                         positive_evidence_count, negative_evidence_count,
                         first_observed_at, last_observed_at, last_decay_at, active)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                     ON CONFLICT(id) DO UPDATE SET
                        profile_id = excluded.profile_id,
                        description = excluded.description,
                        confidence = excluded.confidence,
                        origin_json = excluded.origin_json,
                        positive_evidence_count = excluded.positive_evidence_count,
                        negative_evidence_count = excluded.negative_evidence_count,
                        first_observed_at = excluded.first_observed_at,
                        last_observed_at = excluded.last_observed_at,
                        last_decay_at = excluded.last_decay_at,
                        active = excluded.active",
                    params![
                        interest.id.to_string(),
                        profile.id.to_string(),
                        interest.description,
                        f64::from(interest.confidence),
                        origin,
                        u64_to_sqlite(interest.positive_evidence_count)?,
                        u64_to_sqlite(interest.negative_evidence_count)?,
                        interest.first_observed_at.to_rfc3339(),
                        interest.last_observed_at.to_rfc3339(),
                        interest.last_decay_at.to_rfc3339(),
                        bool_to_db(interest.active),
                    ],
                ).map_err(repository_error)?;
            }

            transaction.commit().map_err(repository_error)
        })
        .await
        .map_err(task_error)?
    }

    async fn delete(&self, profile_id: Uuid) -> ContentResult<bool> {
        let database = self.database.clone();
        tokio::task::spawn_blocking(move || {
            database.lock()?
                .execute("DELETE FROM content_profiles WHERE id = ?1", [profile_id.to_string()])
                .map(|changed| changed > 0)
                .map_err(repository_error)
        })
        .await
        .map_err(task_error)?
    }

    async fn decay_interests(
        &self,
        profile_id: Uuid,
        now: DateTime<Utc>,
        half_life_seconds: u64,
        inactivity_seconds: u64,
        inactive_confidence_threshold: f32,
    ) -> ContentResult<InterestDecayOutcome> {
        if half_life_seconds == 0 || inactivity_seconds == 0 {
            return Err(ContentError::Configuration(
                "interest decay durations must be greater than zero".into(),
            ));
        }
        if !inactive_confidence_threshold.is_finite()
            || !(0.0..=1.0).contains(&inactive_confidence_threshold)
        {
            return Err(ContentError::Configuration(
                "inactive confidence threshold must be between 0.0 and 1.0".into(),
            ));
        }

        let database = self.database.clone();
        tokio::task::spawn_blocking(move || {
            let mut connection = database.lock()?;
            let transaction = connection
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(repository_error)?;
            let personalization_enabled = transaction
                .query_row(
                    "SELECT personalization_enabled FROM content_profiles WHERE id = ?1",
                    [profile_id.to_string()],
                    |row| row.get::<_, i64>(0),
                )
                .optional()
                .map_err(repository_error)?;

            let mut outcome = InterestDecayOutcome::default();
            if personalization_enabled != Some(1) {
                outcome.skipped_personalization_disabled = personalization_enabled == Some(0);
                transaction.commit().map_err(repository_error)?;
                return Ok(outcome);
            }

            let mut interests = load_interests(&transaction, profile_id)?;
            for interest in &mut interests {
                if matches!(&interest.origin, InterestOrigin::ExplicitUser) {
                    outcome.explicit_interests_protected += 1;
                    continue;
                }

                let elapsed = now.signed_duration_since(interest.last_decay_at).num_seconds();
                if elapsed <= 0 {
                    continue;
                }

                outcome.interests_processed += 1;
                let previous_confidence = interest.confidence;
                let decay_factor = 2.0_f64.powf(
                    -(elapsed as f64) / (half_life_seconds as f64),
                );
                interest.confidence =
                    (f64::from(interest.confidence) * decay_factor).clamp(0.0, 1.0) as f32;
                interest.last_decay_at = now;

                if interest.confidence < previous_confidence {
                    outcome.interests_decayed += 1;
                }

                let inactive_for = now
                    .signed_duration_since(interest.last_observed_at)
                    .num_seconds();
                if interest.active
                    && inactive_for as i128 >= inactivity_seconds as i128
                    && interest.confidence <= inactive_confidence_threshold
                {
                    interest.active = false;
                    outcome.interests_deactivated += 1;
                }

                transaction.execute(
                    "UPDATE content_interests
                     SET confidence = ?2, last_decay_at = ?3, active = ?4
                     WHERE id = ?1 AND profile_id = ?5",
                    params![
                        interest.id.to_string(),
                        f64::from(interest.confidence),
                        interest.last_decay_at.to_rfc3339(),
                        bool_to_db(interest.active),
                        profile_id.to_string(),
                    ],
                ).map_err(repository_error)?;
            }

            if outcome.interests_processed > 0 {
                transaction.execute(
                    "UPDATE content_profiles SET updated_at = ?2 WHERE id = ?1",
                    params![profile_id.to_string(), now.to_rfc3339()],
                ).map_err(repository_error)?;
            }
            transaction.commit().map_err(repository_error)?;
            Ok(outcome)
        })
        .await
        .map_err(task_error)?
    }
}

fn load_interests(
    connection: &rusqlite::Connection,
    profile_id: Uuid,
) -> ContentResult<Vec<Interest>> {
    let mut statement = connection.prepare(
        "SELECT id, description, confidence, origin_json,
                positive_evidence_count, negative_evidence_count,
                first_observed_at, last_observed_at, last_decay_at, active
         FROM content_interests WHERE profile_id = ?1
         ORDER BY first_observed_at ASC, id ASC"
    ).map_err(repository_error)?;

    let rows = statement.query_map([profile_id.to_string()], decode_interest)
        .map_err(repository_error)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(repository_error)
}

fn decode_profile(row: &rusqlite::Row<'_>) -> rusqlite::Result<ContentProfile> {
    let id: String = row.get(0)?;
    let updated_at: String = row.get(3)?;
    Ok(ContentProfile {
        id: parse_uuid(&id, 0)?,
        interests: Vec::new(),
        personalization_enabled: db_to_bool(row.get(1)?, 1)?,
        exploration_enabled: db_to_bool(row.get(2)?, 2)?,
        updated_at: parse_datetime(&updated_at, 3)?,
    })
}

fn decode_interest(row: &rusqlite::Row<'_>) -> rusqlite::Result<Interest> {
    let id: String = row.get(0)?;
    let confidence: f64 = row.get(2)?;
    let origin_json: String = row.get(3)?;
    let positive_count: i64 = row.get(4)?;
    let negative_count: i64 = row.get(5)?;
    let first_observed_at: String = row.get(6)?;
    let last_observed_at: String = row.get(7)?;
    let last_decay_at: String = row.get(8)?;

    let origin = serde_json::from_str::<InterestOrigin>(&origin_json)
        .map_err(|error| conversion_error(3, error))?;

    Ok(Interest {
        id: parse_uuid(&id, 0)?,
        description: row.get(1)?,
        confidence: confidence as f32,
        origin,
        positive_evidence_count: i64_to_u64(positive_count, 4)?,
        negative_evidence_count: i64_to_u64(negative_count, 5)?,
        first_observed_at: parse_datetime(&first_observed_at, 6)?,
        last_observed_at: parse_datetime(&last_observed_at, 7)?,
        last_decay_at: parse_datetime(&last_decay_at, 8)?,
        active: db_to_bool(row.get(9)?, 9)?,
    })
}

fn bool_to_db(value: bool) -> i64 {
    i64::from(value)
}

fn db_to_bool(value: i64, column: usize) -> rusqlite::Result<bool> {
    match value {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(conversion_error(column, std::io::Error::other("invalid SQLite boolean value"))),
    }
}

fn u64_to_sqlite(value: u64) -> ContentResult<i64> {
    i64::try_from(value).map_err(|error| {
        ContentError::InvalidContent(format!("interest evidence count exceeds SQLite integer range: {error}"))
    })
}

fn i64_to_u64(value: i64, column: usize) -> rusqlite::Result<u64> {
    u64::try_from(value).map_err(|error| conversion_error(column, error))
}

fn parse_uuid(value: &str, column: usize) -> rusqlite::Result<Uuid> {
    Uuid::parse_str(value).map_err(|error| conversion_error(column, error))
}

fn parse_datetime(value: &str, column: usize) -> rusqlite::Result<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value)
        .map(|value| value.with_timezone(&Utc))
        .map_err(|error| conversion_error(column, error))
}

fn conversion_error(
    column: usize,
    error: impl std::error::Error + Send + Sync + 'static,
) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(
        column,
        rusqlite::types::Type::Text,
        Box::new(error),
    )
}

fn repository_error(error: rusqlite::Error) -> ContentError {
    ContentError::Repository(format!("SQLite profile operation failed: {error}"))
}

fn task_error(error: tokio::task::JoinError) -> ContentError {
    ContentError::Repository(format!("SQLite profile task failed: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        domain::{Interest, InterestOrigin},
        ports::ProfileRepository,
    };
    use std::time::Duration;

    fn run_async(test: impl std::future::Future<Output = ()>) {
        tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(test);
    }

    fn sample_profile() -> ContentProfile {
        let mut profile = ContentProfile {
            personalization_enabled: false,
            exploration_enabled: true,
            ..ContentProfile::default()
        };

        let mut interest = Interest::new(
            "systems programming",
            InterestOrigin::ExplicitUser,
        );
        interest.confidence = 0.85;
        interest.positive_evidence_count = 12;
        interest.negative_evidence_count = 2;
        profile.interests.push(interest);
        profile
    }

    #[test]
    fn saves_and_retrieves_profile_with_interests() {
        run_async(async {
            let database = SqliteDatabase::open(":memory:", Duration::from_secs(1)).unwrap();
            let repository = SqliteProfileRepository::new(database);
            let profile = sample_profile();

            repository.save(&profile).await.unwrap();
            assert_eq!(repository.get(profile.id).await.unwrap(), Some(profile));
        });
    }

    #[test]
    fn updates_profile_and_removes_interests_missing_from_snapshot() {
        run_async(async {
            let database = SqliteDatabase::open(":memory:", Duration::from_secs(1)).unwrap();
            let repository = SqliteProfileRepository::new(database);
            let mut profile = sample_profile();
            repository.save(&profile).await.unwrap();

            profile.personalization_enabled = true;
            profile.interests.clear();
            profile.updated_at = Utc::now();
            repository.save(&profile).await.unwrap();

            assert_eq!(repository.get(profile.id).await.unwrap(), Some(profile));
        });
    }

    #[test]
    fn preserves_explicit_and_contextual_interest_origins() {
        run_async(async {
            let database = SqliteDatabase::open(":memory:", Duration::from_secs(1)).unwrap();
            let repository = SqliteProfileRepository::new(database);
            let mut profile = ContentProfile::default();

            profile.interests.push(Interest::new(
                "distributed systems",
                InterestOrigin::ExplicitUser,
            ));
            profile.interests.push(Interest::new(
                "Rust async runtime",
                InterestOrigin::AuthorizedContext { source: "approved_project_docs".into() },
            ));

            repository.save(&profile).await.unwrap();
            assert_eq!(repository.get(profile.id).await.unwrap(), Some(profile));
        });
    }

    #[test]
    fn rejects_invalid_interests_and_out_of_range_evidence_counts() {
        run_async(async {
            let database = SqliteDatabase::open(":memory:", Duration::from_secs(1)).unwrap();
            let repository = SqliteProfileRepository::new(database);
            let mut profile = ContentProfile::default();

            profile.interests.push(Interest::new(" ", InterestOrigin::ExplicitUser));
            assert!(repository.save(&profile).await.is_err());

            profile.interests.clear();
            let mut invalid_count = Interest::new("valid", InterestOrigin::ExplicitUser);
            invalid_count.positive_evidence_count = u64::MAX;
            profile.interests.push(invalid_count);
            assert!(repository.save(&profile).await.is_err());

            assert_eq!(repository.get(profile.id).await.unwrap(), None);
        });
    }

    #[test]
    fn deletes_profile_and_cascades_to_interests_and_signals() {
        run_async(async {
            let database = SqliteDatabase::open(":memory:", Duration::from_secs(1)).unwrap();
            let repository = SqliteProfileRepository::new(database.clone());
            let profile = sample_profile();
            repository.save(&profile).await.unwrap();

            assert!(repository.delete(profile.id).await.unwrap());
            assert!(!repository.delete(profile.id).await.unwrap());
            assert_eq!(repository.get(profile.id).await.unwrap(), None);

            let count: i64 = database.lock().unwrap().query_row(
                "SELECT COUNT(*) FROM content_interests WHERE profile_id = ?1",
                [profile.id.to_string()],
                |row| row.get(0),
            ).unwrap();
            assert_eq!(count, 0);
        });
    }
}

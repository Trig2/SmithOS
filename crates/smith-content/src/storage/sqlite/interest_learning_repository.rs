use async_trait::async_trait;
use chrono::{DateTime, Utc};
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use uuid::Uuid;

use crate::{
    domain::{Interest, InterestOrigin, InterestSignal, SignalPolarity},
    errors::{ContentError, ContentResult},
    ports::{
        InterestLearningEvidence, InterestLearningOutcome, InterestLearningRepository,
    },
};

use super::SqliteDatabase;

/// SQLite implementation that commits profile changes, evidence signals, and
/// the interaction idempotency record in one transaction.
#[derive(Debug, Clone)]
pub struct SqliteInterestLearningRepository {
    database: SqliteDatabase,
}

impl SqliteInterestLearningRepository {
    pub fn new(database: SqliteDatabase) -> Self {
        Self { database }
    }
}

#[async_trait]
impl InterestLearningRepository for SqliteInterestLearningRepository {
    async fn apply_interaction(
        &self,
        profile_id: Uuid,
        interaction_id: Uuid,
        observed_at: DateTime<Utc>,
        evidence: &[InterestLearningEvidence],
    ) -> ContentResult<InterestLearningOutcome> {
        validate_evidence(evidence)?;

        let database = self.database.clone();
        let evidence = evidence.to_vec();
        tokio::task::spawn_blocking(move || {
            let mut connection = database.lock()?;
            let transaction = connection
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(repository_error)?;

            let profile_id_text = profile_id.to_string();
            let profile = transaction
                .query_row(
                    "SELECT personalization_enabled FROM content_profiles WHERE id = ?1",
                    [&profile_id_text],
                    |row| row.get::<_, i64>(0),
                )
                .optional()
                .map_err(repository_error)?;

            if profile.is_none() && evidence.is_empty() {
                transaction.commit().map_err(repository_error)?;
                return Ok(InterestLearningOutcome {
                    signals_created: 0,
                    interests_created: 0,
                    interests_updated: 0,
                    skipped_personalization_disabled: false,
                    already_processed: false,
                });
            }

            if profile.is_none() {
                transaction.execute(
                    "INSERT INTO content_profiles
                        (id, personalization_enabled, exploration_enabled, updated_at)
                     VALUES (?1, 1, 1, ?2)",
                    params![profile_id_text, Utc::now().to_rfc3339()],
                ).map_err(repository_error)?;
            }

            let already_processed = transaction.query_row(
                "SELECT 1 FROM content_processed_learning_interactions
                 WHERE profile_id = ?1 AND interaction_id = ?2",
                params![profile_id_text, interaction_id.to_string()],
                |_| Ok(()),
            ).optional().map_err(repository_error)?.is_some();

            if already_processed {
                transaction.commit().map_err(repository_error)?;
                return Ok(InterestLearningOutcome {
                    signals_created: 0,
                    interests_created: 0,
                    interests_updated: 0,
                    skipped_personalization_disabled: false,
                    already_processed: true,
                });
            }

            if profile == Some(0) {
                transaction.commit().map_err(repository_error)?;
                return Ok(InterestLearningOutcome {
                    signals_created: 0,
                    interests_created: 0,
                    interests_updated: 0,
                    skipped_personalization_disabled: true,
                    already_processed: false,
                });
            }

            if evidence.is_empty() {
                transaction.commit().map_err(repository_error)?;
                return Ok(InterestLearningOutcome {
                    signals_created: 0,
                    interests_created: 0,
                    interests_updated: 0,
                    skipped_personalization_disabled: false,
                    already_processed: false,
                });
            }

            transaction.execute(
                "INSERT INTO content_processed_learning_interactions
                    (profile_id, interaction_id, processed_at)
                 VALUES (?1, ?2, ?3)",
                params![
                    profile_id_text,
                    interaction_id.to_string(),
                    Utc::now().to_rfc3339(),
                ],
            ).map_err(repository_error)?;

            let mut interests = load_interests(&transaction, profile_id)?;
            let mut interests_created = 0usize;
            let mut interests_updated = 0usize;
            let mut signals_created = 0usize;

            for item in evidence {
                let normalized = normalize_description(&item.interest_description);
                let existing = interests.iter().position(|interest| {
                    normalize_description(&interest.description) == normalized
                });

                let interest = if let Some(index) = existing {
                    interests_updated += 1;
                    &mut interests[index]
                } else {
                    interests_created += 1;
                    let mut interest = Interest::new(
                        item.interest_description.trim(),
                        item.origin.clone(),
                    );
                    interest.first_observed_at = observed_at;
                    interest.last_observed_at = observed_at;
                    interest.last_decay_at = observed_at;
                    interests.push(interest);
                    interests.last_mut().expect("new interest was just appended")
                };

                let explicit_preference =
                    matches!(&interest.origin, InterestOrigin::ExplicitUser);

                match item.polarity {
                    SignalPolarity::Positive => {
                        interest.positive_evidence_count =
                            interest.positive_evidence_count.saturating_add(1);
                        if !explicit_preference {
                            interest.confidence =
                                1.0 - (1.0 - interest.confidence) * (1.0 - item.strength);
                        }
                    }
                    SignalPolarity::Negative => {
                        interest.negative_evidence_count =
                            interest.negative_evidence_count.saturating_add(1);
                        if !explicit_preference {
                            interest.confidence *= 1.0 - item.strength;
                        }
                    }
                }

                if observed_at > interest.last_observed_at {
                    interest.last_observed_at = observed_at;
                }
                if observed_at > interest.last_decay_at {
                    interest.last_decay_at = observed_at;
                }
                interest.active = true;

                // Explicit and authorized interests retain their declared origin.
                if matches!(&interest.origin, InterestOrigin::InferredFromInteraction { .. })
                    && !matches!(&item.origin, InterestOrigin::InferredFromInteraction { .. })
                {
                    interest.origin = item.origin.clone();
                }

                persist_interest(&transaction, profile_id, interest)?;
                let mut signal = InterestSignal::new(
                    interest.id,
                    item.polarity,
                    item.strength,
                    item.origin,
                ).map_err(|error| ContentError::InvalidProfile(error.into()))?;
                signal.evidence = Some(item.evidence);
                signal.observed_at = observed_at;
                persist_signal(&transaction, &signal)?;
                signals_created += 1;
            }

            transaction.execute(
                "UPDATE content_profiles SET updated_at = ?2 WHERE id = ?1",
                params![profile_id_text, Utc::now().to_rfc3339()],
            ).map_err(repository_error)?;

            transaction.commit().map_err(repository_error)?;

            Ok(InterestLearningOutcome {
                signals_created,
                interests_created,
                interests_updated,
                skipped_personalization_disabled: false,
                already_processed: false,
            })
        })
        .await
        .map_err(|error| ContentError::Repository(format!("SQLite interest learning task failed: {error}")))?
    }
}

fn validate_evidence(evidence: &[InterestLearningEvidence]) -> ContentResult<()> {
    for item in evidence {
        if item.interest_description.trim().is_empty() {
            return Err(ContentError::InvalidProfile(
                "interest description cannot be empty".into(),
            ));
        }
        if !item.strength.is_finite() || !(0.0..=1.0).contains(&item.strength) {
            return Err(ContentError::InvalidProfile(
                "interest signal strength must be between 0.0 and 1.0".into(),
            ));
        }
    }
    Ok(())
}

fn load_interests(
    transaction: &rusqlite::Transaction<'_>,
    profile_id: Uuid,
) -> ContentResult<Vec<Interest>> {
    let mut statement = transaction.prepare(
        "SELECT id, description, confidence, origin_json,
                positive_evidence_count, negative_evidence_count,
                first_observed_at, last_observed_at, last_decay_at, active
         FROM content_interests WHERE profile_id = ?1
         ORDER BY first_observed_at ASC, id ASC"
    ).map_err(repository_error)?;

    let rows = statement.query_map([profile_id.to_string()], |row| {
        let id: String = row.get(0)?;
        let confidence: f64 = row.get(2)?;
        let origin_json: String = row.get(3)?;
        let first: String = row.get(6)?;
        let last: String = row.get(7)?;
        let last_decay: String = row.get(8)?;
        let origin = serde_json::from_str::<InterestOrigin>(&origin_json)
            .map_err(|error| conversion_error(3, error))?;
        Ok(Interest {
            id: parse_uuid(&id, 0)?,
            description: row.get(1)?,
            confidence: confidence as f32,
            origin,
            positive_evidence_count: nonnegative_count(row.get(4)?, 4)?,
            negative_evidence_count: nonnegative_count(row.get(5)?, 5)?,
            first_observed_at: parse_datetime(&first, 6)?,
            last_observed_at: parse_datetime(&last, 7)?,
            last_decay_at: parse_datetime(&last_decay, 8)?,
            active: match row.get::<_, i64>(9)? {
                0 => false,
                1 => true,
                value => return Err(conversion_error(9, std::io::Error::other(format!("invalid boolean value: {value}")))),
            },
        })
    }).map_err(repository_error)?;

    rows.collect::<Result<Vec<_>, _>>().map_err(repository_error)
}

fn persist_interest(
    transaction: &rusqlite::Transaction<'_>,
    profile_id: Uuid,
    interest: &Interest,
) -> ContentResult<()> {
    interest.validate().map_err(|error| ContentError::InvalidProfile(error.into()))?;
    let positive = i64::try_from(interest.positive_evidence_count)
        .map_err(|error| ContentError::InvalidProfile(format!("positive evidence count exceeds SQLite range: {error}")))?;
    let negative = i64::try_from(interest.negative_evidence_count)
        .map_err(|error| ContentError::InvalidProfile(format!("negative evidence count exceeds SQLite range: {error}")))?;
    let origin = serde_json::to_string(&interest.origin)?;
    transaction.execute(
        "INSERT INTO content_interests
            (id, profile_id, description, confidence, origin_json,
             positive_evidence_count, negative_evidence_count,
             first_observed_at, last_observed_at, last_decay_at, active)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
         ON CONFLICT(id) DO UPDATE SET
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
            profile_id.to_string(),
            interest.description,
            f64::from(interest.confidence),
            origin,
            positive,
            negative,
            interest.first_observed_at.to_rfc3339(),
            interest.last_observed_at.to_rfc3339(),
            interest.last_decay_at.to_rfc3339(),
            if interest.active { 1_i64 } else { 0_i64 },
        ],
    ).map_err(repository_error)?;
    Ok(())
}

fn persist_signal(
    transaction: &rusqlite::Transaction<'_>,
    signal: &InterestSignal,
) -> ContentResult<()> {
    let origin = serde_json::to_string(&signal.origin)?;
    let polarity = match signal.polarity {
        SignalPolarity::Positive => "positive",
        SignalPolarity::Negative => "negative",
    };
    transaction.execute(
        "INSERT INTO content_interest_signals
            (id, interest_id, polarity, strength, origin_json, evidence, observed_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            signal.id.to_string(),
            signal.interest_id.to_string(),
            polarity,
            f64::from(signal.strength),
            origin,
            signal.evidence,
            signal.observed_at.to_rfc3339(),
        ],
    ).map_err(repository_error)?;
    Ok(())
}

fn normalize_description(value: &str) -> String {
    value.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase()
}

fn nonnegative_count(value: i64, column: usize) -> rusqlite::Result<u64> {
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
    ContentError::ProfileRepository(format!("SQLite atomic interest learning failed: {error}"))
}

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use rusqlite::params;
use uuid::Uuid;

use crate::{
    domain::{InterestSignal, InterestOrigin, SignalPolarity},
    errors::{ContentError, ContentResult},
    ports::InterestSignalRepository,
};

use super::SqliteDatabase;

/// SQLite-backed evidence history for dynamically learned interests.
#[derive(Debug, Clone)]
pub struct SqliteInterestSignalRepository {
    database: SqliteDatabase,
}

impl SqliteInterestSignalRepository {
    pub fn new(database: SqliteDatabase) -> Self {
        Self { database }
    }
}

#[async_trait]
impl InterestSignalRepository for SqliteInterestSignalRepository {
    async fn record(&self, signal: &InterestSignal) -> ContentResult<()> {
        if !signal.strength.is_finite() || !(0.0..=1.0).contains(&signal.strength) {
            return Err(ContentError::InvalidProfile(
                "interest signal strength must be between 0.0 and 1.0".into(),
            ));
        }

        let database = self.database.clone();
        let signal = signal.clone();
        tokio::task::spawn_blocking(move || {
            let origin = serde_json::to_string(&signal.origin)
                .map_err(|error| ContentError::Repository(format!("failed to serialize interest signal origin: {error}")))?;
            database.lock()?.execute(
                "INSERT INTO content_interest_signals
                    (id, interest_id, polarity, strength, origin_json, evidence, observed_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    signal.id.to_string(),
                    signal.interest_id.to_string(),
                    polarity_to_db(signal.polarity),
                    f64::from(signal.strength),
                    origin,
                    signal.evidence,
                    signal.observed_at.to_rfc3339(),
                ],
            ).map_err(repository_error)?;
            Ok(())
        })
        .await
        .map_err(task_error)?
    }

    async fn list_for_interest(
        &self,
        interest_id: Uuid,
        limit: usize,
    ) -> ContentResult<Vec<InterestSignal>> {
        let database = self.database.clone();
        tokio::task::spawn_blocking(move || {
            let connection = database.lock()?;
            let mut statement = connection.prepare(
                "SELECT id, interest_id, polarity, strength, origin_json, evidence, observed_at
                 FROM content_interest_signals
                 WHERE interest_id = ?1
                 ORDER BY observed_at DESC, id ASC LIMIT ?2"
            ).map_err(repository_error)?;
            let rows = statement.query_map(
                params![interest_id.to_string(), bounded_limit(limit)],
                decode_signal,
            ).map_err(repository_error)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(repository_error)
        })
        .await
        .map_err(task_error)?
    }

    async fn list_recent(&self, limit: usize) -> ContentResult<Vec<InterestSignal>> {
        let database = self.database.clone();
        tokio::task::spawn_blocking(move || {
            let connection = database.lock()?;
            let mut statement = connection.prepare(
                "SELECT id, interest_id, polarity, strength, origin_json, evidence, observed_at
                 FROM content_interest_signals
                 ORDER BY observed_at DESC, id ASC LIMIT ?1"
            ).map_err(repository_error)?;
            let rows = statement.query_map([bounded_limit(limit)], decode_signal)
                .map_err(repository_error)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(repository_error)
        })
        .await
        .map_err(task_error)?
    }

    async fn delete(&self, signal_id: Uuid) -> ContentResult<bool> {
        let database = self.database.clone();
        tokio::task::spawn_blocking(move || {
            database.lock()?
                .execute("DELETE FROM content_interest_signals WHERE id = ?1", [signal_id.to_string()])
                .map(|changed| changed > 0)
                .map_err(repository_error)
        })
        .await
        .map_err(task_error)?
    }

    async fn delete_for_interest(&self, interest_id: Uuid) -> ContentResult<u64> {
        let database = self.database.clone();
        tokio::task::spawn_blocking(move || {
            let changed = database.lock()?
                .execute("DELETE FROM content_interest_signals WHERE interest_id = ?1", [interest_id.to_string()])
                .map_err(repository_error)?;
            u64::try_from(changed).map_err(|error| {
                ContentError::Repository(format!("invalid SQLite interest signal delete count: {error}"))
            })
        })
        .await
        .map_err(task_error)?
    }
}

fn decode_signal(row: &rusqlite::Row<'_>) -> rusqlite::Result<InterestSignal> {
    let id: String = row.get(0)?;
    let interest_id: String = row.get(1)?;
    let polarity: String = row.get(2)?;
    let strength: f64 = row.get(3)?;
    let origin_json: String = row.get(4)?;
    let observed_at: String = row.get(6)?;

    let origin = serde_json::from_str::<InterestOrigin>(&origin_json)
        .map_err(|error| conversion_error(4, error))?;
    let observed_at = DateTime::parse_from_rfc3339(&observed_at)
        .map(|value| value.with_timezone(&Utc))
        .map_err(|error| conversion_error(6, error))?;

    Ok(InterestSignal {
        id: parse_uuid(&id, 0)?,
        interest_id: parse_uuid(&interest_id, 1)?,
        polarity: polarity_from_db(&polarity)?,
        strength: strength as f32,
        origin,
        evidence: row.get(5)?,
        observed_at,
    })
}

fn polarity_to_db(value: SignalPolarity) -> &'static str {
    match value {
        SignalPolarity::Positive => "positive",
        SignalPolarity::Negative => "negative",
    }
}

fn polarity_from_db(value: &str) -> rusqlite::Result<SignalPolarity> {
    match value {
        "positive" => Ok(SignalPolarity::Positive),
        "negative" => Ok(SignalPolarity::Negative),
        _ => Err(conversion_error(2, std::io::Error::other(format!("unknown signal polarity: {value}")))),
    }
}

fn parse_uuid(value: &str, column: usize) -> rusqlite::Result<Uuid> {
    Uuid::parse_str(value).map_err(|error| conversion_error(column, error))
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

fn bounded_limit(limit: usize) -> i64 {
    limit.min(i64::MAX as usize) as i64
}

fn repository_error(error: rusqlite::Error) -> ContentError {
    ContentError::ProfileRepository(format!("SQLite interest signal operation failed: {error}"))
}

fn task_error(error: tokio::task::JoinError) -> ContentError {
    ContentError::ProfileRepository(format!("SQLite interest signal task failed: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        domain::{ContentProfile, Interest, InterestOrigin},
        ports::{InterestSignalRepository, ProfileRepository},
        storage::sqlite::SqliteProfileRepository,
    };
    use std::time::Duration;

    fn run_async(test: impl std::future::Future<Output = ()>) {
        tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(test);
    }

    async fn setup() -> (SqliteInterestSignalRepository, Uuid) {
        let database = SqliteDatabase::open(":memory:", Duration::from_secs(1)).unwrap();
        let interest = Interest::new("distributed systems", InterestOrigin::ExplicitUser);
        let interest_id = interest.id;
        let profile = ContentProfile {
            interests: vec![interest],
            ..ContentProfile::default()
        };
        SqliteProfileRepository::new(database.clone()).save(&profile).await.unwrap();
        (SqliteInterestSignalRepository::new(database), interest_id)
    }

    fn signal(interest_id: Uuid, polarity: SignalPolarity) -> InterestSignal {
        let mut signal = InterestSignal::new(
            interest_id,
            polarity,
            0.75,
            InterestOrigin::ExplicitUser,
        ).unwrap();
        signal.evidence = Some("User explicitly searched for this subject".into());
        signal
    }

    #[test]
    fn records_and_round_trips_signal_evidence_and_origin() {
        run_async(async {
            let (repository, interest_id) = setup().await;
            let signal = signal(interest_id, SignalPolarity::Positive);
            repository.record(&signal).await.unwrap();
            assert_eq!(repository.list_for_interest(interest_id, 10).await.unwrap(), vec![signal.clone()]);
            assert_eq!(repository.list_recent(10).await.unwrap(), vec![signal]);
        });
    }

    #[test]
    fn preserves_inferred_and_authorized_context_origins() {
        run_async(async {
            let (repository, interest_id) = setup().await;
            let mut inferred = signal(interest_id, SignalPolarity::Positive);
            inferred.origin = InterestOrigin::InferredFromInteraction { interaction_id: Uuid::new_v4() };
            let mut contextual = signal(interest_id, SignalPolarity::Negative);
            contextual.origin = InterestOrigin::AuthorizedContext { source: "approved_source".into() };

            repository.record(&inferred).await.unwrap();
            repository.record(&contextual).await.unwrap();
            assert_eq!(
                repository.list_for_interest(interest_id, 10).await.unwrap(),
                vec![contextual, inferred],
            );
        });
    }

    #[test]
    fn lists_by_observed_time_and_respects_limits() {
        run_async(async {
            let (repository, interest_id) = setup().await;
            let first = signal(interest_id, SignalPolarity::Positive);
            let mut second = signal(interest_id, SignalPolarity::Negative);
            second.observed_at = first.observed_at + chrono::Duration::seconds(1);
            repository.record(&first).await.unwrap();
            repository.record(&second).await.unwrap();

            assert_eq!(repository.list_for_interest(interest_id, 1).await.unwrap(), vec![second.clone()]);
            assert_eq!(repository.list_recent(0).await.unwrap(), Vec::<InterestSignal>::new());
        });
    }

    #[test]
    fn deletes_individual_and_interest_scoped_signals() {
        run_async(async {
            let (repository, interest_id) = setup().await;
            let first = signal(interest_id, SignalPolarity::Positive);
            let second = signal(interest_id, SignalPolarity::Negative);
            repository.record(&first).await.unwrap();
            repository.record(&second).await.unwrap();

            assert!(repository.delete(first.id).await.unwrap());
            assert!(!repository.delete(first.id).await.unwrap());
            assert_eq!(repository.delete_for_interest(interest_id).await.unwrap(), 1);
            assert_eq!(repository.delete_for_interest(interest_id).await.unwrap(), 0);
        });
    }

    #[test]
    fn rejects_missing_interests_and_invalid_strengths() {
        run_async(async {
            let (repository, interest_id) = setup().await;
            let mut missing = signal(Uuid::new_v4(), SignalPolarity::Positive);
            assert!(repository.record(&missing).await.is_err());

            missing = signal(interest_id, SignalPolarity::Positive);
            missing.strength = f32::NAN;
            assert!(repository.record(&missing).await.is_err());
            assert!(repository.list_recent(10).await.unwrap().is_empty());
        });
    }
}

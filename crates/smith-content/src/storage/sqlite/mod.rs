//! SQLite persistence foundation shared by the content repositories.
mod content_repository;
mod interaction_repository;
mod interest_learning_repository;
mod interest_signal_repository;
mod profile_repository;
mod recommendation_repository;
mod source_repository;

pub use content_repository::SqliteContentRepository;
pub use interaction_repository::SqliteInteractionRepository;
pub use interest_learning_repository::SqliteInterestLearningRepository;
pub use interest_signal_repository::SqliteInterestSignalRepository;
pub use profile_repository::SqliteProfileRepository;
pub use recommendation_repository::SqliteRecommendationRepository;
pub use source_repository::SqliteSourceRepository;

use std::{
    path::Path,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

use rusqlite::{Connection, OptionalExtension};

use crate::errors::{ContentError, ContentResult};

const INITIAL_SCHEMA: &str = include_str!("../../../migrations/V1__initial_schema.sql");
const SOURCE_RETRY_SCHEMA: &str = include_str!("../../../migrations/V2__source_retry_state.sql");
const INTEREST_LEARNING_SCHEMA: &str =
    include_str!("../../../migrations/V3__interest_learning_idempotency.sql");
const INTEREST_DECAY_SCHEMA: &str = include_str!("../../../migrations/V4__interest_decay_state.sql");
const CURRENT_SCHEMA_VERSION: i64 = 4;

/// A cloneable handle to the content subsystem's local SQLite database.
///
/// Connections are serialized through a mutex. Repository implementations
/// should move blocking database work to Tokio's blocking thread pool.
#[derive(Debug, Clone)]
pub struct SqliteDatabase {
    connection: Arc<Mutex<Connection>>,
}

impl SqliteDatabase {
    /// Opens or creates a SQLite database, configures it, and applies migrations.
    pub fn open(path: impl AsRef<Path>, busy_timeout: Duration) -> ContentResult<Self> {
        if busy_timeout.is_zero() {
            return Err(ContentError::Configuration(
                "SQLite busy timeout must be greater than zero".into(),
            ));
        }

        let path = path.as_ref();
        if path != Path::new(":memory:")
            && let Some(parent) = path.parent().filter(|parent| !parent.as_os_str().is_empty())
        {
            std::fs::create_dir_all(parent).map_err(|error| {
                ContentError::Repository(format!(
                    "failed to create SQLite database directory: {error}"
                ))
            })?;
        }

        let connection = Connection::open(path)
            .map_err(|error| ContentError::Repository(format!("failed to open SQLite database: {error}")))?;
        connection.busy_timeout(busy_timeout)
            .map_err(|error| ContentError::Repository(format!("failed to configure SQLite busy timeout: {error}")))?;
        connection.pragma_update(None, "foreign_keys", "ON")
            .map_err(|error| ContentError::Repository(format!("failed to enable SQLite foreign keys: {error}")))?;
        connection.pragma_update(None, "journal_mode", "WAL")
            .map_err(|error| ContentError::Repository(format!("failed to enable SQLite WAL: {error}")))?;
        connection.pragma_update(None, "synchronous", "NORMAL")
            .map_err(|error| ContentError::Repository(format!("failed to configure SQLite synchronous mode: {error}")))?;

        Self::apply_migrations(&connection)?;
        Ok(Self { connection: Arc::new(Mutex::new(connection)) })
    }

    fn apply_migrations(connection: &Connection) -> ContentResult<()> {
        let current_version: i64 = connection
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(|error| ContentError::Repository(format!("failed to read SQLite schema version: {error}")))?;

        if current_version > CURRENT_SCHEMA_VERSION {
            return Err(ContentError::Repository(format!(
                "database schema version {current_version} is newer than supported version {CURRENT_SCHEMA_VERSION}"
            )));
        }

        if current_version < 1 {
            let transaction = connection.unchecked_transaction()
                .map_err(|error| ContentError::Repository(format!("failed to begin SQLite migration: {error}")))?;
            transaction.execute_batch(INITIAL_SCHEMA)
                .map_err(|error| ContentError::Repository(format!("failed to apply initial SQLite schema: {error}")))?;
            transaction.pragma_update(None, "user_version", 1)
                .map_err(|error| ContentError::Repository(format!("failed to record SQLite schema version: {error}")))?;
            transaction.commit()
                .map_err(|error| ContentError::Repository(format!("failed to commit SQLite migration: {error}")))?;
        }

        if current_version < 2 {
            let transaction = connection.unchecked_transaction()
                .map_err(|error| ContentError::Repository(format!("failed to begin source retry migration: {error}")))?;
            transaction.execute_batch(SOURCE_RETRY_SCHEMA)
                .map_err(|error| ContentError::Repository(format!("failed to apply source retry migration: {error}")))?;
            transaction.pragma_update(None, "user_version", 2)
                .map_err(|error| ContentError::Repository(format!("failed to record source retry schema version: {error}")))?;
            transaction.commit()
                .map_err(|error| ContentError::Repository(format!("failed to commit source retry migration: {error}")))?;
        }

        if current_version < 3 {
            let transaction = connection.unchecked_transaction()
                .map_err(|error| ContentError::Repository(format!("failed to begin interest learning migration: {error}")))?;
            transaction.execute_batch(INTEREST_LEARNING_SCHEMA)
                .map_err(|error| ContentError::Repository(format!("failed to apply interest learning migration: {error}")))?;
            transaction.pragma_update(None, "user_version", 3)
                .map_err(|error| ContentError::Repository(format!("failed to record interest learning schema version: {error}")))?;
            transaction.commit()
                .map_err(|error| ContentError::Repository(format!("failed to commit interest learning migration: {error}")))?;
        }
        if current_version < 4 {
            let transaction = connection.unchecked_transaction()
                .map_err(|error| ContentError::Repository(format!("failed to begin interest decay migration: {error}")))?;
            transaction.execute_batch(INTEREST_DECAY_SCHEMA)
                .map_err(|error| ContentError::Repository(format!("failed to apply interest decay migration: {error}")))?;
            transaction.pragma_update(None, "user_version", 4)
                .map_err(|error| ContentError::Repository(format!("failed to record interest decay schema version: {error}")))?;
            transaction.commit()
                .map_err(|error| ContentError::Repository(format!("failed to commit interest decay migration: {error}")))?;
        }

        Ok(())
    }

    /// Locks the underlying connection for a bounded synchronous database operation.
    pub fn lock(&self) -> ContentResult<MutexGuard<'_, Connection>> {
        self.connection.lock().map_err(|_| {
            ContentError::Repository("SQLite connection mutex was poisoned".into())
        })
    }

    /// Returns the current migration version.
    pub fn schema_version(&self) -> ContentResult<i64> {
        self.lock()?
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(|error| ContentError::Repository(format!("failed to read SQLite schema version: {error}")))
    }

    /// Reads a table's existence, useful for diagnostics and integration tests.
    pub fn has_table(&self, table: &str) -> ContentResult<bool> {
        self.lock()?
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1",
                [table],
                |_| Ok(()),
            )
            .optional()
            .map(|value| value.is_some())
            .map_err(|error| ContentError::Repository(format!("failed to inspect SQLite schema: {error}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_database_and_applies_initial_schema() {
        let path = std::env::temp_dir().join(format!("smith-content-{}.db", uuid::Uuid::new_v4()));
        let database = SqliteDatabase::open(&path, Duration::from_secs(5))
            .expect("database should initialize");

        assert!(database.has_table("content_items").unwrap());
        assert!(database.has_table("content_sources").unwrap());
        assert!(database.has_table("content_processed_learning_interactions").unwrap());
        assert_eq!(database.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        assert_eq!(CURRENT_SCHEMA_VERSION, 4);

        let foreign_keys: i64 = database.lock().unwrap()
            .pragma_query_value(None, "foreign_keys", |row| row.get(0))
            .expect("foreign key pragma should be readable");
        assert_eq!(foreign_keys, 1);

        drop(database);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("db-shm"));
        let _ = std::fs::remove_file(path.with_extension("db-wal"));
    }

    #[test]
    fn upgrades_existing_v3_interests_with_decay_timestamps() {
        let connection = Connection::open_in_memory().unwrap();
        connection.execute_batch(INITIAL_SCHEMA).unwrap();
        connection.execute_batch(SOURCE_RETRY_SCHEMA).unwrap();
        connection.execute_batch(INTEREST_LEARNING_SCHEMA).unwrap();
        connection.execute(
            "INSERT INTO content_profiles
                (id, personalization_enabled, exploration_enabled, updated_at)
             VALUES ('profile', 1, 1, '2026-01-01T00:00:00Z')",
            [],
        ).unwrap();
        connection.execute(
            "INSERT INTO content_interests
                (id, profile_id, description, confidence, origin_json,
                 positive_evidence_count, negative_evidence_count,
                 first_observed_at, last_observed_at, active)
             VALUES ('interest', 'profile', 'systems', 0.5, '\"explicit_user\"',
                     1, 0, '2026-01-01T00:00:00Z', '2026-01-02T00:00:00Z', 1)",
            [],
        ).unwrap();
        connection.pragma_update(None, "user_version", 3).unwrap();

        SqliteDatabase::apply_migrations(&connection).unwrap();

        let decay_at: String = connection.query_row(
            "SELECT last_decay_at FROM content_interests WHERE id = 'interest'",
            [],
            |row| row.get(0),
        ).unwrap();
        assert_eq!(decay_at, "2026-01-02T00:00:00Z");
        let version: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0)).unwrap();
        assert_eq!(version, 4);
    }

    #[test]
    fn rejects_zero_busy_timeout() {
        let error = SqliteDatabase::open(":memory:", Duration::ZERO)
            .expect_err("zero timeout must be rejected");
        assert!(error.to_string().contains("busy timeout"));
    }

    #[test]
    fn rejects_a_database_with_a_newer_schema_version() {
        let connection = Connection::open_in_memory().unwrap();
        connection.pragma_update(None, "user_version", CURRENT_SCHEMA_VERSION + 1).unwrap();
        let error = SqliteDatabase::apply_migrations(&connection).unwrap_err();
        assert!(error.to_string().contains("newer than supported"));
    }
}

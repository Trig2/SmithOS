//! Asynchronous SQLite persistence adapter.
use std::{path::Path, time::Duration};

use sqlx::{
    migrate::Migrator,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous},
    SqlitePool,
};

use crate::errors::{ContentError, ContentResult};

static MIGRATOR: Migrator = sqlx::migrate!("./migrations");

/// A pooled SQLite database with foreign keys, WAL journaling, and schema migrations.
#[derive(Debug, Clone)]
pub struct SqliteDatabase {
    pool: SqlitePool,
}

impl SqliteDatabase {
    /// Opens or creates a SQLite database and applies all pending migrations.
    ///
    /// The caller is responsible for resolving relative paths against the
    /// subsystem data directory before passing them here.
    pub async fn connect(path: impl AsRef<Path>, busy_timeout: Duration) -> ContentResult<Self> {
        if busy_timeout.is_zero() {
            return Err(ContentError::Configuration(
                "SQLite busy timeout must be greater than zero".into(),
            ));
        }

        let path = path.as_ref();
        if path != Path::new(":memory:") {
            if let Some(parent) = path.parent().filter(|parent| !parent.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent).map_err(|error| {
                    ContentError::Repository(format!(
                        "failed to create SQLite database directory: {error}"
                    ))
                })?;
            }
        }

        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .foreign_keys(true)
            .busy_timeout(busy_timeout)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal);

        let pool = SqlitePoolOptions::new()
            .max_connections(5)
            .connect_with(options)
            .await
            .map_err(|error| ContentError::Repository(format!("failed to open SQLite database: {error}")))?;

        if let Err(error) = MIGRATOR.run(&pool).await {
            pool.close().await;
            return Err(ContentError::Repository(format!(
                "failed to apply SQLite migrations: {error}"
            )));
        }

        Ok(Self { pool })
    }

    /// Returns the pool for repository adapters in this storage module.
    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    /// Gracefully closes all pooled connections.
    pub async fn close(&self) {
        self.pool.close().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::Row;

    #[tokio::test]
    async fn creates_database_and_applies_initial_schema() {
        let path = std::env::temp_dir().join(format!("smith-content-{}.db", uuid::Uuid::new_v4()));
        let database = SqliteDatabase::connect(&path, Duration::from_secs(5))
            .await
            .expect("database should initialize");

        let row = sqlx::query("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'content_items'")
            .fetch_one(database.pool())
            .await
            .expect("content_items table should exist");
        assert_eq!(row.get::<String, _>("name"), "content_items");

        let foreign_keys: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
            .fetch_one(database.pool())
            .await
            .expect("foreign key pragma should be readable");
        assert_eq!(foreign_keys, 1);

        database.close().await;
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("db-shm"));
        let _ = std::fs::remove_file(path.with_extension("db-wal"));
    }

    #[tokio::test]
    async fn rejects_zero_busy_timeout() {
        let error = SqliteDatabase::connect(":memory:", Duration::ZERO)
            .await
            .expect_err("zero timeout must be rejected");
        assert!(error.to_string().contains("busy timeout"));
    }
}

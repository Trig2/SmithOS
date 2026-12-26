use async_trait::async_trait;
use chrono::{DateTime, Utc};
use rusqlite::{OptionalExtension, params};
use uuid::Uuid;

use crate::{
    domain::{ContentSource, SourceStatus},
    errors::{ContentError, ContentResult},
    ports::SourceRepository,
};

use super::SqliteDatabase;

/// SQLite-backed persistence for content sources.
#[derive(Debug, Clone)]
pub struct SqliteSourceRepository {
    database: SqliteDatabase,
}

impl SqliteSourceRepository {
    pub fn new(database: SqliteDatabase) -> Self {
        Self { database }
    }
}

#[async_trait]
impl SourceRepository for SqliteSourceRepository {
    async fn save(&self, source: &ContentSource) -> ContentResult<()> {
        source.validate().map_err(|error| ContentError::InvalidSource(error.into()))?;
        let database = self.database.clone();
        let source = source.clone();

        tokio::task::spawn_blocking(move || {
            let connection = database.lock()?;
            connection.execute(
                "INSERT INTO content_sources
                    (id, name, base_url, feed_url, provider, status, trusted, created_at, last_fetched_at, failure_count, last_error, next_retry_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                 ON CONFLICT(id) DO UPDATE SET
                    name = excluded.name,
                    base_url = excluded.base_url,
                    feed_url = excluded.feed_url,
                    provider = excluded.provider,
                    status = excluded.status,
                    trusted = excluded.trusted,
                    last_fetched_at = excluded.last_fetched_at,
                    failure_count = excluded.failure_count,
                    last_error = excluded.last_error,
                    next_retry_at = excluded.next_retry_at",
                params![
                    source.id.to_string(),
                    source.name,
                    source.base_url,
                    source.feed_url,
                    source.provider,
                    status_to_db(source.status),
                    source.trusted,
                    source.created_at.to_rfc3339(),
                    source.last_fetched_at.map(|value| value.to_rfc3339()),
                    i64::from(source.failure_count),
                    source.last_error,
                    source.next_retry_at.map(|value| value.to_rfc3339()),
                ],
            ).map_err(repository_error)?;
            Ok(())
        })
        .await
        .map_err(|error| ContentError::Repository(format!("SQLite source task failed: {error}")))?
    }

    async fn get(&self, id: Uuid) -> ContentResult<Option<ContentSource>> {
        let database = self.database.clone();
        tokio::task::spawn_blocking(move || {
            let connection = database.lock()?;
            connection.query_row(
                "SELECT id, name, base_url, feed_url, provider, status, trusted, created_at, last_fetched_at, failure_count, last_error, next_retry_at
                 FROM content_sources WHERE id = ?1",
                [id.to_string()],
                decode_source,
            ).optional().map_err(repository_error)
        })
        .await
        .map_err(|error| ContentError::Repository(format!("SQLite source task failed: {error}")))?
    }

    async fn list(&self, limit: usize) -> ContentResult<Vec<ContentSource>> {
        let database = self.database.clone();
        tokio::task::spawn_blocking(move || {
            let connection = database.lock()?;
            let mut statement = connection.prepare(
                "SELECT id, name, base_url, feed_url, provider, status, trusted, created_at, last_fetched_at, failure_count, last_error, next_retry_at
                 FROM content_sources ORDER BY created_at DESC LIMIT ?1"
            ).map_err(repository_error)?;
            let rows = statement.query_map([limit.min(i64::MAX as usize) as i64], decode_source)
                .map_err(repository_error)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(repository_error)
        })
        .await
        .map_err(|error| ContentError::Repository(format!("SQLite source task failed: {error}")))?
    }

    async fn list_active_for_discovery(&self, limit: usize) -> ContentResult<Vec<ContentSource>> {
        let database = self.database.clone();
        tokio::task::spawn_blocking(move || {
            let connection = database.lock()?;
            let mut statement = connection.prepare(
                "SELECT id, name, base_url, feed_url, provider, status, trusted, created_at, last_fetched_at, failure_count, last_error, next_retry_at
                 FROM content_sources
                 WHERE status = 'active' AND (next_retry_at IS NULL OR next_retry_at <= ?1)
                 ORDER BY last_fetched_at ASC, created_at ASC
                 LIMIT ?2"
            ).map_err(repository_error)?;
            let now = Utc::now().to_rfc3339();
            let rows = statement.query_map(params![now, limit.min(i64::MAX as usize) as i64], decode_source)
                .map_err(repository_error)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(repository_error)
        })
        .await
        .map_err(|error| ContentError::Repository(format!("SQLite source task failed: {error}")))?
    }

    async fn delete(&self, id: Uuid) -> ContentResult<bool> {
        let database = self.database.clone();
        tokio::task::spawn_blocking(move || {
            let connection = database.lock()?;
            connection.execute("DELETE FROM content_sources WHERE id = ?1", [id.to_string()])
                .map(|changed| changed > 0)
                .map_err(repository_error)
        })
        .await
        .map_err(|error| ContentError::Repository(format!("SQLite source task failed: {error}")))?
    }
}

fn decode_source(row: &rusqlite::Row<'_>) -> rusqlite::Result<ContentSource> {
    let id: String = row.get(0)?;
    let status: String = row.get(5)?;
    let created_at: String = row.get(7)?;
    let last_fetched_at: Option<String> = row.get(8)?;
    let failure_count: i64 = row.get(9)?;
    let last_error: Option<String> = row.get(10)?;
    let next_retry_at: Option<String> = row.get(11)?;

    Ok(ContentSource {
        id: parse_uuid(&id)?,
        name: row.get(1)?,
        base_url: row.get(2)?,
        feed_url: row.get(3)?,
        provider: row.get(4)?,
        status: status_from_db(&status)?,
        trusted: row.get(6)?,
        created_at: parse_datetime(&created_at)?,
        last_fetched_at: last_fetched_at.as_deref().map(parse_datetime).transpose()?,
        failure_count: u32::try_from(failure_count).map_err(|error| rusqlite::Error::FromSqlConversionFailure(9, rusqlite::types::Type::Integer, Box::new(error)))?,
        last_error,
        next_retry_at: next_retry_at.as_deref().map(parse_datetime).transpose()?,
    })
}

fn status_to_db(status: SourceStatus) -> &'static str {
    match status {
        SourceStatus::Active => "active",
        SourceStatus::Paused => "paused",
        SourceStatus::Unreachable => "unreachable",
        SourceStatus::Disabled => "disabled",
    }
}

fn status_from_db(value: &str) -> rusqlite::Result<SourceStatus> {
    match value {
        "active" => Ok(SourceStatus::Active),
        "paused" => Ok(SourceStatus::Paused),
        "unreachable" => Ok(SourceStatus::Unreachable),
        "disabled" => Ok(SourceStatus::Disabled),
        _ => Err(rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Text,
            format!("unknown content source status: {value}").into(),
        )),
    }
}

fn parse_uuid(value: &str) -> rusqlite::Result<Uuid> {
    Uuid::parse_str(value).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Text,
            Box::new(error),
        )
    })
}

fn parse_datetime(value: &str) -> rusqlite::Result<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value)
        .map(|value| value.with_timezone(&Utc))
        .map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                0,
                rusqlite::types::Type::Text,
                Box::new(error),
            )
        })
}

fn repository_error(error: rusqlite::Error) -> ContentError {
    ContentError::Repository(format!("SQLite source operation failed: {error}"))
}


#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn run_async(test: impl std::future::Future<Output = ()>) {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime should build")
            .block_on(test);
    }

    #[test]
    fn persists_and_retrieves_a_source() {
        run_async(async {
            let database = SqliteDatabase::open(":memory:", Duration::from_secs(1)).unwrap();
            let repository = SqliteSourceRepository::new(database);
            let mut source = ContentSource::new("Example", "https://example.com", "rss");
            source.feed_url = Some("https://example.com/feed.xml".into());
            source.trusted = true;

            repository.save(&source).await.unwrap();

            assert_eq!(repository.get(source.id).await.unwrap(), Some(source.clone()));
            assert_eq!(repository.list(10).await.unwrap(), vec![source]);
        });
    }

    #[test]
    fn lists_active_sources_by_oldest_fetch_time_and_excludes_inactive_sources() {
        run_async(async {
            let database = SqliteDatabase::open(":memory:", Duration::from_secs(1)).unwrap();
            let repository = SqliteSourceRepository::new(database);
            let mut recently_fetched = ContentSource::new("Recent", "https://recent.example", "rss");
            recently_fetched.last_fetched_at = Some(Utc::now());
            let never_fetched = ContentSource::new("Never", "https://never.example", "rss");
            let mut older_fetch = ContentSource::new("Older", "https://older.example", "rss");
            older_fetch.last_fetched_at = Some(Utc::now() - chrono::Duration::hours(2));
            let mut paused = ContentSource::new("Paused", "https://paused.example", "rss");
            paused.status = SourceStatus::Paused;

            repository.save(&recently_fetched).await.unwrap();
            repository.save(&never_fetched).await.unwrap();
            repository.save(&older_fetch).await.unwrap();
            repository.save(&paused).await.unwrap();

            let active = repository.list_active_for_discovery(10).await.unwrap();
            assert_eq!(
                active.iter().map(|source| source.id).collect::<Vec<_>>(),
                vec![never_fetched.id, older_fetch.id, recently_fetched.id]
            );
        });
    }

    #[test]
    fn persists_retry_state_and_excludes_sources_until_retry_time() {
        run_async(async {
            let database = SqliteDatabase::open(":memory:", Duration::from_secs(1)).unwrap();
            let repository = SqliteSourceRepository::new(database);
            let mut source = ContentSource::new("Temporarily failing", "https://retry.example", "rss");
            source.failure_count = 3;
            source.last_error = Some("temporary network failure".into());
            source.next_retry_at = Some(Utc::now() + chrono::Duration::hours(1));

            repository.save(&source).await.unwrap();

            let stored = repository.get(source.id).await.unwrap().unwrap();
            assert_eq!(stored.failure_count, 3);
            assert_eq!(stored.last_error.as_deref(), Some("temporary network failure"));
            assert_eq!(stored.next_retry_at, source.next_retry_at);
            assert!(repository.list_active_for_discovery(10).await.unwrap().is_empty());
        });
    }

    #[test]
    fn updates_existing_sources_without_changing_creation_time() {
        run_async(async {
            let database = SqliteDatabase::open(":memory:", Duration::from_secs(1)).unwrap();
            let repository = SqliteSourceRepository::new(database);
            let source = ContentSource::new("Example", "https://example.com", "rss");
            repository.save(&source).await.unwrap();

            let mut updated = source.clone();
            updated.name = "Updated".into();
            updated.status = crate::domain::SourceStatus::Paused;
            repository.save(&updated).await.unwrap();

            let stored = repository.get(source.id).await.unwrap().unwrap();
            assert_eq!(stored.name, "Updated");
            assert_eq!(stored.status, crate::domain::SourceStatus::Paused);
            assert_eq!(stored.created_at, source.created_at);
        });
    }

    #[test]
    fn rejects_invalid_sources_and_deletes_existing_sources() {
        run_async(async {
            let database = SqliteDatabase::open(":memory:", Duration::from_secs(1)).unwrap();
            let repository = SqliteSourceRepository::new(database);
            let invalid = ContentSource::new(" ", "https://example.com", "rss");
            assert!(repository.save(&invalid).await.is_err());

            let source = ContentSource::new("Example", "https://example.com", "rss");
            repository.save(&source).await.unwrap();
            assert!(repository.delete(source.id).await.unwrap());
            assert!(!repository.delete(source.id).await.unwrap());
            assert_eq!(repository.get(source.id).await.unwrap(), None);
        });
    }
}

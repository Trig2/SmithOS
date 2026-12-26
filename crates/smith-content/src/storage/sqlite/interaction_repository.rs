use async_trait::async_trait;
use chrono::{DateTime, Utc};
use rusqlite::params;
use uuid::Uuid;

use crate::{
    domain::{ContentInteraction, InteractionKind, InteractionProvenance},
    errors::{ContentError, ContentResult},
    ports::InteractionRepository,
};

use super::SqliteDatabase;

/// SQLite-backed interaction history repository.
#[derive(Debug, Clone)]
pub struct SqliteInteractionRepository {
    database: SqliteDatabase,
}

impl SqliteInteractionRepository {
    pub fn new(database: SqliteDatabase) -> Self {
        Self { database }
    }
}

#[async_trait]
impl InteractionRepository for SqliteInteractionRepository {
    async fn record(&self, interaction: &ContentInteraction) -> ContentResult<()> {
        let database = self.database.clone();
        let interaction = interaction.clone();

        tokio::task::spawn_blocking(move || {
            let duration_secs = interaction.duration_secs
                .map(i64::try_from)
                .transpose()
                .map_err(|_| ContentError::InvalidContent("interaction duration exceeds SQLite integer range".into()))?;
            let provenance = serde_json::to_string(&interaction.provenance)
                .map_err(|error| ContentError::Repository(format!("failed to serialize interaction provenance: {error}")))?;

            let connection = database.lock()?;
            connection.execute(
                "INSERT INTO content_interactions
                    (id, content_id, kind, provenance_json, occurred_at, duration_secs, context)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    interaction.id.to_string(),
                    interaction.content_id.to_string(),
                    interaction_kind_to_db(interaction.kind),
                    provenance,
                    interaction.occurred_at.to_rfc3339(),
                    duration_secs,
                    interaction.context,
                ],
            ).map_err(repository_error)?;
            Ok(())
        })
        .await
        .map_err(task_error)?
    }

    async fn get(&self, id: Uuid) -> ContentResult<Option<ContentInteraction>> {
        let database = self.database.clone();
        tokio::task::spawn_blocking(move || {
            let connection = database.lock()?;
            let mut statement = connection.prepare(
                "SELECT id, content_id, kind, provenance_json, occurred_at, duration_secs, context
                 FROM content_interactions WHERE id = ?1"
            ).map_err(repository_error)?;
            let mut rows = statement.query([id.to_string()]).map_err(repository_error)?;
            rows.next()
                .map_err(repository_error)?
                .map(decode_interaction)
                .transpose()
                .map_err(repository_error)
        })
        .await
        .map_err(task_error)?
    }

    async fn list_for_content(
        &self,
        content_id: Uuid,
        limit: usize,
    ) -> ContentResult<Vec<ContentInteraction>> {
        let database = self.database.clone();
        tokio::task::spawn_blocking(move || {
            let connection = database.lock()?;
            let mut statement = connection.prepare(
                "SELECT id, content_id, kind, provenance_json, occurred_at, duration_secs, context
                 FROM content_interactions
                 WHERE content_id = ?1
                 ORDER BY occurred_at DESC, id ASC LIMIT ?2"
            ).map_err(repository_error)?;
            let rows = statement.query_map(
                params![content_id.to_string(), bounded_limit(limit)],
                decode_interaction,
            ).map_err(repository_error)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(repository_error)
        })
        .await
        .map_err(task_error)?
    }

    async fn list_recent(&self, limit: usize) -> ContentResult<Vec<ContentInteraction>> {
        let database = self.database.clone();
        tokio::task::spawn_blocking(move || {
            let connection = database.lock()?;
            let mut statement = connection.prepare(
                "SELECT id, content_id, kind, provenance_json, occurred_at, duration_secs, context
                 FROM content_interactions
                 ORDER BY occurred_at DESC, id ASC LIMIT ?1"
            ).map_err(repository_error)?;
            let rows = statement.query_map([bounded_limit(limit)], decode_interaction)
                .map_err(repository_error)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(repository_error)
        })
        .await
        .map_err(task_error)?
    }

    async fn delete(&self, id: Uuid) -> ContentResult<bool> {
        let database = self.database.clone();
        tokio::task::spawn_blocking(move || {
            database.lock()?
                .execute("DELETE FROM content_interactions WHERE id = ?1", [id.to_string()])
                .map(|changed| changed > 0)
                .map_err(repository_error)
        })
        .await
        .map_err(task_error)?
    }

    async fn delete_all(&self) -> ContentResult<u64> {
        let database = self.database.clone();
        tokio::task::spawn_blocking(move || {
            let changed = database.lock()?
                .execute("DELETE FROM content_interactions", [])
                .map_err(repository_error)?;
            u64::try_from(changed).map_err(|error| {
                ContentError::Repository(format!("invalid SQLite interaction delete count: {error}"))
            })
        })
        .await
        .map_err(task_error)?
    }
}

fn decode_interaction(row: &rusqlite::Row<'_>) -> rusqlite::Result<ContentInteraction> {
    let id: String = row.get(0)?;
    let content_id: String = row.get(1)?;
    let kind: String = row.get(2)?;
    let provenance_json: String = row.get(3)?;
    let occurred_at: String = row.get(4)?;
    let duration_secs: Option<i64> = row.get(5)?;

    let provenance = serde_json::from_str::<InteractionProvenance>(&provenance_json)
        .map_err(|error| conversion_error(3, error))?;
    let occurred_at = DateTime::parse_from_rfc3339(&occurred_at)
        .map(|value| value.with_timezone(&Utc))
        .map_err(|error| conversion_error(4, error))?;
    let duration_secs = duration_secs
        .map(u64::try_from)
        .transpose()
        .map_err(|error| conversion_error(5, error))?;

    Ok(ContentInteraction {
        id: parse_uuid(&id, 0)?,
        content_id: parse_uuid(&content_id, 1)?,
        kind: interaction_kind_from_db(&kind)?,
        provenance,
        occurred_at,
        duration_secs,
        context: row.get(6)?,
    })
}

fn interaction_kind_to_db(value: InteractionKind) -> &'static str {
    match value {
        InteractionKind::Impression => "impression",
        InteractionKind::Opened => "opened",
        InteractionKind::Read => "read",
        InteractionKind::Completed => "completed",
        InteractionKind::Saved => "saved",
        InteractionKind::Shared => "shared",
        InteractionKind::Searched => "searched",
        InteractionKind::Skipped => "skipped",
        InteractionKind::NotInterested => "not_interested",
        InteractionKind::ExplicitlyRequested => "explicitly_requested",
    }
}

fn interaction_kind_from_db(value: &str) -> rusqlite::Result<InteractionKind> {
    match value {
        "impression" => Ok(InteractionKind::Impression),
        "opened" => Ok(InteractionKind::Opened),
        "read" => Ok(InteractionKind::Read),
        "completed" => Ok(InteractionKind::Completed),
        "saved" => Ok(InteractionKind::Saved),
        "shared" => Ok(InteractionKind::Shared),
        "searched" => Ok(InteractionKind::Searched),
        "skipped" => Ok(InteractionKind::Skipped),
        "not_interested" => Ok(InteractionKind::NotInterested),
        "explicitly_requested" => Ok(InteractionKind::ExplicitlyRequested),
        _ => Err(conversion_error(2, std::io::Error::other(format!("unknown interaction kind: {value}")))),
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
    ContentError::Repository(format!("SQLite interaction operation failed: {error}"))
}

fn task_error(error: tokio::task::JoinError) -> ContentError {
    ContentError::Repository(format!("SQLite interaction task failed: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        domain::{ContentItem, ContentSource, ContentType, SourceStatus},
        ports::{ContentRepository, SourceRepository},
        storage::sqlite::{SqliteContentRepository, SqliteSourceRepository},
    };
    use std::time::Duration;

    fn run_async(test: impl std::future::Future<Output = ()>) {
        tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(test);
    }

    async fn setup() -> (SqliteInteractionRepository, Uuid) {
        let database = SqliteDatabase::open(":memory:", Duration::from_secs(1)).unwrap();
        let sources = SqliteSourceRepository::new(database.clone());
        let mut source = ContentSource::new("Test source", "https://example.test", "feed");
        source.status = SourceStatus::Active;
        sources.save(&source).await.unwrap();

        let contents = SqliteContentRepository::new(database.clone());
        let item = ContentItem::new(
            source.id,
            "https://example.test/article",
            "A test article",
            ContentType::Article,
        );
        contents.insert(&item).await.unwrap();

        (SqliteInteractionRepository::new(database), item.id)
    }

    fn sample_interaction(content_id: Uuid, kind: InteractionKind) -> ContentInteraction {
        let mut interaction = ContentInteraction::new(
            content_id,
            kind,
            InteractionProvenance::ExplicitUserAction,
        );
        interaction.duration_secs = Some(125);
        interaction.context = Some("desktop_feed".into());
        interaction
    }

    #[test]
    fn records_and_round_trips_interaction_provenance_and_context() {
        run_async(async {
            let (repository, content_id) = setup().await;
            let interaction = sample_interaction(content_id, InteractionKind::Read);
            repository.record(&interaction).await.unwrap();

            assert_eq!(
                repository.list_for_content(content_id, 10).await.unwrap(),
                vec![interaction.clone()]
            );
            assert_eq!(repository.list_recent(10).await.unwrap(), vec![interaction]);
        });
    }

    #[test]
    fn preserves_authorized_context_provenance() {
        run_async(async {
            let (repository, content_id) = setup().await;
            let mut interaction = sample_interaction(content_id, InteractionKind::Opened);
            interaction.provenance = InteractionProvenance::AuthorizedContext {
                source: "user-approved-browser-history".into(),
            };
            repository.record(&interaction).await.unwrap();
            assert_eq!(repository.list_recent(1).await.unwrap(), vec![interaction]);
        });
    }

    #[test]
    fn lists_interactions_by_recency_with_bounded_limits() {
        run_async(async {
            let (repository, content_id) = setup().await;
            let first = sample_interaction(content_id, InteractionKind::Opened);
            let mut second = sample_interaction(content_id, InteractionKind::Completed);
            second.occurred_at = first.occurred_at + chrono::Duration::seconds(1);
            repository.record(&first).await.unwrap();
            repository.record(&second).await.unwrap();

            assert_eq!(repository.list_for_content(content_id, 1).await.unwrap(), vec![second.clone()]);
            assert_eq!(repository.list_recent(0).await.unwrap(), Vec::<ContentInteraction>::new());
        });
    }

    #[test]
    fn deletes_one_interaction_and_reports_delete_all_count() {
        run_async(async {
            let (repository, content_id) = setup().await;
            let first = sample_interaction(content_id, InteractionKind::Opened);
            let second = sample_interaction(content_id, InteractionKind::Saved);
            repository.record(&first).await.unwrap();
            repository.record(&second).await.unwrap();

            assert!(repository.delete(first.id).await.unwrap());
            assert!(!repository.delete(first.id).await.unwrap());
            assert_eq!(repository.delete_all().await.unwrap(), 1);
            assert_eq!(repository.delete_all().await.unwrap(), 0);
        });
    }

    #[test]
    fn rejects_interactions_for_missing_content() {
        run_async(async {
            let (repository, _) = setup().await;
            let interaction = sample_interaction(Uuid::new_v4(), InteractionKind::Opened);
            assert!(repository.record(&interaction).await.is_err());
            assert!(repository.list_recent(10).await.unwrap().is_empty());
        });
    }

    #[test]
    fn rejects_duration_values_outside_sqlite_integer_range() {
        run_async(async {
            let (repository, content_id) = setup().await;
            let mut interaction = sample_interaction(content_id, InteractionKind::Read);
            interaction.duration_secs = Some(u64::MAX);
            assert!(repository.record(&interaction).await.is_err());
            assert!(repository.list_recent(10).await.unwrap().is_empty());
        });
    }
}

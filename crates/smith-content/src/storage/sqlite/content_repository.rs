use async_trait::async_trait;
use chrono::{DateTime, Utc};
use rusqlite::{OptionalExtension, params};
use uuid::Uuid;

use crate::{
    domain::{
        CategoryOrigin, ContentAuthor, ContentCategory, ContentItem, ContentMedia, ContentStatus,
        ContentType, MediaKind,
    },
    errors::{ContentError, ContentResult},
    ports::ContentRepository,
};

use super::SqliteDatabase;

/// SQLite-backed content repository. Each item and its child records are
/// persisted atomically so readers never observe a partially-written item.
#[derive(Debug, Clone)]
pub struct SqliteContentRepository {
    database: SqliteDatabase,
}

impl SqliteContentRepository {
    pub fn new(database: SqliteDatabase) -> Self {
        Self { database }
    }
}

#[async_trait]
impl ContentRepository for SqliteContentRepository {
    async fn insert(&self, item: &ContentItem) -> ContentResult<()> {
        item.validate().map_err(|error| ContentError::InvalidContent(error.into()))?;
        let database = self.database.clone();
        let item = item.clone();

        tokio::task::spawn_blocking(move || {
            let mut connection = database.lock()?;
            let transaction = connection.transaction().map_err(repository_error)?;
            transaction.execute(
                "INSERT INTO content_items
                    (id, source_id, external_id, canonical_url, title, description, body,
                     content_type, language, published_at, discovered_at, updated_at, status)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                params![
                    item.id.to_string(), item.source_id.to_string(), item.external_id,
                    item.canonical_url, item.title, item.description, item.body,
                    content_type_to_db(item.content_type), item.language,
                    item.published_at.as_ref().map(|value| value.to_rfc3339()),
                    item.discovered_at.to_rfc3339(), item.updated_at.to_rfc3339(),
                    content_status_to_db(item.status),
                ],
            ).map_err(repository_error)?;
            persist_source_link(&transaction, &item)?;
            persist_children(&transaction, &item)?;
            transaction.commit().map_err(repository_error)
        })
        .await
        .map_err(task_error)?
    }

    async fn get(&self, id: Uuid) -> ContentResult<Option<ContentItem>> {
        let database = self.database.clone();
        tokio::task::spawn_blocking(move || {
            let connection = database.lock()?;
            load_item(&connection, "id", &id.to_string())
        })
        .await
        .map_err(task_error)?
    }

    async fn find_by_canonical_url(&self, canonical_url: &str) -> ContentResult<Option<ContentItem>> {
        let database = self.database.clone();
        let canonical_url = canonical_url.to_owned();
        tokio::task::spawn_blocking(move || {
            let connection = database.lock()?;
            load_item(&connection, "canonical_url", &canonical_url)
        })
        .await
        .map_err(task_error)?
    }

    async fn find_by_source_external_id(
        &self,
        source_id: Uuid,
        external_id: &str,
    ) -> ContentResult<Option<ContentItem>> {
        let database = self.database.clone();
        let external_id = external_id.to_owned();
        tokio::task::spawn_blocking(move || {
            let connection = database.lock()?;
            let id = connection.query_row(
                "SELECT content_id FROM content_source_links
                 WHERE source_id = ?1 AND external_id = ?2",
                params![source_id.to_string(), external_id],
                |row| row.get::<_, String>(0),
            ).optional().map_err(repository_error)?;

            match id {
                Some(id) => {
                    let id = parse_uuid(&id).map_err(repository_error)?;
                    load_item(&connection, "id", &id.to_string())
                }
                None => Ok(None),
            }
        })
        .await
        .map_err(task_error)?
    }

    async fn list_recent(&self, limit: usize) -> ContentResult<Vec<ContentItem>> {
        let database = self.database.clone();
        tokio::task::spawn_blocking(move || {
            let connection = database.lock()?;
            let mut statement = connection.prepare(
                "SELECT id FROM content_items
                 ORDER BY discovered_at DESC, id ASC LIMIT ?1"
            ).map_err(repository_error)?;
            let ids = statement.query_map([limit.min(i64::MAX as usize) as i64], |row| row.get::<_, String>(0))
                .map_err(repository_error)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(repository_error)?;

            ids.iter()
                .map(|id| {
                    let id = parse_uuid(id).map_err(repository_error)?;
                    load_item(&connection, "id", &id.to_string())?
                        .ok_or_else(|| ContentError::Repository("content item disappeared while listing".into()))
                })
                .collect()
        })
        .await
        .map_err(task_error)?
    }

    async fn update(&self, item: &ContentItem) -> ContentResult<()> {
        item.validate().map_err(|error| ContentError::InvalidContent(error.into()))?;
        let database = self.database.clone();
        let item = item.clone();

        tokio::task::spawn_blocking(move || {
            let mut connection = database.lock()?;
            let transaction = connection.transaction().map_err(repository_error)?;
            let changed = transaction.execute(
                "UPDATE content_items SET
                    source_id = ?2, external_id = ?3, canonical_url = ?4, title = ?5,
                    description = ?6, body = ?7, content_type = ?8, language = ?9,
                    published_at = ?10, discovered_at = ?11, updated_at = ?12, status = ?13
                 WHERE id = ?1",
                params![
                    item.id.to_string(), item.source_id.to_string(), item.external_id,
                    item.canonical_url, item.title, item.description, item.body,
                    content_type_to_db(item.content_type), item.language,
                    item.published_at.map(|value| value.to_rfc3339()),
                    item.discovered_at.to_rfc3339(), item.updated_at.to_rfc3339(),
                    content_status_to_db(item.status),
                ],
            ).map_err(repository_error)?;

            if changed == 0 {
                return Err(ContentError::NotFound { entity: "content item", id: item.id.to_string() });
            }

            persist_source_link(&transaction, &item)?;
            transaction.execute("DELETE FROM content_authors WHERE content_id = ?1", [item.id.to_string()])
                .map_err(repository_error)?;
            transaction.execute("DELETE FROM content_categories WHERE content_id = ?1", [item.id.to_string()])
                .map_err(repository_error)?;
            transaction.execute("DELETE FROM content_media WHERE content_id = ?1", [item.id.to_string()])
                .map_err(repository_error)?;
            persist_children(&transaction, &item)?;
            transaction.commit().map_err(repository_error)
        })
        .await
        .map_err(task_error)?
    }

    async fn delete(&self, id: Uuid) -> ContentResult<bool> {
        let database = self.database.clone();
        tokio::task::spawn_blocking(move || {
            let connection = database.lock()?;
            connection.execute("DELETE FROM content_items WHERE id = ?1", [id.to_string()])
                .map(|changed| changed > 0)
                .map_err(repository_error)
        })
        .await
        .map_err(task_error)?
    }
}

fn load_item(
    connection: &rusqlite::Connection,
    column: &'static str,
    value: &str,
) -> ContentResult<Option<ContentItem>> {
    // The column is selected only by repository methods above, never by callers.
    let sql = match column {
        "id" => "SELECT id, source_id, external_id, canonical_url, title, description, body,
                        content_type, language, published_at, discovered_at, updated_at, status
                 FROM content_items WHERE id = ?1",
        "canonical_url" => "SELECT id, source_id, external_id, canonical_url, title, description, body,
                                   content_type, language, published_at, discovered_at, updated_at, status
                            FROM content_items WHERE canonical_url = ?1",
        _ => return Err(ContentError::Repository("unsupported content lookup column".into())),
    };

    let mut item = connection.query_row(sql, [value], decode_item)
        .optional().map_err(repository_error)?;
    if let Some(item) = item.as_mut() {
        item.authors = load_authors(connection, item.id)?;
        item.categories = load_categories(connection, item.id)?;
        item.media = load_media(connection, item.id)?;
    }
    Ok(item)
}

fn persist_source_link(
    transaction: &rusqlite::Transaction<'_>,
    item: &ContentItem,
) -> ContentResult<()> {
    transaction.execute(
        "INSERT INTO content_source_links
            (content_id, source_id, external_id, first_seen_at, last_seen_at)
         VALUES (?1, ?2, ?3, ?4, ?4)
         ON CONFLICT(content_id, source_id) DO UPDATE SET
            external_id = excluded.external_id,
            last_seen_at = excluded.last_seen_at",
        params![
            item.id.to_string(), item.source_id.to_string(), item.external_id,
            item.discovered_at.to_rfc3339(),
        ],
    ).map_err(repository_error)?;
    Ok(())
}

fn persist_children(transaction: &rusqlite::Transaction<'_>, item: &ContentItem) -> ContentResult<()> {
    for (position, author) in item.authors.iter().enumerate() {
        transaction.execute(
            "INSERT INTO content_authors (id, content_id, name, profile_url, position)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![author.id.to_string(), item.id.to_string(), author.name, author.profile_url, position as i64],
        ).map_err(repository_error)?;
    }
    for (position, category) in item.categories.iter().enumerate() {
        transaction.execute(
            "INSERT INTO content_categories (id, content_id, label, confidence, origin, position)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                category.id.to_string(), item.id.to_string(), category.label,
                category.confidence.map(f64::from), category_origin_to_db(category.origin), position as i64,
            ],
        ).map_err(repository_error)?;
    }
    for (position, media) in item.media.iter().enumerate() {
        transaction.execute(
            "INSERT INTO content_media (id, content_id, kind, url, alt_text, mime_type, position)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                media.id.to_string(), item.id.to_string(), media_kind_to_db(media.kind),
                media.url, media.alt_text, media.mime_type, position as i64,
            ],
        ).map_err(repository_error)?;
    }
    Ok(())
}

fn load_authors(connection: &rusqlite::Connection, content_id: Uuid) -> ContentResult<Vec<ContentAuthor>> {
    let mut statement = connection.prepare(
        "SELECT id, name, profile_url FROM content_authors WHERE content_id = ?1 ORDER BY position"
    ).map_err(repository_error)?;
    let rows = statement.query_map([content_id.to_string()], |row| {
        let id: String = row.get(0)?;
        Ok(ContentAuthor { id: parse_uuid(&id)?, name: row.get(1)?, profile_url: row.get(2)? })
    }).map_err(repository_error)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(repository_error)
}

fn load_categories(connection: &rusqlite::Connection, content_id: Uuid) -> ContentResult<Vec<ContentCategory>> {
    let mut statement = connection.prepare(
        "SELECT id, label, confidence, origin FROM content_categories WHERE content_id = ?1 ORDER BY position"
    ).map_err(repository_error)?;
    let rows = statement.query_map([content_id.to_string()], |row| {
        let id: String = row.get(0)?;
        let origin: String = row.get(3)?;
        Ok(ContentCategory {
            id: parse_uuid(&id)?, label: row.get(1)?, confidence: row.get::<_, Option<f64>>(2)?.map(|value| value as f32),
            origin: category_origin_from_db(&origin)?,
        })
    }).map_err(repository_error)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(repository_error)
}

fn load_media(connection: &rusqlite::Connection, content_id: Uuid) -> ContentResult<Vec<ContentMedia>> {
    let mut statement = connection.prepare(
        "SELECT id, kind, url, alt_text, mime_type FROM content_media WHERE content_id = ?1 ORDER BY position"
    ).map_err(repository_error)?;
    let rows = statement.query_map([content_id.to_string()], |row| {
        let id: String = row.get(0)?;
        let kind: String = row.get(1)?;
        Ok(ContentMedia {
            id: parse_uuid(&id)?, kind: media_kind_from_db(&kind)?, url: row.get(2)?,
            alt_text: row.get(3)?, mime_type: row.get(4)?,
        })
    }).map_err(repository_error)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(repository_error)
}

fn decode_item(row: &rusqlite::Row<'_>) -> rusqlite::Result<ContentItem> {
    let id: String = row.get(0)?;
    let source_id: String = row.get(1)?;
    let published_at: Option<String> = row.get(9)?;
    let discovered_at: String = row.get(10)?;
    let updated_at: String = row.get(11)?;
    let content_type: String = row.get(7)?;
    let status: String = row.get(12)?;

    Ok(ContentItem {
        id: parse_uuid(&id)?, source_id: parse_uuid(&source_id)?,
        external_id: row.get(2)?, canonical_url: row.get(3)?, title: row.get(4)?,
        description: row.get(5)?, body: row.get(6)?,
        content_type: content_type_from_db(&content_type)?, authors: Vec::new(),
        categories: Vec::new(), media: Vec::new(), language: row.get(8)?,
        published_at: published_at.as_deref().map(parse_datetime).transpose()?,
        discovered_at: parse_datetime(&discovered_at)?, updated_at: parse_datetime(&updated_at)?,
        status: content_status_from_db(&status)?,
    })
}

fn content_type_to_db(value: ContentType) -> &'static str {
    match value {
        ContentType::Article => "article", ContentType::ResearchPaper => "research_paper",
        ContentType::Tutorial => "tutorial", ContentType::Documentation => "documentation",
        ContentType::Project => "project", ContentType::News => "news", ContentType::Video => "video",
        ContentType::Podcast => "podcast", ContentType::Other => "other",
    }
}
fn content_type_from_db(value: &str) -> rusqlite::Result<ContentType> {
    match value {
        "article" => Ok(ContentType::Article), "research_paper" => Ok(ContentType::ResearchPaper),
        "tutorial" => Ok(ContentType::Tutorial), "documentation" => Ok(ContentType::Documentation),
        "project" => Ok(ContentType::Project), "news" => Ok(ContentType::News),
        "video" => Ok(ContentType::Video), "podcast" => Ok(ContentType::Podcast),
        "other" => Ok(ContentType::Other), _ => Err(invalid_enum(value)),
    }
}
fn content_status_to_db(value: ContentStatus) -> &'static str {
    match value {
        ContentStatus::Available => "available", ContentStatus::Archived => "archived",
        ContentStatus::Unavailable => "unavailable", ContentStatus::Removed => "removed",
    }
}
fn content_status_from_db(value: &str) -> rusqlite::Result<ContentStatus> {
    match value {
        "available" => Ok(ContentStatus::Available), "archived" => Ok(ContentStatus::Archived),
        "unavailable" => Ok(ContentStatus::Unavailable), "removed" => Ok(ContentStatus::Removed),
        _ => Err(invalid_enum(value)),
    }
}
fn category_origin_to_db(value: CategoryOrigin) -> &'static str {
    match value { CategoryOrigin::Provider => "provider", CategoryOrigin::Inferred => "inferred", CategoryOrigin::User => "user" }
}
fn category_origin_from_db(value: &str) -> rusqlite::Result<CategoryOrigin> {
    match value {
        "provider" => Ok(CategoryOrigin::Provider), "inferred" => Ok(CategoryOrigin::Inferred),
        "user" => Ok(CategoryOrigin::User), _ => Err(invalid_enum(value)),
    }
}
fn media_kind_to_db(value: MediaKind) -> &'static str {
    match value { MediaKind::Image => "image", MediaKind::Video => "video", MediaKind::Audio => "audio", MediaKind::Thumbnail => "thumbnail", MediaKind::Other => "other" }
}
fn media_kind_from_db(value: &str) -> rusqlite::Result<MediaKind> {
    match value {
        "image" => Ok(MediaKind::Image), "video" => Ok(MediaKind::Video), "audio" => Ok(MediaKind::Audio),
        "thumbnail" => Ok(MediaKind::Thumbnail), "other" => Ok(MediaKind::Other), _ => Err(invalid_enum(value)),
    }
}
fn invalid_enum(value: &str) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(
        0, rusqlite::types::Type::Text,
        format!("unknown content enum value: {value}").into(),
    )
}
fn parse_uuid(value: &str) -> rusqlite::Result<Uuid> {
    Uuid::parse_str(value).map_err(|error| rusqlite::Error::FromSqlConversionFailure(
        0, rusqlite::types::Type::Text, Box::new(error),
    ))
}
fn parse_datetime(value: &str) -> rusqlite::Result<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value).map(|value| value.with_timezone(&Utc))
        .map_err(|error| rusqlite::Error::FromSqlConversionFailure(
            0, rusqlite::types::Type::Text, Box::new(error),
        ))
}
fn repository_error(error: rusqlite::Error) -> ContentError {
    ContentError::Repository(format!("SQLite content operation failed: {error}"))
}
fn task_error(error: tokio::task::JoinError) -> ContentError {
    ContentError::Repository(format!("SQLite content task failed: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{domain::{ContentSource, SourceStatus}, ports::SourceRepository};
    use std::time::Duration;

    fn run_async(test: impl std::future::Future<Output = ()>) {
        tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(test);
    }

    async fn setup() -> (SqliteDatabase, SqliteContentRepository, Uuid) {
        let database = SqliteDatabase::open(":memory:", Duration::from_secs(1)).unwrap();
        let source_repository = super::super::SqliteSourceRepository::new(database.clone());
        let mut source = ContentSource::new("Test source", "https://example.test", "feed");
        source.status = SourceStatus::Active;
        source_repository.save(&source).await.unwrap();
        let repository = SqliteContentRepository::new(database.clone());
        (database, repository, source.id)
    }

    fn sample_item(source_id: Uuid) -> ContentItem {
        let mut item = ContentItem::new(source_id, "https://example.test/article", "A test article", ContentType::Article);
        item.description = Some("Description".into());
        item.body = Some("Full article body".into());
        item.external_id = Some("external-1".into());
        item.authors.push(ContentAuthor::new("Author One"));
        let mut category = ContentCategory::new("systems programming", CategoryOrigin::Provider);
        category.confidence = Some(0.9);
        item.categories.push(category);
        let mut media = ContentMedia::new(MediaKind::Image, "https://example.test/image.png");
        media.alt_text = Some("Illustration".into());
        media.mime_type = Some("image/png".into());
        item.media.push(media);
        item
    }

    #[test]
    fn persists_and_retrieves_content_with_all_relationships() {
        run_async(async {
            let (_database, repository, source_id) = setup().await;
            let item = sample_item(source_id);
            repository.insert(&item).await.unwrap();
            assert_eq!(repository.get(item.id).await.unwrap(), Some(item.clone()));
            assert_eq!(repository.find_by_canonical_url(&item.canonical_url).await.unwrap(), Some(item));
        });
    }

    #[test]
    fn finds_content_by_source_scoped_external_id() {
        run_async(async {
            let (_database, repository, source_id) = setup().await;
            let item = sample_item(source_id);
            repository.insert(&item).await.unwrap();

            assert_eq!(
                repository.find_by_source_external_id(source_id, "external-1").await.unwrap(),
                Some(item.clone())
            );
            assert_eq!(
                repository.find_by_source_external_id(source_id, "missing").await.unwrap(),
                None
            );
            assert_eq!(
                repository.find_by_source_external_id(Uuid::new_v4(), "external-1").await.unwrap(),
                None
            );
        });
    }

    #[test]
    fn lists_recent_content_with_a_limit() {
        run_async(async {
            let (_database, repository, source_id) = setup().await;
            let first = sample_item(source_id);
            let mut second = sample_item(source_id);
            second.id = Uuid::new_v4();
            second.canonical_url = "https://example.test/second".into();
            second.external_id = Some("external-2".into());
            second.discovered_at = first.discovered_at + chrono::Duration::seconds(1);
            repository.insert(&first).await.unwrap();
            repository.insert(&second).await.unwrap();
            assert_eq!(repository.list_recent(1).await.unwrap(), vec![second]);
            assert!(repository.list_recent(0).await.unwrap().is_empty());
        });
    }

    #[test]
    fn update_replaces_metadata_atomically_and_missing_update_is_not_found() {
        run_async(async {
            let (_database, repository, source_id) = setup().await;
            let item = sample_item(source_id);
            repository.insert(&item).await.unwrap();
            let mut updated = item.clone();
            updated.title = "Updated title".into();
            updated.authors.clear();
            updated.categories.clear();
            updated.media.clear();
            updated.updated_at = Utc::now();
            repository.update(&updated).await.unwrap();
            assert_eq!(repository.get(item.id).await.unwrap(), Some(updated));

            let missing = sample_item(source_id);
            assert!(repository.update(&missing).await.is_err());
        });
    }

    #[test]
    fn delete_cascades_to_children_and_is_idempotently_reported() {
        run_async(async {
            let (database, repository, source_id) = setup().await;
            let item = sample_item(source_id);
            repository.insert(&item).await.unwrap();
            assert!(repository.delete(item.id).await.unwrap());
            assert!(!repository.delete(item.id).await.unwrap());
            let author_count: i64 = database.lock().unwrap().query_row(
                "SELECT COUNT(*) FROM content_authors WHERE content_id = ?1",
                [item.id.to_string()], |row| row.get(0),
            ).unwrap();
            assert_eq!(author_count, 0);
        });
    }

    #[test]
    fn rejects_invalid_items_and_rolls_back_when_source_is_missing() {
        run_async(async {
            let (_database, repository, source_id) = setup().await;
            let mut invalid = sample_item(source_id);
            invalid.title = " ".into();
            assert!(repository.insert(&invalid).await.is_err());

            let orphan = sample_item(Uuid::new_v4());
            assert!(repository.insert(&orphan).await.is_err());
            assert_eq!(repository.get(orphan.id).await.unwrap(), None);
        });
    }
}

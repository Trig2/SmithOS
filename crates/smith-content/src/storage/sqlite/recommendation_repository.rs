use async_trait::async_trait;
use chrono::{DateTime, Utc};
use rusqlite::{OptionalExtension, params};
use uuid::Uuid;

use crate::{
    domain::{ContentRecommendation, RecommendationReason},
    errors::{ContentError, ContentResult},
    ports::RecommendationRepository,
};

use super::SqliteDatabase;

/// SQLite-backed recommendation history repository.
#[derive(Debug, Clone)]
pub struct SqliteRecommendationRepository {
    database: SqliteDatabase,
}

impl SqliteRecommendationRepository {
    pub fn new(database: SqliteDatabase) -> Self {
        Self { database }
    }
}

#[async_trait]
impl RecommendationRepository for SqliteRecommendationRepository {
    async fn save(&self, recommendation: &ContentRecommendation) -> ContentResult<()> {
        validate_recommendation(recommendation)?;
        let database = self.database.clone();
        let recommendation = recommendation.clone();
        tokio::task::spawn_blocking(move || {
            let reasons = serde_json::to_string(&recommendation.reasons)?;
            let connection = database.lock()?;
            connection.execute(
                "INSERT INTO content_recommendations
                    (id, content_id, score, reasons_json, generated_at, expires_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(id) DO UPDATE SET
                    content_id = excluded.content_id,
                    score = excluded.score,
                    reasons_json = excluded.reasons_json,
                    generated_at = excluded.generated_at,
                    expires_at = excluded.expires_at",
                params![
                    recommendation.id.to_string(),
                    recommendation.content_id.to_string(),
                    f64::from(recommendation.score),
                    reasons,
                    recommendation.generated_at.to_rfc3339(),
                    recommendation.expires_at.map(|value| value.to_rfc3339()),
                ],
            ).map_err(repository_error)?;
            Ok(())
        }).await.map_err(task_error)?
    }

    async fn get(&self, id: Uuid) -> ContentResult<Option<ContentRecommendation>> {
        let database = self.database.clone();
        tokio::task::spawn_blocking(move || {
            let connection = database.lock()?;
            connection.query_row(
                "SELECT id, content_id, score, reasons_json, generated_at, expires_at
                 FROM content_recommendations WHERE id = ?1",
                [id.to_string()],
                decode_recommendation,
            ).optional().map_err(repository_error)
        }).await.map_err(task_error)?
    }

    async fn list_for_content(&self, content_id: Uuid, limit: usize) -> ContentResult<Vec<ContentRecommendation>> {
        let database = self.database.clone();
        tokio::task::spawn_blocking(move || {
            let connection = database.lock()?;
            let mut statement = connection.prepare(
                "SELECT id, content_id, score, reasons_json, generated_at, expires_at
                 FROM content_recommendations WHERE content_id = ?1
                 ORDER BY generated_at DESC, id ASC LIMIT ?2"
            ).map_err(repository_error)?;
            let rows = statement.query_map(params![content_id.to_string(), bounded_limit(limit)], decode_recommendation)
                .map_err(repository_error)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(repository_error)
        }).await.map_err(task_error)?
    }

    async fn list_recent(&self, limit: usize) -> ContentResult<Vec<ContentRecommendation>> {
        let database = self.database.clone();
        tokio::task::spawn_blocking(move || {
            let connection = database.lock()?;
            let mut statement = connection.prepare(
                "SELECT id, content_id, score, reasons_json, generated_at, expires_at
                 FROM content_recommendations
                 ORDER BY generated_at DESC, id ASC LIMIT ?1"
            ).map_err(repository_error)?;
            let rows = statement.query_map([bounded_limit(limit)], decode_recommendation)
                .map_err(repository_error)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(repository_error)
        }).await.map_err(task_error)?
    }

    async fn delete(&self, id: Uuid) -> ContentResult<bool> {
        let database = self.database.clone();
        tokio::task::spawn_blocking(move || {
            database.lock()?.execute(
                "DELETE FROM content_recommendations WHERE id = ?1", [id.to_string()]
            ).map(|changed| changed > 0).map_err(repository_error)
        }).await.map_err(task_error)?
    }

    async fn delete_expired(&self, now: DateTime<Utc>) -> ContentResult<u64> {
        let database = self.database.clone();
        tokio::task::spawn_blocking(move || {
            let changed = database.lock()?.execute(
                "DELETE FROM content_recommendations WHERE expires_at IS NOT NULL AND expires_at <= ?1",
                [now.to_rfc3339()],
            ).map_err(repository_error)?;
            u64::try_from(changed).map_err(|error| {
                ContentError::Repository(format!("invalid SQLite recommendation delete count: {error}"))
            })
        }).await.map_err(task_error)?
    }
}

fn validate_recommendation(value: &ContentRecommendation) -> ContentResult<()> {
    if !value.score.is_finite() || !(0.0..=1.0).contains(&value.score) {
        return Err(ContentError::InvalidContent(
            "recommendation score must be finite and between 0.0 and 1.0".into()
        ));
    }
    if value.expires_at.is_some_and(|expires| expires < value.generated_at) {
        return Err(ContentError::InvalidContent(
            "recommendation expiration cannot precede its generation time".into()
        ));
    }
    Ok(())
}

fn decode_recommendation(row: &rusqlite::Row<'_>) -> rusqlite::Result<ContentRecommendation> {
    let id: String = row.get(0)?;
    let content_id: String = row.get(1)?;
    let score: f64 = row.get(2)?;
    let reasons_json: String = row.get(3)?;
    let generated_at: String = row.get(4)?;
    let expires_at: Option<String> = row.get(5)?;
    let reasons = serde_json::from_str::<Vec<RecommendationReason>>(&reasons_json)
        .map_err(|error| conversion_error(3, error))?;
    Ok(ContentRecommendation {
        id: parse_uuid(&id, 0)?,
        content_id: parse_uuid(&content_id, 1)?,
        score: score as f32,
        reasons,
        generated_at: parse_datetime(&generated_at, 4)?,
        expires_at: expires_at.as_deref().map(|value| parse_datetime(value, 5)).transpose()?,
    })
}

fn parse_uuid(value: &str, column: usize) -> rusqlite::Result<Uuid> {
    Uuid::parse_str(value).map_err(|error| conversion_error(column, error))
}

fn parse_datetime(value: &str, column: usize) -> rusqlite::Result<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value).map(|value| value.with_timezone(&Utc))
        .map_err(|error| conversion_error(column, error))
}

fn conversion_error(column: usize, error: impl std::error::Error + Send + Sync + 'static) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(column, rusqlite::types::Type::Text, Box::new(error))
}

fn bounded_limit(limit: usize) -> i64 {
    limit.min(i64::MAX as usize) as i64
}

fn repository_error(error: rusqlite::Error) -> ContentError {
    ContentError::Repository(format!("SQLite recommendation operation failed: {error}"))
}

fn task_error(error: tokio::task::JoinError) -> ContentError {
    ContentError::Repository(format!("SQLite recommendation task failed: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        domain::{ContentItem, ContentSource, ContentType, ContentStatus, RecommendationReason, SourceStatus},
        ports::{ContentRepository, RecommendationRepository, SourceRepository},
        storage::sqlite::{SqliteContentRepository, SqliteSourceRepository},
    };
    use std::time::Duration;

    fn run_async(test: impl std::future::Future<Output = ()>) {
        tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(test);
    }

    async fn setup() -> (SqliteDatabase, SqliteRecommendationRepository, Uuid) {
        let database = SqliteDatabase::open(":memory:", Duration::from_secs(1)).unwrap();
        let sources = SqliteSourceRepository::new(database.clone());
        let mut source = ContentSource::new("Recommendation test", "https://example.test", "feed");
        source.status = SourceStatus::Active;
        sources.save(&source).await.unwrap();
        let content = ContentItem::new(source.id, "https://example.test/item", "Test item", ContentType::Article);
        SqliteContentRepository::new(database.clone()).insert(&content).await.unwrap();
        (database.clone(), SqliteRecommendationRepository::new(database), content.id)
    }

    fn recommendation(content_id: Uuid, generated_at: DateTime<Utc>) -> ContentRecommendation {
        ContentRecommendation {
            id: Uuid::new_v4(),
            content_id,
            score: 0.82,
            reasons: vec![RecommendationReason::FreshContent, RecommendationReason::EditorialQuality],
            generated_at,
            expires_at: Some(generated_at + chrono::Duration::days(1)),
        }
    }

    #[test]
    fn saves_and_round_trips_recommendation_explanations_and_expiration() {
        run_async(async {
            let (_database, repository, content_id) = setup().await;
            let value = recommendation(content_id, Utc::now());
            repository.save(&value).await.unwrap();
            assert_eq!(repository.get(value.id).await.unwrap(), Some(value));
        });
    }

    #[test]
    fn lists_recommendations_by_content_and_generation_time() {
        run_async(async {
            let (_database, repository, content_id) = setup().await;
            let first = recommendation(content_id, Utc::now());
            let second = recommendation(content_id, first.generated_at + chrono::Duration::seconds(1));
            repository.save(&first).await.unwrap();
            repository.save(&second).await.unwrap();
            assert_eq!(repository.list_for_content(content_id, 1).await.unwrap(), vec![second.clone()]);
            assert_eq!(repository.list_recent(1).await.unwrap(), vec![second]);
            assert!(repository.list_recent(0).await.unwrap().is_empty());
        });
    }

    #[test]
    fn deletes_individual_and_expired_recommendations() {
        run_async(async {
            let (_database, repository, content_id) = setup().await;
            let expired = recommendation(content_id, Utc::now() - chrono::Duration::days(2));
            let retained = recommendation(content_id, Utc::now());
            repository.save(&expired).await.unwrap();
            repository.save(&retained).await.unwrap();
            assert_eq!(repository.delete_expired(Utc::now()).await.unwrap(), 1);
            assert_eq!(repository.get(expired.id).await.unwrap(), None);
            assert_eq!(repository.get(retained.id).await.unwrap(), Some(retained.clone()));
            assert!(repository.delete(retained.id).await.unwrap());
            assert!(!repository.delete(retained.id).await.unwrap());
        });
    }

    #[test]
    fn rejects_invalid_scores_and_expiration_before_generation() {
        run_async(async {
            let (_database, repository, content_id) = setup().await;
            let mut invalid = recommendation(content_id, Utc::now());
            invalid.score = f32::NAN;
            assert!(repository.save(&invalid).await.is_err());
            let mut invalid_expiration = recommendation(content_id, Utc::now());
            invalid_expiration.expires_at = Some(invalid_expiration.generated_at - chrono::Duration::seconds(1));
            assert!(repository.save(&invalid_expiration).await.is_err());
            assert_eq!(repository.list_recent(10).await.unwrap().len(), 0);
        });
    }

    #[test]
    fn rejects_recommendations_for_missing_content() {
        run_async(async {
            let (_database, repository, _) = setup().await;
            let orphan = recommendation(Uuid::new_v4(), Utc::now());
            assert!(repository.save(&orphan).await.is_err());
            assert_eq!(repository.list_recent(10).await.unwrap().len(), 0);
        });
    }
}

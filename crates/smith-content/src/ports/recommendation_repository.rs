use chrono::{DateTime, Utc};
use crate::{domain::ContentRecommendation, errors::ContentResult};
use async_trait::async_trait;
use uuid::Uuid;

/// Persistence contract for generated content recommendations.
#[async_trait]
pub trait RecommendationRepository: Send + Sync {
    async fn save(&self, recommendation: &ContentRecommendation) -> ContentResult<()>;
    async fn get(&self, id: Uuid) -> ContentResult<Option<ContentRecommendation>>;
    async fn list_for_content(&self, content_id: Uuid, limit: usize) -> ContentResult<Vec<ContentRecommendation>>;
    async fn list_recent(&self, limit: usize) -> ContentResult<Vec<ContentRecommendation>>;
    async fn delete(&self, id: Uuid) -> ContentResult<bool>;
    async fn delete_expired(&self, now: DateTime<Utc>) -> ContentResult<u64>;
}

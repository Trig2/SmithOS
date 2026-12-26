use crate::{domain::ContentSource, errors::ContentResult};
use async_trait::async_trait;
use uuid::Uuid;

/// Persistence contract for configured content sources.
#[async_trait]
pub trait SourceRepository: Send + Sync {
    async fn save(&self, source: &ContentSource) -> ContentResult<()>;
    async fn get(&self, id: Uuid) -> ContentResult<Option<ContentSource>>;
    async fn list(&self, limit: usize) -> ContentResult<Vec<ContentSource>>;
    async fn list_active_for_discovery(&self, limit: usize) -> ContentResult<Vec<ContentSource>>;
    async fn delete(&self, id: Uuid) -> ContentResult<bool>;
}

use crate::{domain::ContentItem, errors::ContentResult};
use async_trait::async_trait;
use uuid::Uuid;

#[async_trait]
pub trait ContentRepository: Send + Sync {
    async fn insert(&self, item: &ContentItem) -> ContentResult<()>;
    async fn get(&self, id: Uuid) -> ContentResult<Option<ContentItem>>;
    async fn find_by_canonical_url(&self, canonical_url: &str) -> ContentResult<Option<ContentItem>>;
    async fn find_by_source_external_id(&self, source_id: Uuid, external_id: &str) -> ContentResult<Option<ContentItem>>;
    async fn list_recent(&self, limit: usize) -> ContentResult<Vec<ContentItem>>;
    async fn update(&self, item: &ContentItem) -> ContentResult<()>;
    async fn delete(&self, id: Uuid) -> ContentResult<bool>;
}

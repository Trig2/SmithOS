use crate::{domain::ContentInteraction, errors::ContentResult};
use async_trait::async_trait;
use uuid::Uuid;

#[async_trait]
pub trait InteractionRepository: Send + Sync {
    async fn record(&self, interaction: &ContentInteraction) -> ContentResult<()>;
    async fn get(&self, id: Uuid) -> ContentResult<Option<ContentInteraction>>;
    async fn list_for_content(&self, content_id: Uuid, limit: usize) -> ContentResult<Vec<ContentInteraction>>;
    async fn list_recent(&self, limit: usize) -> ContentResult<Vec<ContentInteraction>>;
    async fn delete(&self, id: Uuid) -> ContentResult<bool>;
    async fn delete_all(&self) -> ContentResult<u64>;
}

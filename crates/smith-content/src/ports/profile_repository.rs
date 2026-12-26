use crate::{domain::ContentProfile, errors::ContentResult};
use async_trait::async_trait;
use uuid::Uuid;

#[async_trait]
pub trait ProfileRepository: Send + Sync {
    async fn get(&self, profile_id: Uuid) -> ContentResult<Option<ContentProfile>>;
    async fn save(&self, profile: &ContentProfile) -> ContentResult<()>;
    async fn delete(&self, profile_id: Uuid) -> ContentResult<bool>;
}

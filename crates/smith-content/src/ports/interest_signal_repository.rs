use async_trait::async_trait;
use uuid::Uuid;

use crate::{domain::InterestSignal, errors::ContentResult};

/// Persists the evidence behind derived interests.
#[async_trait]
pub trait InterestSignalRepository: Send + Sync {
    async fn record(&self, signal: &InterestSignal) -> ContentResult<()>;
    async fn list_for_interest(&self, interest_id: Uuid, limit: usize) -> ContentResult<Vec<InterestSignal>>;
    async fn list_recent(&self, limit: usize) -> ContentResult<Vec<InterestSignal>>;
    async fn delete(&self, signal_id: Uuid) -> ContentResult<bool>;
    async fn delete_for_interest(&self, interest_id: Uuid) -> ContentResult<u64>;
}

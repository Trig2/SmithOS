use crate::{domain::{ContentItem, ContentSource}, errors::ContentResult};
use async_trait::async_trait;

/// Adapter for a content discovery/retrieval provider.
#[async_trait]
pub trait ContentSourceProvider: Send + Sync {
    /// Stable provider identifier used to route sources to this adapter.
    fn provider_id(&self) -> &'static str;

    /// Fetch a bounded batch of normalized items from a configured source.
    async fn fetch(&self, source: &ContentSource, limit: usize) -> ContentResult<Vec<ContentItem>>;
}

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A configured or discovered origin of content.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContentSource {
    pub id: Uuid,
    pub name: String,
    pub base_url: String,
    pub feed_url: Option<String>,
    /// Provider/protocol identifier (for example "rss", "atom", or an API id).
    pub provider: String,
    pub status: SourceStatus,
    pub trusted: bool,
    pub created_at: DateTime<Utc>,
    pub last_fetched_at: Option<DateTime<Utc>>,
    /// Consecutive discovery failures since the last successful fetch.
    #[serde(default)]
    pub failure_count: u32,
    /// Most recent discovery failure, bounded by the discovery service.
    #[serde(default)]
    pub last_error: Option<String>,
    /// Earliest time this source may be attempted again.
    #[serde(default)]
    pub next_retry_at: Option<DateTime<Utc>>,
}

impl ContentSource {
    pub fn new(name: impl Into<String>, base_url: impl Into<String>, provider: impl Into<String>) -> Self {
        Self {
            id: Uuid::new_v4(), name: name.into(), base_url: base_url.into(),
            feed_url: None, provider: provider.into(), status: SourceStatus::Active,
            trusted: false, created_at: Utc::now(), last_fetched_at: None,
            failure_count: 0, last_error: None, next_retry_at: None,
        }
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        if self.name.trim().is_empty() { return Err("source name cannot be empty"); }
        if self.base_url.trim().is_empty() { return Err("source URL cannot be empty"); }
        if self.provider.trim().is_empty() { return Err("source provider cannot be empty"); }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceStatus {
    Active,
    Paused,
    Unreachable,
    Disabled,
}

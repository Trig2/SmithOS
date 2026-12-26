use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A recorded user interaction with a content item.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContentInteraction {
    pub id: Uuid,
    pub content_id: Uuid,
    pub kind: InteractionKind,
    pub provenance: InteractionProvenance,
    pub occurred_at: DateTime<Utc>,
    /// Optional measured engagement duration in seconds.
    pub duration_secs: Option<u64>,
    pub context: Option<String>,
}

impl ContentInteraction {
    pub fn new(content_id: Uuid, kind: InteractionKind, provenance: InteractionProvenance) -> Self {
        Self { id: Uuid::new_v4(), content_id, kind, provenance, occurred_at: Utc::now(), duration_secs: None, context: None }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InteractionKind {
    Impression,
    Opened,
    Read,
    Completed,
    Saved,
    Shared,
    Searched,
    Skipped,
    NotInterested,
    ExplicitlyRequested,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "detail", rename_all = "snake_case")]
pub enum InteractionProvenance {
    ExplicitUserAction,
    PassiveObservation { source: String },
    AuthorizedContext { source: String },
    SystemGenerated,
}

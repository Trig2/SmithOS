//! Permission data models.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A permission grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Permission {
    pub id: Uuid,
    pub action_type: crate::execution::models::ActionType,
    pub target: String,
    pub granted: bool,
    pub expires_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// A recorded authorization decision.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecisionRecord {
    pub id: Uuid,
    pub action_id: Uuid,
    pub action_type: crate::execution::models::ActionType,
    pub target: String,
    pub authorized: bool,
    pub reason: Option<String>,
    pub decided_at: chrono::DateTime<chrono::Utc>,
}

impl DecisionRecord {
    pub fn new(
        action_id: Uuid,
        action_type: crate::execution::models::ActionType,
        target: impl Into<String>,
        authorized: bool,
        reason: Option<String>,
    ) -> Self {
        Self {
            id: Uuid::new_v4(),
            action_id,
            action_type,
            target: target.into(),
            authorized,
            reason,
            decided_at: chrono::Utc::now(),
        }
    }
}

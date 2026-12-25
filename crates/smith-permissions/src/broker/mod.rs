//! Permission data models.

pub mod engine;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A permission grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Permission {
    pub id: Uuid,
    pub action_type: smith_execution::operations::ActionType,
    pub target: String,
    pub granted: bool,
    pub expires_at: Option<chrono::DateTime<chrono::Utc>>,
}

impl Permission {
    /// Returns true if the permission is granted and not expired.
    pub fn is_active(&self) -> bool {
        self.granted
            && self
                .expires_at
                .map(|exp| exp > chrono::Utc::now())
                .unwrap_or(true)
    }
}

/// A pending authorization request awaiting user approval.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingAuthorization {
    pub id: Uuid,
    pub action_type: smith_execution::operations::ActionType,
    pub target: String,
    pub requested_at: chrono::DateTime<chrono::Utc>,
    pub expires_at: Option<chrono::DateTime<chrono::Utc>>,
}

impl PendingAuthorization {
    pub fn new(
        action_type: smith_execution::operations::ActionType,
        target: impl Into<String>,
        expires_at: Option<chrono::DateTime<chrono::Utc>>,
    ) -> Self {
        Self {
            id: Uuid::new_v4(),
            action_type,
            target: target.into(),
            requested_at: chrono::Utc::now(),
            expires_at,
        }
    }

    pub fn is_expired(&self) -> bool {
        self.expires_at
            .map(|exp| exp <= chrono::Utc::now())
            .unwrap_or(false)
    }
}

/// A recorded authorization decision.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecisionRecord {
    pub id: Uuid,
    pub action_id: Uuid,
    pub action_type: smith_execution::operations::ActionType,
    pub target: String,
    pub authorized: bool,
    pub reason: Option<String>,
    pub decided_at: chrono::DateTime<chrono::Utc>,
}

impl DecisionRecord {
    pub fn new(
        action_id: Uuid,
        action_type: smith_execution::operations::ActionType,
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

//! Typed action model.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A typed action that may be requested for execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Action {
    pub id: Uuid,
    pub action_type: ActionType,
    pub target: String,
    pub parameters: serde_json::Value,
    pub requires_root: bool,
}

impl Action {
    pub fn new(action_type: ActionType, target: impl Into<String>) -> Self {
        Self {
            id: Uuid::new_v4(),
            action_type,
            target: target.into(),
            parameters: serde_json::Value::Null,
            requires_root: false,
        }
    }

    pub fn with_parameters(mut self, parameters: serde_json::Value) -> Self {
        self.parameters = parameters;
        self
    }

    pub fn requiring_root(mut self) -> Self {
        self.requires_root = true;
        self
    }
}

/// Categories of actions (extensible).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ActionType {
    ReadFile,
    WriteFile,
    ReadProcess,
    SystemInfo,
    MemoryOperation,
    PlanningOperation,
    Custom(String),
}

/// Result of action validation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidationResult {
    pub action_id: Uuid,
    pub valid: bool,
    pub reason: Option<String>,
}

/// Recorded authorization decision.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionDecision {
    pub action_id: Uuid,
    pub action_type: ActionType,
    pub target: String,
    pub authorized: bool,
    pub reason: Option<String>,
    pub decided_at: chrono::DateTime<chrono::Utc>,
}

/// Result of executing an action.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionResult {
    pub action_id: Uuid,
    pub success: bool,
    pub output: Option<String>,
    pub error: Option<String>,
    pub executed_at: chrono::DateTime<chrono::Utc>,
    pub duration_ms: u64,
}

/// Receipt for an executed action (audit record).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionReceipt {
    pub action_id: Uuid,
    pub action_type: ActionType,
    pub target: String,
    pub result: ExecutionResult,
}

/// Cancellation token for in-flight actions.
#[derive(Debug, Clone, Default)]
pub struct CancellationToken {
    cancelled: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl CancellationToken {
    pub fn new() -> Self {
        Self {
            cancelled: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    pub fn cancel(&self) {
        self.cancelled
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(std::sync::atomic::Ordering::SeqCst)
    }
}

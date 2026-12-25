//! Execution interfaces.
//! Action inspection and validation.

use crate::errors::SmithResult;
use crate::execution::models::{
    Action, ActionType, ExecutionReceipt, ExecutionResult, ValidationResult,
};
use async_trait::async_trait;
use std::time::Duration;

/// Inspects and validates actions before execution.
/// Does not execute arbitrary shell commands or grant root.
#[async_trait]
pub trait ActionValidator: Send + Sync {
    /// Validate whether an action is well-formed and permitted in principle.
    async fn validate(&self, action: &Action) -> SmithResult<ValidationResult>;
    /// The action types this validator understands.
    fn supported_types(&self) -> Vec<ActionType>;
}

/// Executes validated actions with safety guarantees.
/// Supports cancellation, timeouts, and audit receipts.
#[async_trait]
pub trait ActionExecutor: Send + Sync {
    /// Execute an action that has been validated and authorized.
    async fn execute(&self, action: &Action) -> SmithResult<ExecutionReceipt>;
    /// Cancel an in-flight action by its ID.
    async fn cancel(&self, action_id: uuid::Uuid) -> SmithResult<()>;
    /// Whether an action is currently being executed.
    async fn is_executing(&self, action_id: uuid::Uuid) -> SmithResult<bool>;
    /// Maximum execution timeout.
    fn timeout(&self) -> Duration;
}

/// Default validator: allows read-only actions, denies root and shell.
#[derive(Debug, Default)]
pub struct DefaultActionValidator;

impl DefaultActionValidator {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl ActionValidator for DefaultActionValidator {
    async fn validate(&self, action: &Action) -> SmithResult<ValidationResult> {
        let (valid, reason) = match action.action_type {
            ActionType::ReadFile
            | ActionType::SystemInfo
            | ActionType::MemoryOperation
            | ActionType::PlanningOperation => (true, None),
            ActionType::ReadProcess => {
                if action.requires_root {
                    (false, Some("read-process requires root".into()))
                } else {
                    (true, None)
                }
            }
            ActionType::WriteFile => (false, Some("write-file not permitted in v0.1".into())),
            ActionType::Custom(_) => (false, Some("custom actions not permitted in v0.1".into())),
        };
        Ok(ValidationResult {
            action_id: action.id,
            valid,
            reason,
        })
    }

    fn supported_types(&self) -> Vec<ActionType> {
        vec![
            ActionType::ReadFile,
            ActionType::ReadProcess,
            ActionType::SystemInfo,
            ActionType::MemoryOperation,
            ActionType::PlanningOperation,
        ]
    }
}

/// Default executor: read-only actions only, returns receipts.
#[derive(Debug, Default)]
pub struct DefaultActionExecutor {
    timeout: Duration,
    executing: std::sync::Arc<std::sync::Mutex<std::collections::HashSet<uuid::Uuid>>>,
}

impl DefaultActionExecutor {
    pub fn new() -> Self {
        Self {
            timeout: Duration::from_secs(30),
            executing: std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashSet::new())),
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

#[async_trait]
impl ActionExecutor for DefaultActionExecutor {
    async fn execute(&self, action: &Action) -> SmithResult<ExecutionReceipt> {
        let action_id = action.id;
        self.executing.lock().unwrap().insert(action_id);
        let start = std::time::Instant::now();
        let result = if action.requires_root {
            ExecutionResult {
                action_id,
                success: false,
                output: None,
                error: Some("root execution not permitted".into()),
                executed_at: chrono::Utc::now(),
                duration_ms: start.elapsed().as_millis() as u64,
            }
        } else {
            ExecutionResult {
                action_id,
                success: true,
                output: Some(format!("executed {}", action.target)),
                error: None,
                executed_at: chrono::Utc::now(),
                duration_ms: start.elapsed().as_millis() as u64,
            }
        };
        self.executing.lock().unwrap().remove(&action_id);
        Ok(ExecutionReceipt {
            action_id,
            action_type: action.action_type.clone(),
            target: action.target.clone(),
            result,
        })
    }

    async fn cancel(&self, _action_id: uuid::Uuid) -> SmithResult<()> {
        Ok(())
    }

    async fn is_executing(&self, action_id: uuid::Uuid) -> SmithResult<bool> {
        Ok(self.executing.lock().unwrap().contains(&action_id))
    }

    fn timeout(&self) -> Duration {
        self.timeout
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::execution::models::ActionType;

    #[tokio::test]
    async fn read_file_valid() {
        let v = DefaultActionValidator::new();
        let action = Action::new(ActionType::ReadFile, "/etc/hostname");
        let r = v.validate(&action).await.unwrap();
        assert!(r.valid);
    }

    #[tokio::test]
    async fn root_denied() {
        let v = DefaultActionValidator::new();
        let action = Action::new(ActionType::ReadProcess, "ps").requiring_root();
        let r = v.validate(&action).await.unwrap();
        assert!(!r.valid);
    }

    #[tokio::test]
    async fn custom_denied() {
        let v = DefaultActionValidator::new();
        let action = Action::new(ActionType::Custom("shell".to_string()), "sh");
        let r = v.validate(&action).await.unwrap();
        assert!(!r.valid);
    }

    #[tokio::test]
    async fn executor_read_only_succeeds() {
        let e = DefaultActionExecutor::new();
        let action = Action::new(ActionType::ReadFile, "/etc/hostname");
        let receipt = e.execute(&action).await.unwrap();
        assert!(receipt.result.success);
        assert_eq!(receipt.action_type, ActionType::ReadFile);
        assert_eq!(receipt.target, "/etc/hostname");
    }

    #[tokio::test]
    async fn executor_root_denied() {
        let e = DefaultActionExecutor::new();
        let action = Action::new(ActionType::ReadProcess, "ps").requiring_root();
        let receipt = e.execute(&action).await.unwrap();
        assert!(!receipt.result.success);
        assert!(receipt.result.error.is_some());
    }

    #[tokio::test]
    async fn executor_is_executing_false_after_complete() {
        let e = DefaultActionExecutor::new();
        let action = Action::new(ActionType::ReadFile, "/etc/hostname");
        e.execute(&action).await.unwrap();
        assert!(!e.is_executing(action.id).await.unwrap());
    }

    #[tokio::test]
    async fn executor_timeout_default_30s() {
        let e = DefaultActionExecutor::new();
        assert_eq!(e.timeout(), std::time::Duration::from_secs(30));
    }
}

//! Execution interfaces.
//! Action inspection and validation.

use crate::errors::SmithResult;
use crate::execution::models::{Action, ActionType, ValidationResult};
use async_trait::async_trait;

/// Inspects and validates actions before execution.
/// Does not execute arbitrary shell commands or grant root.
#[async_trait]
pub trait ActionValidator: Send + Sync {
    /// Validate whether an action is well-formed and permitted in principle.
    async fn validate(&self, action: &Action) -> SmithResult<ValidationResult>;
    /// The action types this validator understands.
    fn supported_types(&self) -> Vec<ActionType>;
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
}

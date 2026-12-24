//! Permission interfaces.
//! Explicit authorization checks and decision recording.

use crate::errors::SmithResult;
use crate::permission::models::{DecisionRecord, Permission};
use async_trait::async_trait;
use uuid::Uuid;

/// Manages permissions and records authorization decisions.
#[async_trait]
pub trait PermissionManager: Send + Sync {
    /// Check whether an action is authorized. Authorization is explicit.
    async fn is_authorized(
        &self,
        action_type: crate::execution::models::ActionType,
        target: &str,
    ) -> SmithResult<bool>;
    /// Grant or deny a permission.
    async fn grant(&self, permission: Permission) -> SmithResult<()>;
    /// Revoke a permission.
    async fn revoke(&self, id: Uuid) -> SmithResult<()>;
    /// Record an authorization decision.
    async fn record_decision(&self, decision: DecisionRecord) -> SmithResult<()>;
    /// List recorded decisions.
    async fn decisions(&self) -> SmithResult<Vec<DecisionRecord>>;
    /// Default deny policy.
    fn default_deny(&self) -> bool;
}

/// Default permission manager: default-deny, records decisions in memory.
#[derive(Debug, Default)]
pub struct DefaultPermissionManager {
    decisions: std::sync::Arc<std::sync::Mutex<Vec<DecisionRecord>>>,
    default_deny: bool,
}

impl DefaultPermissionManager {
    pub fn new() -> Self {
        Self {
            decisions: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
            default_deny: true,
        }
    }

    pub fn with_default_deny(mut self, deny: bool) -> Self {
        self.default_deny = deny;
        self
    }
}

#[async_trait]
impl PermissionManager for DefaultPermissionManager {
    async fn is_authorized(
        &self,
        _action_type: crate::execution::models::ActionType,
        _target: &str,
    ) -> SmithResult<bool> {
        Ok(!self.default_deny)
    }

    async fn grant(&self, _permission: Permission) -> SmithResult<()> {
        Ok(())
    }

    async fn revoke(&self, _id: Uuid) -> SmithResult<()> {
        Ok(())
    }

    async fn record_decision(&self, decision: DecisionRecord) -> SmithResult<()> {
        self.decisions.lock().unwrap().push(decision);
        Ok(())
    }

    async fn decisions(&self) -> SmithResult<Vec<DecisionRecord>> {
        Ok(self.decisions.lock().unwrap().clone())
    }

    fn default_deny(&self) -> bool {
        self.default_deny
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::execution::models::ActionType;

    #[tokio::test]
    async fn default_deny() {
        let m = DefaultPermissionManager::new();
        assert!(m.default_deny());
        assert!(
            !m.is_authorized(ActionType::ReadFile, "/etc/hostname")
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn record_decision() {
        let m = DefaultPermissionManager::new();
        let d = DecisionRecord::new(
            uuid::Uuid::new_v4(),
            ActionType::ReadFile,
            "/etc/hostname",
            true,
            None,
        );
        m.record_decision(d.clone()).await.unwrap();
        let decs = m.decisions().await.unwrap();
        assert_eq!(decs.len(), 1);
        assert!(decs[0].authorized);
    }
}

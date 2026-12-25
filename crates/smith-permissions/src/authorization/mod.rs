//! Permission interfaces.
//! Explicit authorization checks and decision recording.

use crate::broker::{DecisionRecord, PendingAuthorization, Permission};
use async_trait::async_trait;
use smith_core::errors::SmithResult;
use uuid::Uuid;

/// Manages permissions and records authorization decisions.
#[async_trait]
pub trait PermissionManager: Send + Sync {
    /// Check whether an action is authorized. Authorization is explicit.
    async fn is_authorized(
        &self,
        action_type: smith_execution::operations::ActionType,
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
    /// Create a pending authorization request awaiting user approval.
    async fn request_authorization(
        &self,
        action_type: smith_execution::operations::ActionType,
        target: &str,
        expires_at: Option<chrono::DateTime<chrono::Utc>>,
    ) -> SmithResult<Uuid>;
    /// Approve a pending authorization request.
    async fn approve(&self, id: Uuid) -> SmithResult<()>;
    /// Deny a pending authorization request.
    async fn deny(&self, id: Uuid) -> SmithResult<()>;
    /// List pending authorizations.
    async fn pending(&self) -> SmithResult<Vec<PendingAuthorization>>;
    /// Default deny policy.
    fn default_deny(&self) -> bool;
}

/// Default permission manager: default-deny, records decisions in memory.
#[derive(Debug, Default)]
pub struct DefaultPermissionManager {
    decisions: std::sync::Arc<std::sync::Mutex<Vec<DecisionRecord>>>,
    pending: std::sync::Arc<std::sync::Mutex<Vec<PendingAuthorization>>>,
    default_deny: bool,
}

impl DefaultPermissionManager {
    pub fn new() -> Self {
        Self {
            decisions: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
            pending: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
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
        _action_type: smith_execution::operations::ActionType,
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

    async fn request_authorization(
        &self,
        action_type: smith_execution::operations::ActionType,
        target: &str,
        expires_at: Option<chrono::DateTime<chrono::Utc>>,
    ) -> SmithResult<Uuid> {
        let pending = PendingAuthorization::new(action_type, target.to_string(), expires_at);
        let id = pending.id;
        self.pending.lock().unwrap().push(pending);
        Ok(id)
    }

    async fn approve(&self, id: Uuid) -> SmithResult<()> {
        let p = {
            let mut pending = self.pending.lock().unwrap();
            if let Some(pos) = pending.iter().position(|pp| pp.id == id) {
                pending.remove(pos)
            } else {
                return Err(smith_core::errors::SmithError::permission(format!(
                    "pending authorization not found: {}",
                    id
                )));
            }
        };
        self.record_decision(DecisionRecord::new(
            p.id,
            p.action_type,
            &p.target,
            true,
            Some("approved".into()),
        ))
        .await?;
        Ok(())
    }

    async fn deny(&self, id: Uuid) -> SmithResult<()> {
        let p = {
            let mut pending = self.pending.lock().unwrap();
            if let Some(pos) = pending.iter().position(|pp| pp.id == id) {
                pending.remove(pos)
            } else {
                return Err(smith_core::errors::SmithError::permission(format!(
                    "pending authorization not found: {}",
                    id
                )));
            }
        };
        self.record_decision(DecisionRecord::new(
            p.id,
            p.action_type,
            &p.target,
            false,
            Some("denied".into()),
        ))
        .await?;
        Ok(())
    }

    async fn pending(&self) -> SmithResult<Vec<PendingAuthorization>> {
        Ok(self.pending.lock().unwrap().clone())
    }

    fn default_deny(&self) -> bool {
        self.default_deny
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use smith_execution::operations::ActionType;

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

    #[tokio::test]
    async fn request_and_approve_authorization() {
        let m = DefaultPermissionManager::new();
        let id = m
            .request_authorization(ActionType::ReadFile, "/etc/hostname", None)
            .await
            .unwrap();
        m.approve(id).await.unwrap();
        let decs = m.decisions().await.unwrap();
        assert_eq!(decs.len(), 1);
        assert!(decs[0].authorized);
        assert!(m.pending().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn request_and_deny_authorization() {
        let m = DefaultPermissionManager::new();
        let id = m
            .request_authorization(ActionType::WriteFile, "/etc/passwd", None)
            .await
            .unwrap();
        m.deny(id).await.unwrap();
        let decs = m.decisions().await.unwrap();
        assert_eq!(decs.len(), 1);
        assert!(!decs[0].authorized);
        assert!(m.pending().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn approve_unknown_fails() {
        let m = DefaultPermissionManager::new();
        let err = m.approve(uuid::Uuid::new_v4()).await;
        assert!(err.is_err());
    }
}

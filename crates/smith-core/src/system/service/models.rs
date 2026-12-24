//! Service information models.
//! All read-only snapshots of OS service state.

use serde::{Deserialize, Serialize};

/// Active state of a service as reported by systemd.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ServiceActiveState {
    Active,
    Inactive,
    Activating,
    Deactivating,
    Failed,
    Unknown,
}

/// Substate of a service (more detailed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ServiceSubState {
    Running,
    Dead,
    AutoRestart,
    Listening,
    Waiting,
    Failed,
    Unknown,
}

/// Load state of a service unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ServiceLoadState {
    Loaded,
    NotFound,
    BadSetting,
    Unknown,
}

/// Enablement state of a service unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ServiceEnablement {
    Enabled,
    EnabledRuntime,
    Linked,
    LinkedRuntime,
    Masked,
    MaskedRuntime,
    Static,
    Disabled,
    Unknown,
}

/// Read-only information about a single service.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceInfo {
    pub name: String,
    pub description: Option<String>,
    pub active_state: ServiceActiveState,
    pub sub_state: ServiceSubState,
    pub load_state: ServiceLoadState,
    pub main_pid: Option<u32>,
    pub enablement: Option<ServiceEnablement>,
    pub failed: bool,
    pub failure_reason: Option<String>,
}

impl ServiceInfo {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            description: None,
            active_state: ServiceActiveState::Inactive,
            sub_state: ServiceSubState::Dead,
            load_state: ServiceLoadState::NotFound,
            main_pid: None,
            enablement: None,
            failed: false,
            failure_reason: None,
        }
    }
}

/// Snapshot of services at a point in time.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceSnapshot {
    pub timestamp: chrono::DateTime<chrono::Utc>,
    pub services: Vec<ServiceInfo>,
}

impl ServiceSnapshot {
    pub fn new(services: Vec<ServiceInfo>) -> Self {
        Self {
            timestamp: chrono::Utc::now(),
            services,
        }
    }
}

impl ServiceInfo {
    /// Whether the service is considered active.
    pub fn active(&self) -> bool {
        self.active_state == ServiceActiveState::Active
    }

    /// Whether the service is in a dead substate.
    pub fn is_dead(&self) -> bool {
        self.sub_state == ServiceSubState::Dead
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_info_new_defaults_inactive() {
        let s = ServiceInfo::new("sshd");
        assert_eq!(s.name, "sshd");
        assert!(!s.active());
        assert!(s.is_dead());
    }

    #[test]
    fn service_active_when_active_state() {
        let mut s = ServiceInfo::new("foo");
        s.active_state = ServiceActiveState::Active;
        assert!(s.active());
    }

    #[test]
    fn service_failed_flag() {
        let mut s = ServiceInfo::new("foo");
        s.failed = true;
        assert!(s.failed);
    }
}

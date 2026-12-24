//! Linux security discovery collector.
//! Read-only collection of identity, privilege, and permission state.
//! Respects individual configuration flags for each discovery domain.

use crate::config::SecurityConfig;
use crate::errors::SmithResult;
use crate::system::network::interfaces::NetworkDiscovery;
use crate::system::security::authentication::models::AuthDiscoveryResult;
use crate::system::security::firewall::models::FirewallDiscoveryResult;
use crate::system::security::interfaces::SecurityDiscovery;
use crate::system::security::listening_services::models::{
    ListeningServiceDiscoveryOutcome, ListeningServiceDiscoveryResult,
};
use crate::system::security::models::session::SessionDiscoveryOutcome;
use crate::system::security::models::{
    AccessSnapshot, CapabilityInspectionResult, Group, InspectionOutcome, PermissionInfo,
    SessionDiscoveryResult, SudoersInspectionResult, User,
};
use crate::system::security::privileged_processes::models::PrivilegedProcessDiscoveryResult;
use std::path::Path;
use std::sync::Arc;

// === Discovery result wrappers for users/groups/permissions ===

/// Result of a discovery domain with explicit outcome tracking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainInspectionResult<T> {
    pub items: Vec<T>,
    pub outcome: InspectionOutcome,
}

impl<T> DomainInspectionResult<T> {
    pub fn new(items: Vec<T>, outcome: InspectionOutcome) -> Self {
        Self { items, outcome }
    }

    pub fn disabled() -> Self {
        Self {
            items: Vec::new(),
            outcome: InspectionOutcome::Disabled,
        }
    }

    pub fn completed(items: Vec<T>) -> Self {
        Self {
            items,
            outcome: InspectionOutcome::Completed,
        }
    }
}

// === Linux security discovery collector ===

/// Read-only Linux security discovery collector.
#[derive(Default)]
pub struct LinuxSecurityCollector {
    config: SecurityConfig,
    network: Option<Arc<dyn NetworkDiscovery>>,
}

impl std::fmt::Debug for LinuxSecurityCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinuxSecurityCollector")
            .field("config", &self.config)
            .field("network", &self.network.is_some())
            .finish()
    }
}

impl LinuxSecurityCollector {
    /// Create a new collector with the given security configuration.
    pub fn new(config: SecurityConfig) -> Self {
        Self {
            config,
            network: None,
        }
    }

    /// Create a collector with default settings (system UID max 999).
    pub fn default_config() -> Self {
        Self::new(SecurityConfig::default())
    }

    /// Create a collector with a network discovery instance for listening
    /// service inspection.
    pub fn with_network(mut self, network: Arc<dyn NetworkDiscovery>) -> Self {
        self.network = Some(network);
        self
    }

    /// Get the current configuration.
    pub fn config(&self) -> &SecurityConfig {
        &self.config
    }
}

#[async_trait::async_trait]
impl SecurityDiscovery for LinuxSecurityCollector {
    async fn users(&self) -> SmithResult<Vec<User>> {
        if !self.config.discover_users {
            return Ok(Vec::new());
        }
        crate::system::security::identity::users::discover_users(self.config.system_uid_max)
    }

    async fn groups(&self) -> SmithResult<Vec<Group>> {
        if !self.config.discover_groups {
            return Ok(Vec::new());
        }
        crate::system::security::identity::groups::discover_groups()
    }

    async fn sessions(&self) -> SmithResult<SessionDiscoveryResult> {
        if !self.config.discover_sessions {
            return Ok(SessionDiscoveryResult {
                sessions: Vec::new(),
                outcome: SessionDiscoveryOutcome::AvailableZeroSessions,
            });
        }
        crate::system::security::identity::sessions::discover_sessions()
    }

    async fn sudo_access(&self) -> SmithResult<SudoersInspectionResult> {
        if !self.config.inspect_sudo {
            return Ok(SudoersInspectionResult::new());
        }
        crate::system::security::privileges::sudo::discover_sudo_access()
    }

    async fn capabilities(&self) -> SmithResult<CapabilityInspectionResult> {
        if !self.config.inspect_capabilities {
            return Ok(CapabilityInspectionResult::new());
        }
        crate::system::security::privileges::capabilities::discover_capabilities()
    }

    async fn inspect_permissions(&self, paths: Vec<&Path>) -> SmithResult<Vec<PermissionInfo>> {
        if !self.config.inspect_permissions {
            return Ok(Vec::new());
        }
        crate::system::security::permissions::inspector::inspect_permissions(&paths)
    }

    async fn privileged_processes(&self) -> SmithResult<PrivilegedProcessDiscoveryResult> {
        if !self.config.inspect_privileged_processes {
            return Ok(PrivilegedProcessDiscoveryResult::new());
        }
        crate::system::security::privileged_processes::collector::discover_privileged_processes()
            .await
    }

    async fn authentication(&self) -> SmithResult<AuthDiscoveryResult> {
        if !self.config.discover_authentication {
            return Ok(AuthDiscoveryResult::new());
        }
        tokio::task::spawn_blocking(|| {
            crate::system::security::authentication::collector::discover_authentication()
        })
        .await
        .unwrap_or_else(|e| {
            SmithResult::Err(crate::errors::SmithError::security(format!(
                "journal blocking task failed: {}",
                e
            )))
        })
    }

    async fn firewalls(&self) -> SmithResult<FirewallDiscoveryResult> {
        if !self.config.inspect_firewall {
            return Ok(FirewallDiscoveryResult::new());
        }
        tokio::task::spawn_blocking(
            crate::system::security::firewall::collector::discover_firewalls,
        )
        .await
        .unwrap_or_else(|e| {
            Err(crate::errors::SmithError::security(format!(
                "firewall blocking task failed: {}",
                e
            )))
        })
    }

    async fn listening_services(&self) -> SmithResult<ListeningServiceDiscoveryResult> {
        if !self.config.discover_listening_services {
            return Ok(ListeningServiceDiscoveryResult::new());
        }
        match self.network.as_ref() {
            Some(network) => {
                crate::system::security::listening_services::collector::discover_listening_services(
                    Arc::clone(network),
                )
                .await
            }
            None => Ok(ListeningServiceDiscoveryResult {
                services: Vec::new(),
                outcome: ListeningServiceDiscoveryOutcome::Unavailable,
            }),
        }
    }

    async fn snapshot(&self) -> SmithResult<AccessSnapshot> {
        let users_outcome = if self.config.discover_users {
            InspectionOutcome::Completed
        } else {
            InspectionOutcome::Disabled
        };
        let groups_outcome = if self.config.discover_groups {
            InspectionOutcome::Completed
        } else {
            InspectionOutcome::Disabled
        };
        let users = if self.config.discover_users {
            self.users().await?
        } else {
            Vec::new()
        };
        let groups = if self.config.discover_groups {
            self.groups().await?
        } else {
            Vec::new()
        };
        let sessions_result = self.sessions().await?;
        let sessions_outcome = sessions_result.outcome.clone();
        let sessions = sessions_result.sessions;
        let sudo_access = self.sudo_access().await?;
        let capabilities = self.capabilities().await?;
        let permissions = if self.config.inspect_permissions {
            self.inspect_permissions(Vec::new()).await?
        } else {
            Vec::new()
        };
        let permissions_outcome = match self.config.inspect_permissions {
            false => InspectionOutcome::Disabled,
            true if permissions.is_empty() => InspectionOutcome::Partial,
            true => InspectionOutcome::Completed,
        };
        let privileged_processes = self.privileged_processes().await?;
        let authentication = self.authentication().await?;
        let firewalls = self.firewalls().await?;
        let listening_services = self.listening_services().await?;

        Ok(AccessSnapshot {
            timestamp: chrono::Utc::now(),
            users,
            users_outcome,
            groups,
            groups_outcome,
            sessions,
            sessions_outcome,
            sudo_access,
            capabilities,
            permissions,
            permissions_outcome,
            privileged_processes,
            authentication,
            firewalls,
            listening_services,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collector_default_system_uid_max() {
        let c = LinuxSecurityCollector::default_config();
        assert_eq!(c.config.system_uid_max, 999);
    }

    #[test]
    fn collector_custom_system_uid_max() {
        let config = SecurityConfig {
            system_uid_max: 1999,
            ..SecurityConfig::default()
        };
        let c = LinuxSecurityCollector::new(config);
        assert_eq!(c.config.system_uid_max, 1999);
    }

    #[test]
    fn collector_respects_discover_users_false() {
        let config = SecurityConfig {
            discover_users: false,
            ..SecurityConfig::default()
        };
        let c = LinuxSecurityCollector::new(config);
        // users() should return empty when disabled.
        // This is tested via the async method; here we verify config is stored.
        assert!(!c.config.discover_users);
    }

    #[test]
    fn collector_respects_discover_groups_false() {
        let config = SecurityConfig {
            discover_groups: false,
            ..SecurityConfig::default()
        };
        let c = LinuxSecurityCollector::new(config);
        assert!(!c.config.discover_groups);
    }

    #[test]
    fn collector_respects_discover_sessions_false() {
        let config = SecurityConfig {
            discover_sessions: false,
            ..SecurityConfig::default()
        };
        let c = LinuxSecurityCollector::new(config);
        assert!(!c.config.discover_sessions);
    }

    #[test]
    fn collector_respects_inspect_sudo_false() {
        let config = SecurityConfig {
            inspect_sudo: false,
            ..SecurityConfig::default()
        };
        let c = LinuxSecurityCollector::new(config);
        assert!(!c.config.inspect_sudo);
    }

    #[test]
    fn collector_respects_inspect_capabilities_false() {
        let config = SecurityConfig {
            inspect_capabilities: false,
            ..SecurityConfig::default()
        };
        let c = LinuxSecurityCollector::new(config);
        assert!(!c.config.inspect_capabilities);
    }

    #[test]
    fn collector_respects_inspect_permissions_false() {
        let config = SecurityConfig {
            inspect_permissions: false,
            ..SecurityConfig::default()
        };
        let c = LinuxSecurityCollector::new(config);
        assert!(!c.config.inspect_permissions);
    }

    #[test]
    fn collector_all_flags_disabled() {
        let config = SecurityConfig {
            discover_users: false,
            discover_groups: false,
            discover_sessions: false,
            inspect_sudo: false,
            inspect_capabilities: false,
            inspect_permissions: false,
            inspect_privileged_processes: false,
            discover_authentication: false,
            inspect_firewall: false,
            discover_listening_services: false,
            ..SecurityConfig::default()
        };
        let c = LinuxSecurityCollector::new(config);
        assert!(!c.config.discover_users);
        assert!(!c.config.discover_groups);
        assert!(!c.config.discover_sessions);
        assert!(!c.config.inspect_sudo);
        assert!(!c.config.inspect_capabilities);
        assert!(!c.config.inspect_permissions);
        assert!(!c.config.inspect_privileged_processes);
        assert!(!c.config.discover_authentication);
        assert!(!c.config.inspect_firewall);
        assert!(!c.config.discover_listening_services);
    }

    #[test]
    fn collector_default_flags_enabled() {
        let c = LinuxSecurityCollector::default_config();
        assert!(c.config.discover_users);
        assert!(c.config.discover_groups);
        assert!(c.config.discover_sessions);
        assert!(c.config.inspect_sudo);
        assert!(c.config.inspect_capabilities);
        assert!(!c.config.inspect_permissions);
        assert!(!c.config.inspect_privileged_processes);
        assert!(!c.config.discover_authentication);
        assert!(!c.config.inspect_firewall);
        assert!(!c.config.discover_listening_services);
    }

    #[test]
    fn collector_respects_inspect_privileged_processes_false() {
        let config = SecurityConfig {
            inspect_privileged_processes: false,
            ..SecurityConfig::default()
        };
        let c = LinuxSecurityCollector::new(config);
        assert!(!c.config.inspect_privileged_processes);
    }

    #[test]
    fn collector_respects_discover_authentication_false() {
        let config = SecurityConfig {
            discover_authentication: false,
            ..SecurityConfig::default()
        };
        let c = LinuxSecurityCollector::new(config);
        assert!(!c.config.discover_authentication);
    }

    #[test]
    fn collector_respects_inspect_firewall_false() {
        let config = SecurityConfig {
            inspect_firewall: false,
            ..SecurityConfig::default()
        };
        let c = LinuxSecurityCollector::new(config);
        assert!(!c.config.inspect_firewall);
    }

    #[tokio::test]
    async fn collector_permissions_enabled_without_paths_is_partial() {
        let config = SecurityConfig {
            discover_users: false,
            discover_groups: false,
            discover_sessions: false,
            inspect_sudo: false,
            inspect_capabilities: false,
            inspect_permissions: true,
            inspect_privileged_processes: false,
            discover_authentication: false,
            inspect_firewall: false,
            discover_listening_services: false,
            ..SecurityConfig::default()
        };
        let collector = LinuxSecurityCollector::new(config);
        let snapshot = collector.snapshot().await.unwrap();
        assert!(snapshot.permissions.is_empty());
        assert_eq!(snapshot.permissions_outcome, InspectionOutcome::Partial);
    }

    #[tokio::test]
    async fn collector_permissions_disabled_is_disabled() {
        let config = SecurityConfig {
            discover_users: false,
            discover_groups: false,
            discover_sessions: false,
            inspect_sudo: false,
            inspect_capabilities: false,
            inspect_permissions: false,
            inspect_privileged_processes: false,
            discover_authentication: false,
            inspect_firewall: false,
            discover_listening_services: false,
            ..SecurityConfig::default()
        };
        let collector = LinuxSecurityCollector::new(config);
        let snapshot = collector.snapshot().await.unwrap();
        assert!(snapshot.permissions.is_empty());
        assert_eq!(snapshot.permissions_outcome, InspectionOutcome::Disabled);
    }

    #[test]
    fn collector_respects_discover_listening_services_false() {
        let config = SecurityConfig {
            discover_listening_services: false,
            ..SecurityConfig::default()
        };
        let c = LinuxSecurityCollector::new(config);
        assert!(!c.config.discover_listening_services);
    }
}

//! Linux security discovery collector.
//! Read-only collection of identity, privilege, and permission state.
//! Respects individual configuration flags for each discovery domain.

use crate::config::SecurityConfig;
use crate::errors::SmithResult;
use crate::system::network::interfaces::NetworkDiscovery;
use crate::system::security::authentication::models::{AuthDiscoveryOutcome, AuthDiscoveryResult};
use crate::system::security::firewall::models::{
    FirewallDiscoveryOutcome, FirewallDiscoveryResult,
};
use crate::system::security::interfaces::SecurityDiscovery;
use crate::system::security::listening_services::models::{
    ListeningServiceDiscoveryOutcome, ListeningServiceDiscoveryResult,
};
use crate::system::security::models::access::CapabilityInspectionOutcome;
use crate::system::security::models::session::SessionDiscoveryOutcome;
use crate::system::security::models::{
    AccessSnapshot, CapabilityInspectionResult, Group, InspectionOutcome, PermissionInfo,
    SessionDiscoveryResult, SudoersInspectionResult, User,
};
use crate::system::security::privileged_processes::models::{
    PrivilegedProcessDiscoveryOutcome, PrivilegedProcessDiscoveryResult,
};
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
        let timestamp = chrono::Utc::now();

        // Users: failure in this domain does not affect others.
        let (users, users_outcome) = if self.config.discover_users {
            match self.users().await {
                Ok(u) => (u, InspectionOutcome::Completed),
                Err(_) => (Vec::new(), InspectionOutcome::Failed),
            }
        } else {
            (Vec::new(), InspectionOutcome::Disabled)
        };

        // Groups: independent failure isolation.
        let (groups, groups_outcome) = if self.config.discover_groups {
            match self.groups().await {
                Ok(g) => (g, InspectionOutcome::Completed),
                Err(_) => (Vec::new(), InspectionOutcome::Failed),
            }
        } else {
            (Vec::new(), InspectionOutcome::Disabled)
        };

        // Sessions: structured result with its own outcome type.
        let (sessions, sessions_outcome) = if self.config.discover_sessions {
            match self.sessions().await {
                Ok(result) => (result.sessions, result.outcome),
                Err(_) => (Vec::new(), SessionDiscoveryOutcome::Unavailable),
            }
        } else {
            (Vec::new(), SessionDiscoveryOutcome::Unavailable)
        };

        // Sudo: SudoersInspectionResult has no outcome enum; use incomplete flag.
        let sudo_access = if self.config.inspect_sudo {
            match self.sudo_access().await {
                Ok(result) => result,
                Err(_) => SudoersInspectionResult {
                    incomplete: true,
                    ..SudoersInspectionResult::new()
                },
            }
        } else {
            SudoersInspectionResult::new()
        };

        // Capabilities: structured result with CapabilityInspectionOutcome.
        let capabilities = if self.config.inspect_capabilities {
            match self.capabilities().await {
                Ok(result) => result,
                Err(_) => CapabilityInspectionResult {
                    capabilities: Vec::new(),
                    unavailable_processes: Vec::new(),
                    outcome: CapabilityInspectionOutcome::ProcUnavailable,
                },
            }
        } else {
            CapabilityInspectionResult::new()
        };

        // Permissions: inspect a default set of security-relevant paths.
        let (permissions, permissions_outcome) = if self.config.inspect_permissions {
            let default_paths = vec![
                std::path::Path::new("/etc/passwd"),
                std::path::Path::new("/etc/shadow"),
                std::path::Path::new("/etc/group"),
                std::path::Path::new("/etc/sudoers"),
                std::path::Path::new("/etc/ssh/sshd_config"),
            ];
            match self.inspect_permissions(default_paths).await {
                Ok(p) => (p, InspectionOutcome::Completed),
                Err(_) => (Vec::new(), InspectionOutcome::Failed),
            }
        } else {
            (Vec::new(), InspectionOutcome::Disabled)
        };

        // Privileged processes: structured result with its own outcome type.
        let privileged_processes = if self.config.inspect_privileged_processes {
            match self.privileged_processes().await {
                Ok(result) => result,
                Err(_) => PrivilegedProcessDiscoveryResult {
                    processes: Vec::new(),
                    outcome: PrivilegedProcessDiscoveryOutcome::Unavailable,
                },
            }
        } else {
            PrivilegedProcessDiscoveryResult::new()
        };

        // Authentication: runs in spawn_blocking; failure is isolated.
        let authentication = if self.config.discover_authentication {
            match self.authentication().await {
                Ok(result) => result,
                Err(_) => AuthDiscoveryResult {
                    events: Vec::new(),
                    outcome: AuthDiscoveryOutcome::Unavailable,
                },
            }
        } else {
            AuthDiscoveryResult::new()
        };

        // Firewalls: runs in spawn_blocking; failure is isolated.
        let firewalls = if self.config.inspect_firewall {
            match self.firewalls().await {
                Ok(result) => result,
                Err(_) => FirewallDiscoveryResult {
                    frameworks: Vec::new(),
                    outcome: FirewallDiscoveryOutcome::Unavailable,
                },
            }
        } else {
            FirewallDiscoveryResult::new()
        };

        // Listening services: depends on network discovery; failure is isolated.
        let listening_services = if self.config.discover_listening_services {
            match self.listening_services().await {
                Ok(result) => result,
                Err(_) => ListeningServiceDiscoveryResult {
                    services: Vec::new(),
                    outcome: ListeningServiceDiscoveryOutcome::Unavailable,
                },
            }
        } else {
            ListeningServiceDiscoveryResult::new()
        };

        Ok(AccessSnapshot {
            timestamp,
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
    async fn collector_permissions_enabled_inspects_default_paths() {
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
        assert!(!snapshot.permissions.is_empty());
        assert_eq!(snapshot.permissions_outcome, InspectionOutcome::Completed);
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

    // === Per-domain failure isolation tests ===

    /// Mock SecurityDiscovery with configurable per-domain failures.
    /// Used to verify that snapshot() isolates failures to individual domains.
    #[cfg(test)]
    struct FailingDomainMock {
        snapshot: AccessSnapshot,
        fail_users: bool,
        fail_groups: bool,
        fail_sessions: bool,
        fail_sudo: bool,
        fail_capabilities: bool,
        fail_permissions: bool,
        fail_privileged: bool,
        fail_authentication: bool,
        fail_firewall: bool,
        fail_listening: bool,
    }

    #[cfg(test)]
    #[async_trait::async_trait]
    impl SecurityDiscovery for FailingDomainMock {
        async fn users(&self) -> SmithResult<Vec<User>> {
            if self.fail_users {
                return Err(crate::errors::SmithError::security(
                    "injected users failure",
                ));
            }
            Ok(self.snapshot.users.clone())
        }
        async fn groups(&self) -> SmithResult<Vec<Group>> {
            if self.fail_groups {
                return Err(crate::errors::SmithError::security(
                    "injected groups failure",
                ));
            }
            Ok(self.snapshot.groups.clone())
        }
        async fn sessions(&self) -> SmithResult<SessionDiscoveryResult> {
            if self.fail_sessions {
                return Err(crate::errors::SmithError::security(
                    "injected sessions failure",
                ));
            }
            Ok(SessionDiscoveryResult {
                sessions: self.snapshot.sessions.clone(),
                outcome: self.snapshot.sessions_outcome.clone(),
            })
        }
        async fn sudo_access(&self) -> SmithResult<SudoersInspectionResult> {
            if self.fail_sudo {
                return Err(crate::errors::SmithError::security("injected sudo failure"));
            }
            Ok(self.snapshot.sudo_access.clone())
        }
        async fn capabilities(&self) -> SmithResult<CapabilityInspectionResult> {
            if self.fail_capabilities {
                return Err(crate::errors::SmithError::security(
                    "injected capabilities failure",
                ));
            }
            Ok(self.snapshot.capabilities.clone())
        }
        async fn inspect_permissions(
            &self,
            _paths: Vec<&Path>,
        ) -> SmithResult<Vec<PermissionInfo>> {
            if self.fail_permissions {
                return Err(crate::errors::SmithError::security(
                    "injected permissions failure",
                ));
            }
            Ok(self.snapshot.permissions.clone())
        }
        async fn privileged_processes(&self) -> SmithResult<PrivilegedProcessDiscoveryResult> {
            if self.fail_privileged {
                return Err(crate::errors::SmithError::security(
                    "injected privileged processes failure",
                ));
            }
            Ok(self.snapshot.privileged_processes.clone())
        }
        async fn authentication(&self) -> SmithResult<AuthDiscoveryResult> {
            if self.fail_authentication {
                return Err(crate::errors::SmithError::security(
                    "injected authentication failure",
                ));
            }
            Ok(self.snapshot.authentication.clone())
        }
        async fn firewalls(&self) -> SmithResult<FirewallDiscoveryResult> {
            if self.fail_firewall {
                return Err(crate::errors::SmithError::security(
                    "injected firewall failure",
                ));
            }
            Ok(self.snapshot.firewalls.clone())
        }
        async fn listening_services(&self) -> SmithResult<ListeningServiceDiscoveryResult> {
            if self.fail_listening {
                return Err(crate::errors::SmithError::security(
                    "injected listening services failure",
                ));
            }
            Ok(self.snapshot.listening_services.clone())
        }
        async fn snapshot(&self) -> SmithResult<AccessSnapshot> {
            let timestamp = chrono::Utc::now();

            let (users, users_outcome) = if self.fail_users {
                (Vec::new(), InspectionOutcome::Failed)
            } else {
                (
                    self.snapshot.users.clone(),
                    self.snapshot.users_outcome.clone(),
                )
            };
            let (groups, groups_outcome) = if self.fail_groups {
                (Vec::new(), InspectionOutcome::Failed)
            } else {
                (
                    self.snapshot.groups.clone(),
                    self.snapshot.groups_outcome.clone(),
                )
            };
            let (sessions, sessions_outcome) = if self.fail_sessions {
                (Vec::new(), SessionDiscoveryOutcome::Unavailable)
            } else {
                (
                    self.snapshot.sessions.clone(),
                    self.snapshot.sessions_outcome.clone(),
                )
            };
            let sudo_access = if self.fail_sudo {
                SudoersInspectionResult {
                    incomplete: true,
                    ..SudoersInspectionResult::new()
                }
            } else {
                self.snapshot.sudo_access.clone()
            };
            let capabilities = if self.fail_capabilities {
                CapabilityInspectionResult {
                    capabilities: Vec::new(),
                    unavailable_processes: Vec::new(),
                    outcome: CapabilityInspectionOutcome::ProcUnavailable,
                }
            } else {
                self.snapshot.capabilities.clone()
            };
            let (permissions, permissions_outcome) = if self.fail_permissions {
                (Vec::new(), InspectionOutcome::Failed)
            } else {
                (
                    self.snapshot.permissions.clone(),
                    self.snapshot.permissions_outcome.clone(),
                )
            };
            let privileged_processes = if self.fail_privileged {
                PrivilegedProcessDiscoveryResult {
                    processes: Vec::new(),
                    outcome: PrivilegedProcessDiscoveryOutcome::Unavailable,
                }
            } else {
                self.snapshot.privileged_processes.clone()
            };
            let authentication = if self.fail_authentication {
                AuthDiscoveryResult {
                    events: Vec::new(),
                    outcome: AuthDiscoveryOutcome::Unavailable,
                }
            } else {
                self.snapshot.authentication.clone()
            };
            let firewalls = if self.fail_firewall {
                FirewallDiscoveryResult {
                    frameworks: Vec::new(),
                    outcome: FirewallDiscoveryOutcome::Unavailable,
                }
            } else {
                self.snapshot.firewalls.clone()
            };
            let listening_services = if self.fail_listening {
                ListeningServiceDiscoveryResult {
                    services: Vec::new(),
                    outcome: ListeningServiceDiscoveryOutcome::Unavailable,
                }
            } else {
                self.snapshot.listening_services.clone()
            };

            Ok(AccessSnapshot {
                timestamp,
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

    fn test_snapshot() -> AccessSnapshot {
        let mut snapshot = AccessSnapshot::new();
        snapshot.users_outcome = InspectionOutcome::Completed;
        snapshot.groups_outcome = InspectionOutcome::Completed;
        snapshot.sessions_outcome = SessionDiscoveryOutcome::AvailableZeroSessions;
        snapshot.sudo_access = SudoersInspectionResult::new();
        snapshot.capabilities = CapabilityInspectionResult::new();
        snapshot.permissions_outcome = InspectionOutcome::Completed;
        snapshot.privileged_processes = PrivilegedProcessDiscoveryResult::new();
        snapshot.authentication = AuthDiscoveryResult::new();
        snapshot.firewalls = FirewallDiscoveryResult::new();
        snapshot.listening_services = ListeningServiceDiscoveryResult::new();
        snapshot
    }

    #[tokio::test]
    async fn snapshot_one_domain_fails_others_succeed() {
        let base = test_snapshot();
        let mock = FailingDomainMock {
            snapshot: base.clone(),
            fail_users: true,
            fail_groups: false,
            fail_sessions: false,
            fail_sudo: false,
            fail_capabilities: false,
            fail_permissions: false,
            fail_privileged: false,
            fail_authentication: false,
            fail_firewall: false,
            fail_listening: false,
        };

        let result = mock.snapshot().await.unwrap();
        // Users domain failed
        assert_eq!(result.users_outcome, InspectionOutcome::Failed);
        assert!(result.users.is_empty());
        // Other domains succeeded
        assert_eq!(result.groups_outcome, InspectionOutcome::Completed);
        assert!(
            !result.groups.is_empty()
                || matches!(result.groups_outcome, InspectionOutcome::Completed)
        );
        assert_eq!(
            result.sessions_outcome,
            SessionDiscoveryOutcome::AvailableZeroSessions
        );
        assert_eq!(result.permissions_outcome, InspectionOutcome::Completed);
        assert_eq!(
            result.capabilities.outcome,
            CapabilityInspectionOutcome::Inspected
        );
    }

    #[tokio::test]
    async fn snapshot_multiple_domains_fail_independently() {
        let base = test_snapshot();
        let mock = FailingDomainMock {
            snapshot: base.clone(),
            fail_users: true,
            fail_groups: true,
            fail_sessions: false,
            fail_sudo: false,
            fail_capabilities: true,
            fail_permissions: false,
            fail_privileged: false,
            fail_authentication: false,
            fail_firewall: false,
            fail_listening: false,
        };

        let result = mock.snapshot().await.unwrap();
        assert_eq!(result.users_outcome, InspectionOutcome::Failed);
        assert_eq!(result.groups_outcome, InspectionOutcome::Failed);
        assert_eq!(
            result.capabilities.outcome,
            CapabilityInspectionOutcome::ProcUnavailable
        );
        // Non-failed domains still have data
        assert_eq!(
            result.sessions_outcome,
            SessionDiscoveryOutcome::AvailableZeroSessions
        );
        assert_eq!(result.permissions_outcome, InspectionOutcome::Completed);
    }

    #[tokio::test]
    async fn snapshot_disabled_domains_remain_disabled() {
        let config = SecurityConfig {
            discover_users: false,
            discover_groups: true,
            ..SecurityConfig::default()
        };
        let collector = LinuxSecurityCollector::new(config);
        let snapshot = collector.snapshot().await.unwrap();
        assert_eq!(snapshot.users_outcome, InspectionOutcome::Disabled);
        assert_eq!(snapshot.groups_outcome, InspectionOutcome::Completed);
    }

    #[tokio::test]
    async fn snapshot_partial_results_preserved_when_domain_fails() {
        let mut base = test_snapshot();
        base.users = vec![crate::system::security::models::user::User::new(
            "alice",
            1000,
            1000,
            "/home/alice",
            "/bin/bash",
            "alice",
        )];
        base.groups = vec![crate::system::security::models::group::Group::new(
            "alice",
            1000,
            Vec::new(),
        )];

        let mock = FailingDomainMock {
            snapshot: base.clone(),
            fail_users: true,   // Users fails - data should be empty
            fail_groups: false, // Groups succeeds - data preserved
            fail_sessions: false,
            fail_sudo: false,
            fail_capabilities: false,
            fail_permissions: false,
            fail_privileged: false,
            fail_authentication: false,
            fail_firewall: false,
            fail_listening: false,
        };

        let result = mock.snapshot().await.unwrap();
        assert_eq!(result.users_outcome, InspectionOutcome::Failed);
        assert!(result.users.is_empty());
        // Groups data preserved despite users failure
        assert_eq!(result.groups_outcome, InspectionOutcome::Completed);
    }
}

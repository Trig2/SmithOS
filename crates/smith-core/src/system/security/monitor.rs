//! Periodic security awareness monitor.
//!
//! Collects a full [`AccessSnapshot`] on an interval, aggregates the result
//! into [`SecurityHealth`], and publishes change-based security events.
//! Read-only: never modifies system state, credentials, or firewall rules.

use crate::config::SecurityConfig;
use crate::errors::SmithResult;
use crate::events::definitions::{Event, SecurityEvent};
use crate::events::transport::EventBus;
use crate::system::security::authentication::models::{AuthDiscoveryOutcome, AuthEvent};
use crate::system::security::firewall::models::{FirewallDiscoveryOutcome, FirewallInfo};
use crate::system::security::interfaces::SecurityDiscovery;
use crate::system::security::listening_services::models::{
    ListeningService, ListeningServiceDiscoveryOutcome,
};
use crate::system::security::models::access::{
    AccessSnapshot, CapabilityInspectionOutcome, InspectionOutcome, SecurityHealth,
};
use crate::system::security::models::session::{Session, SessionDiscoveryOutcome};
use crate::system::security::models::{CapabilitySet, Group, PermissionInfo, SudoAccess, User};
use crate::system::security::privileged_processes::models::{
    PrivilegedProcess, PrivilegedProcessDiscoveryOutcome,
};
use chrono::{DateTime, Utc};
use std::sync::{Arc, Mutex};

/// Per-domain health contribution used while aggregating a snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DomainState {
    Ok,
    Partial,
    Unavailable,
    Failed,
}

/// Previous domain state used for change detection and event deduplication.
#[derive(Debug, Clone, Default)]
struct PreviousState {
    users: Vec<User>,
    groups: Vec<Group>,
    sessions: Vec<Session>,
    sudo: Vec<SudoAccess>,
    capabilities: Vec<CapabilitySet>,
    permissions: Vec<PermissionInfo>,
    privileged: Vec<PrivilegedProcess>,
    authentication: Vec<AuthEvent>,
    firewalls: Vec<FirewallInfo>,
    listening_services: Vec<ListeningService>,
    health: Option<SecurityHealth>,
}

/// Drives periodic security awareness collection and event publication.
///
/// The monitor owns the discovery collector, the event bus, the effective
/// configuration, and the last published domain state. It reports health
/// through a shared cell that the runtime exposes.
pub struct SecurityMonitor {
    collector: Arc<dyn SecurityDiscovery>,
    bus: Arc<EventBus>,
    config: SecurityConfig,
    health: Arc<Mutex<SecurityHealth>>,
    previous: Mutex<Option<PreviousState>>,
    first_inspection_at: Mutex<Option<DateTime<Utc>>>,
    last_inspection_at: Mutex<Option<DateTime<Utc>>>,
    last_successful_inspection_at: Mutex<Option<DateTime<Utc>>>,
}

impl SecurityMonitor {
    /// Create a monitor for the given collector, bus, configuration, and
    /// shared health cell.
    pub fn new(
        collector: Arc<dyn SecurityDiscovery>,
        bus: Arc<EventBus>,
        config: SecurityConfig,
        health: Arc<Mutex<SecurityHealth>>,
    ) -> Self {
        Self {
            collector,
            bus,
            config,
            health,
            previous: Mutex::new(None),
            first_inspection_at: Mutex::new(None),
            last_inspection_at: Mutex::new(None),
            last_successful_inspection_at: Mutex::new(None),
        }
    }

    /// Run one inspection cycle and publish any domain changes.
    ///
    /// Sets the shared health to `InspectionFailed` if the snapshot cannot be
    /// collected, and returns the resulting health.
    pub async fn tick(&self) -> SmithResult<SecurityHealth> {
        let now = Utc::now();

        {
            let mut last = self
                .last_inspection_at
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *last = Some(now);
            if self
                .first_inspection_at
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .is_none()
            {
                let mut first = self
                    .first_inspection_at
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                *first = Some(now);
            }
        }

        let snapshot = match self.collector.snapshot().await {
            Ok(snapshot) => snapshot,
            Err(error) => {
                self.set_health(SecurityHealth::InspectionFailed);
                tracing::warn!("security inspection failed: {}", error);
                return Err(error);
            }
        };

        let health = aggregate_health(&self.config, &snapshot);
        self.set_health(health.clone());

        if !matches!(health, SecurityHealth::InspectionFailed) {
            let mut last_success = self
                .last_successful_inspection_at
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *last_success = Some(now);
        }

        self.publish_changes(&snapshot, health.clone());
        Ok(health)
    }

    /// Timestamp of the first inspection attempt, if any.
    pub fn first_inspection_at(&self) -> Option<DateTime<Utc>> {
        *self
            .first_inspection_at
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Timestamp of the most recent inspection attempt, if any.
    pub fn last_inspection_at(&self) -> Option<DateTime<Utc>> {
        *self
            .last_inspection_at
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Timestamp of the most recent successful inspection, if any.
    ///
    /// A successful inspection is any attempt that produced a usable snapshot
    /// (health is not `InspectionFailed`).
    pub fn last_successful_inspection_at(&self) -> Option<DateTime<Utc>> {
        *self
            .last_successful_inspection_at
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Current aggregated security health.
    pub fn health(&self) -> SecurityHealth {
        self.health
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn set_health(&self, health: SecurityHealth) {
        let mut current = self
            .health
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *current = health;
    }

    fn publish_changes(&self, snapshot: &AccessSnapshot, health: SecurityHealth) {
        let mut previous = self
            .previous
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let state = previous.get_or_insert_with(PreviousState::default);

        if snapshot.users != state.users {
            let users = snapshot.users.clone();
            self.publish(SecurityEvent::UsersDiscovered {
                users: users.clone(),
            });
            state.users = users;
        }
        if snapshot.groups != state.groups {
            let groups = snapshot.groups.clone();
            self.publish(SecurityEvent::GroupsDiscovered {
                groups: groups.clone(),
            });
            state.groups = groups;
        }
        if snapshot.sessions != state.sessions {
            let sessions = snapshot.sessions.clone();
            self.publish(SecurityEvent::SessionsDiscovered {
                sessions: sessions.clone(),
            });
            state.sessions = sessions;
        }
        if snapshot.sudo_access.rules != state.sudo {
            let sudo = snapshot.sudo_access.rules.clone();
            self.publish(SecurityEvent::SudoAccessDiscovered {
                sudo_access: sudo.clone(),
            });
            state.sudo = sudo;
        }
        if snapshot.capabilities.capabilities != state.capabilities {
            let capabilities = snapshot.capabilities.capabilities.clone();
            self.publish(SecurityEvent::CapabilitiesDiscovered {
                capabilities: capabilities.clone(),
            });
            state.capabilities = capabilities;
        }
        if snapshot.permissions != state.permissions {
            let permissions = snapshot.permissions.clone();
            self.publish(SecurityEvent::PermissionsInspected {
                permissions: permissions.clone(),
            });
            state.permissions = permissions;
        }
        if snapshot.privileged_processes.processes != state.privileged {
            let processes = snapshot.privileged_processes.processes.clone();
            self.publish(SecurityEvent::PrivilegedProcessesDiscovered {
                processes: processes.clone(),
            });
            state.privileged = processes;
        }
        if snapshot.authentication.events != state.authentication {
            let events = snapshot.authentication.events.clone();
            self.publish(SecurityEvent::AuthenticationEventsDiscovered {
                events: events.clone(),
            });
            state.authentication = events;
        }
        if snapshot.firewalls.frameworks != state.firewalls {
            let frameworks = snapshot.firewalls.frameworks.clone();
            self.publish(SecurityEvent::FirewallsDiscovered {
                frameworks: frameworks.clone(),
            });
            state.firewalls = frameworks;
        }
        if snapshot.listening_services.services != state.listening_services {
            let services = snapshot.listening_services.services.clone();
            self.publish(SecurityEvent::ListeningServicesDiscovered {
                services: services.clone(),
            });
            state.listening_services = services;
        }
        if state.health != Some(health.clone()) {
            state.health = Some(health.clone());
            self.publish(SecurityEvent::SecurityHealthChanged { health });
        }
    }

    fn publish<E: Event>(&self, event: E) {
        if let Err(error) = self.bus.publish(event) {
            tracing::warn!("failed to publish security event: {}", error);
        }
    }
}

/// Aggregate domain outcomes into a single security health state.
///
/// Disabled domains are ignored. An enabled domain that completed without
/// data inspection (notably the empty permissions path set) is treated as
/// partial rather than successful.
fn aggregate_health(config: &SecurityConfig, snapshot: &AccessSnapshot) -> SecurityHealth {
    let mut enabled = 0usize;
    let mut partial = 0usize;
    let mut unavailable = 0usize;
    let mut failed = 0usize;

    let mut account = |state: DomainState| {
        enabled += 1;
        match state {
            DomainState::Ok => {}
            DomainState::Partial => partial += 1,
            DomainState::Unavailable => unavailable += 1,
            DomainState::Failed => failed += 1,
        }
    };

    if config.discover_users {
        account(map_inspection(&snapshot.users_outcome));
    }
    if config.discover_groups {
        account(map_inspection(&snapshot.groups_outcome));
    }
    if config.discover_sessions {
        account(map_session(&snapshot.sessions_outcome));
    }
    if config.inspect_sudo {
        account(if snapshot.sudo_access.incomplete {
            DomainState::Partial
        } else {
            DomainState::Ok
        });
    }
    if config.inspect_capabilities {
        account(map_capability(&snapshot.capabilities.outcome));
    }
    if config.inspect_permissions {
        account(map_inspection(&snapshot.permissions_outcome));
    }
    if config.inspect_privileged_processes {
        account(map_privileged(&snapshot.privileged_processes.outcome));
    }
    if config.discover_authentication {
        account(map_auth(&snapshot.authentication.outcome));
    }
    if config.inspect_firewall {
        account(map_firewall(&snapshot.firewalls.outcome));
    }
    if config.discover_listening_services {
        account(map_listening(&snapshot.listening_services.outcome));
    }

    if enabled == 0 {
        return SecurityHealth::Healthy;
    }
    if failed == enabled {
        return SecurityHealth::InspectionFailed;
    }
    if unavailable == enabled {
        return SecurityHealth::Unavailable;
    }
    if partial > 0 || unavailable > 0 || failed > 0 {
        return SecurityHealth::Degraded;
    }
    SecurityHealth::Healthy
}

fn map_inspection(outcome: &InspectionOutcome) -> DomainState {
    match outcome {
        InspectionOutcome::Completed => DomainState::Ok,
        InspectionOutcome::Partial => DomainState::Partial,
        InspectionOutcome::Unavailable => DomainState::Unavailable,
        InspectionOutcome::Failed => DomainState::Failed,
        InspectionOutcome::Disabled => DomainState::Unavailable,
    }
}

fn map_session(outcome: &SessionDiscoveryOutcome) -> DomainState {
    match outcome {
        SessionDiscoveryOutcome::Available { .. }
        | SessionDiscoveryOutcome::AvailableZeroSessions => DomainState::Ok,
        SessionDiscoveryOutcome::PartiallyInspected { .. }
        | SessionDiscoveryOutcome::MalformedData { .. } => DomainState::Partial,
        SessionDiscoveryOutcome::Unavailable | SessionDiscoveryOutcome::PermissionDenied => {
            DomainState::Unavailable
        }
    }
}

fn map_capability(outcome: &CapabilityInspectionOutcome) -> DomainState {
    match outcome {
        CapabilityInspectionOutcome::Inspected => DomainState::Ok,
        CapabilityInspectionOutcome::Partial => DomainState::Partial,
        CapabilityInspectionOutcome::ProcUnavailable => DomainState::Unavailable,
    }
}

fn map_privileged(outcome: &PrivilegedProcessDiscoveryOutcome) -> DomainState {
    match outcome {
        PrivilegedProcessDiscoveryOutcome::Available { .. }
        | PrivilegedProcessDiscoveryOutcome::AvailableZeroProcesses => DomainState::Ok,
        PrivilegedProcessDiscoveryOutcome::PartiallyInspected { .. } => DomainState::Partial,
        PrivilegedProcessDiscoveryOutcome::Unavailable
        | PrivilegedProcessDiscoveryOutcome::PermissionDenied => DomainState::Unavailable,
    }
}

fn map_auth(outcome: &AuthDiscoveryOutcome) -> DomainState {
    match outcome {
        AuthDiscoveryOutcome::Available { .. } | AuthDiscoveryOutcome::AvailableZeroEvents => {
            DomainState::Ok
        }
        AuthDiscoveryOutcome::PartiallyInspected { .. }
        | AuthDiscoveryOutcome::MalformedData { .. } => DomainState::Partial,
        AuthDiscoveryOutcome::Unavailable | AuthDiscoveryOutcome::PermissionDenied => {
            DomainState::Unavailable
        }
    }
}

fn map_firewall(outcome: &FirewallDiscoveryOutcome) -> DomainState {
    match outcome {
        FirewallDiscoveryOutcome::Inspected { .. } | FirewallDiscoveryOutcome::NoFrameworks => {
            DomainState::Ok
        }
        FirewallDiscoveryOutcome::PartiallyInspected { .. } => DomainState::Partial,
        FirewallDiscoveryOutcome::Unavailable | FirewallDiscoveryOutcome::PermissionDenied => {
            DomainState::Unavailable
        }
    }
}

fn map_listening(outcome: &ListeningServiceDiscoveryOutcome) -> DomainState {
    match outcome {
        ListeningServiceDiscoveryOutcome::Available { .. }
        | ListeningServiceDiscoveryOutcome::AvailableZeroServices => DomainState::Ok,
        ListeningServiceDiscoveryOutcome::PartiallyInspected { .. } => DomainState::Partial,
        ListeningServiceDiscoveryOutcome::Unavailable
        | ListeningServiceDiscoveryOutcome::PermissionDenied => DomainState::Unavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::security::authentication::models::AuthDiscoveryResult;
    use crate::system::security::firewall::models::FirewallDiscoveryResult;
    use crate::system::security::listening_services::models::ListeningServiceDiscoveryResult;
    use crate::system::security::models::access::{
        CapabilityInspectionResult, SudoersInspectionResult,
    };
    use crate::system::security::models::session::SessionDiscoveryResult;
    use crate::system::security::privileged_processes::models::PrivilegedProcessDiscoveryResult;
    use std::path::Path;

    fn healthy_snapshot() -> AccessSnapshot {
        let mut snapshot = AccessSnapshot::new();
        snapshot.users_outcome = InspectionOutcome::Completed;
        snapshot.groups_outcome = InspectionOutcome::Completed;
        snapshot.sessions_outcome = SessionDiscoveryOutcome::AvailableZeroSessions;
        snapshot.sudo_access.incomplete = false;
        snapshot.capabilities.outcome = CapabilityInspectionOutcome::Inspected;
        snapshot
    }

    #[test]
    fn aggregate_health_healthy_when_enabled_domains_ok() {
        let config = SecurityConfig::default();
        assert_eq!(
            aggregate_health(&config, &healthy_snapshot()),
            SecurityHealth::Healthy
        );
    }

    #[test]
    fn aggregate_health_degraded_when_one_domain_partial() {
        let mut snapshot = healthy_snapshot();
        snapshot.sessions_outcome = SessionDiscoveryOutcome::PartiallyInspected {
            inspected: 1,
            skipped: 1,
        };
        let config = SecurityConfig::default();
        assert_eq!(
            aggregate_health(&config, &snapshot),
            SecurityHealth::Degraded
        );
    }

    #[test]
    fn aggregate_health_unavailable_when_all_enabled_unavailable() {
        let mut snapshot = healthy_snapshot();
        snapshot.users_outcome = InspectionOutcome::Unavailable;
        snapshot.groups_outcome = InspectionOutcome::Unavailable;
        let config = SecurityConfig {
            discover_users: true,
            discover_groups: true,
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
        assert_eq!(
            aggregate_health(&config, &snapshot),
            SecurityHealth::Unavailable
        );
    }

    #[test]
    fn aggregate_health_ignores_disabled_domains() {
        let mut snapshot = healthy_snapshot();
        snapshot.groups_outcome = InspectionOutcome::Unavailable;
        let config = SecurityConfig {
            discover_groups: false,
            ..SecurityConfig::default()
        };
        assert_eq!(
            aggregate_health(&config, &snapshot),
            SecurityHealth::Healthy
        );
    }

    #[test]
    fn aggregate_health_degraded_when_permissions_partial() {
        let mut snapshot = healthy_snapshot();
        snapshot.permissions_outcome = InspectionOutcome::Partial;
        let config = SecurityConfig {
            inspect_permissions: true,
            ..SecurityConfig::default()
        };
        assert_eq!(
            aggregate_health(&config, &snapshot),
            SecurityHealth::Degraded
        );
    }

    struct MockCollector {
        snapshot: AccessSnapshot,
        override_snapshot: Mutex<Option<AccessSnapshot>>,
    }

    #[async_trait::async_trait]
    impl SecurityDiscovery for MockCollector {
        async fn users(&self) -> SmithResult<Vec<User>> {
            Ok(self.snapshot.users.clone())
        }
        async fn groups(&self) -> SmithResult<Vec<Group>> {
            Ok(self.snapshot.groups.clone())
        }
        async fn sessions(&self) -> SmithResult<SessionDiscoveryResult> {
            Ok(SessionDiscoveryResult {
                sessions: self.snapshot.sessions.clone(),
                outcome: SessionDiscoveryOutcome::AvailableZeroSessions,
            })
        }
        async fn sudo_access(&self) -> SmithResult<SudoersInspectionResult> {
            Ok(self.snapshot.sudo_access.clone())
        }
        async fn capabilities(&self) -> SmithResult<CapabilityInspectionResult> {
            Ok(self.snapshot.capabilities.clone())
        }
        async fn inspect_permissions(
            &self,
            _paths: Vec<&Path>,
        ) -> SmithResult<Vec<PermissionInfo>> {
            Ok(self.snapshot.permissions.clone())
        }
        async fn privileged_processes(&self) -> SmithResult<PrivilegedProcessDiscoveryResult> {
            Ok(self.snapshot.privileged_processes.clone())
        }
        async fn authentication(&self) -> SmithResult<AuthDiscoveryResult> {
            Ok(self.snapshot.authentication.clone())
        }
        async fn firewalls(&self) -> SmithResult<FirewallDiscoveryResult> {
            Ok(self.snapshot.firewalls.clone())
        }
        async fn listening_services(&self) -> SmithResult<ListeningServiceDiscoveryResult> {
            Ok(self.snapshot.listening_services.clone())
        }
        async fn snapshot(&self) -> SmithResult<AccessSnapshot> {
            match self.override_snapshot.lock().unwrap().as_ref() {
                Some(snapshot) => Ok(snapshot.clone()),
                None => Ok(self.snapshot.clone()),
            }
        }
    }

    #[tokio::test]
    async fn monitor_publishes_first_tick_and_dedups() {
        let bus = Arc::new(EventBus::new(16));
        let mut subscriber = bus.subscribe();

        let mut snapshot = healthy_snapshot();
        snapshot.users = vec![User::new(
            "alice",
            1000,
            1000,
            "/home/alice",
            "/bin/bash",
            "alice",
        )];
        snapshot.users_outcome = InspectionOutcome::Completed;

        let collector = Arc::new(MockCollector {
            snapshot,
            override_snapshot: Mutex::new(None),
        });
        let health = Arc::new(Mutex::new(SecurityHealth::NotYetInspected));
        let config = SecurityConfig {
            discover_users: true,
            ..SecurityConfig::default()
        };
        let monitor = SecurityMonitor::new(collector, bus.clone(), config, Arc::clone(&health));

        monitor.tick().await.unwrap();
        let mut event_types = Vec::new();
        loop {
            match subscriber.try_recv() {
                Ok(event) => event_types.push(event.event_type.clone()),
                Err(tokio::sync::broadcast::error::TryRecvError::Empty) => break,
                Err(tokio::sync::broadcast::error::TryRecvError::Lagged(_)) => break,
                Err(tokio::sync::broadcast::error::TryRecvError::Closed) => break,
            }
        }
        assert!(event_types.contains(&"smith.security.users_discovered".to_string()));
        assert!(event_types.contains(&"smith.security.health_changed".to_string()));

        monitor.tick().await.unwrap();
        assert!(matches!(
            subscriber.try_recv(),
            Err(tokio::sync::broadcast::error::TryRecvError::Empty)
        ));
        assert_eq!(*health.lock().unwrap(), SecurityHealth::Healthy);
    }

    #[test]
    fn aggregate_health_all_failed_is_inspection_failed() {
        let mut snapshot = healthy_snapshot();
        snapshot.users_outcome = InspectionOutcome::Failed;
        snapshot.groups_outcome = InspectionOutcome::Failed;
        let config = SecurityConfig {
            discover_users: true,
            discover_groups: true,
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
        assert_eq!(
            aggregate_health(&config, &snapshot),
            SecurityHealth::InspectionFailed
        );
    }

    #[test]
    fn aggregate_health_mixed_failed_and_succeeded_is_degraded() {
        let mut snapshot = healthy_snapshot();
        snapshot.users_outcome = InspectionOutcome::Failed;
        let config = SecurityConfig::default();
        assert_eq!(
            aggregate_health(&config, &snapshot),
            SecurityHealth::Degraded
        );
    }

    #[test]
    fn aggregate_health_no_enabled_domains_is_healthy() {
        let snapshot = healthy_snapshot();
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
        assert_eq!(
            aggregate_health(&config, &snapshot),
            SecurityHealth::Healthy
        );
    }

    #[tokio::test]
    async fn monitor_tick_records_freshness_timestamps() {
        let bus = Arc::new(EventBus::new(16));
        let mut subscriber = bus.subscribe();
        let snapshot = healthy_snapshot();
        let collector = Arc::new(MockCollector {
            snapshot,
            override_snapshot: Mutex::new(None),
        });
        let health = Arc::new(Mutex::new(SecurityHealth::NotYetInspected));
        let config = SecurityConfig::default();
        let monitor = SecurityMonitor::new(collector, bus.clone(), config, Arc::clone(&health));

        assert!(monitor.first_inspection_at().is_none());
        assert!(monitor.last_inspection_at().is_none());
        assert!(monitor.last_successful_inspection_at().is_none());

        monitor.tick().await.unwrap();
        while subscriber.try_recv().is_ok() {}

        assert!(monitor.first_inspection_at().is_some());
        assert!(monitor.last_inspection_at().is_some());
        assert!(monitor.last_successful_inspection_at().is_some());

        // Verify timestamps are consistent
        let first = monitor.first_inspection_at().unwrap();
        let last = monitor.last_inspection_at().unwrap();
        let last_success = monitor.last_successful_inspection_at().unwrap();
        assert!(first <= last);
        assert!(last_success <= last);
    }
}

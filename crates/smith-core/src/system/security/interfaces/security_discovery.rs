//! Security discovery interface.
//! Focused contract for read-only identity, privilege, and permission
//! collection. Kept separate from future security assessment/enforcement.

use crate::errors::SmithResult;
use crate::system::security::authentication::models::AuthDiscoveryResult;
use crate::system::security::firewall::models::FirewallDiscoveryResult;
use crate::system::security::listening_services::models::ListeningServiceDiscoveryResult;
use crate::system::security::models::{
    CapabilityInspectionResult, Group, PermissionInfo, SessionDiscoveryResult,
    SudoersInspectionResult, User,
};
use crate::system::security::privileged_processes::models::PrivilegedProcessDiscoveryResult;
use async_trait::async_trait;
use std::path::Path;

/// Discovers local users, groups, sessions, sudo access, capabilities,
/// filesystem permissions, privileged processes, authentication events,
/// firewall status, and listening services. Read-only only: no files are
/// modified, no passwords or credential material are ever read.
#[async_trait]
pub trait SecurityDiscovery: Send + Sync {
    /// List all local user accounts from `/etc/passwd`.
    async fn users(&self) -> SmithResult<Vec<User>>;

    /// List all local groups from `/etc/group`.
    async fn groups(&self) -> SmithResult<Vec<Group>>;

    /// List active login sessions with explicit discovery outcome.
    async fn sessions(&self) -> SmithResult<SessionDiscoveryResult>;

    /// List sudo access rules from sudoers configuration files with
    /// explicit inspection status.
    async fn sudo_access(&self) -> SmithResult<SudoersInspectionResult>;

    /// List Linux capability sets for discoverable processes with
    /// per-process inspection status.
    async fn capabilities(&self) -> SmithResult<CapabilityInspectionResult>;

    /// Inspect filesystem permissions for the given paths.
    async fn inspect_permissions(&self, paths: Vec<&Path>) -> SmithResult<Vec<PermissionInfo>>;

    /// Discover privileged processes with real/effective UID/GID metadata.
    async fn privileged_processes(&self) -> SmithResult<PrivilegedProcessDiscoveryResult>;

    /// Discover authentication events from log files.
    async fn authentication(&self) -> SmithResult<AuthDiscoveryResult>;

    /// Discover firewall framework status.
    async fn firewalls(&self) -> SmithResult<FirewallDiscoveryResult>;

    /// Discover listening services from network connections.
    async fn listening_services(&self) -> SmithResult<ListeningServiceDiscoveryResult>;

    /// Full aggregated snapshot of all security domains.
    async fn snapshot(&self) -> SmithResult<crate::system::security::models::AccessSnapshot>;
}

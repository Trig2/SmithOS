//! Security awareness subsystem.
//! Read-only observation of local users, groups, sessions, privileges,
//! filesystem permissions, privileged processes, authentication activity,
//! firewall status, and listening services.
//!
//! Submodules:
//! - `collector` - LinuxSecurityCollector (platform-specific collection)
//! - `models` - user, group, session, sudo, capability, permission data
//! - `interfaces` - SecurityDiscovery trait
//! - `identity` - users (/etc/passwd), groups (/etc/group), sessions
//! - `privileges` - sudoers, Linux capabilities
//! - `permissions` - filesystem permission inspector
//! - `privileged_processes` - privileged process discovery
//! - `authentication` - authentication event discovery
//! - `firewall` - firewall framework discovery
//! - `listening_services` - listening socket discovery
//!
//! Design notes:
//! - Entirely observational: no processes are terminated, no file
//!   permissions or ownership are changed, no account/group/sudoers files
//!   are edited, no firewall rules are modified.
//! - Never reads `/etc/shadow` or collects password hashes, private keys,
//!   tokens, or other credential material.
//! - No shell commands are executed.
//! - No continuous security monitoring or event publication in this stage.
//! - Sudoers and capability data are treated as unknown (not absent) when
//!   sources are inaccessible.
//! - Negated commands and alias directives in sudoers are detected but not
//!   represented as allowed access.
//! - An exposed listening socket is an observation, not automatically a
//!   vulnerability.

pub mod authentication;
pub mod collector;
pub mod firewall;
pub mod identity;
pub mod interfaces;
pub mod listening_services;
pub mod models;
pub mod monitor;
pub mod monitor_scheduler;
pub mod permissions;
pub mod privileged_processes;
pub mod privileges;

pub use authentication::{
    AuthDiscoveryOutcome, AuthDiscoveryResult, AuthEvent, AuthEventType, discover_authentication,
};
pub use collector::{DomainInspectionResult, LinuxSecurityCollector};
pub use firewall::{
    FirewallDiscoveryOutcome, FirewallDiscoveryResult, FirewallFramework, FirewallInfo,
    FirewallStatus, discover_firewalls,
};
pub use identity::{associate_users_groups, discover_groups, discover_sessions, discover_users};
pub use interfaces::SecurityDiscovery;
pub use listening_services::{
    BindingClassification, ListeningService, ListeningServiceDiscoveryOutcome,
    ListeningServiceDiscoveryResult, discover_listening_services,
};
pub use models::{
    AccessSnapshot, CapabilityInspectionResult, CapabilitySet, FileType, Group, InspectionOutcome,
    NegatedCommand, PermissionInfo, SecurityHealth, Session, SessionDiscoveryOutcome,
    SessionDiscoveryResult, SessionState, SessionType, SudoAccess, SudoersInspectionResult,
    SudoersSourceStatus, User,
};
pub use monitor::SecurityMonitor;
pub use permissions::inspect_permissions;
pub use privileged_processes::{
    PrivilegedProcess, PrivilegedProcessDiscoveryOutcome, PrivilegedProcessDiscoveryResult,
    PrivilegedProcessSnapshot, associate_capabilities_by_pid, discover_privileged_processes,
};
pub use privileges::{discover_capabilities, discover_sudo_access};

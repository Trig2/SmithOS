//! Access, privilege, and permission models.
//! Read-only security-relevant metadata about sudoers, capabilities,
//! and filesystem permissions.

use serde::{Deserialize, Serialize};

// === Sudoers models ===

/// A negated command found in sudoers (explicitly denied, not allowed access).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NegatedCommand {
    /// Target user or group.
    pub target: String,
    /// Command that is negated (without the `!` prefix).
    pub command: String,
    /// Sudoers file where this was found.
    pub source: String,
}

/// Status of inspecting a single sudoers source file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SudoersSourceStatus {
    /// File was successfully read and parsed.
    Inspected { complete: bool },
    /// File does not exist.
    Missing,
    /// File exists but could not be read (permission denied, etc.).
    Unreadable,
    /// File exists but is empty (no content).
    Empty,
}

/// Result of inspecting a parsed sudoers line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedSudoLine {
    /// Regular (non-negated) sudo access rule.
    RegularRule(SudoAccess),
    /// Negated command - explicitly denied, not allowed access.
    NegatedCommand(NegatedCommand),
    /// Unsupported directive (alias, include, etc.).
    UnsupportedDirective(String),
    /// Not a rule line (comment, blank, etc.).
    NotARule,
}

/// Overall result of sudoers inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SudoersInspectionResult {
    /// Parsed regular (non-negated) rules.
    pub rules: Vec<SudoAccess>,
    /// Negated commands detected but not represented as allowed access.
    pub negated_commands: Vec<NegatedCommand>,
    /// Unsupported directives encountered.
    pub unsupported_directives: Vec<String>,
    /// Per-source inspection status.
    pub source_statuses: Vec<(String, SudoersSourceStatus)>,
    /// Whether the inspection was incomplete (some sources could not be fully processed).
    pub incomplete: bool,
}

impl SudoersInspectionResult {
    pub fn new() -> Self {
        Self {
            rules: Vec::new(),
            negated_commands: Vec::new(),
            unsupported_directives: Vec::new(),
            source_statuses: Vec::new(),
            incomplete: false,
        }
    }
}

impl Default for SudoersInspectionResult {
    fn default() -> Self {
        Self::new()
    }
}

// === Capability models ===

/// Status of inspecting capability data for a single process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CapabilityInspectionStatus {
    /// Capability data was successfully read.
    Inspected,
    /// Process disappeared between directory listing and file read.
    ProcessDisappeared,
    /// Permission denied reading /proc/<pid>/status.
    PermissionDenied,
    /// Capability data was malformed or unparseable.
    MalformedData,
    /// Some capability fields were missing.
    MissingFields { available_fields: Vec<String> },
}

/// Parsed Linux capability set from `/proc/<pid>/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilitySet {
    /// Process ID.
    pub pid: u32,
    /// Effective capabilities (hex string from /proc).
    pub effective: String,
    /// Permitted capabilities.
    pub permitted: String,
    /// Inheritable capabilities.
    pub inheritable: String,
    /// Bounding set.
    pub bounding: String,
    /// Whether any capability data was available.
    pub available: bool,
    /// Detailed inspection status for this process.
    pub inspection_status: CapabilityInspectionStatus,
}

impl CapabilitySet {
    /// Construct an unavailable (permission-denied) capability set.
    pub fn unavailable(pid: u32) -> Self {
        Self {
            pid,
            effective: String::new(),
            permitted: String::new(),
            inheritable: String::new(),
            bounding: String::new(),
            available: false,
            inspection_status: CapabilityInspectionStatus::PermissionDenied,
        }
    }

    /// Construct an available capability set.
    pub fn available(
        pid: u32,
        effective: impl Into<String>,
        permitted: impl Into<String>,
        inheritable: impl Into<String>,
        bounding: impl Into<String>,
    ) -> Self {
        Self {
            pid,
            effective: effective.into(),
            permitted: permitted.into(),
            inheritable: inheritable.into(),
            bounding: bounding.into(),
            available: true,
            inspection_status: CapabilityInspectionStatus::Inspected,
        }
    }

    /// Construct a process-disappeared capability set.
    pub fn process_disappeared(pid: u32) -> Self {
        Self {
            pid,
            effective: String::new(),
            permitted: String::new(),
            inheritable: String::new(),
            bounding: String::new(),
            available: false,
            inspection_status: CapabilityInspectionStatus::ProcessDisappeared,
        }
    }

    /// Construct a missing-fields capability set.
    pub fn missing_fields(
        pid: u32,
        effective: impl Into<String>,
        permitted: impl Into<String>,
        inheritable: impl Into<String>,
        bounding: impl Into<String>,
        available_fields: Vec<String>,
    ) -> Self {
        let available = !available_fields.is_empty();
        Self {
            pid,
            effective: effective.into(),
            permitted: permitted.into(),
            inheritable: inheritable.into(),
            bounding: bounding.into(),
            available,
            inspection_status: CapabilityInspectionStatus::MissingFields { available_fields },
        }
    }
}

/// Reason a process could not be inspected for capabilities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum UnavailableProcessReason {
    PermissionDenied,
    ProcessDisappeared,
    MalformedData,
    MissingFields { available_fields: Vec<String> },
}

/// A process that could not be inspected for capabilities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnavailableProcess {
    pub pid: u32,
    pub reason: UnavailableProcessReason,
}

/// Aggregate outcome of capability inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CapabilityInspectionOutcome {
    Inspected,
    Partial,
    ProcUnavailable,
}

/// Result of inspecting capabilities for all discoverable processes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityInspectionResult {
    /// Successfully inspected capability sets.
    pub capabilities: Vec<CapabilitySet>,
    /// Processes that could not be inspected, with reasons.
    pub unavailable_processes: Vec<UnavailableProcess>,
    /// Aggregate inspection outcome.
    pub outcome: CapabilityInspectionOutcome,
}

impl CapabilityInspectionResult {
    pub fn new() -> Self {
        Self {
            capabilities: Vec::new(),
            unavailable_processes: Vec::new(),
            outcome: CapabilityInspectionOutcome::Inspected,
        }
    }
}

impl Default for CapabilityInspectionResult {
    fn default() -> Self {
        Self::new()
    }
}

// === Generic inspection outcome ===

/// Generic outcome of inspecting a discovery domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum InspectionOutcome {
    /// Domain was fully inspected.
    Completed,
    /// Domain was partially inspected (some sources failed).
    Partial,
    /// Domain could not be inspected (source unavailable).
    Unavailable,
    /// Domain inspection failed entirely.
    Failed,
    /// Domain is disabled in configuration.
    Disabled,
}

// === SudoAccess (existing) ===

/// Sudo access granted to a user or group from a sudoers source file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SudoAccess {
    /// User or group name (prefixed with `%` for groups).
    pub target: String,
    /// Sudoers file where this rule was found.
    pub source: String,
    /// Hosts the rule applies to (typically "ALL").
    pub hosts: Vec<String>,
    /// Users the target may run as (typically "ALL").
    pub run_as: Vec<String>,
    /// Commands the target may run (typically "ALL").
    pub commands: Vec<String>,
    /// Whether `NOPASSWD` is set.
    pub nopasswd: bool,
}

impl SudoAccess {
    /// Construct a new `SudoAccess`.
    pub fn new(
        target: impl Into<String>,
        source: impl Into<String>,
        hosts: Vec<String>,
        run_as: Vec<String>,
        commands: Vec<String>,
        nopasswd: bool,
    ) -> Self {
        Self {
            target: target.into(),
            source: source.into(),
            hosts,
            run_as,
            commands,
            nopasswd,
        }
    }

    /// Whether this target may run all commands.
    pub fn all_commands(&self) -> bool {
        self.commands.iter().any(|c| c == "ALL")
    }

    /// Whether this target is a group (target starts with `%`).
    pub fn is_group(&self) -> bool {
        self.target.starts_with('%')
    }
}

/// Unix file type classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FileType {
    Regular,
    Directory,
    SymbolicLink,
    CharacterDevice,
    BlockDevice,
    Fifo,
    Socket,
    Unknown,
}

/// Read-only filesystem permission metadata for a single path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionInfo {
    /// Inspected path.
    pub path: String,
    /// Resolved file type.
    pub file_type: FileType,
    /// Owner UID, if resolvable.
    pub uid: Option<u32>,
    /// Owner GID, if resolvable.
    pub gid: Option<u32>,
    /// Unix permission bits (octal-friendly u32).
    pub mode: u32,
    /// Setuid bit set.
    pub setuid: bool,
    /// Setgid bit set.
    pub setgid: bool,
    /// Sticky bit set.
    pub sticky: bool,
    /// Path was accessible (metadata could be read).
    pub accessible: bool,
    /// Path exists (even if inaccessible).
    pub exists: bool,
}

impl PermissionInfo {
    /// Permission bits (rwx for owner/group/other), excluding special bits.
    pub fn permission_bits(&self) -> u32 {
        self.mode & 0o777
    }

    /// Owner read bit.
    pub fn owner_read(&self) -> bool {
        self.mode & 0o400 != 0
    }

    /// Owner write bit.
    pub fn owner_write(&self) -> bool {
        self.mode & 0o200 != 0
    }

    /// Owner execute bit.
    pub fn owner_execute(&self) -> bool {
        self.mode & 0o100 != 0
    }
}

// === AccessSnapshot (updated with status fields) ===

use crate::system::security::authentication::models::AuthDiscoveryResult;
use crate::system::security::firewall::models::FirewallDiscoveryResult;
use crate::system::security::listening_services::models::ListeningServiceDiscoveryResult;
use crate::system::security::models::session::SessionDiscoveryOutcome;
use crate::system::security::privileged_processes::models::PrivilegedProcessDiscoveryResult;
/// Snapshot of all security-relevant access data at a point in time.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessSnapshot {
    pub timestamp: chrono::DateTime<chrono::Utc>,
    pub users: Vec<crate::system::security::models::user::User>,
    pub users_outcome: InspectionOutcome,
    pub groups: Vec<crate::system::security::models::group::Group>,
    pub groups_outcome: InspectionOutcome,
    pub sessions: Vec<crate::system::security::models::session::Session>,
    pub sessions_outcome: SessionDiscoveryOutcome,
    pub sudo_access: SudoersInspectionResult,
    pub capabilities: CapabilityInspectionResult,
    pub permissions: Vec<PermissionInfo>,
    pub permissions_outcome: InspectionOutcome,
    pub privileged_processes: PrivilegedProcessDiscoveryResult,
    pub authentication: AuthDiscoveryResult,
    pub firewalls: FirewallDiscoveryResult,
    pub listening_services: ListeningServiceDiscoveryResult,
}

impl AccessSnapshot {
    pub fn new() -> Self {
        Self {
            timestamp: chrono::Utc::now(),
            users: Vec::new(),
            users_outcome: InspectionOutcome::Disabled,
            groups: Vec::new(),
            groups_outcome: InspectionOutcome::Disabled,
            sessions: Vec::new(),
            sessions_outcome: SessionDiscoveryOutcome::Unavailable,
            sudo_access: SudoersInspectionResult::new(),
            capabilities: CapabilityInspectionResult::new(),
            permissions: Vec::new(),
            permissions_outcome: InspectionOutcome::Disabled,
            privileged_processes: PrivilegedProcessDiscoveryResult::new(),
            authentication: AuthDiscoveryResult::new(),
            firewalls: FirewallDiscoveryResult::new(),
            listening_services: ListeningServiceDiscoveryResult::new(),
        }
    }
}

impl Default for AccessSnapshot {
    fn default() -> Self {
        Self::new()
    }
}

// === Security health reporting ===

/// Health state of the security awareness subsystem.
///
/// Distinguishes between "not yet inspected" (no data collected) and
/// "healthy" (inspection succeeded). A successful runtime startup does
/// not imply successful security inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SecurityHealth {
    /// Security awareness is disabled in configuration.
    Disabled,
    /// Security is enabled but no inspection has been performed yet.
    NotYetInspected,
    /// Last inspection succeeded across all enabled domains.
    Healthy,
    /// Last inspection was partial (some domains or sources unavailable).
    Degraded,
    /// Security sources are unavailable (e.g. /etc/passwd missing).
    Unavailable,
    /// Last inspection failed entirely.
    InspectionFailed,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sudo_access_new() {
        let s = SudoAccess::new(
            "%sudo",
            "/etc/sudoers",
            vec!["ALL".into()],
            vec!["ALL".into()],
            vec!["ALL".into()],
            true,
        );
        assert_eq!(s.target, "%sudo");
        assert_eq!(s.source, "/etc/sudoers");
        assert!(s.all_commands());
        assert!(s.nopasswd);
        assert!(s.is_group());
    }

    #[test]
    fn sudo_access_user_not_group() {
        let s = SudoAccess::new(
            "alice",
            "/etc/sudoers.d/alice",
            vec!["ALL".into()],
            vec!["root".into()],
            vec!["/usr/bin/apt".into()],
            false,
        );
        assert!(!s.is_group());
        assert!(!s.all_commands());
        assert!(!s.nopasswd);
    }

    #[test]
    fn capability_set_available() {
        let c = CapabilitySet::available(
            1,
            "0000003fffffffff",
            "0000003fffffffff",
            "0000003fffffffff",
            "0000003fffffffff",
        );
        assert!(c.available);
        assert_eq!(c.pid, 1);
        assert_eq!(c.inspection_status, CapabilityInspectionStatus::Inspected);
    }

    #[test]
    fn capability_set_unavailable() {
        let c = CapabilitySet::unavailable(999);
        assert!(!c.available);
        assert_eq!(c.pid, 999);
        assert!(c.effective.is_empty());
        assert_eq!(
            c.inspection_status,
            CapabilityInspectionStatus::PermissionDenied
        );
    }

    #[test]
    fn capability_set_process_disappeared() {
        let c = CapabilitySet::process_disappeared(999);
        assert!(!c.available);
        assert_eq!(c.pid, 999);
        assert_eq!(
            c.inspection_status,
            CapabilityInspectionStatus::ProcessDisappeared
        );
    }

    #[test]
    fn permission_info_bits() {
        let p = PermissionInfo {
            path: "/tmp/test".into(),
            file_type: FileType::Regular,
            uid: Some(1000),
            gid: Some(1000),
            mode: 0o644,
            setuid: false,
            setgid: false,
            sticky: false,
            accessible: true,
            exists: true,
        };
        assert_eq!(p.permission_bits(), 0o644);
        assert!(p.owner_read());
        assert!(p.owner_write());
        assert!(!p.owner_execute());
    }

    #[test]
    fn permission_info_setuid() {
        let p = PermissionInfo {
            path: "/usr/bin/passwd".into(),
            file_type: FileType::Regular,
            uid: Some(0),
            gid: Some(0),
            mode: 0o4755,
            setuid: true,
            setgid: false,
            sticky: false,
            accessible: true,
            exists: true,
        };
        assert!(p.setuid);
        assert_eq!(p.permission_bits(), 0o755);
    }

    #[test]
    fn permission_info_sticky() {
        let p = PermissionInfo {
            path: "/tmp".into(),
            file_type: FileType::Directory,
            uid: Some(0),
            gid: Some(0),
            mode: 0o1777,
            setuid: false,
            setgid: false,
            sticky: true,
            accessible: true,
            exists: true,
        };
        assert!(p.sticky);
    }

    #[test]
    fn permission_info_inaccessible() {
        let p = PermissionInfo {
            path: "/root/secrets".into(),
            file_type: FileType::Unknown,
            uid: None,
            gid: None,
            mode: 0,
            setuid: false,
            setgid: false,
            sticky: false,
            accessible: false,
            exists: true,
        };
        assert!(!p.accessible);
        assert!(p.exists);
    }

    #[test]
    fn permission_info_nonexistent() {
        let p = PermissionInfo {
            path: "/no/such/path".into(),
            file_type: FileType::Unknown,
            uid: None,
            gid: None,
            mode: 0,
            setuid: false,
            setgid: false,
            sticky: false,
            accessible: false,
            exists: false,
        };
        assert!(!p.exists);
        assert!(!p.accessible);
    }
}

//! Privileged process models.
//! Read-only security-relevant process information.
//! Reuses existing process discovery; does not duplicate /proc parsing.

use crate::system::process::models::ProcessState;
use crate::system::security::models::access::CapabilitySet;
use serde::{Deserialize, Serialize};

/// Read-only information about a security-relevant process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivilegedProcess {
    /// Process ID.
    pub pid: u32,
    /// Process name (comm from /proc/<pid>/stat).
    pub name: String,
    /// Executable path, if accessible.
    pub executable: Option<String>,
    /// Process state.
    pub state: ProcessState,
    /// Real user ID.
    pub real_uid: Option<u32>,
    /// Effective user ID.
    pub effective_uid: Option<u32>,
    /// Saved user ID.
    pub saved_uid: Option<u32>,
    /// Filesystem user ID.
    pub filesystem_uid: Option<u32>,
    /// Real group ID.
    pub real_gid: Option<u32>,
    /// Effective group ID.
    pub effective_gid: Option<u32>,
    /// Saved group ID.
    pub saved_gid: Option<u32>,
    /// Filesystem group ID.
    pub filesystem_gid: Option<u32>,
    /// Whether the process runs as root (effective UID 0).
    pub is_root: bool,
    /// Capability data associated with this process by PID, if inspected.
    pub capabilities: Option<CapabilitySet>,
    /// Whether process metadata could be fully read.
    pub available: bool,
}

impl PrivilegedProcess {
    /// Construct a new `PrivilegedProcess` from basic process info.
    pub fn new(pid: u32, name: impl Into<String>, state: ProcessState) -> Self {
        Self {
            pid,
            name: name.into(),
            executable: None,
            state,
            real_uid: None,
            effective_uid: None,
            saved_uid: None,
            filesystem_uid: None,
            real_gid: None,
            effective_gid: None,
            saved_gid: None,
            filesystem_gid: None,
            is_root: false,
            capabilities: None,
            available: true,
        }
    }

    /// Whether the process has full metadata available.
    pub fn has_full_metadata(&self) -> bool {
        self.real_uid.is_some()
            && self.effective_uid.is_some()
            && self.real_gid.is_some()
            && self.effective_gid.is_some()
    }
}

/// Snapshot of privileged processes at a point in time.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivilegedProcessSnapshot {
    pub timestamp: chrono::DateTime<chrono::Utc>,
    pub processes: Vec<PrivilegedProcess>,
}

impl PrivilegedProcessSnapshot {
    pub fn new(processes: Vec<PrivilegedProcess>) -> Self {
        Self {
            timestamp: chrono::Utc::now(),
            processes,
        }
    }
}

/// Outcome of privileged process discovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PrivilegedProcessDiscoveryOutcome {
    /// Processes were discovered and returned.
    Available { count: usize },
    /// No privileged processes found.
    AvailableZeroProcesses,
    /// /proc unavailable.
    Unavailable,
    /// Permission denied reading process metadata.
    PermissionDenied,
    /// Some processes inspected, others skipped.
    PartiallyInspected { inspected: usize, skipped: usize },
}

/// Result of privileged process discovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivilegedProcessDiscoveryResult {
    pub processes: Vec<PrivilegedProcess>,
    pub outcome: PrivilegedProcessDiscoveryOutcome,
}

impl PrivilegedProcessDiscoveryResult {
    pub fn new() -> Self {
        Self {
            processes: Vec::new(),
            outcome: PrivilegedProcessDiscoveryOutcome::Unavailable,
        }
    }
}

impl Default for PrivilegedProcessDiscoveryResult {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn privileged_process_new() {
        let p = PrivilegedProcess::new(1, "init", ProcessState::Running);
        assert_eq!(p.pid, 1);
        assert_eq!(p.name, "init");
        assert!(!p.is_root);
        assert!(p.available);
    }

    #[test]
    fn privileged_process_is_root() {
        let mut p = PrivilegedProcess::new(0, "init", ProcessState::Running);
        p.effective_uid = Some(0);
        p.is_root = true;
        assert!(p.is_root);
    }

    #[test]
    fn privileged_process_has_full_metadata() {
        let mut p = PrivilegedProcess::new(1, "init", ProcessState::Running);
        assert!(!p.has_full_metadata());
        p.real_uid = Some(1000);
        p.effective_uid = Some(1000);
        p.real_gid = Some(1000);
        p.effective_gid = Some(1000);
        assert!(p.has_full_metadata());
    }

    #[test]
    fn privileged_process_snapshot() {
        let p = PrivilegedProcess::new(1, "init", ProcessState::Running);
        let snapshot = PrivilegedProcessSnapshot::new(vec![p]);
        assert_eq!(snapshot.processes.len(), 1);
    }
}

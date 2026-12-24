//! Privileged process collector.
//! Reads /proc/<pid>/status once per process for real/effective UID/GID
//! and Linux capability fields. Reuses existing process discovery for PID
//! enumeration and basic info. Does not duplicate /proc parsing.

use crate::errors::SmithResult;
use crate::system::interfaces::process::ProcessDiscovery;
use crate::system::process::collector::ProcessCollector;
use crate::system::security::models::access::CapabilitySet;
use crate::system::security::privileged_processes::models::{
    PrivilegedProcess, PrivilegedProcessDiscoveryOutcome, PrivilegedProcessDiscoveryResult,
};
use crate::system::security::privileges::capabilities::parse_capabilities_from_status;
use std::path::Path;

/// Parse the Uid line from /proc/<pid>/status.
/// Format: `Uid:   real effective saved fs`
fn parse_uid_line(line: &str) -> (Option<u32>, Option<u32>, Option<u32>, Option<u32>) {
    let values: Vec<&str> = line.split_whitespace().skip(1).collect();
    (
        values.first().and_then(|s| s.parse().ok()),
        values.get(1).and_then(|s| s.parse().ok()),
        values.get(2).and_then(|s| s.parse().ok()),
        values.get(3).and_then(|s| s.parse().ok()),
    )
}

/// Parse the Gid line from /proc/<pid>/status.
/// Format: `Gid:   real effective saved fs`
fn parse_gid_line(line: &str) -> (Option<u32>, Option<u32>, Option<u32>, Option<u32>) {
    let values: Vec<&str> = line.split_whitespace().skip(1).collect();
    (
        values.first().and_then(|s| s.parse().ok()),
        values.get(1).and_then(|s| s.parse().ok()),
        values.get(2).and_then(|s| s.parse().ok()),
        values.get(3).and_then(|s| s.parse().ok()),
    )
}

/// Extracted UID/GID fields from /proc/<pid>/status.
#[derive(Debug, Clone, Copy, Default)]
struct UidGidFields {
    real_uid: Option<u32>,
    effective_uid: Option<u32>,
    saved_uid: Option<u32>,
    filesystem_uid: Option<u32>,
    real_gid: Option<u32>,
    effective_gid: Option<u32>,
    saved_gid: Option<u32>,
    filesystem_gid: Option<u32>,
}

/// Extract UID/GID and capability fields from a single /proc/<pid>/status
/// file contents in one pass, avoiding duplicate file reads.
fn parse_status_fields(contents: &str) -> UidGidFields {
    let mut fields = UidGidFields::default();

    for line in contents.lines() {
        if line.starts_with("Uid:") {
            let (ru, eu, su, fu) = parse_uid_line(line);
            fields.real_uid = ru;
            fields.effective_uid = eu;
            fields.saved_uid = su;
            fields.filesystem_uid = fu;
        } else if line.starts_with("Gid:") {
            let (rg, eg, sg, fg) = parse_gid_line(line);
            fields.real_gid = rg;
            fields.effective_gid = eg;
            fields.saved_gid = sg;
            fields.filesystem_gid = fg;
        }
    }

    fields
}

/// Associate capability information with a privileged process by PID.
///
/// Reuses [`parse_capabilities_from_status`] to build a `CapabilitySet`
/// from the already-read `/proc/<pid>/status` contents. This avoids
/// re-reading the file when capability data is needed alongside UID/GID
/// metadata.
pub fn associate_capabilities_by_pid(pid: u32, status_contents: &str) -> Option<CapabilitySet> {
    let cap_set = parse_capabilities_from_status(pid, status_contents);
    if cap_set.inspection_status
        == crate::system::security::models::access::CapabilityInspectionStatus::MalformedData
        && !cap_set.available
    {
        None
    } else {
        Some(cap_set)
    }
}

/// Discover privileged processes from /proc.
///
/// Reuses `ProcessCollector` for PID enumeration and basic process info,
/// then reads `/proc/<pid>/status` once per process for real/effective
/// UID/GID and Linux capability fields.
/// Processes whose metadata cannot be read are reported as unavailable.
pub async fn discover_privileged_processes() -> SmithResult<PrivilegedProcessDiscoveryResult> {
    let collector = ProcessCollector::default_config();
    let snapshot = match collector.snapshot().await {
        Ok(s) => s,
        Err(_) => {
            return Ok(PrivilegedProcessDiscoveryResult {
                processes: Vec::new(),
                outcome: PrivilegedProcessDiscoveryOutcome::Unavailable,
            });
        }
    };

    let mut processes = Vec::new();
    let mut skipped = 0;

    for proc_info in snapshot.processes {
        let status_path = Path::new("/proc")
            .join(proc_info.pid.to_string())
            .join("status");
        let contents = match std::fs::read_to_string(&status_path) {
            Ok(c) => c,
            Err(e) => {
                if e.kind() == std::io::ErrorKind::NotFound {
                    // Process disappeared - skip rather than error
                    skipped += 1;
                    continue;
                } else {
                    // Permission denied
                    skipped += 1;
                    continue;
                }
            }
        };

        let fields = parse_status_fields(&contents);

        let capabilities = associate_capabilities_by_pid(proc_info.pid, &contents);

        let is_root = fields.effective_uid == Some(0);
        let available = fields.real_uid.is_some()
            && fields.effective_uid.is_some()
            && fields.real_gid.is_some()
            && fields.effective_gid.is_some();

        processes.push(PrivilegedProcess {
            pid: proc_info.pid,
            name: proc_info.name,
            executable: proc_info.executable,
            state: proc_info.state,
            real_uid: fields.real_uid,
            effective_uid: fields.effective_uid,
            saved_uid: fields.saved_uid,
            filesystem_uid: fields.filesystem_uid,
            real_gid: fields.real_gid,
            effective_gid: fields.effective_gid,
            saved_gid: fields.saved_gid,
            filesystem_gid: fields.filesystem_gid,
            is_root,
            capabilities,
            available,
        });
    }

    let total = processes.len() + skipped;
    let outcome = if total == 0 {
        PrivilegedProcessDiscoveryOutcome::AvailableZeroProcesses
    } else if skipped > 0 {
        if processes.is_empty() {
            PrivilegedProcessDiscoveryOutcome::PermissionDenied
        } else {
            PrivilegedProcessDiscoveryOutcome::PartiallyInspected {
                inspected: processes.len(),
                skipped,
            }
        }
    } else {
        PrivilegedProcessDiscoveryOutcome::Available {
            count: processes.len(),
        }
    };

    Ok(PrivilegedProcessDiscoveryResult { processes, outcome })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_uid_line_valid() {
        let (ru, eu, su, fu) = parse_uid_line("Uid:   1000 1000 1000 1000");
        assert_eq!(ru, Some(1000));
        assert_eq!(eu, Some(1000));
        assert_eq!(su, Some(1000));
        assert_eq!(fu, Some(1000));
    }

    #[test]
    fn parse_uid_line_partial() {
        let (ru, eu, su, fu) = parse_uid_line("Uid:   0 0 0 0");
        assert_eq!(ru, Some(0));
        assert_eq!(eu, Some(0));
        assert_eq!(su, Some(0));
        assert_eq!(fu, Some(0));
    }

    #[test]
    fn parse_uid_line_empty() {
        let (ru, eu, su, fu) = parse_uid_line("Uid:");
        assert_eq!(ru, None);
        assert_eq!(eu, None);
        assert_eq!(su, None);
        assert_eq!(fu, None);
    }

    #[test]
    fn parse_gid_line_valid() {
        let (ru, eu, su, fu) = parse_gid_line("Gid:   1000 1000 1000 1000");
        assert_eq!(ru, Some(1000));
        assert_eq!(eu, Some(1000));
        assert_eq!(su, Some(1000));
        assert_eq!(fu, Some(1000));
    }

    #[test]
    fn parse_gid_line_empty() {
        let (ru, eu, su, fu) = parse_gid_line("Gid:");
        assert_eq!(ru, None);
        assert_eq!(eu, None);
        assert_eq!(su, None);
        assert_eq!(fu, None);
    }

    #[test]
    fn parse_status_fields_uid_gid() {
        let contents = "Name: init\nUid:   0 0 0 0\nGid:   0 0 0 0\nCapEff: 0000003fffffffff\n";
        let fields = parse_status_fields(contents);
        assert_eq!(fields.real_uid, Some(0));
        assert_eq!(fields.effective_uid, Some(0));
        assert_eq!(fields.real_gid, Some(0));
        assert_eq!(fields.effective_gid, Some(0));
    }

    #[test]
    fn associate_capabilities_by_pid_with_caps() {
        let contents = "Name: init\nCapEff: 0000003fffffffff\nCapPrm: 0000003fffffffff\nCapInh: 0000000000000000\nCapBnd: 0000003fffffffff\n";
        let caps = associate_capabilities_by_pid(1, contents);
        assert!(caps.is_some());
        let cap_set = caps.unwrap();
        assert_eq!(cap_set.pid, 1);
        assert!(cap_set.available);
    }

    #[test]
    fn associate_capabilities_by_pid_without_caps() {
        let contents = "Name: init\nUid:   1000 1000 1000 1000\n";
        let caps = associate_capabilities_by_pid(1, contents);
        assert!(caps.is_none());
    }

    #[test]
    fn associate_capabilities_by_pid_malformed() {
        let contents = "Name: init\nState: S\n";
        let caps = associate_capabilities_by_pid(1, contents);
        assert!(caps.is_none());
    }

    #[test]
    fn associate_capabilities_by_pid_partial_caps() {
        let contents = "Name: init\nCapEff: 0000000000000001\n";
        let caps = associate_capabilities_by_pid(1, contents);
        assert!(caps.is_some());
        let cap_set = caps.unwrap();
        assert!(cap_set.available);
        assert_eq!(cap_set.effective, "0000000000000001");
        assert!(matches!(
            cap_set.inspection_status,
            crate::system::security::models::access::CapabilityInspectionStatus::MissingFields { .. }
        ));
    }
}

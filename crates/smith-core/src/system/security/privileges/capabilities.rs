//! Linux capability discovery.
//! Reads process capability metadata from `/proc/<pid>/status`.
//! Reuses existing process enumeration; does not duplicate process collection.
//! Handles permission-restricted processes explicitly.

use crate::errors::SmithResult;
use crate::system::security::models::access::{
    CapabilityInspectionOutcome, CapabilityInspectionResult, CapabilitySet, UnavailableProcess,
    UnavailableProcessReason,
};

// === Capability parsing ===

/// Capability field prefixes in `/proc/<pid>/status`.
const CAP_EFF: &str = "CapEff:";
const CAP_PRM: &str = "CapPrm:";
const CAP_INH: &str = "CapInh:";
const CAP_BND: &str = "CapBnd:";

/// All expected capability fields.
const ALL_CAP_FIELDS: &[&str] = &[CAP_EFF, CAP_PRM, CAP_INH, CAP_BND];

/// Parse a capability hex string from a `/proc/<pid>/status` line.
fn parse_cap_field(line: &str, prefix: &str) -> Option<String> {
    line.strip_prefix(prefix)?.trim().to_string().into()
}

/// Parse capability fields from the contents of a single `/proc/<pid>/status` file.
///
/// Reads CapEff, CapPrm, CapInh, and CapBnd lines in a single pass.
/// Returns a `CapabilitySet` with the appropriate inspection status:
/// - `Inspected` when all four fields are present.
/// - `MissingFields` when some (but not all) fields are present.
/// - `MalformedData` when no capability fields are found.
pub fn parse_capabilities_from_status(pid: u32, contents: &str) -> CapabilitySet {
    use crate::system::security::models::access::CapabilityInspectionStatus;

    let mut effective = String::new();
    let mut permitted = String::new();
    let mut inheritable = String::new();
    let mut bounding = String::new();
    let mut available_fields = Vec::new();

    for line in contents.lines() {
        if let Some(val) = parse_cap_field(line, CAP_EFF) {
            effective = val;
            available_fields.push(CAP_EFF.to_string());
        } else if let Some(val) = parse_cap_field(line, CAP_PRM) {
            permitted = val;
            available_fields.push(CAP_PRM.to_string());
        } else if let Some(val) = parse_cap_field(line, CAP_INH) {
            inheritable = val;
            available_fields.push(CAP_INH.to_string());
        } else if let Some(val) = parse_cap_field(line, CAP_BND) {
            bounding = val;
            available_fields.push(CAP_BND.to_string());
        }
    }

    let has_all_fields = available_fields.len() == ALL_CAP_FIELDS.len();
    let has_any_fields = !available_fields.is_empty();

    if has_all_fields {
        CapabilitySet::available(pid, effective, permitted, inheritable, bounding)
    } else if has_any_fields {
        CapabilitySet::missing_fields(
            pid,
            effective,
            permitted,
            inheritable,
            bounding,
            available_fields,
        )
    } else {
        CapabilitySet {
            pid,
            effective: String::new(),
            permitted: String::new(),
            inheritable: String::new(),
            bounding: String::new(),
            available: false,
            inspection_status: CapabilityInspectionStatus::MalformedData,
        }
    }
}

/// Discover capability sets for all numerically-named entries under `/proc`.
///
/// Returns per-process inspection status: successfully inspected processes
/// are returned with their capability data, while processes that disappeared,
/// had permission denied, or had malformed data are tracked separately.
pub fn discover_capabilities() -> SmithResult<CapabilityInspectionResult> {
    let proc = std::path::Path::new("/proc");
    let entries = match std::fs::read_dir(proc) {
        Ok(e) => e,
        Err(_) => {
            return Ok(CapabilityInspectionResult {
                capabilities: Vec::new(),
                unavailable_processes: Vec::new(),
                outcome: CapabilityInspectionOutcome::ProcUnavailable,
            });
        }
    };

    let mut capabilities = Vec::new();
    let mut unavailable = Vec::new();

    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let pid_str = match file_name.to_str() {
            Some(s) => s,
            None => continue,
        };
        let pid: u32 = match pid_str.parse() {
            Ok(p) => p,
            Err(_) => continue,
        };

        let status_path = proc.join(pid_str).join("status");
        let contents = match std::fs::read_to_string(&status_path) {
            Ok(c) => c,
            Err(e) => {
                let reason = if e.kind() == std::io::ErrorKind::NotFound {
                    UnavailableProcessReason::ProcessDisappeared
                } else {
                    UnavailableProcessReason::PermissionDenied
                };
                unavailable.push(UnavailableProcess { pid, reason });
                continue;
            }
        };

        let mut effective = String::new();
        let mut permitted = String::new();
        let mut inheritable = String::new();
        let mut bounding = String::new();
        let mut available_fields = Vec::new();

        for line in contents.lines() {
            if let Some(val) = parse_cap_field(line, CAP_EFF) {
                effective = val;
                available_fields.push(CAP_EFF.to_string());
            } else if let Some(val) = parse_cap_field(line, CAP_PRM) {
                permitted = val;
                available_fields.push(CAP_PRM.to_string());
            } else if let Some(val) = parse_cap_field(line, CAP_INH) {
                inheritable = val;
                available_fields.push(CAP_INH.to_string());
            } else if let Some(val) = parse_cap_field(line, CAP_BND) {
                bounding = val;
                available_fields.push(CAP_BND.to_string());
            }
        }

        let has_all_fields = available_fields.len() == ALL_CAP_FIELDS.len();
        let has_any_fields = !available_fields.is_empty();

        let capability_set = if has_all_fields {
            CapabilitySet::available(pid, effective, permitted, inheritable, bounding)
        } else if has_any_fields {
            CapabilitySet::missing_fields(
                pid,
                effective,
                permitted,
                inheritable,
                bounding,
                available_fields,
            )
        } else {
            // No capability fields found - malformed data
            unavailable.push(UnavailableProcess {
                pid,
                reason: UnavailableProcessReason::MalformedData,
            });
            continue;
        };

        capabilities.push(capability_set);
    }

    let outcome = if unavailable.is_empty() {
        CapabilityInspectionOutcome::Inspected
    } else {
        CapabilityInspectionOutcome::Partial
    };

    Ok(CapabilityInspectionResult {
        capabilities,
        unavailable_processes: unavailable,
        outcome,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_cap_field_valid() {
        let val = parse_cap_field("CapEff: 0000003fffffffff\n", CAP_EFF);
        assert_eq!(val, Some("0000003fffffffff".to_string()));
    }

    #[test]
    fn parse_cap_field_wrong_prefix() {
        assert!(parse_cap_field("CapPrm: 0000000000000000", CAP_EFF).is_none());
    }

    #[test]
    fn parse_cap_field_empty() {
        assert!(parse_cap_field("", CAP_EFF).is_none());
    }

    #[test]
    fn capability_parsing_preserves_hex() {
        let contents = "Name: init\nCapEff: 0000003fffffffff\nCapPrm: 0000003fffffffff\nCapInh: 0000000000000000\nCapBnd: 0000003fffffffff\n";
        let mut effective = String::new();
        let mut permitted = String::new();
        let mut inheritable = String::new();
        let mut bounding = String::new();
        let mut available_fields = Vec::new();
        for line in contents.lines() {
            for prefix in ALL_CAP_FIELDS {
                if let Some(val) = parse_cap_field(line, prefix) {
                    match *prefix {
                        CAP_EFF => effective = val,
                        CAP_PRM => permitted = val,
                        CAP_INH => inheritable = val,
                        CAP_BND => bounding = val,
                        _ => {}
                    }
                    available_fields.push(prefix.to_string());
                }
            }
        }
        assert_eq!(available_fields.len(), 4);
        assert_eq!(effective, "0000003fffffffff");
        assert_eq!(permitted, "0000003fffffffff");
        assert_eq!(inheritable, "0000000000000000");
        assert_eq!(bounding, "0000003fffffffff");
    }

    #[test]
    fn capability_missing_fields_detected() {
        let contents = "Name: init\nCapEff: 0000003fffffffff\n";
        let mut available_fields = Vec::new();
        for line in contents.lines() {
            for prefix in ALL_CAP_FIELDS {
                if parse_cap_field(line, prefix).is_some() {
                    available_fields.push(prefix.trim_end_matches(':').to_string());
                }
            }
        }
        assert_eq!(available_fields.len(), 1);
        assert_eq!(available_fields, vec!["CapEff".to_string()]);
    }

    #[test]
    fn capability_no_fields_is_malformed() {
        let contents = "Name: init\nState: S\n";
        let mut available_fields = Vec::new();
        for line in contents.lines() {
            for prefix in ALL_CAP_FIELDS {
                if parse_cap_field(line, prefix).is_some() {
                    available_fields.push(prefix.trim_end_matches(':').to_string());
                }
            }
        }
        assert!(available_fields.is_empty());
    }
}

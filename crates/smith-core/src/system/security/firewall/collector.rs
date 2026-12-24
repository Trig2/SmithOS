//! Firewall collector.
//! Discovers firewall framework status without executing commands.
//! Combines file-based framework detection with live runtime inspection
//! (D-Bus for firewalld, Netlink for nftables).
//! Never modifies firewall rules or configuration.

use crate::errors::SmithResult;
use crate::system::security::firewall::dbus::inspect_firewalld_dbus;
use crate::system::security::firewall::models::{
    FirewallDiscoveryOutcome, FirewallDiscoveryResult, FirewallFramework, FirewallInfo,
    FirewallStatus,
};
use crate::system::security::firewall::nftables::chains::inspect_chains;
use crate::system::security::firewall::nftables::models::{
    NftablesInspection, NftablesNetlinkOutcome, NftablesStatus,
};
use crate::system::security::firewall::nftables::rules::inspect_rules;
use crate::system::security::firewall::nftables::tables::inspect_tables;
use std::path::Path;

/// Check whether a path exists on the filesystem.
fn path_exists(path: &str) -> bool {
    Path::new(path).exists()
}

/// Check whether a systemd service unit file exists (indicating installed).
fn systemd_unit_exists(unit: &str) -> bool {
    let paths = [
        format!("/run/systemd/system/{}", unit),
        format!("/etc/systemd/system/{}", unit),
        format!("/usr/lib/systemd/system/{}", unit),
        format!("/lib/systemd/system/{}", unit),
    ];
    paths.iter().any(|p| path_exists(p))
}

// === File-based framework detection ===

/// Inspect nftables framework status using file-based detection only.
///
/// Determines whether nftables is installed (unit, config, binary) but
/// does not verify live runtime enforcement. Use [`inspect_nftables_live`]
/// for live Netlink inspection.
fn inspect_nftables() -> FirewallInfo {
    let mut details = Vec::new();
    let mut status = FirewallStatus::NotInstalled;

    if systemd_unit_exists("nftables.service") {
        status = FirewallStatus::Unknown;
        details.push("systemd unit nftables.service present".to_string());
    }

    if path_exists("/etc/nftables.conf") {
        details.push("config /etc/nftables.conf present".to_string());
        if status == FirewallStatus::NotInstalled {
            status = FirewallStatus::Unknown;
        }
    }

    if path_exists("/usr/sbin/nft") || path_exists("/usr/bin/nft") {
        details.push("nft binary present".to_string());
        if status == FirewallStatus::NotInstalled {
            status = FirewallStatus::Inactive;
        }
    }

    // Check if nftables kernel modules are loaded
    if path_exists("/proc/net/nfnetlink_queue") {
        details.push("netfilter queue interface present".to_string());
    }

    FirewallInfo {
        framework: FirewallFramework::Nftables,
        status,
        source: "systemd unit + config + binary presence checks".to_string(),
        details: if details.is_empty() {
            None
        } else {
            Some(details.join("; "))
        },
        live_verified: false,
        inspection_method: "file-based".to_string(),
        nftables_inspection: None,
    }
}

/// Map a typed nftables dump error outcome to firewall and nftables statuses.
fn map_dump_error_status(outcome: NftablesNetlinkOutcome) -> (FirewallStatus, NftablesStatus) {
    match outcome {
        NftablesNetlinkOutcome::PermissionDenied => (
            FirewallStatus::PermissionDenied,
            NftablesStatus::PermissionDenied,
        ),
        NftablesNetlinkOutcome::KernelUnavailable => (
            FirewallStatus::Unavailable,
            NftablesStatus::KernelUnavailable,
        ),
        NftablesNetlinkOutcome::IncompleteDump => {
            (FirewallStatus::Unknown, NftablesStatus::IncompleteDump)
        }
        NftablesNetlinkOutcome::Malformed => (FirewallStatus::Unknown, NftablesStatus::Malformed),
        NftablesNetlinkOutcome::NoRuleset
        | NftablesNetlinkOutcome::InspectionFailed
        | NftablesNetlinkOutcome::Unknown
        | NftablesNetlinkOutcome::ActiveWithRuleset => {
            (FirewallStatus::Unknown, NftablesStatus::Unknown)
        }
    }
}

/// Perform live nftables Netlink inspection.
///
/// Executes NFT_MSG_GETTABLE, NFT_MSG_GETCHAIN, and NFT_MSG_GETRULE
/// queries and parses the actual responses to discover tables, chains,
/// rules, base-chain hooks, and policies.
///
/// Read-only: never modifies firewall rules or configuration.
fn inspect_nftables_live() -> FirewallInfo {
    // Query tables.
    let tables = match inspect_tables() {
        Ok(t) => t,
        Err(e) => {
            let (fw_status, nft_status) = map_dump_error_status(e.outcome);
            let detail = format!("table query failed: {}", e);
            return firewall_info_from_status(
                fw_status,
                "Netlink nftables subsystem (NFT_MSG_GETTABLE)".to_string(),
                Some(detail),
                false,
                nft_status,
                Vec::new(),
                Vec::new(),
                0,
            );
        }
    };

    // Query chains.
    let (chains, base_chain_count) = match inspect_chains() {
        Ok(c) => {
            let count = c.iter().filter(|ch| ch.is_base_chain).count();
            (c, count)
        }
        Err(e) => {
            let (fw_status, nft_status) = map_dump_error_status(e.outcome);
            let detail = format!("chain query failed: {}", e);
            return firewall_info_from_status(
                fw_status,
                "Netlink nftables subsystem (NFT_MSG_GETCHAIN)".to_string(),
                Some(detail),
                false,
                nft_status,
                tables,
                Vec::new(),
                0,
            );
        }
    };

    // Query rules.
    let rules = match inspect_rules() {
        Ok(r) => r,
        Err(e) => {
            let (fw_status, nft_status) = map_dump_error_status(e.outcome);
            let detail = format!("rule query failed: {}", e);
            return firewall_info_from_status(
                fw_status,
                "Netlink nftables subsystem (NFT_MSG_GETRULE)".to_string(),
                Some(detail),
                false,
                nft_status,
                tables,
                chains,
                base_chain_count,
            );
        }
    };

    // Determine NftablesStatus from collected data.
    let nftables_status = if tables.is_empty() && chains.is_empty() && rules.is_empty() {
        NftablesStatus::NoTables
    } else if !rules.is_empty() {
        NftablesStatus::RulesDiscovered
    } else if !chains.is_empty() && base_chain_count > 0 {
        NftablesStatus::BaseChainsDiscovered
    } else if !chains.is_empty() {
        NftablesStatus::ChainsWithoutRules
    } else {
        NftablesStatus::TablesOnly
    };
    // Discovering nftables objects does not establish that traffic is
    // traversing an enforcing base chain. Keep enforcement status unknown.
    let fw_status = FirewallStatus::Unknown;
    let live_verified = false;

    let inspection = NftablesInspection {
        tables,
        chains,
        rules,
        base_chain_count,
        status: nftables_status,
    };

    let details = Some(format!(
        "tables={}, chains={}, rules={}, base_chains={}; enforcement status not established by object discovery",
        inspection.tables.len(),
        inspection.chains.len(),
        inspection.rules.len(),
        inspection.base_chain_count
    ));

    FirewallInfo {
        framework: FirewallFramework::Nftables,
        status: fw_status,
        source: "Netlink nftables subsystem (NFT_MSG_GETTABLE/GETCHAIN/GETRULE)".to_string(),
        details,
        live_verified,
        inspection_method: "netlink".to_string(),
        nftables_inspection: Some(inspection),
    }
}

/// Helper to construct a FirewallInfo from an error outcome.
#[allow(clippy::too_many_arguments)]
fn firewall_info_from_status(
    status: FirewallStatus,
    source: String,
    details: Option<String>,
    live_verified: bool,
    nftables_status: NftablesStatus,
    tables: Vec<crate::system::security::firewall::nftables::models::NftTable>,
    chains: Vec<crate::system::security::firewall::nftables::models::NftChain>,
    base_chain_count: usize,
) -> FirewallInfo {
    let inspection = NftablesInspection {
        tables,
        chains,
        rules: Vec::new(),
        base_chain_count,
        status: nftables_status,
    };
    FirewallInfo {
        framework: FirewallFramework::Nftables,
        status,
        source,
        details,
        live_verified,
        inspection_method: "netlink".to_string(),
        nftables_inspection: Some(inspection),
    }
}

/// Inspect firewalld framework status using file-based detection only.
///
/// Determines whether firewalld is installed (unit, config, binary, D-Bus
/// service file) but does not verify live runtime service state. Use
/// [`inspect_firewalld_dbus`] for live D-Bus inspection.
fn inspect_firewalld() -> FirewallInfo {
    let mut details = Vec::new();
    let mut status = FirewallStatus::NotInstalled;

    if systemd_unit_exists("firewalld.service") {
        status = FirewallStatus::Inactive;
        details.push("systemd unit firewalld.service present".to_string());
    }

    if path_exists("/etc/firewalld/") {
        details.push("config /etc/firewalld/ present".to_string());
        if status == FirewallStatus::NotInstalled {
            status = FirewallStatus::Inactive;
        }
    }

    if path_exists("/usr/sbin/firewalld") || path_exists("/usr/bin/firewalld") {
        details.push("firewalld binary present".to_string());
        if status == FirewallStatus::NotInstalled {
            status = FirewallStatus::Inactive;
        }
    }

    // Check D-Bus service name availability (file presence, not live connection)
    if path_exists("/usr/share/dbus-1/system-services/org.fedoraproject.FirewallD1.service") {
        details.push("D-Bus service org.fedoraproject.FirewallD1 present".to_string());
    }

    FirewallInfo {
        framework: FirewallFramework::Firewalld,
        status,
        source: "systemd unit + config + binary + D-Bus service file presence checks".to_string(),
        details: if details.is_empty() {
            None
        } else {
            Some(details.join("; "))
        },
        live_verified: false,
        inspection_method: "file-based".to_string(),
        nftables_inspection: None,
    }
}

/// Inspect iptables framework status using file-based detection only.
fn inspect_iptables() -> FirewallInfo {
    let mut details = Vec::new();
    let mut status = FirewallStatus::NotInstalled;

    for unit in &["iptables.service", "ip6tables.service"] {
        if systemd_unit_exists(unit) {
            details.push(format!("systemd unit {} present", unit));
            status = FirewallStatus::Inactive;
        }
    }

    if path_exists("/usr/sbin/iptables") || path_exists("/usr/bin/iptables") {
        details.push("iptables binary present".to_string());
        if status == FirewallStatus::NotInstalled {
            status = FirewallStatus::Inactive;
        }
    }

    // Check for iptables kernel modules
    for proc_file in &[
        "/proc/net/ip_tables_mangle",
        "/proc/net/ip_tables_filter",
        "/proc/net/ip_tables_nat",
    ] {
        if path_exists(proc_file) {
            details.push(format!("kernel module {} present", proc_file));
            status = FirewallStatus::Active;
        }
    }

    FirewallInfo {
        framework: FirewallFramework::Iptables,
        status,
        source: "systemd unit + config + binary + proc checks".to_string(),
        details: if details.is_empty() {
            None
        } else {
            Some(details.join("; "))
        },
        live_verified: false,
        inspection_method: "file-based".to_string(),
        nftables_inspection: None,
    }
}

// === Combined discovery ===

/// Discover firewall framework status.
///
/// First performs file-based framework detection for nftables, firewalld,
/// and iptables. Then overlays live inspection results where available:
/// D-Bus for firewalld, Netlink for nftables.
///
/// Never executes commands or modifies firewall configuration.
pub fn discover_firewalls() -> SmithResult<FirewallDiscoveryResult> {
    let mut frameworks = Vec::new();

    // nftables: file-based detection, then live Netlink overlay if detected
    let nftables_info = inspect_nftables();
    // File-based detection can intentionally classify an installed framework
    // as Unknown. That must not suppress the independent live inspection.
    let nftables_detected = nftables_info.status != FirewallStatus::NotInstalled;

    // firewalld: file-based detection, then live D-Bus overlay if detected
    let firewalld_info = inspect_firewalld();
    let firewalld_detected = matches!(
        firewalld_info.status,
        FirewallStatus::Inactive | FirewallStatus::Active
    );

    // iptables: file-based detection only
    let iptables_info = inspect_iptables();

    // Apply live inspection overlays
    let firewalld_live = if firewalld_detected {
        inspect_firewalld_dbus()
    } else {
        firewalld_info.clone()
    };

    let nftables_live = if nftables_detected {
        inspect_nftables_live()
    } else {
        nftables_info.clone()
    };

    // Build final framework list
    frameworks.push(nftables_live);
    frameworks.push(firewalld_live);
    frameworks.push(iptables_info);

    // Determine outcome
    let inspected_count = frameworks
        .iter()
        .filter(|f| {
            matches!(
                f.status,
                FirewallStatus::Active | FirewallStatus::Inactive | FirewallStatus::NotInstalled
            )
        })
        .count();
    let unavailable_count = frameworks
        .iter()
        .filter(|f| {
            matches!(
                f.status,
                FirewallStatus::Unavailable
                    | FirewallStatus::PermissionDenied
                    | FirewallStatus::Unknown
            )
        })
        .count();

    let total = frameworks.len();
    let outcome = if total == 0 {
        FirewallDiscoveryOutcome::NoFrameworks
    } else if unavailable_count > 0 && inspected_count == 0 {
        FirewallDiscoveryOutcome::Unavailable
    } else if unavailable_count > 0 {
        FirewallDiscoveryOutcome::PartiallyInspected {
            inspected: inspected_count,
            skipped: unavailable_count,
        }
    } else {
        FirewallDiscoveryOutcome::Inspected { frameworks: total }
    };

    Ok(FirewallDiscoveryResult {
        frameworks,
        outcome,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inspect_nftables_not_installed() {
        let info = inspect_nftables();
        assert_eq!(info.framework, FirewallFramework::Nftables);
        assert!(matches!(
            info.status,
            FirewallStatus::NotInstalled
                | FirewallStatus::Inactive
                | FirewallStatus::Active
                | FirewallStatus::Unknown
        ));
        assert!(!info.live_verified);
        assert_eq!(info.inspection_method, "file-based");
    }

    #[test]
    fn inspect_firewalld_not_installed() {
        let info = inspect_firewalld();
        assert_eq!(info.framework, FirewallFramework::Firewalld);
        assert!(matches!(
            info.status,
            FirewallStatus::NotInstalled | FirewallStatus::Inactive | FirewallStatus::Active
        ));
        assert!(!info.live_verified);
        assert_eq!(info.inspection_method, "file-based");
    }

    #[test]
    fn inspect_iptables_not_installed() {
        let info = inspect_iptables();
        assert_eq!(info.framework, FirewallFramework::Iptables);
        assert!(matches!(
            info.status,
            FirewallStatus::NotInstalled | FirewallStatus::Inactive | FirewallStatus::Active
        ));
        assert!(!info.live_verified);
        assert_eq!(info.inspection_method, "file-based");
    }

    #[test]
    fn file_based_never_live_verified() {
        let nft = inspect_nftables();
        let fw = inspect_firewalld();
        let ipt = inspect_iptables();
        assert!(!nft.live_verified);
        assert!(!fw.live_verified);
        assert!(!ipt.live_verified);
        assert_eq!(nft.inspection_method, "file-based");
        assert_eq!(fw.inspection_method, "file-based");
        assert_eq!(ipt.inspection_method, "file-based");
    }

    #[test]
    fn path_exists_works() {
        assert!(path_exists("/proc"));
        assert!(!path_exists("/no/such/path/xyz"));
    }

    #[test]
    fn systemd_unit_exists_nonexistent() {
        assert!(!systemd_unit_exists("nonexistent.service"));
    }

    #[test]
    fn map_dump_error_status_preserves_typed_outcomes() {
        assert_eq!(
            map_dump_error_status(NftablesNetlinkOutcome::PermissionDenied),
            (
                FirewallStatus::PermissionDenied,
                NftablesStatus::PermissionDenied
            )
        );
        assert_eq!(
            map_dump_error_status(NftablesNetlinkOutcome::KernelUnavailable),
            (
                FirewallStatus::Unavailable,
                NftablesStatus::KernelUnavailable
            )
        );
        assert_eq!(
            map_dump_error_status(NftablesNetlinkOutcome::IncompleteDump),
            (FirewallStatus::Unknown, NftablesStatus::IncompleteDump)
        );
        assert_eq!(
            map_dump_error_status(NftablesNetlinkOutcome::Malformed),
            (FirewallStatus::Unknown, NftablesStatus::Malformed)
        );
        assert_eq!(
            map_dump_error_status(NftablesNetlinkOutcome::NoRuleset),
            (FirewallStatus::Unknown, NftablesStatus::Unknown)
        );
        assert_eq!(
            map_dump_error_status(NftablesNetlinkOutcome::InspectionFailed),
            (FirewallStatus::Unknown, NftablesStatus::Unknown)
        );
    }
}

//! Firewall awareness models.
//! Read-only discovery of firewall framework status.
//! Never modifies firewall rules or configuration.

use crate::system::security::firewall::nftables::models::NftablesInspection;
use serde::{Deserialize, Serialize};

/// Firewall framework type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FirewallFramework {
    Nftables,
    Firewalld,
    Iptables,
    Unknown,
}

/// Firewall status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FirewallStatus {
    /// Firewall is active and enforcing rules.
    Active,
    /// Firewall is installed but not active.
    Inactive,
    /// Firewall framework is not installed.
    NotInstalled,
    /// Framework exists but could not be inspected.
    Unavailable,
    /// Permission denied inspecting the framework.
    PermissionDenied,
    /// Status could not be determined.
    Unknown,
}

/// Read-only firewall framework information.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallInfo {
    /// Framework type.
    pub framework: FirewallFramework,
    /// Current status.
    pub status: FirewallStatus,
    /// How the status was determined (e.g. "file-based", "dbus", "netlink", "unavailable").
    pub source: String,
    /// Additional details (sanitized, no credentials).
    pub details: Option<String>,
    /// Whether the Active/Inactive status was verified via live inspection
    /// (D-Bus for firewalld, Netlink for nftables) rather than inferred
    /// from file presence alone.
    pub live_verified: bool,
    /// Inspection method used for live status determination.
    pub inspection_method: String,
    /// Detailed nftables inspection results, when framework is Nftables
    /// and live Netlink inspection was performed.
    ///
    /// This contains the actual discovered tables, chains, rules,
    /// base-chain hooks, and policies. It is None when only file-based
    /// detection was used or when live inspection was not possible.
    pub nftables_inspection: Option<NftablesInspection>,
}

/// Outcome of firewall discovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FirewallDiscoveryOutcome {
    /// All frameworks were inspected.
    Inspected { frameworks: usize },
    /// Some frameworks inspected, others skipped.
    PartiallyInspected { inspected: usize, skipped: usize },
    /// No firewall frameworks available on the system.
    NoFrameworks,
    /// Firewall sources unavailable.
    Unavailable,
    /// Permission denied inspecting firewalls.
    PermissionDenied,
}

/// Result of firewall discovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallDiscoveryResult {
    pub frameworks: Vec<FirewallInfo>,
    pub outcome: FirewallDiscoveryOutcome,
}

impl FirewallDiscoveryResult {
    pub fn new() -> Self {
        Self {
            frameworks: Vec::new(),
            outcome: FirewallDiscoveryOutcome::NoFrameworks,
        }
    }
}

impl Default for FirewallDiscoveryResult {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firewall_info_new() {
        let f = FirewallInfo {
            framework: FirewallFramework::Nftables,
            status: FirewallStatus::Active,
            source: "systemd service nftables.service".to_string(),
            details: Some("nftables service active".to_string()),
            live_verified: false,
            inspection_method: "file-based".to_string(),
            nftables_inspection: None,
        };
        assert_eq!(f.framework, FirewallFramework::Nftables);
        assert_eq!(f.status, FirewallStatus::Active);
    }

    #[test]
    fn firewall_info_not_installed() {
        let f = FirewallInfo {
            framework: FirewallFramework::Firewalld,
            status: FirewallStatus::NotInstalled,
            source: "firewalld binary not found".to_string(),
            details: None,
            live_verified: false,
            inspection_method: "file-based".to_string(),
            nftables_inspection: None,
        };
        assert_eq!(f.status, FirewallStatus::NotInstalled);
    }

    #[test]
    fn firewall_info_permission_denied() {
        let f = FirewallInfo {
            framework: FirewallFramework::Iptables,
            status: FirewallStatus::PermissionDenied,
            source: "cannot read iptables config".to_string(),
            details: None,
            live_verified: false,
            inspection_method: "file-based".to_string(),
            nftables_inspection: None,
        };
        assert_eq!(f.status, FirewallStatus::PermissionDenied);
    }

    #[test]
    fn firewall_discovery_outcome_inspected() {
        let outcome = FirewallDiscoveryOutcome::Inspected { frameworks: 2 };
        match outcome {
            FirewallDiscoveryOutcome::Inspected { frameworks } => assert_eq!(frameworks, 2),
            _ => panic!("Expected Inspected outcome"),
        }
    }

    #[test]
    fn firewall_discovery_outcome_no_frameworks() {
        assert_eq!(
            FirewallDiscoveryOutcome::NoFrameworks,
            FirewallDiscoveryOutcome::NoFrameworks
        );
    }
}

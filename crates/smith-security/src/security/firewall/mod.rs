//! Firewall awareness.
//! Read-only discovery of firewall framework status.
//! Combines file-based framework detection with live runtime inspection
//! (D-Bus for firewalld, Netlink for nftables).
//! Never modifies firewall rules or configuration.

pub mod collector;
pub mod dbus;
pub mod models;
pub mod netlink;
pub mod nftables;

pub use collector::discover_firewalls;
pub use models::{
    FirewallDiscoveryOutcome, FirewallDiscoveryResult, FirewallFramework, FirewallInfo,
    FirewallStatus,
};

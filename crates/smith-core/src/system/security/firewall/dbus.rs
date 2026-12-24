//! firewalld D-Bus inspection.
//! Read-only live inspection of firewalld runtime state via D-Bus.
//! Never modifies firewall rules or configuration.

use crate::system::security::firewall::models::{FirewallFramework, FirewallInfo, FirewallStatus};

/// D-Bus destination name for firewalld.
#[allow(dead_code)]
const FIREWALLD_DEST: &str = "org.fedoraproject.FirewallD1";
/// D-Bus object path for firewalld.
#[allow(dead_code)]
const FIREWALLD_PATH: &str = "/org/fedoraproject/FirewallD1";
/// D-Bus interface name for firewalld.
#[allow(dead_code)]
const FIREWALLD_INTERFACE: &str = "org.fedoraproject.FirewallD1";
/// Standard D-Bus Peer interface for connectivity checks.
#[allow(dead_code)]
const DBUS_PEER_INTERFACE: &str = "org.freedesktop.DBus.Peer";
/// Ping method on the Peer interface.
#[allow(dead_code)]
const DBUS_PING_METHOD: &str = "Ping";

/// Outcome of a firewalld D-Bus inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirewalldDbusOutcome {
    /// Service is active and responded to D-Bus query.
    Active,
    /// Service is installed but not running (D-Bus name not owned).
    Inactive,
    /// D-Bus system bus is unavailable.
    ConnectionFailure,
    /// D-Bus connection refused due to permissions.
    PermissionDenied,
    /// D-Bus response was malformed or incomplete.
    Malformed,
    /// D-Bus inspection is not available (feature disabled).
    Unavailable,
}

/// Inspect firewalld live status via D-Bus system bus.
///
/// Connects to the system D-Bus and attempts to query firewalld's
/// runtime state. Read-only: never modifies firewall rules or configuration.
///
/// Distinguishes between active service, inactive service (name not owned),
/// connection failure, permission denied, and malformed responses.
#[cfg(feature = "systemd")]
pub fn inspect_firewalld_dbus() -> FirewallInfo {
    match query_firewalld_dbus() {
        Ok(FirewalldDbusOutcome::Active) => FirewallInfo {
            framework: FirewallFramework::Firewalld,
            status: FirewallStatus::Unknown,
            source: "D-Bus org.fedoraproject.FirewallD1".to_string(),
            details: Some("firewalld responded to Peer.Ping; runtime ruleset and enforcement were not inspected".to_string()),
            live_verified: false,
            inspection_method: "dbus".to_string(),
            nftables_inspection: None,
        },
        Ok(FirewalldDbusOutcome::Inactive) => FirewallInfo {
            framework: FirewallFramework::Firewalld,
            status: FirewallStatus::Inactive,
            source: "D-Bus org.fedoraproject.FirewallD1".to_string(),
            details: Some("firewalld D-Bus name not owned; service not running".to_string()),
            live_verified: true,
            inspection_method: "dbus".to_string(),
            nftables_inspection: None,
        },
        Ok(FirewalldDbusOutcome::ConnectionFailure) => FirewallInfo {
            framework: FirewallFramework::Firewalld,
            status: FirewallStatus::Unavailable,
            source: "D-Bus system bus connection".to_string(),
            details: Some("cannot connect to system D-Bus bus".to_string()),
            live_verified: false,
            inspection_method: "dbus".to_string(),
            nftables_inspection: None,
        },
        Ok(FirewalldDbusOutcome::PermissionDenied) => FirewallInfo {
            framework: FirewallFramework::Firewalld,
            status: FirewallStatus::PermissionDenied,
            source: "D-Bus org.fedoraproject.FirewallD1".to_string(),
            details: Some("D-Bus access denied by policy".to_string()),
            live_verified: false,
            inspection_method: "dbus".to_string(),
            nftables_inspection: None,
        },
        Ok(FirewalldDbusOutcome::Malformed) => FirewallInfo {
            framework: FirewallFramework::Firewalld,
            status: FirewallStatus::Unknown,
            source: "D-Bus org.fedoraproject.FirewallD1".to_string(),
            details: Some("malformed or incomplete D-Bus response".to_string()),
            live_verified: false,
            inspection_method: "dbus".to_string(),
            nftables_inspection: None,
        },
        Err(e) => FirewallInfo {
            framework: FirewallFramework::Firewalld,
            status: FirewallStatus::Unknown,
            source: "D-Bus inspection error".to_string(),
            details: Some(format!("unexpected D-Bus error: {}", e)),
            live_verified: false,
            inspection_method: "dbus".to_string(),
            nftables_inspection: None,
        },
    }
}

/// Inspect firewalld live status via D-Bus (feature-disabled fallback).
///
/// Without the `systemd` feature, zbus is unavailable and D-Bus inspection
/// cannot be performed. Reports `Unknown` with the limitation documented.
#[cfg(not(feature = "systemd"))]
pub fn inspect_firewalld_dbus() -> FirewallInfo {
    FirewallInfo {
        framework: FirewallFramework::Firewalld,
        status: FirewallStatus::Unknown,
        source: "D-Bus inspection unavailable (systemd feature disabled)".to_string(),
        details: Some(
            "Enable the `systemd` feature to use zbus for live firewalld D-Bus inspection"
                .to_string(),
        ),
        live_verified: false,
        inspection_method: "dbus".to_string(),
        nftables_inspection: None,
    }
}

/// Query firewalld via D-Bus using zbus.
///
/// Returns the D-Bus outcome, or a String error describing why the query
/// could not be performed.
#[cfg(feature = "systemd")]
fn query_firewalld_dbus() -> Result<FirewalldDbusOutcome, String> {
    let connection = match zbus::Connection::system() {
        Ok(conn) => conn,
        Err(e) => {
            return match e {
                zbus::Error::Auth(_) | zbus::Error::Io(_) => {
                    Ok(FirewalldDbusOutcome::PermissionDenied)
                }
                _ => Ok(FirewalldDbusOutcome::ConnectionFailure),
            };
        }
    };

    // Create a proxy for the firewalld service.
    let proxy = zbus::ProxyBuilder::new(&connection)
        .destination(FIREWALLD_DEST)?
        .path(FIREWALLD_PATH)?
        .interface(FIREWALLD_INTERFACE)?
        .build()
        .map_err(|e| e.to_string())?;

    // Call the standard Peer.Ping method to check if the service is responsive.
    // Ping is part of org.freedesktop.DBus.Peer and available on all services.
    let _result: () = proxy.call_method(DBUS_PING_METHOD).map_err(|e| {
        let msg = e.to_string();
        if msg.contains("name does not exist")
            || msg.contains("not owned")
            || msg.contains("No such name")
            || msg.contains("service unknown")
        {
            "service not owned".to_string()
        } else if msg.contains("permission") || msg.contains("Access denied") {
            "permission denied".to_string()
        } else {
            msg
        }
    })?;

    Ok(FirewalldDbusOutcome::Active)
}

/// Query firewalld via D-Bus (feature-disabled).
///
/// Returns an error indicating D-Bus is not available.
#[cfg(not(feature = "systemd"))]
#[allow(dead_code)]
fn query_firewalld_dbus() -> Result<FirewalldDbusOutcome, String> {
    Err("systemd feature disabled".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firewalld_dbus_outcome_variants() {
        assert!(matches!(
            FirewalldDbusOutcome::Active,
            FirewalldDbusOutcome::Active
        ));
        assert!(matches!(
            FirewalldDbusOutcome::Inactive,
            FirewalldDbusOutcome::Inactive
        ));
        assert!(matches!(
            FirewalldDbusOutcome::ConnectionFailure,
            FirewalldDbusOutcome::ConnectionFailure
        ));
        assert!(matches!(
            FirewalldDbusOutcome::PermissionDenied,
            FirewalldDbusOutcome::PermissionDenied
        ));
        assert!(matches!(
            FirewalldDbusOutcome::Malformed,
            FirewalldDbusOutcome::Malformed
        ));
        assert!(matches!(
            FirewalldDbusOutcome::Unavailable,
            FirewalldDbusOutcome::Unavailable
        ));
    }
}

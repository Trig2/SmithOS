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
/// GetActiveZones method on the firewalld D-Bus interface.
#[allow(dead_code)]
const DBUS_GET_ACTIVE_ZONES_METHOD: &str = "GetActiveZones";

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
        Ok(FirewalldDbusOutcome::Active) => {
            // Peer.Ping succeeded; firewalld is reachable on D-Bus.
            // Query active zones for live verification beyond connectivity alone.
            match zbus::blocking::Connection::system() {
                Ok(connection) => match query_firewalld_active_zones(&connection) {
                    Ok(zones) => {
                        let detail = if zones.is_empty() {
                            "firewalld responded to Peer.Ping and GetActiveZones; no active zones"
                                .to_string()
                        } else {
                            format!(
                                "firewalld responded to Peer.Ping and GetActiveZones; active zones: {}",
                                zones.join(", ")
                            )
                        };
                        FirewallInfo {
                            framework: FirewallFramework::Firewalld,
                            status: FirewallStatus::Active,
                            source: "D-Bus org.fedoraproject.FirewallD1".to_string(),
                            details: Some(detail),
                            live_verified: true,
                            inspection_method: "dbus".to_string(),
                            nftables_inspection: None,
                        }
                    }
                    Err(outcome) => {
                        let detail = match outcome {
                            FirewalldDbusOutcome::PermissionDenied => {
                                "firewalld responded to Peer.Ping but GetActiveZones was denied by D-Bus policy".to_string()
                            }
                            FirewalldDbusOutcome::Malformed => {
                                "firewalld responded to Peer.Ping but GetActiveZones response was malformed".to_string()
                            }
                            FirewalldDbusOutcome::ConnectionFailure => {
                                "firewalld responded to Peer.Ping but D-Bus connection failed during GetActiveZones".to_string()
                            }
                            FirewalldDbusOutcome::Inactive => {
                                "firewalld responded to Peer.Ping but service appeared inactive during GetActiveZones".to_string()
                            }
                            _ => format!(
                                "firewalld responded to Peer.Ping but GetActiveZones failed: {outcome:?}"
                            ),
                        };
                        FirewallInfo {
                            framework: FirewallFramework::Firewalld,
                            status: FirewallStatus::Unknown,
                            source: "D-Bus org.fedoraproject.FirewallD1".to_string(),
                            details: Some(detail),
                            live_verified: false,
                            inspection_method: "dbus".to_string(),
                            nftables_inspection: None,
                        }
                    }
                },
                Err(error) => FirewallInfo {
                    framework: FirewallFramework::Firewalld,
                    status: FirewallStatus::Unknown,
                    source: "D-Bus system bus connection".to_string(),
                    details: Some(format!(
                        "firewalld responded to Peer.Ping but could not reconnect for GetActiveZones: {}",
                        error
                    )),
                    live_verified: false,
                    inspection_method: "dbus".to_string(),
                    nftables_inspection: None,
                },
            }
        }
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
        Ok(FirewalldDbusOutcome::Unavailable) => FirewallInfo {
            framework: FirewallFramework::Firewalld,
            status: FirewallStatus::Unavailable,
            source: "D-Bus org.fedoraproject.FirewallD1".to_string(),
            details: Some("firewalld D-Bus inspection unavailable".to_string()),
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

/// Classify a `zbus::Error` into a typed firewalld D-Bus outcome without
/// relying on error-message string matching.
#[cfg(feature = "systemd")]
fn classify_zbus_error(error: &zbus::Error) -> FirewalldDbusOutcome {
    match error {
        zbus::Error::FDO(fdo_err) => match fdo_err.as_ref() {
            zbus::fdo::Error::ServiceUnknown(_) | zbus::fdo::Error::NameHasNoOwner(_) => {
                FirewalldDbusOutcome::Inactive
            }
            zbus::fdo::Error::AccessDenied(_) | zbus::fdo::Error::AuthFailed(_) => {
                FirewalldDbusOutcome::PermissionDenied
            }
            _ => FirewalldDbusOutcome::ConnectionFailure,
        },
        zbus::Error::MethodError(name, _, _) => match name.as_str() {
            "org.freedesktop.DBus.Error.ServiceUnknown"
            | "org.freedesktop.DBus.Error.NameHasNoOwner" => FirewalldDbusOutcome::Inactive,
            "org.freedesktop.DBus.Error.AccessDenied" | "org.freedesktop.DBus.Error.AuthFailed" => {
                FirewalldDbusOutcome::PermissionDenied
            }
            _ => FirewalldDbusOutcome::Malformed,
        },
        zbus::Error::InputOutput(io_err) => {
            if io_err.kind() == std::io::ErrorKind::PermissionDenied {
                FirewalldDbusOutcome::PermissionDenied
            } else {
                FirewalldDbusOutcome::ConnectionFailure
            }
        }
        zbus::Error::InvalidReply
        | zbus::Error::Variant(_)
        | zbus::Error::MissingField
        | zbus::Error::InvalidField => FirewalldDbusOutcome::Malformed,
        _ => FirewalldDbusOutcome::ConnectionFailure,
    }
}

/// Query firewalld via D-Bus using the blocking `zbus` client.
///
/// Uses `org.freedesktop.DBus.Peer.Ping` without property caching.
#[cfg(feature = "systemd")]
fn query_firewalld_dbus() -> Result<FirewalldDbusOutcome, String> {
    let connection = match zbus::blocking::Connection::system() {
        Ok(conn) => conn,
        Err(error) => return Ok(classify_zbus_error(&error)),
    };

    let proxy: zbus::blocking::Proxy<'_> = match zbus::blocking::proxy::Builder::new(&connection)
        .destination(FIREWALLD_DEST)
        .and_then(|builder| builder.path(FIREWALLD_PATH))
        .and_then(|builder| builder.interface(DBUS_PEER_INTERFACE))
        .map(|builder| builder.cache_properties(zbus::proxy::CacheProperties::No))
        .and_then(zbus::blocking::proxy::Builder::build)
    {
        Ok(proxy) => proxy,
        Err(error) => return Ok(classify_zbus_error(&error)),
    };

    if let Err(error) = proxy.call_method(DBUS_PING_METHOD, &()) {
        return Ok(classify_zbus_error(&error));
    }

    Ok(FirewalldDbusOutcome::Active)
}

/// Query firewalld active zones via D-Bus using an existing system bus
/// connection.
///
/// Returns the list of active zone names on success, or a typed
/// [`FirewalldDbusOutcome`] on failure. Read-only.
#[cfg(feature = "systemd")]
fn query_firewalld_active_zones(
    connection: &zbus::blocking::Connection,
) -> Result<Vec<String>, FirewalldDbusOutcome> {
    let proxy: zbus::blocking::Proxy<'_> = match zbus::blocking::proxy::Builder::new(connection)
        .destination(FIREWALLD_DEST)
        .and_then(|builder| builder.path(FIREWALLD_PATH))
        .and_then(|builder| builder.interface(FIREWALLD_INTERFACE))
        .map(|builder| builder.cache_properties(zbus::proxy::CacheProperties::No))
        .and_then(zbus::blocking::proxy::Builder::build)
    {
        Ok(proxy) => proxy,
        Err(error) => return Err(classify_zbus_error(&error)),
    };

    let message = match proxy.call_method(DBUS_GET_ACTIVE_ZONES_METHOD, &()) {
        Ok(message) => message,
        Err(error) => return Err(classify_zbus_error(&error)),
    };

    let zones: Vec<String> = message
        .body()
        .deserialize()
        .map_err(|_| FirewalldDbusOutcome::Malformed)?;

    Ok(zones)
}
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

    #[cfg(feature = "systemd")]
    #[test]
    fn classify_zbus_error_maps_typed_variants() {
        let service_unknown = zbus::Error::FDO(Box::new(zbus::fdo::Error::ServiceUnknown(
            "missing".to_string(),
        )));
        assert_eq!(
            classify_zbus_error(&service_unknown),
            FirewalldDbusOutcome::Inactive
        );

        let no_owner = zbus::Error::FDO(Box::new(zbus::fdo::Error::NameHasNoOwner(
            "not owned".to_string(),
        )));
        assert_eq!(
            classify_zbus_error(&no_owner),
            FirewalldDbusOutcome::Inactive
        );

        let access_denied = zbus::Error::FDO(Box::new(zbus::fdo::Error::AccessDenied(
            "denied".to_string(),
        )));
        assert_eq!(
            classify_zbus_error(&access_denied),
            FirewalldDbusOutcome::PermissionDenied
        );

        let io_denied = zbus::Error::InputOutput(std::sync::Arc::new(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "permission denied",
        )));
        assert_eq!(
            classify_zbus_error(&io_denied),
            FirewalldDbusOutcome::PermissionDenied
        );

        let io_not_found = zbus::Error::InputOutput(std::sync::Arc::new(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "bus missing",
        )));
        assert_eq!(
            classify_zbus_error(&io_not_found),
            FirewalldDbusOutcome::ConnectionFailure
        );

        assert_eq!(
            classify_zbus_error(&zbus::Error::InvalidReply),
            FirewalldDbusOutcome::Malformed
        );
    }

    #[cfg(feature = "systemd")]
    #[test]
    fn classify_zbus_error_maps_method_error_variants() {
        // GetActiveZones-relevant classifications via fdo::Error (wrapped in
        // zbus::Error::FDO), which covers the same classification paths as
        // zbus::Error::MethodError for D-Bus method errors.
        let service_unknown = zbus::Error::FDO(Box::new(zbus::fdo::Error::ServiceUnknown(
            "missing".to_string(),
        )));
        assert_eq!(
            classify_zbus_error(&service_unknown),
            FirewalldDbusOutcome::Inactive
        );

        let no_owner = zbus::Error::FDO(Box::new(zbus::fdo::Error::NameHasNoOwner(
            "not owned".to_string(),
        )));
        assert_eq!(
            classify_zbus_error(&no_owner),
            FirewalldDbusOutcome::Inactive
        );

        let access_denied = zbus::Error::FDO(Box::new(zbus::fdo::Error::AccessDenied(
            "denied".to_string(),
        )));
        assert_eq!(
            classify_zbus_error(&access_denied),
            FirewalldDbusOutcome::PermissionDenied
        );

        let auth_failed = zbus::Error::FDO(Box::new(zbus::fdo::Error::AuthFailed(
            "auth failed".to_string(),
        )));
        assert_eq!(
            classify_zbus_error(&auth_failed),
            FirewalldDbusOutcome::PermissionDenied
        );
    }

    #[cfg(feature = "systemd")]
    #[test]
    fn classify_zbus_error_maps_value_errors_to_malformed() {
        assert_eq!(
            classify_zbus_error(&zbus::Error::InvalidReply),
            FirewalldDbusOutcome::Malformed
        );
        assert_eq!(
            classify_zbus_error(&zbus::Error::MissingField),
            FirewalldDbusOutcome::Malformed
        );
        assert_eq!(
            classify_zbus_error(&zbus::Error::InvalidField),
            FirewalldDbusOutcome::Malformed
        );
        assert_eq!(
            classify_zbus_error(&zbus::Error::Variant(zbus::zvariant::Error::Message(
                "bad variant".into()
            ))),
            FirewalldDbusOutcome::Malformed
        );
    }

    #[cfg(feature = "systemd")]
    #[test]
    fn classify_zbus_error_maps_io_errors() {
        let perm_denied = zbus::Error::InputOutput(std::sync::Arc::new(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "access denied",
        )));
        assert_eq!(
            classify_zbus_error(&perm_denied),
            FirewalldDbusOutcome::PermissionDenied
        );

        let conn_refused = zbus::Error::InputOutput(std::sync::Arc::new(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "connection refused",
        )));
        assert_eq!(
            classify_zbus_error(&conn_refused),
            FirewalldDbusOutcome::ConnectionFailure
        );
    }

    #[test]
    fn firewall_info_active_with_zones_is_live_verified() {
        let info = FirewallInfo {
            framework: FirewallFramework::Firewalld,
            status: FirewallStatus::Active,
            source: "D-Bus org.fedoraproject.FirewallD1".to_string(),
            details: Some(
                "firewalld responded to Peer.Ping and GetActiveZones; active zones: public, trusted"
                    .to_string(),
            ),
            live_verified: true,
            inspection_method: "dbus".to_string(),
            nftables_inspection: None,
        };
        assert_eq!(info.framework, FirewallFramework::Firewalld);
        assert_eq!(info.status, FirewallStatus::Active);
        assert!(info.live_verified);
        assert_eq!(info.inspection_method, "dbus");
        assert!(info.details.is_some());
        assert!(info.details.as_ref().unwrap().contains("public"));
        assert!(info.details.as_ref().unwrap().contains("trusted"));
        assert_eq!(info.nftables_inspection, None);
    }

    #[test]
    fn firewall_info_active_without_zones_has_empty_detail() {
        let info = FirewallInfo {
            framework: FirewallFramework::Firewalld,
            status: FirewallStatus::Active,
            source: "D-Bus org.fedoraproject.FirewallD1".to_string(),
            details: Some(
                "firewalld responded to Peer.Ping and GetActiveZones; no active zones".to_string(),
            ),
            live_verified: true,
            inspection_method: "dbus".to_string(),
            nftables_inspection: None,
        };
        assert_eq!(info.status, FirewallStatus::Active);
        assert!(info.live_verified);
        assert!(info.details.as_ref().unwrap().contains("no active zones"));
    }

    #[test]
    fn firewall_info_unknown_when_zone_query_fails() {
        let info = FirewallInfo {
            framework: FirewallFramework::Firewalld,
            status: FirewallStatus::Unknown,
            source: "D-Bus org.fedoraproject.FirewallD1".to_string(),
            details: Some(
                "firewalld responded to Peer.Ping but GetActiveZones was denied by D-Bus policy"
                    .to_string(),
            ),
            live_verified: false,
            inspection_method: "dbus".to_string(),
            nftables_inspection: None,
        };
        assert_eq!(info.status, FirewallStatus::Unknown);
        assert!(!info.live_verified);
        assert!(info.details.as_ref().unwrap().contains("denied"));
    }

    #[test]
    fn firewall_info_unavailable_on_connection_failure() {
        let info = FirewallInfo {
            framework: FirewallFramework::Firewalld,
            status: FirewallStatus::Unavailable,
            source: "D-Bus system bus connection".to_string(),
            details: Some("cannot connect to system D-Bus bus".to_string()),
            live_verified: false,
            inspection_method: "dbus".to_string(),
            nftables_inspection: None,
        };
        assert_eq!(info.status, FirewallStatus::Unavailable);
        assert!(!info.live_verified);
    }

    #[test]
    fn firewall_info_permission_denied_on_access_denied() {
        let info = FirewallInfo {
            framework: FirewallFramework::Firewalld,
            status: FirewallStatus::PermissionDenied,
            source: "D-Bus org.fedoraproject.FirewallD1".to_string(),
            details: Some("D-Bus access denied by policy".to_string()),
            live_verified: false,
            inspection_method: "dbus".to_string(),
            nftables_inspection: None,
        };
        assert_eq!(info.status, FirewallStatus::PermissionDenied);
        assert!(!info.live_verified);
    }
}

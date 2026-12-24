//! Listening service models.
//! Read-only discovery of listening network sockets.
//! An exposed listening socket is an observation, not automatically a vulnerability.

use crate::system::network::models::connection::NetworkConnection;
use serde::{Deserialize, Serialize};

/// Address binding classification for a listening socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BindingClassification {
    /// Bound to loopback only (127.0.0.1, ::1).
    Loopback,
    /// Bound to a specific network interface address.
    SpecificInterface,
    /// Bound to all interfaces (0.0.0.0, ::).
    AllInterfaces,
    /// Classification could not be determined.
    Unknown,
}

/// Read-only information about a listening service.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ListeningService {
    /// The underlying network connection.
    pub connection: NetworkConnection,
    /// How the socket's local address is bound.
    pub binding_classification: BindingClassification,
}

/// Classify a local address string into a BindingClassification.
pub fn classify_binding(local_address: &str) -> BindingClassification {
    match local_address {
        "127.0.0.1" | "::1" | "0.0.0.0" | "::" => {
            // 0.0.0.0 and :: are all-interfaces, not loopback
            if local_address == "0.0.0.0" || local_address == "::" {
                BindingClassification::AllInterfaces
            } else {
                BindingClassification::Loopback
            }
        }
        _ => {
            // Check if it's a specific IP (not loopback, not all-interfaces)
            if local_address.starts_with("127.") || local_address.starts_with("::1") {
                BindingClassification::Loopback
            } else if local_address == "0.0.0.0" || local_address == "::" {
                BindingClassification::AllInterfaces
            } else {
                BindingClassification::SpecificInterface
            }
        }
    }
}

/// Outcome of listening service discovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ListeningServiceDiscoveryOutcome {
    /// Services were discovered and returned.
    Available { count: usize },
    /// No listening sockets found.
    AvailableZeroServices,
    /// Network discovery unavailable.
    Unavailable,
    /// Permission denied reading network state.
    PermissionDenied,
    /// Some sockets inspected, others skipped.
    PartiallyInspected { inspected: usize, skipped: usize },
}

/// Result of listening service discovery.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListeningServiceDiscoveryResult {
    pub services: Vec<ListeningService>,
    pub outcome: ListeningServiceDiscoveryOutcome,
}

impl ListeningServiceDiscoveryResult {
    pub fn new() -> Self {
        Self {
            services: Vec::new(),
            outcome: ListeningServiceDiscoveryOutcome::Unavailable,
        }
    }
}

impl Default for ListeningServiceDiscoveryResult {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_binding_loopback_ipv4() {
        assert_eq!(
            classify_binding("127.0.0.1"),
            BindingClassification::Loopback
        );
    }

    #[test]
    fn classify_binding_loopback_ipv6() {
        assert_eq!(classify_binding("::1"), BindingClassification::Loopback);
    }

    #[test]
    fn classify_binding_all_interfaces_ipv4() {
        assert_eq!(
            classify_binding("0.0.0.0"),
            BindingClassification::AllInterfaces
        );
    }

    #[test]
    fn classify_binding_all_interfaces_ipv6() {
        assert_eq!(classify_binding("::"), BindingClassification::AllInterfaces);
    }

    #[test]
    fn classify_binding_specific_interface() {
        assert_eq!(
            classify_binding("192.168.1.5"),
            BindingClassification::SpecificInterface
        );
    }

    #[test]
    fn classify_binding_unknown() {
        assert_eq!(
            classify_binding("fe80::1"),
            BindingClassification::SpecificInterface
        );
    }

    #[test]
    fn listening_service_creation() {
        use crate::system::network::models::address::AddrFamily;
        use crate::system::network::models::connection::{ConnectionState, SocketKind};
        let conn = NetworkConnection {
            kind: SocketKind::Tcp,
            state: ConnectionState::Listening,
            tcp_state: None,
            local_address: "0.0.0.0".into(),
            local_port: 22,
            remote_address: None,
            remote_port: None,
            inode: Some(1234),
            pid: Some(567),
            process_name: Some("sshd".into()),
            family: AddrFamily::IPv4,
        };
        let service = ListeningService {
            connection: conn.clone(),
            binding_classification: classify_binding(&conn.local_address),
        };
        assert_eq!(service.connection.local_port, 22);
        assert_eq!(
            service.binding_classification,
            BindingClassification::AllInterfaces
        );
        assert_eq!(service.connection.process_name, Some("sshd".into()));
    }

    #[test]
    fn listening_service_loopback() {
        use crate::system::network::models::address::AddrFamily;
        use crate::system::network::models::connection::{ConnectionState, SocketKind};
        let conn = NetworkConnection {
            kind: SocketKind::Tcp,
            state: ConnectionState::Listening,
            tcp_state: None,
            local_address: "127.0.0.1".into(),
            local_port: 5432,
            remote_address: None,
            remote_port: None,
            inode: None,
            pid: None,
            process_name: None,
            family: AddrFamily::IPv4,
        };
        let service = ListeningService {
            connection: conn.clone(),
            binding_classification: classify_binding(&conn.local_address),
        };
        assert_eq!(
            service.binding_classification,
            BindingClassification::Loopback
        );
        assert!(service.connection.is_listening());
    }
}

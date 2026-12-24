//! Connectivity classification and external probe.
//! SMITH distinguishes link-level from internet-level connectivity.
//! Internet connectivity is never claimed solely from the presence of an IP
//! address or a default route; `ExternalVerified` requires an explicit probe.

use crate::system::network::models::{ConnectivityLevel, NetworkInterface, RouteEntry};
use std::time::Duration;

/// Result of an external connectivity probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeResult {
    /// Probe succeeded.
    Ok,
    /// Probe failed (connection refused, DNS error, etc.).
    Failed,
    /// Probe timed out.
    Timeout,
    /// Probe was not attempted (disabled or misconfigured).
    NotAttempted,
}

/// Perform an external connectivity probe using a TCP connection attempt.
///
/// `target` is a `host:port` string (e.g. `"1.1.1.1:53"`).
/// `timeout` bounds the connection attempt.
///
/// The probe uses `tokio::net::TcpStream::connect` wrapped in `tokio::time::timeout`.
/// DNS resolution failures and connection refusals produce `ProbeResult::Failed`.
/// Timeouts produce `ProbeResult::Timeout`.
///
/// Disabled when `target` is `None` — returns `ProbeResult::NotAttempted`.
pub async fn probe_connectivity(target: Option<&str>, timeout: Duration) -> ProbeResult {
    let target = match target {
        Some(t) if !t.is_empty() => t,
        _ => return ProbeResult::NotAttempted,
    };

    match tokio::time::timeout(timeout, tokio::net::TcpStream::connect(target)).await {
        Ok(Ok(_)) => ProbeResult::Ok,
        Ok(Err(_)) => ProbeResult::Failed,
        Err(_) => ProbeResult::Timeout,
    }
}

/// Classify connectivity from interface, route, and probe results.
///
/// `has_interfaces` — any interface was discovered.
/// `has_operational` — at least one interface is operationally usable.
/// `has_default_route` — a default route exists.
/// `probe_result` — the external probe result.
///
/// Returns the classified `ConnectivityLevel`.
pub fn classify_connectivity(
    interfaces: &[NetworkInterface],
    routes: &[RouteEntry],
    probe_result: ProbeResult,
) -> ConnectivityLevel {
    let has_interfaces = !interfaces.is_empty();
    let has_operational = interfaces.iter().any(|i| i.is_usable());
    let has_default_route = routes.iter().any(|r| r.is_default() && r.is_usable());

    match probe_result {
        ProbeResult::Ok => {
            if has_interfaces && has_operational && has_default_route {
                ConnectivityLevel::ExternalVerified
            } else if has_interfaces && has_operational {
                ConnectivityLevel::LocalOnly
            } else if has_interfaces {
                ConnectivityLevel::InterfacesUnavailable
            } else {
                ConnectivityLevel::NoInterfaces
            }
        }
        ProbeResult::Failed | ProbeResult::Timeout => {
            // Probe was attempted but failed: conservatively report DefaultRoute
            // if a default route exists, not ExternalVerified.
            if has_interfaces && has_operational && has_default_route {
                ConnectivityLevel::DefaultRoute
            } else if has_interfaces && has_operational {
                ConnectivityLevel::LocalOnly
            } else if has_interfaces {
                ConnectivityLevel::InterfacesUnavailable
            } else {
                ConnectivityLevel::NoInterfaces
            }
        }
        ProbeResult::NotAttempted => {
            // No probe: fall back to link-level classification.
            if !has_interfaces {
                ConnectivityLevel::NoInterfaces
            } else if !has_operational {
                ConnectivityLevel::InterfacesUnavailable
            } else if !has_default_route {
                ConnectivityLevel::LocalOnly
            } else {
                ConnectivityLevel::DefaultRoute
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::network::models::{
        address::parse_cidr,
        interface::{
            AdminState, InterfaceAvailability, InterfaceFlags, InterfaceOperState, InterfaceType,
        },
    };

    #[test]
    fn probe_result_not_attempted() {
        assert_eq!(ProbeResult::NotAttempted as u8, 3);
    }

    #[test]
    fn classify_no_interfaces() {
        let level = classify_connectivity(&[], &[], ProbeResult::NotAttempted);
        assert_eq!(level, ConnectivityLevel::NoInterfaces);
    }

    #[test]
    fn classify_interfaces_unavailable() {
        let iface = vec![NetworkInterface {
            index: 1,
            name: "eth0".into(),
            interface_type: InterfaceType::Ethernet,
            mac_address: None,
            oper_state: InterfaceOperState::Down,
            admin_state: AdminState::Disabled,
            availability: InterfaceAvailability::Unavailable,
            flags: InterfaceFlags(0),
            mtu: None,
            speed_mbps: None,
            addresses: Vec::new(),
        }];
        let level = classify_connectivity(&iface, &[], ProbeResult::NotAttempted);
        assert_eq!(level, ConnectivityLevel::InterfacesUnavailable);
    }

    #[test]
    fn classify_local_only() {
        let iface = vec![NetworkInterface {
            index: 1,
            name: "eth0".into(),
            interface_type: InterfaceType::Ethernet,
            mac_address: None,
            oper_state: InterfaceOperState::Up,
            admin_state: AdminState::Enabled,
            availability: InterfaceAvailability::Connected,
            flags: InterfaceFlags(InterfaceFlags::IFF_UP | InterfaceFlags::IFF_RUNNING),
            mtu: Some(1500),
            speed_mbps: Some(1000),
            addresses: vec![parse_cidr("192.168.1.5/24").unwrap()],
        }];
        let level = classify_connectivity(&iface, &[], ProbeResult::NotAttempted);
        assert_eq!(level, ConnectivityLevel::LocalOnly);
    }

    #[test]
    fn classify_default_route() {
        let iface = vec![NetworkInterface {
            index: 1,
            name: "eth0".into(),
            interface_type: InterfaceType::Ethernet,
            mac_address: None,
            oper_state: InterfaceOperState::Up,
            admin_state: AdminState::Enabled,
            availability: InterfaceAvailability::Connected,
            flags: InterfaceFlags(InterfaceFlags::IFF_UP | InterfaceFlags::IFF_RUNNING),
            mtu: Some(1500),
            speed_mbps: Some(1000),
            addresses: vec![parse_cidr("192.168.1.5/24").unwrap()],
        }];
        let routes = vec![crate::system::network::models::RouteEntry {
            destination: Some(parse_cidr("0.0.0.0/0").unwrap()),
            gateway: Some(parse_cidr("192.168.1.1").unwrap()),
            interface: "eth0".into(),
            metric: Some(100),
            scope: Default::default(),
            flags: crate::system::network::models::RouteFlags(
                crate::system::network::models::RouteFlags::RTF_UP
                    | crate::system::network::models::RouteFlags::RTF_GATEWAY
                    | crate::system::network::models::RouteFlags::RTF_DEFAULT,
            ),
        }];
        let level = classify_connectivity(&iface, &routes, ProbeResult::NotAttempted);
        assert_eq!(level, ConnectivityLevel::DefaultRoute);
        assert!(!level.external_verified());
    }

    #[test]
    fn classify_external_verified() {
        let iface = vec![NetworkInterface {
            index: 1,
            name: "eth0".into(),
            interface_type: InterfaceType::Ethernet,
            mac_address: None,
            oper_state: InterfaceOperState::Up,
            admin_state: AdminState::Enabled,
            availability: InterfaceAvailability::Connected,
            flags: InterfaceFlags(InterfaceFlags::IFF_UP | InterfaceFlags::IFF_RUNNING),
            mtu: Some(1500),
            speed_mbps: Some(1000),
            addresses: vec![parse_cidr("192.168.1.5/24").unwrap()],
        }];
        let routes = vec![crate::system::network::models::RouteEntry {
            destination: Some(parse_cidr("0.0.0.0/0").unwrap()),
            gateway: Some(parse_cidr("192.168.1.1").unwrap()),
            interface: "eth0".into(),
            metric: Some(100),
            scope: Default::default(),
            flags: crate::system::network::models::RouteFlags(
                crate::system::network::models::RouteFlags::RTF_UP
                    | crate::system::network::models::RouteFlags::RTF_GATEWAY
                    | crate::system::network::models::RouteFlags::RTF_DEFAULT,
            ),
        }];
        let level = classify_connectivity(&iface, &routes, ProbeResult::Ok);
        assert_eq!(level, ConnectivityLevel::ExternalVerified);
        assert!(level.external_verified());
    }

    #[test]
    fn classify_probe_failed_stays_default_route() {
        let iface = vec![NetworkInterface {
            index: 1,
            name: "eth0".into(),
            interface_type: InterfaceType::Ethernet,
            mac_address: None,
            oper_state: InterfaceOperState::Up,
            admin_state: AdminState::Enabled,
            availability: InterfaceAvailability::Connected,
            flags: InterfaceFlags(InterfaceFlags::IFF_UP | InterfaceFlags::IFF_RUNNING),
            mtu: Some(1500),
            speed_mbps: Some(1000),
            addresses: vec![parse_cidr("192.168.1.5/24").unwrap()],
        }];
        let routes = vec![crate::system::network::models::RouteEntry {
            destination: Some(parse_cidr("0.0.0.0/0").unwrap()),
            gateway: Some(parse_cidr("192.168.1.1").unwrap()),
            interface: "eth0".into(),
            metric: Some(100),
            scope: Default::default(),
            flags: crate::system::network::models::RouteFlags(
                crate::system::network::models::RouteFlags::RTF_UP
                    | crate::system::network::models::RouteFlags::RTF_GATEWAY
                    | crate::system::network::models::RouteFlags::RTF_DEFAULT,
            ),
        }];
        let level = classify_connectivity(&iface, &routes, ProbeResult::Failed);
        assert_eq!(level, ConnectivityLevel::DefaultRoute);
        assert!(!level.external_verified());
    }

    #[test]
    fn probe_result_from_ok() {
        assert_eq!(ProbeResult::Ok, ProbeResult::Ok);
    }
}

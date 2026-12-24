//! Network snapshot model.
//! An aggregated, read-only snapshot of host network state at a point in time.

use serde::{Deserialize, Serialize};

use crate::system::network::models::{
    address::NetworkAddress,
    connection::NetworkConnection,
    connectivity::ConnectivityLevel,
    dns::DnsConfig,
    interface::NetworkInterface,
    route::{GatewayInfo, RouteEntry},
    statistics::InterfaceStatistics,
};

/// Aggregated network state at a point in time.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkSnapshot {
    pub timestamp: chrono::DateTime<chrono::Utc>,
    /// Discovered network interfaces.
    pub interfaces: Vec<NetworkInterface>,
    /// Routing table entries.
    pub routes: Vec<RouteEntry>,
    /// Default gateway, if any.
    pub default_gateway: Option<GatewayInfo>,
    /// DNS configuration.
    pub dns: DnsConfig,
    /// Interface-level statistics.
    pub statistics: Vec<InterfaceStatistics>,
    /// Active connections (established/connecting/closing).
    pub connections: Vec<NetworkConnection>,
    /// Listening sockets.
    pub listening: Vec<NetworkConnection>,
    /// Classified connectivity level.
    pub connectivity: ConnectivityLevel,
}

impl NetworkSnapshot {
    pub fn new() -> Self {
        Self {
            timestamp: chrono::Utc::now(),
            interfaces: Vec::new(),
            routes: Vec::new(),
            default_gateway: None,
            dns: DnsConfig::default(),
            statistics: Vec::new(),
            connections: Vec::new(),
            listening: Vec::new(),
            connectivity: ConnectivityLevel::Unknown,
        }
    }

    /// Interface names currently present.
    pub fn interface_names(&self) -> Vec<String> {
        self.interfaces.iter().map(|i| i.name.clone()).collect()
    }

    /// Whether the host has at least local network connectivity.
    pub fn has_local_connectivity(&self) -> bool {
        self.connectivity.has_local_connectivity()
    }

    /// Find an interface by name.
    pub fn interface_by_name(&self, name: &str) -> Option<&NetworkInterface> {
        self.interfaces.iter().find(|i| i.name == name)
    }

    /// Default route entries.
    pub fn default_routes(&self) -> Vec<&RouteEntry> {
        self.routes.iter().filter(|r| r.is_default()).collect()
    }

    /// IPv4 addresses assigned across all interfaces.
    pub fn all_ipv4_addresses(&self) -> Vec<(String, NetworkAddress)> {
        let mut out = Vec::new();
        for iface in &self.interfaces {
            for addr in &iface.addresses {
                if addr.is_ipv4() {
                    out.push((iface.name.clone(), addr.clone()));
                }
            }
        }
        out
    }
}

impl Default for NetworkSnapshot {
    fn default() -> Self {
        Self::new()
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
    fn snapshot_defaults() {
        let s = NetworkSnapshot::default();
        assert!(s.interfaces.is_empty());
        assert!(!s.has_local_connectivity());
        assert_eq!(s.connectivity, ConnectivityLevel::Unknown);
    }

    #[test]
    fn snapshot_interface_lookup() {
        let mut s = NetworkSnapshot::new();
        s.interfaces.push(NetworkInterface {
            index: 1,
            name: "lo".into(),
            interface_type: InterfaceType::Loopback,
            mac_address: None,
            oper_state: InterfaceOperState::Up,
            admin_state: AdminState::Enabled,
            availability: InterfaceAvailability::Connected,
            flags: InterfaceFlags(InterfaceFlags::IFF_UP | InterfaceFlags::IFF_LOOPBACK),
            mtu: Some(65536),
            speed_mbps: None,
            addresses: vec![parse_cidr("127.0.0.1/8").unwrap()],
        });
        assert!(s.interface_by_name("lo").is_some());
        assert!(s.interface_by_name("eth0").is_none());
        assert_eq!(s.interface_names(), vec!["lo".to_string()]);
    }

    #[test]
    fn snapshot_default_routes() {
        let mut s = NetworkSnapshot::new();
        s.routes.push(route_entry(true, "eth0"));
        s.routes.push(route_entry(false, "eth0"));
        assert_eq!(s.default_routes().len(), 1);
    }

    #[test]
    fn snapshot_all_ipv4() {
        let mut s = NetworkSnapshot::new();
        s.interfaces.push(NetworkInterface {
            index: 2,
            name: "eth0".into(),
            interface_type: InterfaceType::Ethernet,
            mac_address: None,
            oper_state: InterfaceOperState::Up,
            admin_state: AdminState::Enabled,
            availability: InterfaceAvailability::Connected,
            flags: InterfaceFlags(InterfaceFlags::IFF_UP | InterfaceFlags::IFF_RUNNING),
            mtu: Some(1500),
            speed_mbps: Some(1000),
            addresses: vec![
                parse_cidr("192.168.1.5/24").unwrap(),
                parse_cidr("fe80::1/64").unwrap(),
            ],
        });
        let v4 = s.all_ipv4_addresses();
        assert_eq!(v4.len(), 1);
        assert_eq!(v4[0].0, "eth0");
        assert!(v4[0].1.is_ipv4());
    }

    fn route_entry(is_default: bool, iface: &str) -> RouteEntry {
        RouteEntry {
            destination: if is_default {
                Some(parse_cidr("0.0.0.0/0").unwrap())
            } else {
                Some(parse_cidr("192.168.1.0/24").unwrap())
            },
            gateway: Some(parse_cidr("192.168.1.1").unwrap()),
            interface: iface.into(),
            metric: Some(100),
            scope: Default::default(),
            flags: Default::default(),
        }
    }

    #[allow(dead_code)]
    fn make_iface() -> NetworkInterface {
        NetworkInterface {
            index: 1,
            name: "lo".into(),
            interface_type: InterfaceType::Loopback,
            mac_address: None,
            oper_state: InterfaceOperState::Up,
            admin_state: AdminState::Enabled,
            availability: InterfaceAvailability::Connected,
            flags: InterfaceFlags(InterfaceFlags::IFF_UP | InterfaceFlags::IFF_LOOPBACK),
            mtu: Some(65536),
            speed_mbps: None,
            addresses: vec![parse_cidr("127.0.0.1/8").unwrap()],
        }
    }
}

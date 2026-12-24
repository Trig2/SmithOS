//! Network routing models.
//! Read-only snapshots of the routing table and default gateway.

use crate::system::network::models::address::{AddrFamily, NetworkAddress};
use serde::{Deserialize, Serialize};

/// Route scope where determinable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum RouteScope {
    #[default]
    Unknown,
    Universe,
    Site,
    Link,
    Host,
}

/// Route flags (Linux `RTN_*` / `RTM_F_*` relevant bits).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RouteFlags(pub u32);

impl RouteFlags {
    pub const RTF_UP: u32 = 0x1;
    pub const RTF_GATEWAY: u32 = 0x2;
    pub const RTF_HOST: u32 = 0x4;
    pub const RTF_DEFAULT: u32 = 0x10; // non-standard convenience marker

    /// Whether the route is considered active/up.
    pub fn is_up(self) -> bool {
        self.0 & Self::RTF_UP != 0
    }

    /// Whether the route uses a gateway.
    pub fn is_gateway(self) -> bool {
        self.0 & Self::RTF_GATEWAY != 0
    }

    /// Whether this is a default route.
    pub fn is_default(self) -> bool {
        self.0 & Self::RTF_DEFAULT != 0
    }
}

/// A single routing table entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteEntry {
    /// Destination network. `None` indicates the default route.
    pub destination: Option<NetworkAddress>,
    /// Gateway address. `None` for directly connected / local routes.
    pub gateway: Option<NetworkAddress>,
    /// Interface name the route is associated with.
    pub interface: String,
    /// Route metric where available.
    pub metric: Option<u32>,
    /// Route scope.
    pub scope: RouteScope,
    /// Route flags.
    pub flags: RouteFlags,
}

impl RouteEntry {
    /// Whether this is a default route (destination is `0.0.0.0` or `::`).
    pub fn is_default(&self) -> bool {
        self.flags.is_default()
            || self
                .destination
                .as_ref()
                .map(|a| match a.family {
                    AddrFamily::IPv4 => a.address == "0.0.0.0",
                    AddrFamily::IPv6 => a.address == "::",
                })
                .unwrap_or(false)
    }

    /// Whether this route is usable (up and on a known interface).
    pub fn is_usable(&self) -> bool {
        self.flags.is_up() && !self.interface.is_empty()
    }
}

/// Information about a default gateway.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayInfo {
    /// Default gateway address.
    pub gateway: NetworkAddress,
    /// Interface the gateway is reachable through.
    pub interface: String,
    /// Route metric where available.
    pub metric: Option<u32>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::network::models::address::parse_cidr;

    #[test]
    fn route_default_detection() {
        let default = RouteEntry {
            destination: Some(parse_cidr("0.0.0.0/0").unwrap()),
            gateway: Some(parse_cidr("192.168.1.1").unwrap()),
            interface: "eth0".into(),
            metric: Some(100),
            scope: RouteScope::Universe,
            flags: RouteFlags(
                RouteFlags::RTF_UP | RouteFlags::RTF_GATEWAY | RouteFlags::RTF_DEFAULT,
            ),
        };
        assert!(default.is_default());
        assert!(default.is_usable());

        let local = RouteEntry {
            destination: Some(parse_cidr("192.168.1.0/24").unwrap()),
            gateway: None,
            interface: "eth0".into(),
            metric: None,
            scope: RouteScope::Link,
            flags: RouteFlags(RouteFlags::RTF_UP),
        };
        assert!(!local.is_default());
        assert!(local.is_usable());
    }

    #[test]
    fn route_not_up_is_not_usable() {
        let r = RouteEntry {
            destination: Some(parse_cidr("0.0.0.0/0").unwrap()),
            gateway: Some(parse_cidr("192.168.1.1").unwrap()),
            interface: "eth0".into(),
            metric: None,
            scope: RouteScope::Unknown,
            flags: RouteFlags(0),
        };
        assert!(!r.is_usable());
    }

    #[test]
    fn gateway_info() {
        let g = GatewayInfo {
            gateway: parse_cidr("192.168.1.1").unwrap(),
            interface: "eth0".into(),
            metric: Some(100),
        };
        assert_eq!(g.interface, "eth0");
        assert_eq!(g.metric, Some(100));
    }
}

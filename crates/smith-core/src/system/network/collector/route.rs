//! Network route discovery from `/proc/net/route` and `/proc/net/ipv6_route`.
//! Read-only collection of routing table entries, default routes, and
//! default gateways.

use crate::system::network::models::{
    AddrFamily, GatewayInfo, NetworkAddress, RouteEntry, RouteFlags, RouteScope,
};
use std::net::{Ipv4Addr, Ipv6Addr};

/// Discover all routing table entries.
pub fn discover_routes() -> Vec<RouteEntry> {
    let mut out = Vec::new();
    if let Ok(contents) = std::fs::read_to_string("/proc/net/route") {
        for line in contents.lines().skip(1) {
            if let Some(r) = parse_route_line(line) {
                out.push(r);
            }
        }
    }
    // IPv6 routes, best-effort.
    if let Ok(contents) = std::fs::read_to_string("/proc/net/ipv6_route") {
        for line in contents.lines().skip(1) {
            if let Some(r) = parse_ipv6_route_line(line) {
                out.push(r);
            }
        }
    }
    out.sort_by(|a, b| {
        a.metric
            .unwrap_or(u32::MAX)
            .cmp(&b.metric.unwrap_or(u32::MAX))
    });
    out
}

/// Find the default gateway from the route table.
pub fn find_default_gateway(routes: &[RouteEntry]) -> Option<GatewayInfo> {
    routes
        .iter()
        .find(|r| r.is_default() && r.gateway.is_some())
        .map(|r| GatewayInfo {
            gateway: r.gateway.clone().unwrap(),
            interface: r.interface.clone(),
            metric: r.metric,
        })
}

/// Parse a `/proc/net/route` line.
///
/// Fields: Iface, Destination, Gateway, Flags, RefCnt, Use, Metric, Mask,
/// MTU, Window, IRTT
///
/// Destination and Gateway are stored as hex u32 in host byte order.
/// Mask is also present and can be used to derive prefix length.
fn parse_route_line(line: &str) -> Option<RouteEntry> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    if fields.len() < 8 {
        return None;
    }
    let iface = fields[0].to_string();
    let dest = parse_route_ipv4(fields[1])?;
    let gateway = parse_route_ipv4(fields[2]).filter(|g| !g.is_unspecified());
    let flags_val = u32::from_str_radix(fields[3], 16).unwrap_or(0);
    let metric = fields[6].parse::<u32>().ok();

    // Derive prefix length from the mask field (field index 7).
    let mask = fields.get(7).and_then(|m| u32::from_str_radix(m, 16).ok());
    let prefix_len = mask.map(prefix_len_from_mask);

    let mut flags = RouteFlags(flags_val);
    if fields[1] == "00000000" {
        flags.0 |= RouteFlags::RTF_DEFAULT;
    }

    Some(RouteEntry {
        destination: Some(NetworkAddress {
            family: AddrFamily::IPv4,
            address: dest.to_string(),
            prefix_len,
            scope: None,
        }),
        gateway: gateway.map(|g| NetworkAddress {
            family: AddrFamily::IPv4,
            address: g.to_string(),
            prefix_len: None,
            scope: None,
        }),
        interface: iface,
        metric,
        scope: RouteScope::Universe,
        flags,
    })
}

/// Parse an IPv4 route address from hex (host byte order as printed by kernel).
fn parse_route_ipv4(hex: &str) -> Option<Ipv4Addr> {
    let hex = hex.trim();
    if hex.len() != 8 {
        return None;
    }
    let b0 = u8::from_str_radix(&hex[0..2], 16).ok()?;
    let b1 = u8::from_str_radix(&hex[2..4], 16).ok()?;
    let b2 = u8::from_str_radix(&hex[4..6], 16).ok()?;
    let b3 = u8::from_str_radix(&hex[6..8], 16).ok()?;
    Some(Ipv4Addr::new(b0, b1, b2, b3))
}

/// Derive CIDR prefix length from a netmask.
fn prefix_len_from_mask(mask: u32) -> u8 {
    if mask == 0 {
        return 0;
    }
    mask.leading_ones() as u8
}

/// Parse a `/proc/net/ipv6_route` line.
///
/// Fields: Destination (hex, 32 chars), Prefix, NextHop (hex, 32 chars),
/// Iface, Metric, Ref, Use, Flags
///
/// NextHop field (index 2) contains the gateway address.
fn parse_ipv6_route_line(line: &str) -> Option<RouteEntry> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    if fields.len() < 5 {
        return None;
    }
    let ip = parse_route_ipv6(fields[0])?;
    let prefix = u8::from_str_radix(fields[1], 16).ok()?;
    let next_hop = parse_route_ipv6(fields[2]);
    let iface = fields[3].to_string();
    let metric = fields[4].parse::<u32>().ok();
    let default = ip == Ipv6Addr::UNSPECIFIED && prefix == 0;
    let mut flags = RouteFlags(0);
    if default {
        flags.0 |= RouteFlags::RTF_DEFAULT;
    }
    flags.0 |= RouteFlags::RTF_UP;

    let gateway = next_hop
        .filter(|g| !g.is_unspecified())
        .map(|g| NetworkAddress {
            family: AddrFamily::IPv6,
            address: g.to_string(),
            prefix_len: None,
            scope: None,
        });

    Some(RouteEntry {
        destination: Some(NetworkAddress {
            family: AddrFamily::IPv6,
            address: ip.to_string(),
            prefix_len: Some(prefix),
            scope: None,
        }),
        gateway,
        interface: iface,
        metric,
        scope: RouteScope::Universe,
        flags,
    })
}

/// Parse an IPv6 address from hex (network byte order, BE u32 words).
fn parse_route_ipv6(hex: &str) -> Option<Ipv6Addr> {
    let hex = hex.trim();
    if hex.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for word in 0..4 {
        let start = word * 8;
        let chunk = &hex[start..start + 8];
        let val = u32::from_str_radix(chunk, 16).ok()?;
        let wbytes = val.to_be_bytes();
        bytes[word * 4..word * 4 + 4].copy_from_slice(&wbytes);
    }
    Some(Ipv6Addr::from(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::network::models::address::parse_cidr;

    #[test]
    fn discover_routes_handles_missing() {
        // Must not panic if /proc/net/route is absent.
        let _ = discover_routes();
    }

    #[test]
    fn parse_route_line_default() {
        // Destination 00000000 = 0.0.0.0, Gateway AC110001 = 172.17.0.1,
        // Mask 00000000 = /0, Metric 100.
        let line = "eth0\t00000000\tAC110001\t0003\t0\t0\t100\t00000000\t0\t0\t0";
        let r = parse_route_line(line).unwrap();
        assert!(r.is_default());
        assert_eq!(r.interface, "eth0");
        assert_eq!(r.metric, Some(100));
        assert_eq!(r.gateway.unwrap().address, "172.17.0.1");
        assert_eq!(r.destination.as_ref().unwrap().prefix_len, Some(0));
    }

    #[test]
    fn parse_route_line_subnet() {
        // Destination AC110000 = 172.17.0.0, Mask FFFFFF00 = /24.
        let line = "eth0\tAC110000\t00000000\t0001\t0\t0\t0\tFFFFFF00\t0\t0\t0";
        let r = parse_route_line(line).unwrap();
        assert!(!r.is_default());
        assert_eq!(r.destination.as_ref().unwrap().address, "172.17.0.0");
        assert_eq!(r.destination.as_ref().unwrap().prefix_len, Some(24));
        assert!(r.gateway.is_none());
    }

    #[test]
    fn parse_ipv6_route_line_default() {
        // ::/0 via fe80::1 on eth0, metric 1024.
        let line =
            "00000000000000000000000000000000 0 FE800000000000000000000000000001 eth0 1024 0 0 0";
        let r = parse_ipv6_route_line(line).unwrap();
        assert!(r.is_default());
        assert_eq!(r.destination.as_ref().unwrap().address, "::");
        assert_eq!(r.destination.as_ref().unwrap().prefix_len, Some(0));
        assert_eq!(r.interface, "eth0");
        assert_eq!(r.metric, Some(1024));
        assert_eq!(r.gateway.unwrap().address, "fe80::1");
    }

    #[test]
    fn parse_ipv6_route_line_subnet() {
        // 2001:db8::/64 on eth0.
        let line =
            "20010DB8000000000000000000000000 40 00000000000000000000000000000000 eth0 1024 0 0 0";
        let r = parse_ipv6_route_line(line).unwrap();
        assert!(!r.is_default());
        assert_eq!(r.destination.as_ref().unwrap().address, "2001:db8::");
        assert_eq!(r.destination.as_ref().unwrap().prefix_len, Some(64));
        assert_eq!(r.gateway, None);
    }

    #[test]
    fn test_find_default_gateway() {
        let routes = vec![
            RouteEntry {
                destination: Some(parse_cidr("192.168.1.0/24").unwrap()),
                gateway: None,
                interface: "eth0".into(),
                metric: Some(100),
                scope: Default::default(),
                flags: Default::default(),
            },
            RouteEntry {
                destination: Some(parse_cidr("0.0.0.0/0").unwrap()),
                gateway: Some(parse_cidr("192.168.1.1").unwrap()),
                interface: "eth0".into(),
                metric: Some(100),
                scope: Default::default(),
                flags: RouteFlags(
                    RouteFlags::RTF_UP | RouteFlags::RTF_GATEWAY | RouteFlags::RTF_DEFAULT,
                ),
            },
        ];
        let gw = find_default_gateway(&routes).unwrap();
        assert_eq!(gw.gateway.address, "192.168.1.1");
        assert_eq!(gw.interface, "eth0");
    }

    #[test]
    fn test_find_default_gateway_none() {
        let routes = vec![RouteEntry {
            destination: Some(parse_cidr("192.168.1.0/24").unwrap()),
            gateway: None,
            interface: "eth0".into(),
            metric: Some(100),
            scope: Default::default(),
            flags: Default::default(),
        }];
        assert!(find_default_gateway(&routes).is_none());
    }

    #[test]
    fn prefix_len_from_mask_full() {
        assert_eq!(prefix_len_from_mask(0xFFFFFFFF), 32);
    }

    #[test]
    fn prefix_len_from_mask_zero() {
        assert_eq!(prefix_len_from_mask(0), 0);
    }

    #[test]
    fn parse_route_ipv6_loopback() {
        assert_eq!(
            parse_route_ipv6("00000000000000000000000000000001")
                .unwrap()
                .to_string(),
            "::1"
        );
    }
}

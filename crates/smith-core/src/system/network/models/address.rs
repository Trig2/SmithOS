//! Network address models.
//! Read-only representations of IP addresses and prefixes.

use serde::{Deserialize, Serialize};
use std::fmt;

/// IP address family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum AddrFamily {
    #[default]
    IPv4,
    IPv6,
}

impl fmt::Display for AddrFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AddrFamily::IPv4 => write!(f, "IPv4"),
            AddrFamily::IPv6 => write!(f, "IPv6"),
        }
    }
}

/// A network address with its prefix length.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkAddress {
    /// Address family.
    pub family: AddrFamily,
    /// Address in canonical string form (e.g. `192.168.1.5` or `fe80::1`).
    pub address: String,
    /// Prefix length (CIDR), e.g. `24` for IPv4 or `64` for IPv6.
    /// `None` when the prefix length could not be determined.
    pub prefix_len: Option<u8>,
    /// Address scope where available (e.g. link-local, global).
    pub scope: Option<String>,
}

impl NetworkAddress {
    /// Build a new network address.
    pub fn new(family: AddrFamily, address: impl Into<String>, prefix_len: Option<u8>) -> Self {
        Self {
            family,
            address: address.into(),
            prefix_len,
            scope: None,
        }
    }

    /// Whether this is an IPv4 address.
    pub fn is_ipv4(&self) -> bool {
        self.family == AddrFamily::IPv4
    }

    /// Whether this is an IPv6 address.
    pub fn is_ipv6(&self) -> bool {
        self.family == AddrFamily::IPv6
    }

    /// The CIDR notation, e.g. `192.168.1.5/24`, when a prefix length is known.
    pub fn cidr(&self) -> String {
        match self.prefix_len {
            Some(p) if p > 0 => format!("{}/{}", self.address, p),
            _ => self.address.clone(),
        }
    }
}

impl fmt::Display for NetworkAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.cidr())
    }
}

/// Parse a CIDR string (`address/prefix`) into a [`NetworkAddress`].
/// Returns `None` when the string cannot be parsed.
pub fn parse_cidr(cidr: &str) -> Option<NetworkAddress> {
    let (addr_str, prefix) = match cidr.trim().split_once('/') {
        Some((a, p)) => (a, p.parse::<u8>().ok()?),
        None => (cidr.trim(), 0u8),
    };
    let is_v6 = addr_str.contains(':');
    if is_v6 {
        let address = addr_str.parse::<std::net::Ipv6Addr>().ok()?;
        Some(NetworkAddress {
            family: AddrFamily::IPv6,
            address: address.to_string(),
            prefix_len: Some(prefix),
            scope: None,
        })
    } else {
        let address = addr_str.parse::<std::net::Ipv4Addr>().ok()?;
        Some(NetworkAddress {
            family: AddrFamily::IPv4,
            address: address.to_string(),
            prefix_len: Some(prefix),
            scope: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ipv4_cidr() {
        let a = parse_cidr("192.168.1.5/24").unwrap();
        assert!(a.is_ipv4());
        assert_eq!(a.address, "192.168.1.5");
        assert_eq!(a.prefix_len, Some(24));
        assert_eq!(a.cidr(), "192.168.1.5/24");
    }

    #[test]
    fn parse_ipv6_cidr() {
        let a = parse_cidr("fe80::1/64").unwrap();
        assert!(a.is_ipv6());
        assert_eq!(a.address, "fe80::1");
        assert_eq!(a.prefix_len, Some(64));
    }

    #[test]
    fn parse_address_without_prefix() {
        let a = parse_cidr("10.0.0.1").unwrap();
        assert_eq!(a.prefix_len, Some(0));
        assert_eq!(a.cidr(), "10.0.0.1");
    }

    #[test]
    fn parse_invalid() {
        assert!(parse_cidr("not-an-address").is_none());
        assert!(parse_cidr("192.168.1.5/999").is_none());
    }

    #[test]
    fn network_address_display() {
        let a = NetworkAddress::new(AddrFamily::IPv4, "1.2.3.4", Some(24));
        assert_eq!(a.to_string(), "1.2.3.4/24");
    }
}

//! DNS configuration models.
//! Read-only snapshot of configured DNS resolution.

use crate::system::network::models::address::NetworkAddress;
use serde::{Deserialize, Serialize};

/// Source of DNS configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum DnsSource {
    #[default]
    Unknown,
    /// Parsed from `/etc/resolv.conf`.
    ResolvConf,
    /// systemd-resolved.
    SystemdResolved,
    /// NetworkManager.
    NetworkManager,
}

/// A single configured DNS server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsServer {
    /// DNS server address (IPv4 or IPv6).
    pub address: NetworkAddress,
    /// Where the server was discovered.
    pub source: DnsSource,
}

/// Aggregated DNS configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsConfig {
    /// Configured DNS servers.
    pub servers: Vec<DnsServer>,
    /// Search domains.
    pub search_domains: Vec<String>,
    /// Primary source of the configuration.
    pub source: DnsSource,
    /// Whether DNS information could be collected at all.
    pub available: bool,
}

impl DnsConfig {
    /// Build an empty, unavailable DNS config.
    pub fn unavailable() -> Self {
        Self {
            servers: Vec::new(),
            search_domains: Vec::new(),
            source: DnsSource::Unknown,
            available: false,
        }
    }

    /// Whether at least one DNS server is configured.
    pub fn has_servers(&self) -> bool {
        !self.servers.is_empty()
    }

    /// IPv4 DNS servers only.
    pub fn ipv4_servers(&self) -> Vec<&DnsServer> {
        self.servers
            .iter()
            .filter(|s| s.address.is_ipv4())
            .collect()
    }

    /// IPv6 DNS servers only.
    pub fn ipv6_servers(&self) -> Vec<&DnsServer> {
        self.servers
            .iter()
            .filter(|s| s.address.is_ipv6())
            .collect()
    }
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self::unavailable()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::network::models::address::{AddrFamily, parse_cidr};

    #[test]
    fn dns_config_unavailable_by_default() {
        let d = DnsConfig::default();
        assert!(!d.available);
        assert!(!d.has_servers());
    }

    #[test]
    fn dns_config_has_servers() {
        let d = DnsConfig {
            servers: vec![DnsServer {
                address: parse_cidr("8.8.8.8").unwrap(),
                source: DnsSource::ResolvConf,
            }],
            search_domains: vec!["example.com".into()],
            source: DnsSource::ResolvConf,
            available: true,
        };
        assert!(d.available);
        assert!(d.has_servers());
        assert_eq!(d.ipv4_servers().len(), 1);
        assert_eq!(d.ipv6_servers().len(), 0);
    }

    #[test]
    fn dns_server_ipv6() {
        let s = DnsServer {
            address: parse_cidr("2001:4860:4860::8888").unwrap(),
            source: DnsSource::ResolvConf,
        };
        assert!(s.address.is_ipv6());
    }

    #[test]
    fn addr_family_ipv4_and_ipv6() {
        assert_eq!(AddrFamily::IPv4, AddrFamily::IPv4);
        assert_ne!(AddrFamily::IPv4, AddrFamily::IPv6);
    }
}

//! Linux network collector orchestration.
//! Read-only collection of network state from `/sys`, `/proc`, `/etc` and
//! `libc` interfaces. No network configuration is ever modified.
//!
//! Sub-modules handle each domain:
//! - `interface` - interface metadata from /sys/class/net
//! - `address` - IP addresses from getifaddrs
//! - `route` - routing table from /proc/net/route{,6}
//! - `dns` - DNS configuration with provider fallback
//! - `statistics` - interface counters from /proc/net/dev
//! - `connections` - connections from /proc/net/tcp{,6}, udp{,6}
//! - `connectivity` - connectivity classification + external probe

use crate::errors::SmithResult;
use crate::system::network::collector::connectivity::ProbeResult;
use crate::system::network::collector::{
    address, connections, connectivity, dns, interface, route, statistics,
};
use crate::system::network::interfaces::NetworkDiscovery;
use crate::system::network::models::{
    ConnectivityLevel, DnsConfig, GatewayInfo, InterfaceStatistics, NetworkConnection,
    NetworkInterface, NetworkSnapshot, RouteEntry,
};
use std::time::Duration;

/// Read-only Linux network collector.
#[derive(Debug, Default)]
pub struct LinuxNetworkCollector {
    enable_connections: bool,
    enable_process_lookup: bool,
    connectivity_check_target: Option<String>,
    connectivity_check_timeout: Duration,
    enable_connectivity_probe: bool,
}

impl LinuxNetworkCollector {
    pub fn new() -> Self {
        Self {
            enable_connections: true,
            enable_process_lookup: true,
            connectivity_check_target: None,
            connectivity_check_timeout: Duration::from_secs(3),
            enable_connectivity_probe: false,
        }
    }

    pub fn with_connections(mut self, enable: bool) -> Self {
        self.enable_connections = enable;
        self
    }

    pub fn with_process_lookup(mut self, enable: bool) -> Self {
        self.enable_process_lookup = enable;
        self
    }

    pub fn with_connectivity_target(mut self, target: Option<String>) -> Self {
        self.connectivity_check_target = target;
        self
    }

    pub fn with_connectivity_timeout(mut self, timeout: Duration) -> Self {
        self.connectivity_check_timeout = timeout;
        self
    }

    pub fn with_connectivity_probe(mut self, enable: bool) -> Self {
        self.enable_connectivity_probe = enable;
        self
    }
}

#[async_trait::async_trait]
impl NetworkDiscovery for LinuxNetworkCollector {
    async fn interfaces(&self) -> SmithResult<Vec<NetworkInterface>> {
        let mut ifaces = interface::discover_interfaces()?;
        address::attach_addresses(&mut ifaces);
        Ok(ifaces)
    }

    async fn routes(&self) -> SmithResult<Vec<RouteEntry>> {
        Ok(route::discover_routes())
    }

    async fn default_gateway(&self) -> SmithResult<Option<GatewayInfo>> {
        let routes = route::discover_routes();
        Ok(route::find_default_gateway(&routes))
    }

    async fn dns(&self) -> SmithResult<DnsConfig> {
        Ok(dns::discover_dns())
    }

    async fn statistics(&self) -> SmithResult<Vec<InterfaceStatistics>> {
        Ok(statistics::discover_statistics())
    }

    async fn connections(&self) -> SmithResult<Vec<NetworkConnection>> {
        if !self.enable_connections {
            return Ok(Vec::new());
        }
        Ok(connections::discover_connections(
            self.enable_process_lookup,
        )?)
    }

    async fn listening_sockets(&self) -> SmithResult<Vec<NetworkConnection>> {
        if !self.enable_connections {
            return Ok(Vec::new());
        }
        let all = connections::discover_connections(self.enable_process_lookup)?;
        Ok(all.into_iter().filter(|c| c.is_listening()).collect())
    }

    async fn snapshot(&self) -> SmithResult<NetworkSnapshot> {
        let interfaces = self.interfaces().await?;
        let routes = self.routes().await?;
        let dns = self.dns().await?;
        let statistics = self.statistics().await?;
        let connections = self.connections().await?;
        let default_gateway = route::find_default_gateway(&routes);

        // Connectivity with optional external probe.
        let probe_result = if self.enable_connectivity_probe {
            if let Some(target) = self.connectivity_check_target.as_deref() {
                if !target.is_empty() {
                    connectivity::probe_connectivity(Some(target), self.connectivity_check_timeout)
                        .await
                } else {
                    ProbeResult::NotAttempted
                }
            } else {
                ProbeResult::NotAttempted
            }
        } else {
            ProbeResult::NotAttempted
        };

        let connectivity = connectivity::classify_connectivity(&interfaces, &routes, probe_result);

        let listening: Vec<NetworkConnection> = connections
            .iter()
            .filter(|c| c.is_listening())
            .cloned()
            .collect();

        Ok(NetworkSnapshot {
            timestamp: chrono::Utc::now(),
            interfaces,
            routes,
            default_gateway,
            dns,
            statistics,
            connections,
            listening,
            connectivity,
        })
    }

    async fn connectivity(&self) -> SmithResult<ConnectivityLevel> {
        let interfaces = self.interfaces().await?;
        let routes = self.routes().await?;

        let probe_result = if self.enable_connectivity_probe {
            if let Some(target) = self.connectivity_check_target.as_deref() {
                if !target.is_empty() {
                    connectivity::probe_connectivity(Some(target), self.connectivity_check_timeout)
                        .await
                } else {
                    ProbeResult::NotAttempted
                }
            } else {
                ProbeResult::NotAttempted
            }
        } else {
            ProbeResult::NotAttempted
        };

        Ok(connectivity::classify_connectivity(
            &interfaces,
            &routes,
            probe_result,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collector_defaults() {
        let c = LinuxNetworkCollector::default();
        assert!(!c.enable_connections);
        assert!(!c.enable_process_lookup);
        assert!(!c.enable_connectivity_probe);
        assert!(c.connectivity_check_target.is_none());
    }

    #[test]
    fn with_connections() {
        let c = LinuxNetworkCollector::new().with_connections(false);
        assert!(!c.enable_connections);
    }

    #[test]
    fn with_process_lookup() {
        let c = LinuxNetworkCollector::new().with_process_lookup(false);
        assert!(!c.enable_process_lookup);
    }

    #[test]
    fn with_connectivity_probe() {
        let c = LinuxNetworkCollector::new().with_connectivity_probe(true);
        assert!(c.enable_connectivity_probe);
        let c = LinuxNetworkCollector::new().with_connectivity_probe(false);
        assert!(!c.enable_connectivity_probe);
    }
}

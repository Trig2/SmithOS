//! Network awareness interfaces.
//! Focused contracts for network discovery, monitoring, and connectivity.

use async_trait::async_trait;
use smith_core::errors::SmithResult;
use smith_core::types::network::{
    ConnectivityLevel, DnsConfig, GatewayInfo, InterfaceStatistics, NetworkConnection,
    NetworkInterface, NetworkSnapshot, RouteEntry,
};
use std::time::Duration;

/// Discovers and collects network information.
#[async_trait]
pub trait NetworkDiscovery: Send + Sync {
    /// List all network interfaces.
    async fn interfaces(&self) -> SmithResult<Vec<NetworkInterface>>;
    /// List routing table entries.
    async fn routes(&self) -> SmithResult<Vec<RouteEntry>>;
    /// Default gateway, if any.
    async fn default_gateway(&self) -> SmithResult<Option<GatewayInfo>>;
    /// DNS configuration.
    async fn dns(&self) -> SmithResult<DnsConfig>;
    /// Interface-level statistics counters.
    async fn statistics(&self) -> SmithResult<Vec<InterfaceStatistics>>;
    /// Active connections (non-listening).
    async fn connections(&self) -> SmithResult<Vec<NetworkConnection>>;
    /// Listening sockets.
    async fn listening_sockets(&self) -> SmithResult<Vec<NetworkConnection>>;
    /// Full aggregated snapshot.
    async fn snapshot(&self) -> SmithResult<NetworkSnapshot>;
    /// Classified connectivity level.
    async fn connectivity(&self) -> SmithResult<ConnectivityLevel>;
}

/// Configuration for network monitoring intervals and behavior.
#[derive(Debug, Clone)]
pub struct NetworkMonitorConfig {
    /// Interval between interface discovery snapshots.
    pub discovery_interval: Duration,
    /// Interval between routing table samples.
    pub routes_interval: Duration,
    /// Interval between DNS configuration samples.
    pub dns_interval: Duration,
    /// Interval between interface statistics samples.
    pub statistics_interval: Duration,
    /// Interval between connection and listening-socket samples.
    pub connections_interval: Duration,
    /// Interval between connectivity checks.
    pub connectivity_interval: Duration,
    /// External connectivity probe target (`host:port`), if probing is enabled.
    pub connectivity_check_target: Option<String>,
    /// Timeout for the external connectivity probe.
    pub connectivity_check_timeout: Duration,
    /// Whether to discover connections and listening sockets.
    pub enable_connections: bool,
    /// Whether to perform process lookup for connections.
    pub enable_process_lookup: bool,
    /// Whether to perform an external connectivity probe.
    pub enable_connectivity_probe: bool,
    /// Byte-change threshold for statistics change events.
    pub statistics_byte_threshold: u64,
}

impl Default for NetworkMonitorConfig {
    fn default() -> Self {
        Self {
            discovery_interval: std::time::Duration::from_secs(30),
            routes_interval: std::time::Duration::from_secs(60),
            dns_interval: std::time::Duration::from_secs(60),
            statistics_interval: std::time::Duration::from_secs(15),
            connections_interval: std::time::Duration::from_secs(30),
            connectivity_interval: std::time::Duration::from_secs(60),
            connectivity_check_target: None,
            connectivity_check_timeout: std::time::Duration::from_secs(3),
            enable_connections: true,
            enable_process_lookup: true,
            enable_connectivity_probe: false,
            statistics_byte_threshold: 1024,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_monitor_config_defaults() {
        let c = NetworkMonitorConfig::default();
        assert!(!c.enable_connectivity_probe);
        assert!(c.connectivity_check_target.is_none());
        assert_eq!(c.statistics_byte_threshold, 1024);
    }
}

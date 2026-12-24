//! Network monitoring.
//! Drives the network event monitor at configured intervals and shuts down
//! gracefully on signal. Each domain is sampled independently so that, e.g.,
//! statistics sampling does not re-run interface, route or DNS discovery.

use crate::errors::SmithResult;
use crate::system::network::interfaces::NetworkMonitorConfig;
pub mod event_monitor;
use event_monitor::NetworkEventMonitor;
use std::sync::Arc;
use tokio::sync::watch;
use tokio::time::{MissedTickBehavior, interval};

/// Drives the network event monitor at its configured intervals.
///
/// Each domain runs on its own interval:
/// - interfaces: `discovery_interval`
/// - routes: `routes_interval`
/// - DNS: `dns_interval`
/// - statistics: `statistics_interval`
/// - connections: `connections_interval`
/// - connectivity: `connectivity_interval`
pub struct NetworkMonitorScheduler {
    monitor: Arc<NetworkEventMonitor>,
    config: NetworkMonitorConfig,
}

impl NetworkMonitorScheduler {
    pub fn new(monitor: Arc<NetworkEventMonitor>, config: NetworkMonitorConfig) -> Self {
        Self { monitor, config }
    }

    /// Run monitoring loops until the shutdown signal is sent on `shutdown_rx`.
    pub async fn run(&self, mut shutdown_rx: watch::Receiver<()>) -> SmithResult<()> {
        let mut discovery_interval = interval(self.config.discovery_interval);
        discovery_interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut routes_interval = interval(self.config.routes_interval);
        routes_interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut dns_interval = interval(self.config.dns_interval);
        dns_interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut statistics_interval = interval(self.config.statistics_interval);
        statistics_interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut connections_interval = interval(self.config.connections_interval);
        connections_interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut connectivity_interval = interval(self.config.connectivity_interval);
        connectivity_interval.set_missed_tick_behavior(MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = discovery_interval.tick() => {
                    if let Err(e) = self.monitor.tick_interfaces().await {
                        tracing::warn!("network interface tick failed: {}", e);
                    }
                }
                _ = routes_interval.tick() => {
                    if let Err(e) = self.monitor.tick_routes().await {
                        tracing::warn!("network route tick failed: {}", e);
                    }
                    if let Err(e) = self.monitor.tick_gateway().await {
                        tracing::warn!("network gateway tick failed: {}", e);
                    }
                }
                _ = dns_interval.tick() => {
                    if let Err(e) = self.monitor.tick_dns().await {
                        tracing::warn!("network dns tick failed: {}", e);
                    }
                }
                _ = statistics_interval.tick() => {
                    if let Err(e) = self.monitor.tick_statistics().await {
                        tracing::warn!("network statistics tick failed: {}", e);
                    }
                }
                _ = connections_interval.tick() => {
                    if let Err(e) = self.monitor.tick_connections().await {
                        tracing::warn!("network connection tick failed: {}", e);
                    }
                    if let Err(e) = self.monitor.tick_listening().await {
                        tracing::warn!("network listening socket tick failed: {}", e);
                    }
                }
                _ = connectivity_interval.tick() => {
                    if let Err(e) = self.monitor.tick_connectivity().await {
                        tracing::warn!("network connectivity tick failed: {}", e);
                    }
                }
                _ = shutdown_rx.changed() => {
                    break;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::transport::EventBus;
    use crate::system::network::interfaces::{NetworkDiscovery, NetworkMonitorConfig};
    use std::sync::Arc;
    use std::time::Duration;

    fn test_monitor() -> Arc<NetworkEventMonitor> {
        let bus = Arc::new(EventBus::new(16));
        let collector: Arc<dyn NetworkDiscovery> =
            Arc::new(crate::system::network::collector::linux::LinuxNetworkCollector::new());
        Arc::new(NetworkEventMonitor::new(
            collector,
            bus,
            NetworkMonitorConfig::default(),
        ))
    }

    #[tokio::test]
    async fn scheduler_constructs_and_runs_shutdown() {
        let monitor = test_monitor();
        let cfg = NetworkMonitorConfig::default();
        let sched = NetworkMonitorScheduler::new(monitor, cfg);

        let (shutdown_tx, shutdown_rx) = watch::channel(());
        let sched_clone = Arc::new(sched);
        let handle = tokio::spawn(async move {
            let _ = sched_clone.run(shutdown_rx).await;
        });

        tokio::time::sleep(Duration::from_millis(50)).await;
        let _ = shutdown_tx.send(());
        let _ = handle.await;
    }
}

//! Network event integration.
//! Compares network state across ticks and publishes typed events for
//! interface, address, route, DNS, connectivity, statistics and connection
//! changes. Uses state comparison (deduplication) to avoid event flooding.
//!
//! Each domain is sampled independently so that, e.g., a statistics tick does
//! not re-run interface, route or DNS discovery.

use crate::errors::SmithResult;
use crate::events::definitions::{Event, NetworkEvent};
use crate::events::transport::EventBus;
use crate::system::network::collector::connectivity;
use crate::system::network::collector::connectivity::ProbeResult;
use crate::system::network::interfaces::{NetworkDiscovery, NetworkMonitorConfig};
use crate::system::network::models::{
    ConnectivityLevel, DnsConfig, GatewayInfo, InterfaceStatistics, NetworkAddress,
    NetworkConnection, NetworkInterface, RouteEntry,
};
use std::collections::HashMap;
use std::sync::Arc;

/// Monitors network state and publishes change events.
///
/// Maintains per-domain previous state for change detection and
/// deduplication. Only significant changes generate events.
pub struct NetworkEventMonitor {
    collector: Arc<dyn NetworkDiscovery>,
    bus: Arc<EventBus>,
    config: NetworkMonitorConfig,
    previous: tokio::sync::Mutex<PreviousState>,
}

/// Prior-tick snapshot state used for change detection and deduplication.
///
/// Each domain tracks its own state so that independent sampling works
/// correctly: e.g., statistics can be sampled more frequently than DNS
/// without re-collecting DNS.
#[derive(Debug, Clone, Default)]
struct PreviousState {
    interfaces: HashMap<String, NetworkInterface>,
    routes: HashMap<String, RouteEntry>,
    default_gateway: Option<GatewayInfo>,
    dns: Option<DnsConfig>,
    connectivity: Option<ConnectivityLevel>,
    statistics: HashMap<String, InterfaceStatistics>,
    connections: HashMap<String, NetworkConnection>,
    listening: HashMap<String, NetworkConnection>,
}

impl NetworkEventMonitor {
    pub fn new(
        collector: Arc<dyn NetworkDiscovery>,
        bus: Arc<EventBus>,
        config: NetworkMonitorConfig,
    ) -> Self {
        Self {
            collector,
            bus,
            config,
            previous: tokio::sync::Mutex::new(PreviousState::default()),
        }
    }

    /// Sample interfaces and addresses, publish change events.
    pub async fn tick_interfaces(&self) -> SmithResult<()> {
        let current = self.collector.interfaces().await?;
        let prev = self.previous.lock().await.clone();

        let current_map: HashMap<&str, &NetworkInterface> =
            current.iter().map(|i| (i.name.as_str(), i)).collect();

        // New and changed interfaces.
        for (name, iface) in &current_map {
            match prev.interfaces.get(*name) {
                None => {
                    self.publish(NetworkEvent::InterfaceDiscovered {
                        interface: (*iface).clone(),
                    })?;
                }
                Some(prev_iface) => {
                    if prev_iface.availability != iface.availability {
                        self.publish(NetworkEvent::InterfaceStateChanged {
                            interface: (*iface).clone(),
                            previous: prev_iface.availability,
                        })?;
                    }
                    Self::tick_addresses(self, name, iface, prev_iface)?;
                }
            }
        }

        // Removed interfaces.
        for (name, prev_iface) in &prev.interfaces {
            if !current_map.contains_key(name.as_str()) {
                self.publish(NetworkEvent::InterfaceRemoved {
                    interface: prev_iface.clone(),
                })?;
            }
        }

        // Update interface state.
        let mut lock = self.previous.lock().await;
        lock.interfaces = current
            .iter()
            .map(|i| (i.name.clone(), i.clone()))
            .collect();
        drop(lock);

        Ok(())
    }

    /// Sample routes, publish change events for additions/modifications/removals.
    pub async fn tick_routes(&self) -> SmithResult<()> {
        let current = self.collector.routes().await?;
        let prev = self.previous.lock().await.clone();

        let prev_map: HashMap<String, &RouteEntry> =
            prev.routes.values().map(|r| (route_key(r), r)).collect();
        let mut current_keys = HashMap::new();

        for route in &current {
            let key = route_key(route);
            current_keys.insert(key.clone(), route.clone());
            match prev_map.get(&key) {
                None => {
                    self.publish(NetworkEvent::NetworkRouteChanged {
                        route: route.clone(),
                    })?;
                }
                Some(prev_route)
                    if prev_route.flags != route.flags || prev_route.metric != route.metric =>
                {
                    self.publish(NetworkEvent::NetworkRouteChanged {
                        route: route.clone(),
                    })?;
                }
                _ => {}
            }
        }

        // Detect removed routes.
        for (key, prev_route) in &prev.routes {
            if !current_keys.contains_key(key) {
                self.publish(NetworkEvent::NetworkRouteRemoved {
                    route: prev_route.clone(),
                })?;
            }
        }

        let mut lock = self.previous.lock().await;
        lock.routes = current_keys;
        drop(lock);

        Ok(())
    }

    /// Sample default gateway, publish change events.
    pub async fn tick_gateway(&self) -> SmithResult<()> {
        let current = self.collector.default_gateway().await?;
        let prev = self.previous.lock().await.clone();

        let changed = match (&prev.default_gateway, &current) {
            (None, Some(_)) => true,
            (Some(_), None) => true,
            (Some(a), Some(b)) => {
                a.gateway.cidr() != b.gateway.cidr() || a.interface != b.interface
            }
            (None, None) => false,
        };
        if changed {
            self.publish(NetworkEvent::DefaultGatewayChanged {
                gateway: current.clone(),
                previous: prev.default_gateway.clone(),
            })?;
        }

        let mut lock = self.previous.lock().await;
        lock.default_gateway = current;
        drop(lock);

        Ok(())
    }

    /// Sample DNS configuration, publish change events.
    pub async fn tick_dns(&self) -> SmithResult<()> {
        let current = self.collector.dns().await?;
        let prev = self.previous.lock().await.clone();

        let changed = match (&prev.dns, Some(&current)) {
            (None, _) => true,
            (Some(prev_dns), _) => {
                prev_dns.servers != current.servers
                    || prev_dns.search_domains != current.search_domains
            }
        };
        if changed {
            self.publish(NetworkEvent::DnsConfigurationChanged {
                dns: current.clone(),
            })?;
        }

        let mut lock = self.previous.lock().await;
        lock.dns = Some(current);
        drop(lock);

        Ok(())
    }

    /// Sample connectivity, including optional external probe, publish change events.
    pub async fn tick_connectivity(&self) -> SmithResult<()> {
        let interfaces = self.collector.interfaces().await?;
        let routes = self.collector.routes().await?;

        let probe_result = if self.config.enable_connectivity_probe {
            if let Some(target) = self.config.connectivity_check_target.as_deref() {
                if !target.is_empty() {
                    connectivity::probe_connectivity(
                        Some(target),
                        self.config.connectivity_check_timeout,
                    )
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

        let level = connectivity::classify_connectivity(&interfaces, &routes, probe_result);

        let prev = self.previous.lock().await.clone();
        let changed = match (&prev.connectivity, level) {
            (None, _) => true,
            (Some(prev_level), l) => *prev_level != l,
        };
        if changed {
            self.publish(NetworkEvent::NetworkConnectivityChanged {
                level,
                previous: prev.connectivity,
            })?;
        }

        let mut lock = self.previous.lock().await;
        lock.connectivity = Some(level);
        drop(lock);

        Ok(())
    }

    /// Sample statistics, publish change events for meaningful changes.
    pub async fn tick_statistics(&self) -> SmithResult<()> {
        let current = self.collector.statistics().await?;
        let prev = self.previous.lock().await.clone();
        let threshold = self.config.statistics_byte_threshold;

        for stats in &current {
            let changed = match prev.statistics.get(&stats.interface) {
                None => true,
                Some(prev_stats) => stats.meaningfully_changed(prev_stats, threshold),
            };
            if changed {
                self.publish(NetworkEvent::NetworkStatisticsChanged {
                    statistics: stats.clone(),
                })?;
            }
        }

        let mut lock = self.previous.lock().await;
        lock.statistics = current
            .iter()
            .map(|s| (s.interface.clone(), s.clone()))
            .collect();
        drop(lock);

        Ok(())
    }

    /// Sample connections, publish discovered/closed events.
    pub async fn tick_connections(&self) -> SmithResult<()> {
        let current = self.collector.connections().await?;
        let prev = self.previous.lock().await.clone();

        let prev_map: HashMap<String, &NetworkConnection> = prev
            .connections
            .values()
            .map(|c| (connection_key(c), c))
            .collect();
        let mut current_keys = HashMap::new();

        for conn in &current {
            let key = connection_key(conn);
            current_keys.insert(key.clone(), conn.clone());
            if !prev_map.contains_key(&key) {
                self.publish(NetworkEvent::NetworkConnectionDiscovered {
                    connection: conn.clone(),
                })?;
            }
        }

        // Detect closed connections.
        for (key, prev_conn) in &prev.connections {
            if !current_keys.contains_key(key) {
                self.publish(NetworkEvent::NetworkConnectionClosed {
                    connection: prev_conn.clone(),
                })?;
            }
        }

        let mut lock = self.previous.lock().await;
        lock.connections = current_keys;
        drop(lock);

        Ok(())
    }

    /// Sample listening sockets, publish discovered/removed events.
    pub async fn tick_listening(&self) -> SmithResult<()> {
        let current = self.collector.listening_sockets().await?;
        let prev = self.previous.lock().await.clone();

        let prev_map: HashMap<String, &NetworkConnection> = prev
            .listening
            .values()
            .map(|c| (connection_key(c), c))
            .collect();
        let mut current_keys = HashMap::new();

        for socket in &current {
            let key = connection_key(socket);
            current_keys.insert(key.clone(), socket.clone());
            if !prev_map.contains_key(&key) {
                self.publish(NetworkEvent::ListeningSocketDiscovered {
                    socket: socket.clone(),
                })?;
            }
        }

        // Detect removed listening sockets.
        for (key, prev_socket) in &prev.listening {
            if !current_keys.contains_key(key) {
                self.publish(NetworkEvent::ListeningSocketRemoved {
                    socket: prev_socket.clone(),
                })?;
            }
        }

        let mut lock = self.previous.lock().await;
        lock.listening = current_keys;
        drop(lock);

        Ok(())
    }

    /// Full snapshot tick: samples all domains in sequence.
    /// Used for initial discovery or when a full refresh is needed.
    pub async fn tick(&self) -> SmithResult<()> {
        self.tick_interfaces().await?;
        self.tick_routes().await?;
        self.tick_gateway().await?;
        self.tick_dns().await?;
        self.tick_connectivity().await?;
        self.tick_statistics().await?;
        self.tick_connections().await?;
        self.tick_listening().await?;
        Ok(())
    }

    fn tick_addresses(
        &self,
        iface_name: &str,
        current: &NetworkInterface,
        previous: &NetworkInterface,
    ) -> SmithResult<()> {
        let cur_addrs: HashMap<String, &NetworkAddress> =
            current.addresses.iter().map(|a| (a.cidr(), a)).collect();
        let prev_addrs: HashMap<String, &NetworkAddress> =
            previous.addresses.iter().map(|a| (a.cidr(), a)).collect();

        for (cidr, addr) in &cur_addrs {
            if !prev_addrs.contains_key(cidr) {
                self.publish(NetworkEvent::NetworkAddressAssigned {
                    interface: iface_name.to_string(),
                    address: (*addr).clone(),
                })?;
            }
        }
        for (cidr, addr) in &prev_addrs {
            if !cur_addrs.contains_key(cidr) {
                self.publish(NetworkEvent::NetworkAddressRemoved {
                    interface: iface_name.to_string(),
                    address: (*addr).clone(),
                })?;
            }
        }
        Ok(())
    }

    fn publish<E: Event>(&self, event: E) -> SmithResult<()> {
        let _ = self.bus.publish(event)?;
        Ok(())
    }
}

/// Connection dedup key: inode when available, otherwise the endpoint tuple.
fn connection_key(conn: &NetworkConnection) -> String {
    if let Some(inode) = conn.inode {
        format!("inode:{}", inode)
    } else {
        format!(
            "{}:{}:{}:{}:{}:{}",
            conn.kind as u8,
            conn.local_address,
            conn.local_port,
            conn.remote_address.as_deref().unwrap_or(""),
            conn.remote_port.unwrap_or(0),
            conn.state as u8,
        )
    }
}

/// Route dedup key: destination + gateway + interface.
fn route_key(route: &RouteEntry) -> String {
    format!(
        "{}:{}:{}",
        route
            .destination
            .as_ref()
            .map(|a| a.cidr())
            .unwrap_or_else(|| "default".into()),
        route
            .gateway
            .as_ref()
            .map(|a| a.cidr())
            .unwrap_or_else(|| "none".into()),
        route.interface,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::transport::{EventBus, Subscription};
    use crate::system::network::models::{
        NetworkSnapshot,
        address::{AddrFamily, parse_cidr},
        connection::{ConnectionState, SocketKind},
        dns::DnsSource,
        interface::{
            AdminState, InterfaceAvailability, InterfaceFlags, InterfaceOperState, InterfaceType,
        },
    };
    use std::sync::Arc;

    struct MockCollector {
        snapshot: Arc<std::sync::Mutex<NetworkSnapshot>>,
    }

    #[async_trait::async_trait]
    impl NetworkDiscovery for MockCollector {
        async fn interfaces(&self) -> SmithResult<Vec<NetworkInterface>> {
            Ok(self.snapshot.lock().unwrap().interfaces.clone())
        }
        async fn routes(&self) -> SmithResult<Vec<RouteEntry>> {
            Ok(self.snapshot.lock().unwrap().routes.clone())
        }
        async fn default_gateway(&self) -> SmithResult<Option<GatewayInfo>> {
            Ok(self.snapshot.lock().unwrap().default_gateway.clone())
        }
        async fn dns(&self) -> SmithResult<DnsConfig> {
            Ok(self.snapshot.lock().unwrap().dns.clone())
        }
        async fn statistics(&self) -> SmithResult<Vec<InterfaceStatistics>> {
            Ok(self.snapshot.lock().unwrap().statistics.clone())
        }
        async fn connections(&self) -> SmithResult<Vec<NetworkConnection>> {
            Ok(self.snapshot.lock().unwrap().connections.clone())
        }
        async fn listening_sockets(&self) -> SmithResult<Vec<NetworkConnection>> {
            Ok(self.snapshot.lock().unwrap().listening.clone())
        }
        async fn snapshot(&self) -> SmithResult<NetworkSnapshot> {
            Ok(self.snapshot.lock().unwrap().clone())
        }
        async fn connectivity(&self) -> SmithResult<ConnectivityLevel> {
            Ok(self.snapshot.lock().unwrap().connectivity)
        }
    }

    fn test_iface(name: &str, avail: InterfaceAvailability) -> NetworkInterface {
        NetworkInterface {
            index: 1,
            name: name.to_string(),
            interface_type: InterfaceType::Ethernet,
            mac_address: None,
            oper_state: InterfaceOperState::Up,
            admin_state: AdminState::Enabled,
            availability: avail,
            flags: InterfaceFlags(InterfaceFlags::IFF_UP | InterfaceFlags::IFF_RUNNING),
            mtu: Some(1500),
            speed_mbps: Some(1000),
            addresses: Vec::new(),
        }
    }

    /// Drain all pending events from the subscriber.
    fn drain_all(sub: &mut Subscription) {
        while sub.try_recv().is_ok() {}
    }

    #[tokio::test]
    async fn tick_detects_new_interface() {
        let bus = Arc::new(EventBus::new(16));
        let mut sub = bus.subscribe();
        let snapshot = Arc::new(std::sync::Mutex::new(NetworkSnapshot {
            interfaces: vec![test_iface("eth0", InterfaceAvailability::Connected)],
            ..Default::default()
        }));
        let collector: Arc<dyn NetworkDiscovery> = Arc::new(MockCollector {
            snapshot: snapshot.clone(),
        });
        let m = NetworkEventMonitor::new(collector, bus.clone(), NetworkMonitorConfig::default());

        m.tick_interfaces().await.unwrap();

        let evt = sub.try_recv().unwrap();
        assert_eq!(evt.event_type, "smith.network.interface_discovered");
    }

    #[tokio::test]
    async fn tick_no_duplicate_events_on_stable_state() {
        let bus = Arc::new(EventBus::new(16));
        let mut sub = bus.subscribe();
        let snapshot = Arc::new(std::sync::Mutex::new(NetworkSnapshot {
            interfaces: vec![test_iface("eth0", InterfaceAvailability::Connected)],
            ..Default::default()
        }));
        let collector: Arc<dyn NetworkDiscovery> = Arc::new(MockCollector {
            snapshot: snapshot.clone(),
        });
        let m = NetworkEventMonitor::new(collector, bus.clone(), NetworkMonitorConfig::default());

        m.tick_interfaces().await.unwrap();
        drain_all(&mut sub);
        m.tick_interfaces().await.unwrap();

        assert!(sub.try_recv().is_err());
    }

    #[tokio::test]
    async fn tick_detects_interface_removed() {
        let bus = Arc::new(EventBus::new(16));
        let mut sub = bus.subscribe();
        let snapshot = Arc::new(std::sync::Mutex::new(NetworkSnapshot {
            interfaces: vec![test_iface("eth0", InterfaceAvailability::Connected)],
            ..Default::default()
        }));
        let collector: Arc<dyn NetworkDiscovery> = Arc::new(MockCollector {
            snapshot: snapshot.clone(),
        });
        let m = NetworkEventMonitor::new(collector, bus.clone(), NetworkMonitorConfig::default());

        m.tick_interfaces().await.unwrap();
        drain_all(&mut sub);

        snapshot.lock().unwrap().interfaces.clear();
        m.tick_interfaces().await.unwrap();

        let evt = sub.try_recv().unwrap();
        assert_eq!(evt.event_type, "smith.network.interface_removed");
    }

    #[tokio::test]
    async fn tick_detects_state_change() {
        let bus = Arc::new(EventBus::new(16));
        let mut sub = bus.subscribe();
        let snapshot = Arc::new(std::sync::Mutex::new(NetworkSnapshot {
            interfaces: vec![test_iface("eth0", InterfaceAvailability::Connected)],
            ..Default::default()
        }));
        let collector: Arc<dyn NetworkDiscovery> = Arc::new(MockCollector {
            snapshot: snapshot.clone(),
        });
        let m = NetworkEventMonitor::new(collector, bus.clone(), NetworkMonitorConfig::default());

        m.tick_interfaces().await.unwrap();
        drain_all(&mut sub);

        snapshot.lock().unwrap().interfaces =
            vec![test_iface("eth0", InterfaceAvailability::Unavailable)];
        m.tick_interfaces().await.unwrap();

        let evt = sub.try_recv().unwrap();
        assert_eq!(evt.event_type, "smith.network.interface_state_changed");
    }

    #[tokio::test]
    async fn tick_detects_connectivity_change() {
        let bus = Arc::new(EventBus::new(16));
        let mut sub = bus.subscribe();
        let snapshot = Arc::new(std::sync::Mutex::new(NetworkSnapshot {
            connectivity: ConnectivityLevel::LocalOnly,
            interfaces: vec![test_iface("eth0", InterfaceAvailability::Connected)],
            ..Default::default()
        }));
        let collector: Arc<dyn NetworkDiscovery> = Arc::new(MockCollector {
            snapshot: snapshot.clone(),
        });
        let m = NetworkEventMonitor::new(collector, bus.clone(), NetworkMonitorConfig::default());

        m.tick_connectivity().await.unwrap();
        drain_all(&mut sub);

        snapshot.lock().unwrap().interfaces.clear();
        m.tick_connectivity().await.unwrap();

        let evt = sub.try_recv().unwrap();
        assert_eq!(evt.event_type, "smith.network.connectivity_changed");
    }

    #[tokio::test]
    async fn tick_detects_address_assigned() {
        let bus = Arc::new(EventBus::new(16));
        let mut sub = bus.subscribe();
        let mut iface = test_iface("eth0", InterfaceAvailability::Connected);
        iface.addresses = vec![parse_cidr("192.168.1.5/24").unwrap()];
        let snapshot = Arc::new(std::sync::Mutex::new(NetworkSnapshot {
            interfaces: vec![iface.clone()],
            ..Default::default()
        }));
        let collector: Arc<dyn NetworkDiscovery> = Arc::new(MockCollector {
            snapshot: snapshot.clone(),
        });
        let m = NetworkEventMonitor::new(collector, bus.clone(), NetworkMonitorConfig::default());

        m.tick_interfaces().await.unwrap();
        drain_all(&mut sub);

        // Add a second address.
        iface.addresses.push(parse_cidr("10.0.0.5/24").unwrap());
        snapshot.lock().unwrap().interfaces = vec![iface];
        m.tick_interfaces().await.unwrap();

        let evt = sub.try_recv().unwrap();
        assert_eq!(evt.event_type, "smith.network.address_assigned");
    }

    #[tokio::test]
    async fn tick_statistics_threshold() {
        let bus = Arc::new(EventBus::new(16));
        let mut sub = bus.subscribe();
        let stats = InterfaceStatistics {
            interface: "eth0".into(),
            rx_bytes: 100,
            ..Default::default()
        };
        let snapshot = Arc::new(std::sync::Mutex::new(NetworkSnapshot {
            statistics: vec![stats.clone()],
            ..Default::default()
        }));
        let collector: Arc<dyn NetworkDiscovery> = Arc::new(MockCollector {
            snapshot: snapshot.clone(),
        });
        let m = NetworkEventMonitor::new(
            collector,
            bus.clone(),
            NetworkMonitorConfig {
                statistics_byte_threshold: 1000,
                ..Default::default()
            },
        );

        m.tick_statistics().await.unwrap();
        drain_all(&mut sub);

        // Small change below threshold -> no event.
        let mut s2 = stats.clone();
        s2.rx_bytes = 500;
        snapshot.lock().unwrap().statistics = vec![s2];
        m.tick_statistics().await.unwrap();
        assert!(sub.try_recv().is_err());

        // Large change above threshold -> event.
        let mut s3 = stats;
        s3.rx_bytes = 5000;
        snapshot.lock().unwrap().statistics = vec![s3];
        m.tick_statistics().await.unwrap();
        let evt = sub.try_recv().unwrap();
        assert_eq!(evt.event_type, "smith.network.statistics_changed");
    }

    #[tokio::test]
    async fn tick_detects_connection_discovered_and_closed() {
        let bus = Arc::new(EventBus::new(16));
        let mut sub = bus.subscribe();
        let conn = NetworkConnection {
            kind: SocketKind::Tcp,
            state: ConnectionState::Established,
            tcp_state: None,
            local_address: "192.168.1.5".into(),
            local_port: 45678,
            remote_address: Some("10.0.0.1".into()),
            remote_port: Some(443),
            inode: Some(999),
            pid: Some(777),
            process_name: Some("client".into()),
            family: AddrFamily::IPv4,
        };
        let snapshot = Arc::new(std::sync::Mutex::new(NetworkSnapshot {
            connections: vec![conn.clone()],
            ..Default::default()
        }));
        let collector: Arc<dyn NetworkDiscovery> = Arc::new(MockCollector {
            snapshot: snapshot.clone(),
        });
        let m = NetworkEventMonitor::new(collector, bus.clone(), NetworkMonitorConfig::default());

        m.tick_connections().await.unwrap();
        drain_all(&mut sub);

        // Remove the connection.
        snapshot.lock().unwrap().connections.clear();
        m.tick_connections().await.unwrap();
        let evt = sub.try_recv().unwrap();
        assert_eq!(evt.event_type, "smith.network.connection_closed");
    }

    #[tokio::test]
    async fn tick_detects_route_added_and_removed() {
        let bus = Arc::new(EventBus::new(16));
        let mut sub = bus.subscribe();
        let route = RouteEntry {
            destination: Some(parse_cidr("10.0.0.0/24").unwrap()),
            gateway: Some(parse_cidr("192.168.1.1").unwrap()),
            interface: "eth0".into(),
            metric: Some(100),
            scope: Default::default(),
            flags: Default::default(),
        };
        let snapshot = Arc::new(std::sync::Mutex::new(NetworkSnapshot {
            routes: vec![route.clone()],
            ..Default::default()
        }));
        let collector: Arc<dyn NetworkDiscovery> = Arc::new(MockCollector {
            snapshot: snapshot.clone(),
        });
        let m = NetworkEventMonitor::new(collector, bus.clone(), NetworkMonitorConfig::default());

        m.tick_routes().await.unwrap();
        drain_all(&mut sub);

        // Remove the route.
        snapshot.lock().unwrap().routes.clear();
        m.tick_routes().await.unwrap();
        let evt = sub.try_recv().unwrap();
        assert_eq!(evt.event_type, "smith.network.route_removed");
    }

    #[tokio::test]
    async fn tick_detects_dns_change() {
        let bus = Arc::new(EventBus::new(16));
        let mut sub = bus.subscribe();
        let snapshot = Arc::new(std::sync::Mutex::new(NetworkSnapshot {
            dns: DnsConfig {
                servers: vec![],
                search_domains: Vec::new(),
                source: DnsSource::ResolvConf,
                available: true,
            },
            ..Default::default()
        }));
        let collector: Arc<dyn NetworkDiscovery> = Arc::new(MockCollector {
            snapshot: snapshot.clone(),
        });
        let m = NetworkEventMonitor::new(collector, bus.clone(), NetworkMonitorConfig::default());

        m.tick_dns().await.unwrap();
        drain_all(&mut sub);

        snapshot
            .lock()
            .unwrap()
            .dns
            .servers
            .push(crate::system::network::models::DnsServer {
                address: parse_cidr("8.8.8.8").unwrap(),
                source: DnsSource::ResolvConf,
            });
        m.tick_dns().await.unwrap();
        let evt = sub.try_recv().unwrap();
        assert_eq!(evt.event_type, "smith.network.dns_configuration_changed");
    }

    #[tokio::test]
    async fn full_tick_all_domains() {
        let bus = Arc::new(EventBus::new(16));
        let mut sub = bus.subscribe();
        let snapshot = Arc::new(std::sync::Mutex::new(NetworkSnapshot {
            interfaces: vec![test_iface("eth0", InterfaceAvailability::Connected)],
            ..Default::default()
        }));
        let collector: Arc<dyn NetworkDiscovery> = Arc::new(MockCollector {
            snapshot: snapshot.clone(),
        });
        let m = NetworkEventMonitor::new(collector, bus.clone(), NetworkMonitorConfig::default());

        m.tick().await.unwrap();
        // Should get at least interface_discovered.
        let _ = sub.try_recv().unwrap();
    }
}

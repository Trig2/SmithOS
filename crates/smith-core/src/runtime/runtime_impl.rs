//! Runtime implementation.

use crate::config::SmithConfig;
use crate::errors::SmithResult;
use crate::events::definitions::RuntimeEvent;
use crate::events::transport::EventBus;
use crate::execution::interfaces::DefaultActionValidator;
use crate::intelligence::interfaces::ProviderRegistry;
use crate::logging::Health;
use crate::memory::store::InMemoryStore;
use crate::permission::interfaces::DefaultPermissionManager;
use crate::planning::planner::InMemoryPlanner;
use crate::runtime::lifecycle::LifecycleState;
use crate::system::collector::SystemCollector;
use crate::system::monitoring::scheduler::MonitorScheduler;
use crate::system::monitoring::thresholds::ThresholdConfig;
use crate::system::network::collector::LinuxNetworkCollector;
use crate::system::network::interfaces::NetworkMonitorConfig;
use crate::system::network::monitoring::{
    NetworkMonitorScheduler, event_monitor::NetworkEventMonitor,
};
use crate::system::resources::monitor::SystemResourceMonitor;
use crate::system::security::collector::LinuxSecurityCollector;
use crate::system::security::interfaces::SecurityDiscovery;
use crate::system::security::models::SecurityHealth;
use async_trait::async_trait;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::watch;

/// The SMITH runtime. Owns and manages all foundational subsystems.
pub struct Runtime {
    config: SmithConfig,
    event_bus: Arc<EventBus>,
    system: SystemCollector,
    intelligence: ProviderRegistry,
    memory: InMemoryStore,
    planner: InMemoryPlanner,
    execution: DefaultActionValidator,
    permission: DefaultPermissionManager,
    state: LifecycleState,
    start_time: Option<Instant>,
    monitor_shutdown: std::sync::Mutex<Option<watch::Sender<()>>>,
    network_shutdown: std::sync::Mutex<Option<watch::Sender<()>>>,
    network_task: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
    security_collector: std::sync::Mutex<Option<Arc<dyn SecurityDiscovery>>>,
    security_health: std::sync::Mutex<SecurityHealth>,
}

impl Runtime {
    /// Create a new runtime with default configuration.
    pub fn new() -> Self {
        Self::with_config(SmithConfig::default())
    }

    /// Create a runtime with the given configuration.
    pub fn with_config(config: SmithConfig) -> Self {
        Self {
            config: config.clone(),
            event_bus: Arc::new(EventBus::new(config.events.channel_capacity)),
            system: SystemCollector::new(),
            intelligence: ProviderRegistry::new(),
            memory: InMemoryStore::new(),
            planner: InMemoryPlanner::new(),
            execution: DefaultActionValidator::new(),
            permission: DefaultPermissionManager::new()
                .with_default_deny(config.permission.default_deny),
            state: LifecycleState::new(),
            start_time: None,
            monitor_shutdown: std::sync::Mutex::new(None),
            network_shutdown: std::sync::Mutex::new(None),
            network_task: std::sync::Mutex::new(None),
            security_collector: std::sync::Mutex::new(None),
            security_health: std::sync::Mutex::new(if config.security.enabled {
                SecurityHealth::NotYetInspected
            } else {
                SecurityHealth::Disabled
            }),
        }
    }

    /// Borrow the event bus.
    pub fn event_bus(&self) -> &EventBus {
        &self.event_bus
    }

    /// Borrow the system awareness collector.
    pub fn system(&self) -> &SystemCollector {
        &self.system
    }

    /// Borrow the intelligence provider registry.
    pub fn intelligence(&self) -> &ProviderRegistry {
        &self.intelligence
    }

    /// Borrow the memory store.
    pub fn memory(&self) -> &InMemoryStore {
        &self.memory
    }

    /// Borrow the planner.
    pub fn planner(&self) -> &InMemoryPlanner {
        &self.planner
    }

    /// Borrow the action validator.
    pub fn execution(&self) -> &DefaultActionValidator {
        &self.execution
    }

    /// Borrow the permission manager.
    pub fn permission(&self) -> &DefaultPermissionManager {
        &self.permission
    }

    /// Borrow the security discovery collector.
    pub fn security(&self) -> std::sync::MutexGuard<'_, Option<Arc<dyn SecurityDiscovery>>> {
        self.security_collector.lock().unwrap()
    }

    /// Get the current security health state.
    pub fn security_health(&self) -> std::sync::MutexGuard<'_, SecurityHealth> {
        self.security_health.lock().unwrap()
    }

    /// Update the security health state (called after inspection).
    pub fn set_security_health(&self, health: SecurityHealth) {
        *self.security_health.lock().unwrap() = health;
    }

    /// Whether the runtime is running.
    pub fn is_running(&self) -> bool {
        self.state.is_running()
    }

    /// Application health snapshot.
    pub fn health(&self) -> Health {
        let uptime = self.start_time.map(|i| i.elapsed().as_secs()).unwrap_or(0);
        let mut health = Health::new().with_uptime(uptime);
        if self.state.is_running() {
            health = health.add_subsystem("runtime", crate::logging::HealthStatus::Healthy);
        } else {
            health = health.add_subsystem("runtime", crate::logging::HealthStatus::Unhealthy);
            health.status = crate::logging::HealthStatus::Unhealthy;
        }
        health = health
            .add_subsystem("events", crate::logging::HealthStatus::Healthy)
            .add_subsystem("system", crate::logging::HealthStatus::Healthy)
            .add_subsystem("memory", crate::logging::HealthStatus::Healthy)
            .add_subsystem("permission", crate::logging::HealthStatus::Healthy);
        if self.config.network.enabled {
            let status = if self.is_running() {
                crate::logging::HealthStatus::Healthy
            } else {
                crate::logging::HealthStatus::Unhealthy
            };
            health = health.add_subsystem("network", status);
        }
        if self.config.security.enabled {
            let status = match self.security_health.lock().unwrap().clone() {
                SecurityHealth::Disabled => crate::logging::HealthStatus::Unhealthy,
                SecurityHealth::NotYetInspected => crate::logging::HealthStatus::Unhealthy,
                SecurityHealth::Healthy => crate::logging::HealthStatus::Healthy,
                SecurityHealth::Degraded => crate::logging::HealthStatus::Degraded,
                SecurityHealth::Unavailable => crate::logging::HealthStatus::Unhealthy,
                SecurityHealth::InspectionFailed => crate::logging::HealthStatus::Unhealthy,
            };
            health = health.add_subsystem("security", status);
        }
        health
    }
}

impl Default for Runtime {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl crate::runtime::lifecycle::Lifecycle for Runtime {
    fn name(&self) -> &str {
        "smith-runtime"
    }

    async fn start(&self) -> SmithResult<()> {
        // Lifecycle is owned by Runtime; start is async init.
        let _ = self;
        Ok(())
    }

    async fn stop(&self) -> SmithResult<()> {
        Ok(())
    }

    async fn is_running(&self) -> bool {
        self.state.is_running()
    }

    async fn health(&self) -> crate::logging::HealthStatus {
        self.health().overall_status()
    }
}

/// Start all subsystems and mark the runtime running.
pub async fn start_runtime(rt: &Runtime) -> SmithResult<()> {
    crate::logging::init_logging(&rt.config.logging.level)?;

    // Start resource monitoring scheduler.
    let sched = MonitorScheduler::new(
        rt.event_bus.clone(),
        Arc::new(SystemResourceMonitor::default()),
        ThresholdConfig::default(),
        vec!["/".to_string()],
    );
    let sched = Arc::new(sched);
    let (tx, rx) = watch::channel(());
    let sched_clone = sched.clone();
    tokio::spawn(async move {
        let _ = sched_clone.run(rx).await;
    });
    *rt.monitor_shutdown.lock().unwrap() = Some(tx);

    // Start network awareness monitoring if enabled.
    if rt.config.network.enabled {
        // Prevent duplicate network scheduler instances.
        if rt.network_task.lock().unwrap().is_some() {
            return Err(crate::errors::SmithError::runtime(
                "network scheduler already running",
            ));
        }

        let net_cfg = &rt.config.network;
        let monitor_config = NetworkMonitorConfig {
            discovery_interval: Duration::from_secs(net_cfg.discovery_interval_secs),
            routes_interval: Duration::from_secs(net_cfg.routes_interval_secs),
            dns_interval: Duration::from_secs(net_cfg.dns_interval_secs),
            statistics_interval: Duration::from_secs(net_cfg.statistics_interval_secs),
            connections_interval: Duration::from_secs(net_cfg.connections_interval_secs),
            connectivity_interval: Duration::from_secs(net_cfg.connectivity_interval_secs),
            connectivity_check_target: net_cfg.connectivity_check_target.clone(),
            connectivity_check_timeout: Duration::from_secs(
                net_cfg.connectivity_check_timeout_secs,
            ),
            enable_connections: net_cfg.enable_connections,
            enable_process_lookup: net_cfg.enable_process_lookup,
            enable_connectivity_probe: net_cfg.enable_connectivity_probe,
            statistics_byte_threshold: net_cfg.statistics_byte_threshold,
        };
        let collector: Arc<dyn crate::system::network::interfaces::NetworkDiscovery> = Arc::new(
            LinuxNetworkCollector::new()
                .with_connections(net_cfg.enable_connections)
                .with_process_lookup(net_cfg.enable_process_lookup)
                .with_connectivity_target(net_cfg.connectivity_check_target.clone())
                .with_connectivity_timeout(Duration::from_secs(
                    net_cfg.connectivity_check_timeout_secs,
                ))
                .with_connectivity_probe(net_cfg.enable_connectivity_probe),
        );
        let monitor = Arc::new(NetworkEventMonitor::new(
            collector,
            rt.event_bus.clone(),
            monitor_config.clone(),
        ));
        let sched = Arc::new(NetworkMonitorScheduler::new(
            monitor,
            monitor_config.clone(),
        ));
        let (tx, rx) = watch::channel(());
        let sched_clone = sched.clone();
        let handle = tokio::spawn(async move {
            let _ = sched_clone.run(rx).await;
        });
        *rt.network_shutdown.lock().unwrap() = Some(tx);
        *rt.network_task.lock().unwrap() = Some(handle);
    }

    // Initialize security discovery collector if enabled.
    if rt.config.security.enabled {
        let sec_cfg = &rt.config.security;
        let mut security_collector = LinuxSecurityCollector::new(sec_cfg.clone());

        // Inject network discovery for listening service inspection when
        // the listening_services domain is enabled.
        if sec_cfg.discover_listening_services {
            let net_collector: Arc<dyn crate::system::network::interfaces::NetworkDiscovery> =
                Arc::new(
                    crate::system::network::collector::LinuxNetworkCollector::new()
                        .with_connections(true)
                        .with_process_lookup(true),
                );
            security_collector = security_collector.with_network(net_collector);
        }

        let collector: Arc<dyn SecurityDiscovery> = Arc::new(security_collector);
        *rt.security_collector.lock().unwrap() = Some(collector);
        // Security is enabled but not yet inspected.
        *rt.security_health.lock().unwrap() = SecurityHealth::NotYetInspected;
    }

    // Publish lifecycle event.
    let _ = rt.event_bus.publish(RuntimeEvent::Started);

    rt.state.set_running(true);
    Ok(())
}

/// Stop all subsystems gracefully in reverse order.
pub async fn stop_runtime(rt: &Runtime) -> SmithResult<()> {
    // Signal monitoring shutdown.
    if let Some(tx) = rt.monitor_shutdown.lock().unwrap().take() {
        let _ = tx.send(());
    }

    // Signal network monitoring shutdown.
    if let Some(tx) = rt.network_shutdown.lock().unwrap().take() {
        let _ = tx.send(());
    }

    // Await network scheduler task completion.
    let handle = rt.network_task.lock().unwrap().take();
    if let Some(handle) = handle {
        let _ = handle.await;
    }

    // Publish lifecycle event.
    let _ = rt.event_bus.publish(RuntimeEvent::Stopped);

    rt.state.set_running(false);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::security::models::SecurityHealth;

    #[tokio::test]
    async fn runtime_default_is_not_running() {
        let rt = Runtime::new();
        assert!(!rt.is_running());
    }

    #[tokio::test]
    async fn runtime_start_stop() {
        let rt = Runtime::new();
        start_runtime(&rt).await.unwrap();
        assert!(rt.is_running());
        // Security starts as NotYetInspected → Unhealthy; set to Healthy
        // to simulate a successful inspection.
        rt.set_security_health(crate::system::security::models::SecurityHealth::Healthy);
        assert_eq!(
            rt.health().overall_status(),
            crate::logging::HealthStatus::Healthy
        );
        stop_runtime(&rt).await.unwrap();
        assert!(!rt.is_running());
    }

    #[tokio::test]
    async fn runtime_subsystems_accessible() {
        let rt = Runtime::new();
        rt.event_bus().subscribe();
        let _ = rt.system();
        let _ = rt.intelligence();
        let _ = rt.memory();
        let _ = rt.planner();
        let _ = rt.execution();
        let _ = rt.permission();
    }

    #[test]
    fn security_health_disabled_when_config_disabled() {
        let mut config = SmithConfig::default();
        config.security.enabled = false;
        let rt = Runtime::with_config(config);
        assert_eq!(
            *rt.security_health.lock().unwrap(),
            SecurityHealth::Disabled
        );
    }

    #[test]
    fn security_health_not_yet_inspected_when_enabled() {
        let rt = Runtime::new();
        assert_eq!(
            *rt.security_health.lock().unwrap(),
            SecurityHealth::NotYetInspected
        );
    }

    #[test]
    fn security_health_can_be_set_to_healthy() {
        let rt = Runtime::new();
        rt.set_security_health(SecurityHealth::Healthy);
        assert_eq!(*rt.security_health.lock().unwrap(), SecurityHealth::Healthy);
    }

    #[test]
    fn security_health_can_be_set_to_degraded() {
        let rt = Runtime::new();
        rt.set_security_health(SecurityHealth::Degraded);
        assert_eq!(
            *rt.security_health.lock().unwrap(),
            SecurityHealth::Degraded
        );
    }

    #[test]
    fn security_health_can_be_set_to_inspection_failed() {
        let rt = Runtime::new();
        rt.set_security_health(SecurityHealth::InspectionFailed);
        assert_eq!(
            *rt.security_health.lock().unwrap(),
            SecurityHealth::InspectionFailed
        );
    }

    #[test]
    fn security_health_can_be_set_to_unavailable() {
        let rt = Runtime::new();
        rt.set_security_health(SecurityHealth::Unavailable);
        assert_eq!(
            *rt.security_health.lock().unwrap(),
            SecurityHealth::Unavailable
        );
    }
}

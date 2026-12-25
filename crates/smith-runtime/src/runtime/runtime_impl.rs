//! Runtime implementation.

use crate::lifecycle::LifecycleState;
use async_trait::async_trait;
use smith_core::config::SmithConfig;
use smith_core::errors::SmithResult;
use smith_core::logging::Health;
use smith_events::definitions::RuntimeEvent;
use smith_events::transport::EventBus;
use smith_execution::engine::DefaultActionValidator;
use smith_intelligence::providers::ProviderRegistry;
use smith_memory::storage::InMemoryStore;
use smith_network::network::collector::LinuxNetworkCollector;
use smith_network::network::interfaces::NetworkMonitorConfig;
use smith_network::network::monitoring::{
    NetworkMonitorScheduler, event_monitor::NetworkEventMonitor,
};
use smith_permissions::authorization::DefaultPermissionManager;
use smith_planning::decomposition::InMemoryPlanner;
use smith_security::security::collector::LinuxSecurityCollector;
use smith_security::security::interfaces::SecurityDiscovery;
use smith_security::security::models::SecurityHealth;
use smith_security::security::monitor::SecurityMonitor;
use smith_system::system::collector::SystemCollector;
use smith_system::system::monitoring::scheduler::MonitorScheduler;
use smith_system::system::monitoring::thresholds::ThresholdConfig;
use smith_system::system::resources::monitor::SystemResourceMonitor;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::watch;

/// Agent lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentState {
    Idle,
    Starting,
    Running,
    Stopping,
    Stopped,
    Failed,
}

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
    monitor_task: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
    network_shutdown: std::sync::Mutex<Option<watch::Sender<()>>>,
    network_task: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
    bus_task: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
    security_collector: std::sync::Mutex<Option<Arc<dyn SecurityDiscovery>>>,
    security_shutdown: std::sync::Mutex<Option<watch::Sender<()>>>,
    security_task: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
    security_health: Arc<std::sync::Mutex<SecurityHealth>>,
    agent_lifecycle: std::sync::Mutex<AgentState>,
    agent_start_time: std::sync::Mutex<Option<Instant>>,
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
            monitor_task: std::sync::Mutex::new(None),
            network_shutdown: std::sync::Mutex::new(None),
            network_task: std::sync::Mutex::new(None),
            bus_task: std::sync::Mutex::new(None),
            security_collector: std::sync::Mutex::new(None),
            security_shutdown: std::sync::Mutex::new(None),
            security_task: std::sync::Mutex::new(None),
            security_health: Arc::new(std::sync::Mutex::new(if config.security.enabled {
                SecurityHealth::NotYetInspected
            } else {
                SecurityHealth::Disabled
            })),
            agent_lifecycle: std::sync::Mutex::new(AgentState::Idle),
            agent_start_time: std::sync::Mutex::new(None),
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

    /// Current agent lifecycle state.
    pub fn agent_state(&self) -> AgentState {
        *self.agent_lifecycle.lock().unwrap()
    }

    /// Start the SMITH agent. Requires the runtime to be running.
    pub fn start_agent(&self) -> SmithResult<()> {
        if !self.state.is_running() {
            return Err(smith_core::errors::SmithError::runtime(
                "runtime must be running before starting the agent",
            ));
        }
        let mut state = self.agent_lifecycle.lock().unwrap();
        match *state {
            AgentState::Running => {
                return Err(smith_core::errors::SmithError::runtime(
                    "agent already running",
                ));
            }
            AgentState::Starting => {
                return Err(smith_core::errors::SmithError::runtime(
                    "agent already starting",
                ));
            }
            _ => {}
        }
        *state = AgentState::Starting;
        drop(state);

        // Load memory context (no-op for now; memory is in-memory).
        // Initialize intelligence providers (none registered by default).
        // Connect to event bus (already connected via bus loop).

        // Mark as running.
        let mut state = self.agent_lifecycle.lock().unwrap();
        *state = AgentState::Running;
        *self.agent_start_time.lock().unwrap() = Some(Instant::now());
        Ok(())
    }

    /// Stop the SMITH agent gracefully.
    pub fn stop_agent(&self) -> SmithResult<()> {
        let mut state = self.agent_lifecycle.lock().unwrap();
        match *state {
            AgentState::Stopped | AgentState::Idle => {
                return Ok(());
            }
            _ => {}
        }
        *state = AgentState::Stopping;
        drop(state);

        // Graceful shutdown: agent stops accepting new tasks.
        let mut state = self.agent_lifecycle.lock().unwrap();
        *state = AgentState::Stopped;
        *self.agent_start_time.lock().unwrap() = None;
        Ok(())
    }

    /// Agent uptime in seconds, if running.
    pub fn agent_uptime(&self) -> Option<u64> {
        self.agent_start_time
            .lock()
            .unwrap()
            .map(|i| i.elapsed().as_secs())
    }

    /// Whether the agent is running.
    pub fn is_agent_running(&self) -> bool {
        *self.agent_lifecycle.lock().unwrap() == AgentState::Running
    }

    /// Check if a supervised task has crashed (finished without shutdown).
    fn task_crashed(
        shutdown: &std::sync::Mutex<Option<watch::Sender<()>>>,
        task: &std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
    ) -> bool {
        let shutdown_gone = shutdown.lock().unwrap().is_none();
        let task_finished = task
            .lock()
            .unwrap()
            .as_ref()
            .map(|h| h.is_finished())
            .unwrap_or(false);
        task_finished && shutdown_gone
    }

    /// Report supervised service status including crash detection.
    pub fn supervised_service_statuses(&self) -> Vec<(&str, bool, bool)> {
        vec![
            (
                "security",
                self.security_task.lock().unwrap().is_some(),
                Self::task_crashed(&self.security_shutdown, &self.security_task),
            ),
            (
                "network",
                self.network_task.lock().unwrap().is_some(),
                Self::task_crashed(&self.network_shutdown, &self.network_task),
            ),
            (
                "monitor",
                self.monitor_task.lock().unwrap().is_some(),
                Self::task_crashed(&self.monitor_shutdown, &self.monitor_task),
            ),
            ("bus", self.bus_task.lock().unwrap().is_some(), false),
        ]
    }

    /// Application health snapshot.
    pub fn health(&self) -> Health {
        let uptime = self.start_time.map(|i| i.elapsed().as_secs()).unwrap_or(0);
        let mut health = Health::new().with_uptime(uptime);
        if self.state.is_running() {
            health = health.add_subsystem("runtime", smith_core::logging::HealthStatus::Healthy);
        } else {
            health = health.add_subsystem("runtime", smith_core::logging::HealthStatus::Unhealthy);
            health.status = smith_core::logging::HealthStatus::Unhealthy;
        }
        health = health
            .add_subsystem("events", smith_core::logging::HealthStatus::Healthy)
            .add_subsystem("system", smith_core::logging::HealthStatus::Healthy)
            .add_subsystem("memory", smith_core::logging::HealthStatus::Healthy)
            .add_subsystem("permission", smith_core::logging::HealthStatus::Healthy);
        if self.config.network.enabled {
            let status = if self.is_running() {
                smith_core::logging::HealthStatus::Healthy
            } else {
                smith_core::logging::HealthStatus::Unhealthy
            };
            health = health.add_subsystem("network", status);
        }
        if self.config.security.enabled {
            let status = match self.security_health.lock().unwrap().clone() {
                SecurityHealth::Disabled => smith_core::logging::HealthStatus::Healthy,
                SecurityHealth::NotYetInspected => smith_core::logging::HealthStatus::Unhealthy,
                SecurityHealth::Healthy => smith_core::logging::HealthStatus::Healthy,
                SecurityHealth::Degraded => smith_core::logging::HealthStatus::Degraded,
                SecurityHealth::Unavailable => smith_core::logging::HealthStatus::Unhealthy,
                SecurityHealth::InspectionFailed => smith_core::logging::HealthStatus::Unhealthy,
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
impl crate::lifecycle::Lifecycle for Runtime {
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

    async fn health(&self) -> smith_core::logging::HealthStatus {
        self.health().overall_status()
    }
}

/// Start all subsystems and mark the runtime running.
pub async fn start_runtime(rt: &Runtime) -> SmithResult<()> {
    smith_core::logging::init_logging(&rt.config.logging.level)?;

    // Start the event bus loop so published events have a receiver and are
    // dispatched to registered handlers.
    if rt.bus_task.lock().unwrap().is_none() {
        let bus = rt.event_bus.clone();
        let handle = tokio::spawn(async move {
            let _ = bus.run().await;
        });
        *rt.bus_task.lock().unwrap() = Some(handle);
    }

    // Start resource monitoring scheduler (prevent duplicate instances).
    if rt.monitor_task.lock().unwrap().is_some() {
        return Err(smith_core::errors::SmithError::runtime(
            "resource monitor scheduler already running",
        ));
    }
    let sched = MonitorScheduler::new(
        rt.event_bus.clone(),
        Arc::new(SystemResourceMonitor::default()),
        ThresholdConfig::default(),
        vec!["/".to_string()],
    );
    let sched = Arc::new(sched);
    let (tx, rx) = watch::channel(());
    let sched_clone = sched.clone();
    let monitor_handle = tokio::spawn(async move {
        let _ = sched_clone.run(rx).await;
    });
    *rt.monitor_shutdown.lock().unwrap() = Some(tx);
    *rt.monitor_task.lock().unwrap() = Some(monitor_handle);

    // Start network awareness monitoring if enabled.
    if rt.config.network.enabled {
        // Prevent duplicate network scheduler instances.
        if rt.network_task.lock().unwrap().is_some() {
            return Err(smith_core::errors::SmithError::runtime(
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
        let collector: Arc<dyn smith_network::network::interfaces::NetworkDiscovery> = Arc::new(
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
            let net_collector: Arc<dyn smith_network::network::interfaces::NetworkDiscovery> =
                Arc::new(
                    smith_network::network::collector::LinuxNetworkCollector::new()
                        .with_connections(true)
                        .with_process_lookup(true),
                );
            security_collector = security_collector.with_network(net_collector);
        }

        let collector: Arc<dyn SecurityDiscovery> = Arc::new(security_collector);
        *rt.security_collector.lock().unwrap() = Some(collector.clone());
        // Security is enabled but not yet inspected.
        *rt.security_health.lock().unwrap() = SecurityHealth::NotYetInspected;

        if rt.security_task.lock().unwrap().is_none() {
            let monitor = Arc::new(SecurityMonitor::new(
                collector,
                rt.event_bus.clone(),
                sec_cfg.clone(),
                Arc::clone(&rt.security_health),
            ));
            let (shutdown_tx, shutdown_rx) = watch::channel(());
            let interval = Duration::from_secs(sec_cfg.inspection_interval_secs.max(1));
            let task = tokio::spawn(async move {
                let mut ticker = tokio::time::interval(interval);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                let mut shutdown_rx = shutdown_rx;
                loop {
                    tokio::select! {
                        _ = ticker.tick() => {
                            if let Err(error) = monitor.tick().await {
                                tracing::warn!("security inspection tick failed: {}", error);
                            }
                        }
                        _ = shutdown_rx.changed() => break,
                    }
                }
            });
            *rt.security_shutdown.lock().unwrap() = Some(shutdown_tx);
            *rt.security_task.lock().unwrap() = Some(task);
        }
    }

    rt.state.set_running(true);

    // Start the SMITH agent now that all subsystems are up.
    let _ = rt.start_agent();

    // Publish lifecycle event.
    let _ = rt.event_bus.publish_sync(RuntimeEvent::Started);

    Ok(())
}

/// Signal a supervised task to shut down and await completion with a bounded timeout.
async fn stop_supervised_task(
    shutdown: &std::sync::Mutex<Option<watch::Sender<()>>>,
    task: &std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
) {
    if let Some(tx) = shutdown.lock().unwrap().take() {
        let _ = tx.send(());
    }
    let handle = task.lock().unwrap().take();
    if let Some(handle) = handle {
        let abort = handle.abort_handle();
        if tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .is_err()
        {
            abort.abort();
        }
    }
}

/// Stop all subsystems gracefully in reverse order.
pub async fn stop_runtime(rt: &Runtime) -> SmithResult<()> {
    // Stop the agent first.
    let _ = rt.stop_agent();
    // Stop security inspection, network monitoring, and resource monitoring.
    stop_supervised_task(&rt.security_shutdown, &rt.security_task).await;
    stop_supervised_task(&rt.network_shutdown, &rt.network_task).await;
    stop_supervised_task(&rt.monitor_shutdown, &rt.monitor_task).await;

    // Stop the event bus loop.
    let bus_handle = rt.bus_task.lock().unwrap().take();
    if let Some(handle) = bus_handle {
        handle.abort();
        let _ = handle.await;
    }

    // Publish lifecycle event.
    let _ = rt.event_bus.publish_sync(RuntimeEvent::Stopped);

    rt.state.set_running(false);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use smith_security::security::models::SecurityHealth;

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

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let health = loop {
            let health = rt.security_health().clone();
            if health != SecurityHealth::NotYetInspected {
                break health;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "security inspection did not complete"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        };
        assert!(matches!(
            health,
            SecurityHealth::Healthy
                | SecurityHealth::Degraded
                | SecurityHealth::Unavailable
                | SecurityHealth::InspectionFailed
        ));

        stop_runtime(&rt).await.unwrap();
        assert!(!rt.is_running());
        assert!(rt.monitor_task.lock().unwrap().is_none());
        assert!(rt.monitor_shutdown.lock().unwrap().is_none());
        assert!(rt.network_task.lock().unwrap().is_none());
        assert!(rt.security_task.lock().unwrap().is_none());
        assert!(rt.bus_task.lock().unwrap().is_none());
    }

    #[tokio::test]
    async fn runtime_start_rejects_duplicate_monitor_task() {
        let mut config = SmithConfig::default();
        config.security.enabled = false;
        config.network.enabled = false;
        let rt = Runtime::with_config(config);

        start_runtime(&rt).await.unwrap();
        assert!(rt.monitor_task.lock().unwrap().is_some());

        let err = start_runtime(&rt).await.unwrap_err();
        assert!(err.to_string().contains("already running"));

        stop_runtime(&rt).await.unwrap();
        assert!(rt.monitor_task.lock().unwrap().is_none());
    }

    #[tokio::test]
    async fn runtime_disabled_security_is_not_unhealthy() {
        let mut config = SmithConfig::default();
        config.security.enabled = false;
        let rt = Runtime::with_config(config);
        start_runtime(&rt).await.unwrap();
        assert_eq!(
            rt.health().overall_status(),
            smith_core::logging::HealthStatus::Healthy
        );
        stop_runtime(&rt).await.unwrap();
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

    #[tokio::test]
    async fn agent_starts_with_runtime() {
        let rt = Runtime::new();
        start_runtime(&rt).await.unwrap();
        assert!(rt.is_agent_running());
        assert_eq!(rt.agent_state(), AgentState::Running);
        assert!(rt.agent_uptime().is_some());
        stop_runtime(&rt).await.unwrap();
        assert!(!rt.is_agent_running());
        assert_eq!(rt.agent_state(), AgentState::Stopped);
    }

    #[tokio::test]
    async fn agent_cannot_start_without_runtime() {
        let rt = Runtime::new();
        let err = rt.start_agent().unwrap_err();
        assert!(err.to_string().contains("runtime must be running"));
    }

    #[tokio::test]
    async fn agent_duplicate_start_rejected() {
        let rt = Runtime::new();
        start_runtime(&rt).await.unwrap();
        let err = rt.start_agent().unwrap_err();
        assert!(err.to_string().contains("agent already running"));
        stop_runtime(&rt).await.unwrap();
    }

    #[tokio::test]
    async fn agent_stop_is_idempotent() {
        let rt = Runtime::new();
        start_runtime(&rt).await.unwrap();
        rt.stop_agent().unwrap();
        rt.stop_agent().unwrap(); // second call is no-op
        assert!(!rt.is_agent_running());
        stop_runtime(&rt).await.unwrap();
    }
}

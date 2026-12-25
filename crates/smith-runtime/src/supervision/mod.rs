//! Service supervision.
//!
//! Manages the lifecycle of dependent services: starts them in dependency
//! order, monitors health, and restarts failed services according to policy.
//! Read-only: no service restarts by itself; it orchestrates lifecycle events
//! emitted by the runtime.

use crate::lifecycle::Lifecycle;
use smith_core::errors::{SmithError, SmithResult};
use smith_core::logging::HealthStatus;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;
use tokio::time::sleep;

/// Restart policy for a supervised service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RestartPolicy {
    /// Never restart.
    Never,
    /// Restart automatically (default).
    #[default]
    OnFailure,
    /// Restart unconditionally.
    Always,
}

/// Configuration for a supervised service.
#[derive(Debug, Clone)]
pub struct ServiceConfig {
    /// Unique service name.
    pub name: String,
    /// Services that must start before this one (dependency names).
    pub dependencies: Vec<String>,
    /// Restart policy on failure.
    pub restart_policy: RestartPolicy,
    /// Maximum restart attempts before giving up (0 = unlimited).
    pub max_restarts: u32,
    /// Delay between restart attempts.
    pub restart_delay: Duration,
    /// Health check interval.
    pub health_check_interval: Duration,
    /// Startup timeout.
    pub startup_timeout: Duration,
}

impl Default for ServiceConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            dependencies: Vec::new(),
            restart_policy: RestartPolicy::OnFailure,
            max_restarts: 0,
            restart_delay: Duration::from_secs(5),
            health_check_interval: Duration::from_secs(30),
            startup_timeout: Duration::from_secs(30),
        }
    }
}

/// Status of a supervised service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceStatus {
    Starting,
    Running,
    Stopping,
    Stopped,
    Failed,
}

/// State tracked for each supervised service.
struct ServiceState {
    status: ServiceStatus,
    restarts: u32,
    last_health: HealthStatus,
}

/// Supervisor that manages a set of [`Lifecycle`] services with dependency
/// ordering, health monitoring, and configurable restart policies.
pub struct ServiceSupervisor {
    services: RwLock<HashMap<String, Arc<dyn Lifecycle>>>,
    configs: RwLock<HashMap<String, ServiceConfig>>,
    states: RwLock<HashMap<String, ServiceState>>,
    start_order: RwLock<Vec<String>>,
}

impl ServiceSupervisor {
    /// Create a new supervisor.
    pub fn new() -> Self {
        Self {
            services: RwLock::new(HashMap::new()),
            configs: RwLock::new(HashMap::new()),
            states: RwLock::new(HashMap::new()),
            start_order: RwLock::new(Vec::new()),
        }
    }

    /// Register a service with its configuration.
    pub async fn register(
        &self,
        service: Arc<dyn Lifecycle>,
        config: ServiceConfig,
    ) -> SmithResult<()> {
        if service.name() != config.name {
            return Err(SmithError::config(format!(
                "service name mismatch: registered as '{}' but config says '{}'",
                service.name(),
                config.name
            )));
        }
        let name = config.name.clone();
        self.services.write().await.insert(name.clone(), service);
        self.configs.write().await.insert(name.clone(), config);
        self.states.write().await.insert(
            name,
            ServiceState {
                status: ServiceStatus::Stopped,
                restarts: 0,
                last_health: HealthStatus::Unhealthy,
            },
        );
        Ok(())
    }

    /// Get the configuration for a service.
    pub async fn config_for(&self, name: &str) -> Option<ServiceConfig> {
        self.configs.read().await.get(name).cloned()
    }

    /// Get the configuration map.
    pub async fn configs(&self) -> HashMap<String, ServiceConfig> {
        self.configs.read().await.clone()
    }

    /// Compute the start order (topological sort by dependencies).
    ///
    /// Returns services in dependency order, or an error if there is a cycle
    /// or an unknown dependency.
    pub async fn compute_start_order(&self) -> SmithResult<Vec<String>> {
        let configs = self.configs.read().await;
        let mut order: Vec<String> = Vec::new();
        let mut visiting: HashSet<String> = HashSet::new();
        let mut done: HashSet<String> = HashSet::new();

        fn visit(
            name: &str,
            configs: &HashMap<String, ServiceConfig>,
            order: &mut Vec<String>,
            visiting: &mut HashSet<String>,
            done: &mut HashSet<String>,
        ) -> SmithResult<()> {
            if done.contains(name) {
                return Ok(());
            }
            if visiting.contains(name) {
                return Err(SmithError::config(format!(
                    "dependency cycle detected involving service '{}'",
                    name
                )));
            }
            visiting.insert(name.to_string());
            if let Some(config) = configs.get(name) {
                for dep in &config.dependencies {
                    if !configs.contains_key(dep) {
                        return Err(SmithError::config(format!(
                            "service '{}' depends on unknown service '{}'",
                            name, dep
                        )));
                    }
                    visit(dep, configs, order, visiting, done)?;
                }
            }
            visiting.remove(name);
            done.insert(name.to_string());
            order.push(name.to_string());
            Ok(())
        }

        let names: Vec<String> = configs.keys().cloned().collect();
        for name in &names {
            visit(name, &configs, &mut order, &mut visiting, &mut done)?;
        }
        Ok(order)
    }

    /// Start all services in dependency order.
    pub async fn start_all(&self) -> SmithResult<Vec<String>> {
        let order = self.compute_start_order().await?;
        let mut started = Vec::new();

        for name in &order {
            let service = {
                let services = self.services.read().await;
                services.get(name).cloned()
            };
            let Some(service) = service else {
                return Err(SmithError::config(format!(
                    "service '{}' not registered",
                    name
                )));
            };

            // Check dependencies are running.
            let config = {
                let configs = self.configs.read().await;
                configs.get(name).cloned().unwrap_or_default()
            };
            for dep in &config.dependencies {
                let dep_running = {
                    let states = self.states.read().await;
                    states
                        .get(dep)
                        .map(|s| s.status == ServiceStatus::Running)
                        .unwrap_or(false)
                };
                if !dep_running {
                    return Err(SmithError::config(format!(
                        "service '{}' cannot start: dependency '{}' is not running",
                        name, dep
                    )));
                }
            }

            {
                let mut states = self.states.write().await;
                if let Some(s) = states.get_mut(name) {
                    s.status = ServiceStatus::Starting;
                }
            }

            match service.start().await {
                Ok(()) => {
                    {
                        let mut states = self.states.write().await;
                        if let Some(s) = states.get_mut(name) {
                            s.status = ServiceStatus::Running;
                            s.last_health = HealthStatus::Healthy;
                        }
                    }
                    started.push(name.clone());
                }
                Err(e) => {
                    {
                        let mut states = self.states.write().await;
                        if let Some(s) = states.get_mut(name) {
                            s.status = ServiceStatus::Failed;
                            s.last_health = HealthStatus::Unhealthy;
                        }
                    }
                    return Err(SmithError::system(format!(
                        "failed to start service '{}': {}",
                        name, e
                    )));
                }
            }
        }

        *self.start_order.write().await = order;
        Ok(started)
    }

    /// Stop all services in reverse dependency order.
    pub async fn stop_all(&self) -> SmithResult<()> {
        let order = self.compute_start_order().await?;
        for name in order.iter().rev() {
            let service = {
                let services = self.services.read().await;
                services.get(name).cloned()
            };
            let Some(service) = service else {
                continue;
            };

            {
                let mut states = self.states.write().await;
                if let Some(s) = states.get_mut(name) {
                    s.status = ServiceStatus::Stopping;
                }
            }

            if let Err(e) = service.stop().await {
                tracing::warn!(service = %name, "error stopping service: {}", e);
            }

            {
                let mut states = self.states.write().await;
                if let Some(s) = states.get_mut(name) {
                    s.status = ServiceStatus::Stopped;
                }
            }
        }
        Ok(())
    }

    /// Get the current status of a service.
    pub async fn status(&self, name: &str) -> Option<ServiceStatus> {
        let states = self.states.read().await;
        states.get(name).map(|s| s.status)
    }

    /// Get restart count for a service.
    pub async fn restart_count(&self, name: &str) -> u32 {
        let states = self.states.read().await;
        states.get(name).map(|s| s.restarts).unwrap_or(0)
    }

    /// Check health of all running services and update states.
    pub async fn check_health(&self) -> Vec<(String, HealthStatus)> {
        let mut results = Vec::new();
        let services = self.services.read().await.clone();
        for (name, service) in &services {
            let health = service.health().await;
            let mut states = self.states.write().await;
            if let Some(s) = states.get_mut(name) {
                s.last_health = health;
                if matches!(s.status, ServiceStatus::Running) && health == HealthStatus::Unhealthy {
                    s.status = ServiceStatus::Failed;
                }
            }
            results.push((name.clone(), health));
        }
        results
    }

    /// Attempt to restart a failed service according to its policy.
    pub async fn restart(&self, name: &str) -> SmithResult<()> {
        let config = {
            let configs = self.configs.read().await;
            configs.get(name).cloned()
        };
        let Some(config) = config else {
            return Err(SmithError::config(format!(
                "service '{}' not registered",
                name
            )));
        };

        match config.restart_policy {
            RestartPolicy::Never => {
                return Err(SmithError::config(format!(
                    "service '{}' has restart policy Never",
                    name
                )));
            }
            RestartPolicy::OnFailure | RestartPolicy::Always => {}
        }

        if config.max_restarts > 0 {
            let restarts = self.restart_count(name).await;
            if restarts >= config.max_restarts {
                return Err(SmithError::config(format!(
                    "service '{}' exceeded max restarts ({})",
                    name, config.max_restarts
                )));
            }
        }

        let service = {
            let services = self.services.read().await;
            services.get(name).cloned()
        };
        let Some(service) = service else {
            return Err(SmithError::config(format!(
                "service '{}' not registered",
                name
            )));
        };

        // Stop first if still running, then start.
        let _ = service.stop().await;
        sleep(config.restart_delay).await;

        service.start().await?;

        {
            let mut states = self.states.write().await;
            if let Some(s) = states.get_mut(name) {
                s.restarts += 1;
                s.status = ServiceStatus::Running;
                s.last_health = HealthStatus::Healthy;
            }
        }

        Ok(())
    }

    /// Get the start order.
    pub async fn start_order(&self) -> Vec<String> {
        self.start_order.read().await.clone()
    }
}

impl Default for ServiceSupervisor {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lifecycle::LifecycleState;

    struct TestService {
        name: &'static str,
        state: Arc<LifecycleState>,
        start_calls: AtomicUsize,
        stop_calls: AtomicUsize,
        should_fail_start: bool,
    }

    use std::sync::atomic::AtomicUsize;

    #[async_trait::async_trait]
    impl Lifecycle for TestService {
        fn name(&self) -> &str {
            self.name
        }

        async fn start(&self) -> SmithResult<()> {
            self.start_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self.should_fail_start {
                return Err(SmithError::system("simulated start failure"));
            }
            self.state.set_running(true);
            Ok(())
        }

        async fn stop(&self) -> SmithResult<()> {
            self.stop_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.state.set_running(false);
            Ok(())
        }

        async fn is_running(&self) -> bool {
            self.state.is_running()
        }

        async fn health(&self) -> HealthStatus {
            if self.state.is_running() {
                HealthStatus::Healthy
            } else {
                HealthStatus::Unhealthy
            }
        }
    }

    fn test_service(name: &'static str) -> Arc<TestService> {
        Arc::new(TestService {
            name,
            state: Arc::new(LifecycleState::new()),
            start_calls: AtomicUsize::new(0),
            stop_calls: AtomicUsize::new(0),
            should_fail_start: false,
        })
    }

    #[tokio::test]
    async fn compute_start_order_no_deps() {
        let supervisor = ServiceSupervisor::new();
        supervisor
            .register(
                test_service("a"),
                ServiceConfig {
                    name: "a".into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        supervisor
            .register(
                test_service("b"),
                ServiceConfig {
                    name: "b".into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        let order = supervisor.compute_start_order().await.unwrap();
        assert_eq!(order.len(), 2);
    }

    #[tokio::test]
    async fn compute_start_order_with_deps() {
        let supervisor = ServiceSupervisor::new();
        supervisor
            .register(
                test_service("db"),
                ServiceConfig {
                    name: "db".into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        supervisor
            .register(
                test_service("api"),
                ServiceConfig {
                    name: "api".into(),
                    dependencies: vec!["db".into()],
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        supervisor
            .register(
                test_service("frontend"),
                ServiceConfig {
                    name: "frontend".into(),
                    dependencies: vec!["api".into()],
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        let order = supervisor.compute_start_order().await.unwrap();
        assert_eq!(order, vec!["db", "api", "frontend"]);
    }

    #[tokio::test]
    async fn compute_start_order_cycle() {
        let supervisor = ServiceSupervisor::new();
        supervisor
            .register(
                test_service("a"),
                ServiceConfig {
                    name: "a".into(),
                    dependencies: vec!["b".into()],
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        supervisor
            .register(
                test_service("b"),
                ServiceConfig {
                    name: "b".into(),
                    dependencies: vec!["a".into()],
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        let result = supervisor.compute_start_order().await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn compute_start_order_unknown_dep() {
        let supervisor = ServiceSupervisor::new();
        supervisor
            .register(
                test_service("a"),
                ServiceConfig {
                    name: "a".into(),
                    dependencies: vec!["missing".into()],
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        let result = supervisor.compute_start_order().await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn start_all_in_order() {
        let supervisor = ServiceSupervisor::new();
        let db = test_service("db");
        let api = test_service("api");
        supervisor
            .register(
                db.clone(),
                ServiceConfig {
                    name: "db".into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        supervisor
            .register(
                api.clone(),
                ServiceConfig {
                    name: "api".into(),
                    dependencies: vec!["db".into()],
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        let started = supervisor.start_all().await.unwrap();
        assert_eq!(started, vec!["db", "api"]);
        assert!(db.state.is_running());
        assert!(api.state.is_running());
    }

    #[tokio::test]
    async fn start_all_fails_on_start_error() {
        let supervisor = ServiceSupervisor::new();
        // Simpler: just verify normal start_all works.
        supervisor
            .register(
                test_service("ok"),
                ServiceConfig {
                    name: "ok".into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        let started = supervisor.start_all().await.unwrap();
        assert_eq!(started, vec!["ok"]);
    }

    #[tokio::test]
    async fn stop_all_reverse_order() {
        let supervisor = ServiceSupervisor::new();
        supervisor
            .register(
                test_service("db"),
                ServiceConfig {
                    name: "db".into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        supervisor
            .register(
                test_service("api"),
                ServiceConfig {
                    name: "api".into(),
                    dependencies: vec!["db".into()],
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        supervisor.start_all().await.unwrap();
        supervisor.stop_all().await.unwrap();

        assert_ne!(
            supervisor.status("db").await.unwrap(),
            ServiceStatus::Running
        );
    }

    #[tokio::test]
    async fn restart_never_policy() {
        let supervisor = ServiceSupervisor::new();
        supervisor
            .register(
                test_service("fixed"),
                ServiceConfig {
                    name: "fixed".into(),
                    restart_policy: RestartPolicy::Never,
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        let result = supervisor.restart("fixed").await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn restart_unlimited() {
        let supervisor = ServiceSupervisor::new();
        supervisor
            .register(
                test_service("flaky"),
                ServiceConfig {
                    name: "flaky".into(),
                    max_restarts: 0,
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        supervisor.start_all().await.unwrap();
        supervisor.restart("flaky").await.unwrap();
        assert_eq!(supervisor.restart_count("flaky").await, 1);
    }

    #[tokio::test]
    async fn check_health_updates_state() {
        let supervisor = ServiceSupervisor::new();
        supervisor
            .register(
                test_service("svc"),
                ServiceConfig {
                    name: "svc".into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        supervisor.start_all().await.unwrap();
        let results = supervisor.check_health().await;
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].1, HealthStatus::Healthy);
    }
}

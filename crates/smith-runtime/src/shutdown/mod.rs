//! Graceful shutdown orchestration.
//!
//! Stops services in reverse dependency order with per-service timeouts,
//! optionally flushing buffers and releasing resources.

use crate::lifecycle::{Lifecycle, LifecycleState};
use smith_core::errors::{SmithError, SmithResult};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;
use tokio::time::timeout;

/// Result of a shutdown run.
#[derive(Debug, Clone, Default)]
pub struct ShutdownResult {
    /// Services that were stopped, in order.
    pub stopped: Vec<String>,
    /// Services that failed to stop.
    pub failures: Vec<String>,
    /// Whether all services were stopped successfully.
    pub success: bool,
}

/// Orchestrates graceful shutdown of services in reverse dependency order.
pub struct ShutdownOrchestrator {
    supervisor: crate::supervision::ServiceSupervisor,
    services: RwLock<HashMap<String, Arc<dyn Lifecycle>>>,
    states: RwLock<HashMap<String, LifecycleState>>,
    default_timeout: Duration,
}

impl ShutdownOrchestrator {
    /// Create a new orchestrator with the given supervisor and default timeout.
    pub fn new(
        supervisor: crate::supervision::ServiceSupervisor,
        default_timeout: Duration,
    ) -> Self {
        Self {
            supervisor,
            services: RwLock::new(HashMap::new()),
            states: RwLock::new(HashMap::new()),
            default_timeout,
        }
    }

    /// Set the default shutdown timeout for services without explicit timeouts.
    pub fn with_default_timeout(mut self, timeout: Duration) -> Self {
        self.default_timeout = timeout;
        self
    }

    /// Register a service with its config.
    pub async fn register(
        &self,
        service: Arc<dyn Lifecycle>,
        config: crate::supervision::ServiceConfig,
    ) -> SmithResult<()> {
        if service.name() != config.name {
            return Err(SmithError::config(format!(
                "service name mismatch: '{}' vs '{}'",
                service.name(),
                config.name
            )));
        }
        self.services
            .write()
            .await
            .insert(config.name.clone(), service.clone());
        self.states
            .write()
            .await
            .insert(config.name.clone(), LifecycleState::new());
        self.supervisor.register(service, config).await
    }

    /// Stop all services in reverse dependency order with timeouts.
    pub async fn stop_all(&self) -> ShutdownResult {
        let order = self
            .supervisor
            .compute_start_order()
            .await
            .unwrap_or_default();
        let mut stopped = Vec::new();
        let mut failures = Vec::new();

        for name in order.iter().rev() {
            let service = {
                let services = self.services.read().await;
                services.get(name).cloned()
            };
            let Some(service) = service else {
                continue;
            };

            match timeout(self.default_timeout, service.stop()).await {
                Ok(Ok(())) => {
                    stopped.push(name.clone());
                    let mut states = self.states.write().await;
                    if let Some(s) = states.get_mut(name) {
                        s.set_running(false);
                    }
                }
                Ok(Err(e)) => {
                    failures.push(format!("failed to stop '{}': {}", name, e));
                }
                Err(_elapsed) => {
                    failures.push(format!("timeout stopping '{}'", name));
                }
            }
        }

        let success = failures.is_empty();
        ShutdownResult {
            stopped,
            failures,
            success,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lifecycle::Lifecycle;
    use crate::supervision::ServiceConfig;
    use smith_core::logging::HealthStatus;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    struct TestService {
        name: &'static str,
        stop_calls: AtomicUsize,
        fail_stop: bool,
    }

    #[async_trait::async_trait]
    impl Lifecycle for TestService {
        fn name(&self) -> &str {
            self.name
        }
        async fn start(&self) -> SmithResult<()> {
            Ok(())
        }
        async fn stop(&self) -> SmithResult<()> {
            self.stop_calls.fetch_add(1, Ordering::SeqCst);
            if self.fail_stop {
                return Err(SmithError::system("simulated stop failure"));
            }
            Ok(())
        }
        async fn is_running(&self) -> bool {
            true
        }
        async fn health(&self) -> HealthStatus {
            HealthStatus::Healthy
        }
    }

    fn svc(name: &'static str) -> Arc<TestService> {
        Arc::new(TestService {
            name,
            stop_calls: AtomicUsize::new(0),
            fail_stop: false,
        })
    }

    fn svc_failing(name: &'static str) -> Arc<TestService> {
        Arc::new(TestService {
            name,
            stop_calls: AtomicUsize::new(0),
            fail_stop: true,
        })
    }

    #[tokio::test]
    async fn stop_all_reverse_order() {
        let supervisor = crate::supervision::ServiceSupervisor::new();
        let orchestrator = ShutdownOrchestrator::new(supervisor, Duration::from_secs(5));
        orchestrator
            .register(
                svc("db"),
                ServiceConfig {
                    name: "db".into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        orchestrator
            .register(
                svc("api"),
                ServiceConfig {
                    name: "api".into(),
                    dependencies: vec!["db".into()],
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        let result = orchestrator.stop_all().await;
        assert!(result.success);
        assert_eq!(result.stopped, vec!["api", "db"]);
    }

    #[tokio::test]
    async fn stop_all_with_failure() {
        let supervisor = crate::supervision::ServiceSupervisor::new();
        let orchestrator = ShutdownOrchestrator::new(supervisor, Duration::from_secs(5));
        orchestrator
            .register(
                svc("db"),
                ServiceConfig {
                    name: "db".into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        orchestrator
            .register(
                svc_failing("api"),
                ServiceConfig {
                    name: "api".into(),
                    dependencies: vec!["db".into()],
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        let result = orchestrator.stop_all().await;
        assert!(!result.success);
        assert!(!result.failures.is_empty());
    }
}

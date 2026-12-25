//! Startup orchestration.
//!
//! Orders and runs subsystem startup, reporting progress and handling
//! failures by stopping already-started services (rollback).

use crate::lifecycle::{Lifecycle, LifecycleState};
use smith_core::errors::{SmithError, SmithResult};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;

/// Progress event during startup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartupProgress {
    Started(String),
    Completed(String),
    Failed(String, String),
}

/// Result of a startup run.
#[derive(Debug, Clone, Default)]
pub struct StartupResult {
    /// Services that were started, in order.
    pub started: Vec<String>,
    /// Any errors encountered.
    pub errors: Vec<String>,
    /// Whether startup completed successfully.
    pub success: bool,
}

/// Orchestrates startup of services in dependency order with rollback.
pub struct StartupOrchestrator {
    supervisor: crate::supervision::ServiceSupervisor,
    services: RwLock<HashMap<String, Arc<dyn Lifecycle>>>,
    states: RwLock<HashMap<String, LifecycleState>>,
}

impl StartupOrchestrator {
    /// Create a new orchestrator wrapping the given supervisor.
    pub fn new(supervisor: crate::supervision::ServiceSupervisor) -> Self {
        Self {
            supervisor,
            services: RwLock::new(HashMap::new()),
            states: RwLock::new(HashMap::new()),
        }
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

    /// Start all services in order, rolling back on failure.
    ///
    /// Returns a [`StartupResult`] describing what was started and any errors.
    pub async fn start_all(&self) -> SmithResult<StartupResult> {
        let order = self.supervisor.compute_start_order().await?;
        let mut started = Vec::new();
        let mut errors = Vec::new();

        for name in &order {
            let service = {
                let services = self.services.read().await;
                services.get(name).cloned()
            };
            let Some(service) = service else {
                errors.push(format!("service '{}' not found", name));
                continue;
            };

            // Check dependencies are running.
            let config = {
                let configs = self.supervisor.configs().await;
                configs.get(name).cloned().unwrap_or_default()
            };
            let mut deps_ok = true;
            for dep in &config.dependencies {
                let dep_running = {
                    let states = self.states.read().await;
                    states.get(dep).map(|s| s.is_running()).unwrap_or(false)
                };
                if !dep_running {
                    errors.push(format!("dependency '{}' not running for '{}'", dep, name));
                    deps_ok = false;
                }
            }
            if !deps_ok {
                continue;
            }

            match service.start().await {
                Ok(()) => {
                    {
                        let mut states = self.states.write().await;
                        if let Some(s) = states.get_mut(name) {
                            s.set_running(true);
                        }
                    }
                    started.push(name.clone());
                }
                Err(e) => {
                    errors.push(format!("failed to start '{}': {}", name, e));
                    // Roll back: stop already-started services in reverse order.
                    for started_name in started.iter().rev() {
                        if let Some(svc) = self.services.read().await.get(started_name).cloned() {
                            let _ = svc.stop().await;
                            let mut states = self.states.write().await;
                            if let Some(s) = states.get_mut(started_name) {
                                s.set_running(false);
                            }
                        }
                    }
                    return Ok(StartupResult {
                        started: Vec::new(),
                        errors,
                        success: false,
                    });
                }
            }
        }

        Ok(StartupResult {
            started: started.clone(),
            errors,
            success: started.len() == order.len(),
        })
    }

    /// Stop all services in reverse order.
    pub async fn stop_all(&self) -> SmithResult<()> {
        let order = self.supervisor.compute_start_order().await?;
        for name in order.iter().rev() {
            if let Some(service) = self.services.read().await.get(name).cloned() {
                let _ = service.stop().await;
                let mut states = self.states.write().await;
                if let Some(s) = states.get_mut(name) {
                    s.set_running(false);
                }
            }
        }
        Ok(())
    }

    /// Check if all services are running.
    pub async fn all_running(&self) -> bool {
        let services = self.services.read().await.clone();
        let states = self.states.read().await;
        services
            .keys()
            .all(|name| states.get(name).map(|s| s.is_running()).unwrap_or(false))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lifecycle::Lifecycle;
    use crate::supervision::ServiceConfig;
    use smith_core::logging::HealthStatus;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct TestService {
        name: &'static str,
        start_calls: AtomicUsize,
        stop_calls: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl Lifecycle for TestService {
        fn name(&self) -> &str {
            self.name
        }
        async fn start(&self) -> SmithResult<()> {
            self.start_calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        async fn stop(&self) -> SmithResult<()> {
            self.stop_calls.fetch_add(1, Ordering::SeqCst);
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
            start_calls: AtomicUsize::new(0),
            stop_calls: AtomicUsize::new(0),
        })
    }

    #[tokio::test]
    async fn start_all_simple() {
        let supervisor = crate::supervision::ServiceSupervisor::new();
        let orchestrator = StartupOrchestrator::new(supervisor);
        orchestrator
            .register(
                svc("a"),
                ServiceConfig {
                    name: "a".into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        let result = orchestrator.start_all().await.unwrap();
        assert!(result.success);
        assert_eq!(result.started, vec!["a"]);
    }

    #[tokio::test]
    async fn start_all_with_deps() {
        let supervisor = crate::supervision::ServiceSupervisor::new();
        let orchestrator = StartupOrchestrator::new(supervisor);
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

        let result = orchestrator.start_all().await.unwrap();
        assert!(result.success);
        assert_eq!(result.started, vec!["db", "api"]);
    }

    #[tokio::test]
    async fn all_running_true_after_start() {
        let supervisor = crate::supervision::ServiceSupervisor::new();
        let orchestrator = StartupOrchestrator::new(supervisor);
        orchestrator
            .register(
                svc("a"),
                ServiceConfig {
                    name: "a".into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        orchestrator.start_all().await.unwrap();
        assert!(orchestrator.all_running().await);
    }
}

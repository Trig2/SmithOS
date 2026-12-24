//! Service event integration.
//! Compares service snapshots across ticks and publishes typed events
//! for state changes and failures.

use crate::errors::SmithResult;
use crate::events::definitions::{Event, ServiceEvent};
use crate::events::transport::EventBus;
use crate::system::interfaces::service::ServiceDiscovery;
use crate::system::service::models::ServiceInfo;
use std::collections::HashMap;
use std::sync::Arc;

/// Monitors service snapshots and publishes change events.
///
/// Maintains a previous snapshot to detect state changes and new failures.
pub struct ServiceEventMonitor {
    collector: Arc<dyn ServiceDiscovery>,
    bus: Arc<EventBus>,
    previous: tokio::sync::Mutex<HashMap<String, ServiceInfo>>,
}

impl ServiceEventMonitor {
    pub fn new(collector: Arc<dyn ServiceDiscovery>, bus: Arc<EventBus>) -> Self {
        Self {
            collector,
            bus,
            previous: tokio::sync::Mutex::new(HashMap::new()),
        }
    }

    /// Take a snapshot, compare with previous, publish events, update state.
    pub async fn tick(&self) -> SmithResult<()> {
        let current = self.collector.snapshot().await?;
        let prev = self.previous.lock().await.clone();

        let current_map: HashMap<&str, &ServiceInfo> = current
            .services
            .iter()
            .map(|s| (s.name.as_str(), s))
            .collect();

        // Detect state changes and new failures.
        for (name, info) in &current_map {
            match prev.get(*name) {
                None => {
                    // New service discovered.
                    if info.active() {
                        self.publish(ServiceEvent::ServiceStateChanged {
                            service: (*info).clone(),
                        })?;
                    }
                    if info.failed {
                        self.publish(ServiceEvent::ServiceFailed {
                            service: (*info).clone(),
                        })?;
                    }
                }
                Some(prev_info) => {
                    // Detect active state change.
                    if info.active_state != prev_info.active_state
                        || info.sub_state != prev_info.sub_state
                    {
                        self.publish(ServiceEvent::ServiceStateChanged {
                            service: (*info).clone(),
                        })?;
                    }
                    // Detect newly failed service.
                    if info.failed && !prev_info.failed {
                        self.publish(ServiceEvent::ServiceFailed {
                            service: (*info).clone(),
                        })?;
                    }
                }
            }
        }

        // Update previous state.
        let new_map: HashMap<String, ServiceInfo> = current
            .services
            .iter()
            .cloned()
            .map(|s| (s.name.clone(), s))
            .collect();
        *self.previous.lock().await = new_map;

        Ok(())
    }

    fn publish<E: Event>(&self, event: E) -> SmithResult<()> {
        let _ = self.bus.publish(event)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::transport::EventBus;
    use crate::system::service::models::{
        ServiceActiveState, ServiceEnablement, ServiceLoadState, ServiceSubState,
    };
    use std::sync::Arc;

    struct MockCollector;

    #[async_trait::async_trait]
    impl ServiceDiscovery for MockCollector {
        async fn list_services(&self) -> SmithResult<Vec<String>> {
            Ok(vec![])
        }

        async fn service_info(&self, _name: &str) -> SmithResult<Option<ServiceInfo>> {
            Ok(None)
        }

        async fn snapshot(&self) -> SmithResult<crate::system::service::models::ServiceSnapshot> {
            Ok(crate::system::service::models::ServiceSnapshot::new(vec![]))
        }
    }

    #[tokio::test]
    async fn monitor_constructs() {
        let bus = Arc::new(EventBus::new(16));
        let collector: Arc<dyn ServiceDiscovery> = Arc::new(MockCollector);
        let _m = ServiceEventMonitor::new(collector, bus);
    }

    #[tokio::test]
    async fn tick_detects_new_service() {
        let bus = Arc::new(EventBus::new(16));
        let mut sub = bus.subscribe();
        let collector: Arc<dyn ServiceDiscovery> = Arc::new(NewServiceCollector);
        let m = ServiceEventMonitor::new(collector, bus.clone());

        m.tick().await.unwrap();

        let evt = sub.try_recv().unwrap();
        assert_eq!(evt.event_type, "smith.service.state_changed");
    }

    #[tokio::test]
    async fn tick_detects_state_change() {
        let bus = Arc::new(EventBus::new(16));
        let mut sub = bus.subscribe();
        let collector: Arc<dyn ServiceDiscovery> = Arc::new(StateChangeCollector(false));
        let m = ServiceEventMonitor::new(collector, bus.clone());

        // First tick: inactive service.
        m.tick().await.unwrap();
        let _ = sub.try_recv();

        // Second tick: same service now active -> state change event.
        let collector2: Arc<dyn ServiceDiscovery> = Arc::new(StateChangeCollector(true));
        let m2 = ServiceEventMonitor::new(collector2, bus.clone());
        m2.tick().await.unwrap();

        let evt = sub.try_recv().unwrap();
        assert_eq!(evt.event_type, "smith.service.state_changed");
    }

    #[tokio::test]
    async fn tick_detects_new_failed_service() {
        let bus = Arc::new(EventBus::new(16));
        let mut sub = bus.subscribe();
        let collector: Arc<dyn ServiceDiscovery> = Arc::new(FailedServiceCollector);
        let m = ServiceEventMonitor::new(collector, bus.clone());

        m.tick().await.unwrap();

        let evt = sub.try_recv().unwrap();
        assert_eq!(evt.event_type, "smith.service.failed");
    }

    /// Collector returning one active service.
    struct NewServiceCollector;

    #[async_trait::async_trait]
    impl ServiceDiscovery for NewServiceCollector {
        async fn list_services(&self) -> SmithResult<Vec<String>> {
            Ok(vec!["sshd".to_string()])
        }

        async fn service_info(&self, _name: &str) -> SmithResult<Option<ServiceInfo>> {
            Ok(None)
        }

        async fn snapshot(&self) -> SmithResult<crate::system::service::models::ServiceSnapshot> {
            Ok(crate::system::service::models::ServiceSnapshot::new(vec![
                ServiceInfo {
                    name: "sshd".to_string(),
                    description: Some("OpenSSH server".to_string()),
                    active_state: ServiceActiveState::Active,
                    sub_state: ServiceSubState::Running,
                    load_state: ServiceLoadState::Loaded,
                    main_pid: Some(1234),
                    enablement: Some(ServiceEnablement::Enabled),
                    failed: false,
                    failure_reason: None,
                },
            ]))
        }
    }

    /// Collector returning a service with configurable active state.
    struct StateChangeCollector(bool);

    #[async_trait::async_trait]
    impl ServiceDiscovery for StateChangeCollector {
        async fn list_services(&self) -> SmithResult<Vec<String>> {
            Ok(vec!["foo".to_string()])
        }

        async fn service_info(&self, _name: &str) -> SmithResult<Option<ServiceInfo>> {
            Ok(None)
        }

        async fn snapshot(&self) -> SmithResult<crate::system::service::models::ServiceSnapshot> {
            Ok(crate::system::service::models::ServiceSnapshot::new(vec![
                ServiceInfo {
                    name: "foo".to_string(),
                    description: None,
                    active_state: if self.0 {
                        ServiceActiveState::Active
                    } else {
                        ServiceActiveState::Inactive
                    },
                    sub_state: if self.0 {
                        ServiceSubState::Running
                    } else {
                        ServiceSubState::Dead
                    },
                    load_state: ServiceLoadState::Loaded,
                    main_pid: None,
                    enablement: None,
                    failed: false,
                    failure_reason: None,
                },
            ]))
        }
    }

    /// Collector returning a failed service.
    struct FailedServiceCollector;

    #[async_trait::async_trait]
    impl ServiceDiscovery for FailedServiceCollector {
        async fn list_services(&self) -> SmithResult<Vec<String>> {
            Ok(vec!["broken".to_string()])
        }

        async fn service_info(&self, _name: &str) -> SmithResult<Option<ServiceInfo>> {
            Ok(None)
        }

        async fn snapshot(&self) -> SmithResult<crate::system::service::models::ServiceSnapshot> {
            Ok(crate::system::service::models::ServiceSnapshot::new(vec![
                ServiceInfo {
                    name: "broken".to_string(),
                    description: None,
                    active_state: ServiceActiveState::Failed,
                    sub_state: ServiceSubState::Failed,
                    load_state: ServiceLoadState::Loaded,
                    main_pid: None,
                    enablement: None,
                    failed: true,
                    failure_reason: Some("exit code 1".to_string()),
                },
            ]))
        }
    }
}

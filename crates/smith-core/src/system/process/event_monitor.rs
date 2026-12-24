//! Process event integration.
//! Compares process snapshots across ticks and publishes typed events
//! for discovered, terminated, and resource-changed processes.

use crate::errors::SmithResult;
use crate::events::definitions::{Event, ProcessEvent};
use crate::events::transport::EventBus;
use crate::system::interfaces::process::ProcessDiscovery;
use crate::system::process::models::{ProcessInfo, ProcessSnapshot};
use std::collections::HashMap;
use std::sync::Arc;

/// Monitors process snapshots and publishes change events.
///
/// Maintains a previous snapshot to detect new, disappeared, and
/// resource-changed processes. Only significant changes generate events.
pub struct ProcessEventMonitor {
    collector: Arc<dyn ProcessDiscovery>,
    bus: Arc<EventBus>,
    previous: tokio::sync::Mutex<HashMap<u32, ProcessInfo>>,
}

impl ProcessEventMonitor {
    pub fn new(collector: Arc<dyn ProcessDiscovery>, bus: Arc<EventBus>) -> Self {
        Self {
            collector,
            bus,
            previous: tokio::sync::Mutex::new(HashMap::new()),
        }
    }

    /// Take a snapshot, compare with previous, publish events, update state.
    pub async fn tick(&self) -> SmithResult<()> {
        let current: ProcessSnapshot = self.collector.snapshot().await?;
        let prev = self.previous.lock().await.clone();

        let current_map: HashMap<u32, &ProcessInfo> =
            current.processes.iter().map(|p| (p.pid, p)).collect();

        // Detect new and changed processes.
        for (pid, info) in &current_map {
            match prev.get(pid) {
                None => {
                    // New process discovered.
                    self.publish(ProcessEvent::ProcessDiscovered {
                        process: (*info).clone(),
                    })?;
                }
                Some(prev_info) => {
                    // Check for significant resource changes.
                    let cpu_changed = match (info.cpu_usage_percent, prev_info.cpu_usage_percent) {
                        (Some(a), Some(b)) => (a - b).abs() > 10.0,
                        _ => false,
                    };
                    let mem_changed = match (info.memory_bytes, prev_info.memory_bytes) {
                        (Some(a), Some(b)) => {
                            let diff = a.abs_diff(b);
                            diff > 50 * 1024 * 1024 // 50 MB threshold
                        }
                        _ => false,
                    };
                    if cpu_changed || mem_changed {
                        self.publish(ProcessEvent::ProcessResourceChanged {
                            pid: *pid,
                            cpu_percent: info.cpu_usage_percent,
                            memory_bytes: info.memory_bytes,
                        })?;
                    }
                }
            }
        }

        // Detect terminated processes.
        for pid in prev.keys() {
            if !current_map.contains_key(pid) {
                self.publish(ProcessEvent::ProcessTerminated { pid: *pid })?;
            }
        }

        // Update previous state.
        let new_map: HashMap<u32, ProcessInfo> = current
            .processes
            .iter()
            .cloned()
            .map(|p| (p.pid, p))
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
    use crate::system::process::models::ProcessState;
    use std::sync::Arc;

    struct MockCollector;

    #[async_trait::async_trait]
    impl ProcessDiscovery for MockCollector {
        async fn list_pids(&self) -> SmithResult<Vec<u32>> {
            Ok(vec![])
        }

        async fn process_info(&self, _pid: u32) -> SmithResult<Option<ProcessInfo>> {
            Ok(None)
        }

        async fn snapshot(&self) -> SmithResult<ProcessSnapshot> {
            Ok(ProcessSnapshot::new(vec![]))
        }
    }

    #[tokio::test]
    async fn monitor_constructs() {
        let bus = Arc::new(EventBus::new(16));
        let collector: Arc<dyn ProcessDiscovery> = Arc::new(MockCollector);
        let _m = ProcessEventMonitor::new(collector, bus);
    }

    #[tokio::test]
    async fn tick_detects_new_process() {
        let bus = Arc::new(EventBus::new(16));
        let mut sub = bus.subscribe();
        let collector: Arc<dyn ProcessDiscovery> = Arc::new(NewProcessCollector);
        let m = ProcessEventMonitor::new(collector, bus.clone());

        m.tick().await.unwrap();

        let evt = sub.try_recv().unwrap();
        assert_eq!(evt.event_type, "smith.process.discovered");
    }

    #[tokio::test]
    async fn tick_no_duplicate_events() {
        let bus = Arc::new(EventBus::new(16));
        let mut sub = bus.subscribe();
        let collector: Arc<dyn ProcessDiscovery> = Arc::new(NewProcessCollector);
        let m = ProcessEventMonitor::new(collector, bus.clone());

        m.tick().await.unwrap();
        let _ = sub.try_recv(); // drain the discovered event
        m.tick().await.unwrap();

        // Second tick should produce no events (same process, no change).
        assert!(sub.try_recv().is_err());
    }

    /// Collector that returns one process on first call, same on subsequent.
    struct NewProcessCollector;

    #[async_trait::async_trait]
    impl ProcessDiscovery for NewProcessCollector {
        async fn list_pids(&self) -> SmithResult<Vec<u32>> {
            Ok(vec![1])
        }

        async fn process_info(&self, pid: u32) -> SmithResult<Option<ProcessInfo>> {
            if pid == 1 {
                Ok(Some(ProcessInfo::new(1, 0, "test", ProcessState::Running)))
            } else {
                Ok(None)
            }
        }

        async fn snapshot(&self) -> SmithResult<ProcessSnapshot> {
            Ok(ProcessSnapshot::new(vec![ProcessInfo::new(
                1,
                0,
                "test",
                ProcessState::Running,
            )]))
        }
    }
}

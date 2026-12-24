//! Filesystem event integration.
//! Compares filesystem snapshots across ticks and publishes typed events
//! for discovered mounts, capacity changes, and storage pressure.

use crate::errors::SmithResult;
use crate::events::definitions::{Event, FilesystemEvent};
use crate::events::transport::EventBus;
use crate::system::filesystem::models::FilesystemInfo;
use crate::system::interfaces::filesystem::FilesystemDiscovery;
use crate::system::monitoring::thresholds::ThresholdEvaluator;
use std::collections::HashMap;
use std::sync::Arc;

/// Monitors filesystem snapshots and publishes change events.
///
/// Maintains a previous snapshot to detect new mounts, disappeared mounts,
/// capacity changes, and storage pressure. Uses hysteresis to avoid
/// repeated notifications.
pub struct FilesystemEventMonitor {
    collector: Arc<dyn FilesystemDiscovery>,
    bus: Arc<EventBus>,
    previous: tokio::sync::Mutex<HashMap<String, FilesystemInfo>>,
    threshold_evaluator: ThresholdEvaluator,
}

impl FilesystemEventMonitor {
    pub fn new(collector: Arc<dyn FilesystemDiscovery>, bus: Arc<EventBus>) -> Self {
        Self {
            collector,
            bus,
            previous: tokio::sync::Mutex::new(HashMap::new()),
            threshold_evaluator: ThresholdEvaluator::default(),
        }
    }

    /// Take a snapshot, compare with previous, publish events, update state.
    pub async fn tick(&mut self) -> SmithResult<()> {
        let current = self.collector.snapshot().await?;
        let prev = self.previous.lock().await.clone();

        let current_map: HashMap<&str, &FilesystemInfo> = current
            .filesystems
            .iter()
            .map(|f| (f.mount_point.as_str(), f))
            .collect();

        // Detect new mounts and capacity changes.
        for (mount_point, info) in &current_map {
            match prev.get(*mount_point) {
                None => {
                    self.publish(FilesystemEvent::FilesystemDiscovered {
                        filesystem: (*info).clone(),
                    })?;
                }
                Some(prev_info) => {
                    // Detect meaningful capacity change (>5%).
                    let pct_changed = match (info.usage_percent, prev_info.usage_percent) {
                        (Some(a), Some(b)) => (a - b).abs() > 5.0,
                        _ => false,
                    };
                    if pct_changed {
                        self.publish(FilesystemEvent::FilesystemCapacityChanged {
                            mount_point: mount_point.to_string(),
                            usage_percent: info.usage_percent,
                        })?;
                    }
                }
            }

            // Check storage pressure with hysteresis (for all mounts).
            if let Some(pct) = info.usage_percent
                && let Some(ev) = self.threshold_evaluator.check_disk(
                    pct,
                    &crate::system::monitoring::thresholds::ThresholdConfig::default(),
                )
            {
                self.publish(FilesystemEvent::StoragePressure {
                    mount_point: mount_point.to_string(),
                    usage_percent: pct,
                    threshold: ev.threshold,
                })?;
            }
        }

        // Detect disappeared mounts.
        for mount_point in prev.keys() {
            if !current_map.contains_key(mount_point.as_str()) {
                self.publish(FilesystemEvent::FilesystemCapacityChanged {
                    mount_point: mount_point.clone(),
                    usage_percent: None,
                })?;
            }
        }

        // Update previous state.
        let new_map: HashMap<String, FilesystemInfo> = current
            .filesystems
            .iter()
            .cloned()
            .map(|f| (f.mount_point.clone(), f))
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
    use crate::system::filesystem::models::FilesystemInfo;
    use std::sync::Arc;

    struct MockCollector;

    #[async_trait::async_trait]
    impl FilesystemDiscovery for MockCollector {
        async fn list_mounts(&self) -> SmithResult<Vec<String>> {
            Ok(vec![])
        }

        async fn filesystem_info(&self, _mount_point: &str) -> SmithResult<Option<FilesystemInfo>> {
            Ok(None)
        }

        async fn snapshot(
            &self,
        ) -> SmithResult<crate::system::filesystem::models::FilesystemSnapshot> {
            Ok(crate::system::filesystem::models::FilesystemSnapshot::new(
                vec![],
            ))
        }
    }

    #[tokio::test]
    async fn monitor_constructs() {
        let bus = Arc::new(EventBus::new(16));
        let collector: Arc<dyn FilesystemDiscovery> = Arc::new(MockCollector);
        let _m = FilesystemEventMonitor::new(collector, bus);
    }

    #[tokio::test]
    async fn tick_detects_new_mount() {
        let bus = Arc::new(EventBus::new(16));
        let mut sub = bus.subscribe();
        let collector: Arc<dyn FilesystemDiscovery> = Arc::new(NewMountCollector);
        let mut m = FilesystemEventMonitor::new(collector, bus.clone());

        m.tick().await.unwrap();

        let evt = sub.try_recv().unwrap();
        assert_eq!(evt.event_type, "smith.filesystem.discovered");
    }

    #[tokio::test]
    async fn tick_hysteresis_prevents_pressure_flood() {
        let bus = Arc::new(EventBus::new(16));
        let mut sub = bus.subscribe();
        let collector: Arc<dyn FilesystemDiscovery> = Arc::new(HighPressureCollector);
        let mut m = FilesystemEventMonitor::new(collector, bus.clone());

        // First tick: new high-pressure mount → Discovered + StoragePressure.
        m.tick().await.unwrap();
        let e1 = sub.try_recv().unwrap();
        assert_eq!(e1.event_type, "smith.filesystem.discovered");
        let e2 = sub.try_recv().unwrap();
        assert_eq!(e2.event_type, "smith.filesystem.storage_pressure");

        // Second tick: still high pressure → no event (hysteresis).
        m.tick().await.unwrap();
        assert!(sub.try_recv().is_err());
    }

    /// Collector that returns one new mount.
    struct NewMountCollector;

    #[async_trait::async_trait]
    impl FilesystemDiscovery for NewMountCollector {
        async fn list_mounts(&self) -> SmithResult<Vec<String>> {
            Ok(vec!["/".to_string()])
        }

        async fn filesystem_info(&self, _mount_point: &str) -> SmithResult<Option<FilesystemInfo>> {
            Ok(Some(
                FilesystemInfo::new("/", "ext4", "/dev/sda1")
                    .with_capacity(100_000_000, 50_000_000),
            ))
        }

        async fn snapshot(
            &self,
        ) -> SmithResult<crate::system::filesystem::models::FilesystemSnapshot> {
            Ok(crate::system::filesystem::models::FilesystemSnapshot::new(
                vec![
                    FilesystemInfo::new("/", "ext4", "/dev/sda1")
                        .with_capacity(100_000_000, 50_000_000),
                ],
            ))
        }
    }

    /// Collector that always reports high storage pressure.
    struct HighPressureCollector;

    #[async_trait::async_trait]
    impl FilesystemDiscovery for HighPressureCollector {
        async fn list_mounts(&self) -> SmithResult<Vec<String>> {
            Ok(vec!["/".to_string()])
        }

        async fn filesystem_info(&self, _mount_point: &str) -> SmithResult<Option<FilesystemInfo>> {
            Ok(Some(
                FilesystemInfo::new("/", "ext4", "/dev/sda1").with_capacity(100_000_000, 5_000_000), // 95% used
            ))
        }

        async fn snapshot(
            &self,
        ) -> SmithResult<crate::system::filesystem::models::FilesystemSnapshot> {
            Ok(crate::system::filesystem::models::FilesystemSnapshot::new(
                vec![
                    FilesystemInfo::new("/", "ext4", "/dev/sda1")
                        .with_capacity(100_000_000, 5_000_000),
                ],
            ))
        }
    }
}

//! Monitoring scheduler.
//! Runs each resource monitor at its own interval, publishes measurement
//! and threshold events, and shuts down gracefully on signal.

use crate::system::info::HardwareProfile;
use crate::system::interfaces::monitoring::ResourceMonitor;
use crate::system::monitoring::thresholds::{ThresholdConfig, ThresholdEvaluator};
use smith_core::errors::SmithResult;
use smith_core::types::resources::{
    CpuMeasurement, DiskMeasurement, LoadMeasurement, MemoryMeasurement, SwapMeasurement,
};
use smith_events::definitions::{Event, HardwareEvent, ResourceEvent};
use smith_events::transport::EventBus;
use std::sync::Arc;
use tokio::sync::watch;
use tokio::time::{MissedTickBehavior, interval};

/// Drives resource monitoring at configured intervals.
pub struct MonitorScheduler {
    bus: Arc<EventBus>,
    monitor: Arc<dyn ResourceMonitor>,
    threshold_config: ThresholdConfig,
    disk_mounts: Vec<String>,
}

impl MonitorScheduler {
    pub fn new(
        bus: Arc<EventBus>,
        monitor: Arc<dyn ResourceMonitor>,
        threshold_config: ThresholdConfig,
        disk_mounts: Vec<String>,
    ) -> Self {
        Self {
            bus,
            monitor,
            threshold_config,
            disk_mounts,
        }
    }

    /// Publish a hardware discovery completed event.
    pub async fn publish_hardware_discovery(
        bus: &EventBus,
        profile: &HardwareProfile,
    ) -> SmithResult<()> {
        let _ = bus
            .publish(HardwareEvent::HardwareDiscoveryCompleted {
                profile: Box::new(profile.clone()),
            })
            .await?;
        Ok(())
    }

    /// Run monitoring loops until the shutdown signal is sent on `shutdown_rx`.
    pub async fn run(&self, mut shutdown_rx: watch::Receiver<()>) -> SmithResult<()> {
        let mut evaluator = ThresholdEvaluator::default();

        let mut cpu_interval = interval(self.monitor.config().cpu_interval);
        cpu_interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut memory_interval = interval(self.monitor.config().memory_interval);
        memory_interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut swap_interval = interval(self.monitor.config().swap_interval);
        swap_interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut load_interval = interval(self.monitor.config().load_interval);
        load_interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut disk_interval = interval(self.monitor.config().disk_interval);
        disk_interval.set_missed_tick_behavior(MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = cpu_interval.tick() => {
                    if let Err(e) = self.tick_cpu(&mut evaluator).await {
                        tracing::warn!("cpu sample failed: {}", e);
                    }
                }
                _ = memory_interval.tick() => {
                    if let Err(e) = self.tick_memory(&mut evaluator).await {
                        tracing::warn!("memory sample failed: {}", e);
                    }
                }
                _ = swap_interval.tick() => {
                    if let Err(e) = self.tick_swap(&mut evaluator).await {
                        tracing::warn!("swap sample failed: {}", e);
                    }
                }
                _ = load_interval.tick() => {
                    if let Err(e) = self.tick_load(&mut evaluator).await {
                        tracing::warn!("load sample failed: {}", e);
                    }
                }
                _ = disk_interval.tick() => {
                    if let Err(e) = self.tick_disks(&mut evaluator).await {
                        tracing::warn!("disk sample failed: {}", e);
                    }
                }
                _ = shutdown_rx.changed() => {
                    break;
                }
            }
        }
        Ok(())
    }

    async fn tick_cpu(&self, evaluator: &mut ThresholdEvaluator) -> SmithResult<()> {
        let m: CpuMeasurement = self.monitor.sample_cpu().await?;
        self.publish(ResourceEvent::CpuUsageCollected {
            measurement: m.clone(),
        })?;
        if let Some(ev) = evaluator.check_cpu(m.usage_percent, &self.threshold_config) {
            self.publish(ResourceEvent::ThresholdExceeded {
                resource: ev.resource,
                value: ev.value,
                threshold: ev.threshold,
                exceeded: ev.exceeded,
            })?;
        }
        Ok(())
    }

    async fn tick_memory(&self, evaluator: &mut ThresholdEvaluator) -> SmithResult<()> {
        let m: MemoryMeasurement = self.monitor.sample_memory().await?;
        self.publish(ResourceEvent::MemoryUsageCollected {
            measurement: m.clone(),
        })?;
        if let Some(p) = m.used_percent
            && let Some(ev) = evaluator.check_memory(p, &self.threshold_config)
        {
            self.publish(ResourceEvent::ThresholdExceeded {
                resource: ev.resource,
                value: ev.value,
                threshold: ev.threshold,
                exceeded: ev.exceeded,
            })?;
        }
        Ok(())
    }

    async fn tick_swap(&self, evaluator: &mut ThresholdEvaluator) -> SmithResult<()> {
        let m: SwapMeasurement = self.monitor.sample_swap().await?;
        self.publish(ResourceEvent::SwapUsageCollected {
            measurement: m.clone(),
        })?;
        if let Some(p) = m.used_percent
            && let Some(ev) = evaluator.check_swap(p, &self.threshold_config)
        {
            self.publish(ResourceEvent::ThresholdExceeded {
                resource: ev.resource,
                value: ev.value,
                threshold: ev.threshold,
                exceeded: ev.exceeded,
            })?;
        }
        Ok(())
    }

    async fn tick_load(&self, evaluator: &mut ThresholdEvaluator) -> SmithResult<()> {
        let m: LoadMeasurement = self.monitor.sample_load().await?;
        self.publish(ResourceEvent::SystemLoadCollected {
            measurement: m.clone(),
        })?;
        if let Some(p) = m.load_per_core
            && let Some(ev) = evaluator.check_load(p, &self.threshold_config)
        {
            self.publish(ResourceEvent::ThresholdExceeded {
                resource: ev.resource,
                value: ev.value,
                threshold: ev.threshold,
                exceeded: ev.exceeded,
            })?;
        }
        Ok(())
    }

    async fn tick_disks(&self, evaluator: &mut ThresholdEvaluator) -> SmithResult<()> {
        for mount in &self.disk_mounts {
            let m: DiskMeasurement = self.monitor.sample_disk(mount).await?;
            self.publish(ResourceEvent::DiskUsageCollected {
                measurement: m.clone(),
            })?;
            if let Some(p) = m.used_percent
                && let Some(ev) = evaluator.check_disk(p, &self.threshold_config)
            {
                self.publish(ResourceEvent::ThresholdExceeded {
                    resource: ev.resource,
                    value: ev.value,
                    threshold: ev.threshold,
                    exceeded: ev.exceeded,
                })?;
            }
        }
        Ok(())
    }

    fn publish<E: Event>(&self, event: E) -> SmithResult<()> {
        let _ = self.bus.publish_sync(event)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::resources::monitor::SystemResourceMonitor;
    use smith_events::transport::EventBus;
    use std::sync::Arc;
    use std::time::Duration;

    fn test_monitor() -> Arc<dyn ResourceMonitor> {
        Arc::new(SystemResourceMonitor::default())
    }

    #[tokio::test]
    async fn scheduler_constructs_and_runs_shutdown() {
        let bus = Arc::new(EventBus::new(16));
        let monitor = test_monitor();
        let cfg = ThresholdConfig::default();
        let sched = MonitorScheduler::new(bus.clone(), monitor, cfg, vec!["/".to_string()]);

        let (shutdown_tx, shutdown_rx) = watch::channel(());
        let sched_clone = Arc::new(sched);
        let handle = tokio::spawn(async move {
            let _ = sched_clone.run(shutdown_rx).await;
        });

        // Let it tick once
        tokio::time::sleep(Duration::from_millis(50)).await;
        let _ = shutdown_tx.send(());
        let _ = handle.await;
    }

    #[tokio::test]
    async fn publish_hardware_discovery() {
        let bus = Arc::new(EventBus::new(16));
        let mut sub = bus.subscribe();
        let profile = crate::system::info::HardwareProfile::new(
            crate::system::info::CpuInfo::default(),
            crate::system::info::MemoryInfo::default(),
        );
        MonitorScheduler::publish_hardware_discovery(&bus, &profile)
            .await
            .unwrap();
        let evt = sub.try_recv().unwrap();
        assert_eq!(evt.event_type, "smith.hardware.discovery_completed");
    }
}

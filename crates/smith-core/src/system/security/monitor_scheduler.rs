//! Security monitor scheduler.
//! Drives periodic security inspection at a configured interval, shuts down
//! cooperatively on signal, and never initiates new inspections after shutdown.
//! Modeled on [`crate::system::monitoring::scheduler::MonitorScheduler`].

use crate::errors::SmithResult;
use crate::system::security::monitor::SecurityMonitor;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::{MissedTickBehavior, interval};

/// Drives periodic security inspection at a configured interval.
///
/// Each tick calls [`SecurityMonitor::tick`], which performs a full
/// `AccessSnapshot` collection, aggregates health, and publishes change
/// events. The scheduler owns the interval loop and shutdown signal; the
/// monitor owns collection logic.
pub struct SecurityMonitorScheduler {
    monitor: Arc<SecurityMonitor>,
    interval: Duration,
}

impl SecurityMonitorScheduler {
    /// Create a scheduler for the given monitor and inspection interval.
    pub fn new(monitor: Arc<SecurityMonitor>, interval: Duration) -> Self {
        Self { monitor, interval }
    }

    /// Run inspection ticks until `shutdown_rx` signals shutdown.
    ///
    /// The first tick occurs promptly after startup (interval fires
    /// immediately). Missed ticks are skipped. After shutdown is signaled,
    /// no new inspections are initiated. An in-flight inspection completes
    /// before the loop exits; `spawn_blocking` closures inside individual
    /// domain inspections cannot be interrupted by this scheduler.
    pub async fn run(&self, mut shutdown_rx: watch::Receiver<()>) -> SmithResult<()> {
        let mut ticker = interval(self.interval);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    if let Err(error) = self.monitor.tick().await {
                        tracing::warn!("security inspection tick failed: {}", error);
                    }
                }
                _ = shutdown_rx.changed() => {
                    break;
                }
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SecurityConfig;
    use crate::events::transport::EventBus;
    use crate::system::security::collector::LinuxSecurityCollector;
    use crate::system::security::models::SecurityHealth;
    use std::sync::Arc;
    use std::time::Duration;

    fn test_monitor() -> Arc<SecurityMonitor> {
        let bus = Arc::new(EventBus::new(16));
        let config = SecurityConfig::default();
        let health = Arc::new(std::sync::Mutex::new(SecurityHealth::NotYetInspected));
        Arc::new(SecurityMonitor::new(
            Arc::new(LinuxSecurityCollector::new(config.clone())),
            bus,
            config,
            health,
        ))
    }

    #[tokio::test]
    async fn scheduler_constructs_and_runs_shutdown() {
        let monitor = test_monitor();
        let sched = SecurityMonitorScheduler::new(monitor.clone(), Duration::from_secs(60));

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
    async fn scheduler_first_tick_updates_health() {
        let monitor = test_monitor();
        let sched = SecurityMonitorScheduler::new(monitor.clone(), Duration::from_secs(60));

        let (shutdown_tx, shutdown_rx) = watch::channel(());
        let sched_clone = Arc::new(sched);
        let handle = tokio::spawn(async move {
            let _ = sched_clone.run(shutdown_rx).await;
        });

        // Wait for first inspection to complete
        tokio::time::sleep(Duration::from_millis(100)).await;
        let _ = shutdown_tx.send(());
        let _ = handle.await;

        let health = monitor.health();
        assert!(
            matches!(
                health,
                SecurityHealth::Healthy
                    | SecurityHealth::Degraded
                    | SecurityHealth::Unavailable
                    | SecurityHealth::InspectionFailed
            ),
            "expected terminal health state, got {:?}",
            health
        );
    }
}

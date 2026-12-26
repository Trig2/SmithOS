//! Interval-based scheduling for content discovery.

use std::time::Duration;

use tokio::sync::watch;

use crate::{
    errors::{ContentError, ContentResult},
    services::{ContentDiscoveryService, DiscoveryReport},
};

/// Runs discovery cycles sequentially until the shutdown signal is received.
///
/// A cycle is never overlapped with another cycle. If a cycle takes longer than
/// the configured interval, the next cycle starts after it completes; missed
/// ticks are delayed rather than replayed in a burst.
pub struct DiscoveryScheduler {
    service: std::sync::Arc<ContentDiscoveryService>,
    interval: Duration,
}

impl DiscoveryScheduler {
    /// Creates a scheduler with a non-zero interval.
    pub fn new(
        service: std::sync::Arc<ContentDiscoveryService>,
        interval: Duration,
    ) -> ContentResult<Self> {
        if interval.is_zero() {
            return Err(ContentError::Configuration(
                "discovery scheduler interval must be greater than zero".into(),
            ));
        }

        Ok(Self { service, interval })
    }

    /// Runs discovery until `shutdown` becomes true or its sender is dropped.
    ///
    /// The callback receives each cycle result, including repository-level
    /// failures. Source-level failures remain available in a successful report.
    pub async fn run<F>(
        &self,
        mut shutdown: watch::Receiver<bool>,
        mut on_cycle: F,
    ) where
        F: FnMut(ContentResult<DiscoveryReport>),
    {
        if *shutdown.borrow() {
            return;
        }

        let mut ticker = tokio::time::interval(self.interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                _ = ticker.tick() => {
                    if *shutdown.borrow() {
                        break;
                    }
                    on_cycle(self.service.discover_all().await);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        processing::ContentProcessor,
        storage::sqlite::{SqliteContentRepository, SqliteDatabase, SqliteSourceRepository},
    };
    use std::sync::Arc;

    #[test]
    fn rejects_zero_interval() {
        let database = SqliteDatabase::open(":memory:", Duration::from_secs(1)).unwrap();
        let sources = Arc::new(SqliteSourceRepository::new(database.clone()));
        let content = Arc::new(SqliteContentRepository::new(database));
        let service = Arc::new(
            ContentDiscoveryService::new(
                sources,
                content,
                ContentProcessor::default(),
                10,
                10,
            )
            .unwrap(),
        );

        assert!(DiscoveryScheduler::new(service, Duration::ZERO).is_err());
    }

    #[tokio::test]
    async fn exits_when_shutdown_is_already_requested() {
        let database = SqliteDatabase::open(":memory:", Duration::from_secs(1)).unwrap();
        let sources = Arc::new(SqliteSourceRepository::new(database.clone()));
        let content = Arc::new(SqliteContentRepository::new(database));
        let service = Arc::new(
            ContentDiscoveryService::new(
                sources,
                content,
                ContentProcessor::default(),
                10,
                10,
            )
            .unwrap(),
        );
        let scheduler = DiscoveryScheduler::new(service, Duration::from_secs(60)).unwrap();
        let (sender, receiver) = watch::channel(true);
        let mut cycles = 0;

        scheduler.run(receiver, |_| cycles += 1).await;

        assert_eq!(cycles, 0);
        drop(sender);
    }
}

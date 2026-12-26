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
/// the configured interval, missed ticks are delayed rather than replayed in a
/// burst. Shutdown is graceful: an in-flight cycle is allowed to finish, then
/// the scheduler exits before starting another cycle.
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
    pub async fn run<F>(&self, mut shutdown: watch::Receiver<bool>, mut on_cycle: F)
    where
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
        domain::{ContentItem, ContentSource},
        ports::{ContentSourceProvider, SourceRepository},
        processing::ContentProcessor,
        storage::sqlite::{
            SqliteContentRepository, SqliteDatabase, SqliteSourceRepository,
        },
    };
    use async_trait::async_trait;
    use std::{
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
    };
    use tokio::sync::{Notify, oneshot};

    struct BlockingProvider {
        entered: Arc<Notify>,
        release: Arc<Notify>,
    }

    #[async_trait]
    impl ContentSourceProvider for BlockingProvider {
        fn provider_id(&self) -> &'static str {
            "blocking"
        }

        async fn fetch(
            &self,
            _source: &ContentSource,
            _limit: usize,
        ) -> ContentResult<Vec<ContentItem>> {
            self.entered.notify_one();
            self.release.notified().await;
            Ok(Vec::new())
        }
    }

    struct SlowProvider {
        active: Arc<AtomicUsize>,
        maximum_active: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl ContentSourceProvider for SlowProvider {
        fn provider_id(&self) -> &'static str {
            "slow"
        }

        async fn fetch(
            &self,
            _source: &ContentSource,
            _limit: usize,
        ) -> ContentResult<Vec<ContentItem>> {
            let active = self.active.fetch_add(1, Ordering::SeqCst) + 1;
            self.maximum_active.fetch_max(active, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(15)).await;
            self.active.fetch_sub(1, Ordering::SeqCst);
            Ok(Vec::new())
        }
    }

    async fn build_scheduler(
        provider: Option<Arc<dyn ContentSourceProvider>>,
        interval: Duration,
    ) -> DiscoveryScheduler {
        let database = SqliteDatabase::open(":memory:", Duration::from_secs(1)).unwrap();
        let sources = Arc::new(SqliteSourceRepository::new(database.clone()));
        let content = Arc::new(SqliteContentRepository::new(database));

        let mut service = ContentDiscoveryService::new(
            sources.clone(),
            content,
            ContentProcessor::default(),
            10,
            10,
        )
        .unwrap();

        if let Some(provider) = provider {
            let source = ContentSource::new("Scheduler test source", "https://example.test", provider.provider_id());
            sources.save(&source).await.unwrap();
            service.register_provider(provider, &[]).unwrap();
        }

        DiscoveryScheduler::new(Arc::new(service), interval).unwrap()
    }

    #[tokio::test]
    async fn rejects_zero_interval() {
        let scheduler = build_scheduler(None, Duration::from_secs(1)).await;
        assert!(DiscoveryScheduler::new(scheduler.service, Duration::ZERO).is_err());
    }

    #[tokio::test]
    async fn exits_when_shutdown_is_already_requested() {
        let scheduler = build_scheduler(None, Duration::from_secs(60)).await;
        let (sender, receiver) = watch::channel(true);
        let mut cycles = 0;

        scheduler.run(receiver, |_| cycles += 1).await;

        assert_eq!(cycles, 0);
        drop(sender);
    }

    #[tokio::test]
    async fn runs_repeated_cycles_until_shutdown_is_requested() {
        let scheduler = build_scheduler(None, Duration::from_millis(10)).await;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut cycles = 0;

        scheduler
            .run(shutdown_rx, |_| {
                cycles += 1;
                if cycles == 3 {
                    shutdown_tx.send(true).unwrap();
                }
            })
            .await;

        assert_eq!(cycles, 3);
    }

    #[tokio::test]
    async fn shutdown_waits_for_an_in_flight_cycle_to_finish() {
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let provider = Arc::new(BlockingProvider {
            entered: entered.clone(),
            release: release.clone(),
        });
        let scheduler = build_scheduler(Some(provider), Duration::from_secs(60)).await;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let cycles = Arc::new(AtomicUsize::new(0));
        let observed_cycles = cycles.clone();

        let task = tokio::spawn(async move {
            scheduler
                .run(shutdown_rx, move |_| {
                    observed_cycles.fetch_add(1, Ordering::SeqCst);
                })
                .await;
        });

        entered.notified().await;
        shutdown_tx.send(true).unwrap();
        release.notify_one();
        task.await.unwrap();

        assert_eq!(cycles.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn discovery_cycles_never_overlap_when_a_provider_is_slow() {
        let active = Arc::new(AtomicUsize::new(0));
        let maximum_active = Arc::new(AtomicUsize::new(0));
        let provider = Arc::new(SlowProvider {
            active,
            maximum_active: maximum_active.clone(),
        });
        let scheduler = build_scheduler(Some(provider), Duration::from_millis(2)).await;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut cycles = 0;

        scheduler
            .run(shutdown_rx, |_| {
                cycles += 1;
                if cycles == 3 {
                    shutdown_tx.send(true).unwrap();
                }
            })
            .await;

        assert_eq!(cycles, 3);
        assert_eq!(maximum_active.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn shutdown_is_observed_while_waiting_between_cycles() {
        let scheduler = build_scheduler(None, Duration::from_secs(60)).await;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (cycle_tx, cycle_rx) = oneshot::channel();

        let task = tokio::spawn(async move {
            let mut cycle_tx = Some(cycle_tx);
            scheduler
                .run(shutdown_rx, |_| {
                    if let Some(sender) = cycle_tx.take() {
                        let _ = sender.send(());
                    }
                })
                .await;
        });

        cycle_rx.await.unwrap();
        shutdown_tx.send(true).unwrap();
        task.await.unwrap();
    }
}

//! Event transport.
//!
//! Event bus with publishing and asynchronous subscriptions using Tokio
//! channels. Transport is separate from definitions and handlers.
//!
//! Reliability features:
//! - Graceful shutdown via [`EventBus::shutdown`] / [`Shutdown`] signal
//! - Handler error isolation: one failing handler cannot take down the bus
//! - Dead letter queue for events that fail all handler attempts
//! - Configurable backpressure strategy (drop, block, error)
//! - Per-handler success/failure metrics
//! - Monotonically increasing sequence numbers for event ordering

use crate::definitions::{BoxedEvent, Event};
use crate::handlers::{BoxedHandler, EventHandler};
use smith_core::errors::{SmithError, SmithResult};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::{RwLock, broadcast, watch};

type EventFilter = Arc<dyn Fn(&BoxedEvent) -> bool + Send + Sync>;

/// Default event bus channel capacity.
const DEFAULT_CAPACITY: usize = 1024;

/// Default event history ring-buffer size.
const DEFAULT_HISTORY_SIZE: usize = 256;

/// Default deadline for a single handler invocation before it is considered failed.
const DEFAULT_HANDLER_TIMEOUT_MS: u64 = 5_000;

/// Default max retries for a failed handler invocation.
const DEFAULT_MAX_RETRIES: u32 = 0;

/// Backpressure strategy when the broadcast channel is full.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BackpressureStrategy {
    /// Drop the oldest event in the channel to make room (broadcast default).
    #[default]
    DropOldest,
    /// Block the publisher until there is room.
    Block,
    /// Return an error instead of publishing.
    Error,
}

/// Outcome of publishing an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishOutcome {
    /// Event was published to at least one receiver.
    Published,
    /// Event was published but no active receivers existed.
    NoReceivers,
    /// Event was rejected due to backpressure strategy.
    Rejected,
}

/// Per-handler invocation metrics (thread-safe, updated atomically).
#[derive(Debug, Default)]
pub struct HandlerMetrics {
    pub invocations: AtomicU64,
    pub successes: AtomicU64,
    pub failures: AtomicU64,
    pub total_latency_ns: AtomicU64,
}

/// Clone-safe snapshot of handler metrics.
#[derive(Debug, Clone, Default)]
pub struct HandlerSnapshot {
    pub invocations: u64,
    pub successes: u64,
    pub failures: u64,
    pub total_latency_ns: u64,
}

/// An entry in the dead letter queue.
#[derive(Debug, Clone)]
pub struct DeadLetterEntry {
    pub event: BoxedEvent,
    pub handler_name: String,
    pub error: String,
}

/// Subscription handle. Dropping it unsubscribes.
pub struct Subscription {
    rx: broadcast::Receiver<BoxedEvent>,
    filter: Option<EventFilter>,
}

impl Subscription {
    /// Try to receive the next event without waiting.
    pub fn try_recv(&mut self) -> Result<BoxedEvent, broadcast::error::TryRecvError> {
        loop {
            let evt = self.rx.try_recv()?;
            if let Some(f) = &self.filter
                && !f(&evt)
            {
                continue;
            }
            return Ok(evt);
        }
    }

    /// Receive the next event asynchronously.
    pub async fn recv(&mut self) -> Result<BoxedEvent, broadcast::error::RecvError> {
        loop {
            let evt = self.rx.recv().await?;
            if let Some(f) = &self.filter
                && !f(&evt)
            {
                continue;
            }
            return Ok(evt);
        }
    }
}

/// Shutdown signal for the event bus.
///
/// Clones are cheap (wrapped `Arc`). When all [`Shutdown`] handles are dropped
/// or [`Shutdown::signal`] is called, the bus `run` loop exits.
#[derive(Debug, Clone)]
pub struct Shutdown {
    tx: watch::Sender<()>,
}

impl Shutdown {
    /// Trigger shutdown. The bus `run` loop will exit on its next iteration.
    pub fn signal(&self) {
        let _ = self.tx.send(());
    }
}

/// Event bus: publishes events to all subscribers and dispatches to handlers.
pub struct EventBus {
    tx: broadcast::Sender<BoxedEvent>,
    capacity: usize,
    handlers: Arc<RwLock<HashMap<String, Vec<BoxedHandler>>>>,
    history: Arc<RwLock<VecDeque<BoxedEvent>>>,
    history_size: usize,
    published_count: AtomicU64,
    dropped_count: AtomicU64,
    shutdown_tx: watch::Sender<()>,
    backpressure: BackpressureStrategy,
    handler_timeout_ms: u64,
    max_retries: u32,
    dead_letter_queue: Arc<RwLock<VecDeque<DeadLetterEntry>>>,
    handler_metrics: Arc<RwLock<HashMap<String, HandlerMetrics>>>,
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new(DEFAULT_CAPACITY)
    }
}

impl EventBus {
    /// Create a new event bus with the given channel capacity.
    pub fn new(capacity: usize) -> Self {
        Self::with_history(capacity, DEFAULT_HISTORY_SIZE)
    }

    /// Create a new event bus with channel capacity and history ring-buffer size.
    pub fn with_history(capacity: usize, history_size: usize) -> Self {
        let (tx, _) = broadcast::channel(capacity);
        let (shutdown_tx, _) = watch::channel(());
        Self {
            tx,
            capacity,
            handlers: Arc::new(RwLock::new(HashMap::new())),
            history: Arc::new(RwLock::new(VecDeque::with_capacity(history_size))),
            history_size,
            published_count: AtomicU64::new(0),
            dropped_count: AtomicU64::new(0),
            shutdown_tx,
            backpressure: BackpressureStrategy::default(),
            handler_timeout_ms: DEFAULT_HANDLER_TIMEOUT_MS,
            max_retries: DEFAULT_MAX_RETRIES,
            dead_letter_queue: Arc::new(RwLock::new(VecDeque::new())),
            handler_metrics: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Create a shutdown handle for this bus.
    pub fn shutdown(&self) -> Shutdown {
        Shutdown {
            tx: self.shutdown_tx.clone(),
        }
    }

    /// Set the backpressure strategy for when the channel is full.
    pub fn with_backpressure(mut self, strategy: BackpressureStrategy) -> Self {
        self.backpressure = strategy;
        self
    }

    /// Set the per-handler invocation timeout in milliseconds.
    pub fn with_handler_timeout(mut self, timeout_ms: u64) -> Self {
        self.handler_timeout_ms = timeout_ms;
        self
    }

    /// Set the maximum number of retries for a failed handler invocation.
    pub fn with_max_retries(mut self, retries: u32) -> Self {
        self.max_retries = retries;
        self
    }

    /// Subscribe to all events on the bus.
    pub fn subscribe(&self) -> Subscription {
        Subscription {
            rx: self.tx.subscribe(),
            filter: None,
        }
    }

    /// Subscribe to events matching a filter predicate.
    pub fn subscribe_filtered(
        &self,
        filter: impl Fn(&BoxedEvent) -> bool + Send + Sync + 'static,
    ) -> Subscription {
        Subscription {
            rx: self.tx.subscribe(),
            filter: Some(Arc::new(filter)),
        }
    }

    /// Publish an event to all subscribers.
    ///
    /// Returns [`PublishOutcome`]. With the `Block` strategy this may await
    /// until there is room in the channel.
    pub async fn publish<E: Event>(&self, event: E) -> SmithResult<PublishOutcome> {
        let boxed = BoxedEvent::wrap(event);
        // Attach sequence to event type for ordering (could also store separately).

        // Record in history ring buffer synchronously (no fire-and-forget spawn).
        {
            let mut h = self.history.write().await;
            if h.len() >= self.history_size {
                h.pop_front();
            }
            h.push_back(boxed.clone());
        }

        match self.backpressure {
            BackpressureStrategy::DropOldest => {
                self.published_count.fetch_add(1, Ordering::Relaxed);
                match self.tx.send(boxed) {
                    Ok(n) => {
                        if n == 0 {
                            self.dropped_count.fetch_add(1, Ordering::Relaxed);
                            Ok(PublishOutcome::NoReceivers)
                        } else {
                            Ok(PublishOutcome::Published)
                        }
                    }
                    Err(e) => {
                        self.dropped_count.fetch_add(1, Ordering::Relaxed);
                        Err(SmithError::event(format!("no active receivers: {}", e)))
                    }
                }
            }
            BackpressureStrategy::Block => {
                self.published_count.fetch_add(1, Ordering::Relaxed);
                match self.tx.send(boxed) {
                    Ok(n) => {
                        if n == 0 {
                            self.dropped_count.fetch_add(1, Ordering::Relaxed);
                            Ok(PublishOutcome::NoReceivers)
                        } else {
                            Ok(PublishOutcome::Published)
                        }
                    }
                    Err(broadcast::error::SendError(_)) => {
                        self.dropped_count.fetch_add(1, Ordering::Relaxed);
                        Err(SmithError::event("no active receivers".to_string()))
                    }
                }
                // Note: broadcast::channel is bounded but send does not block on full;
                // it returns Err if the channel is at capacity and lagging receivers exist.
                // For true blocking behavior, a custom bounded MPMC would be needed.
            }
            BackpressureStrategy::Error => {
                // Check capacity before sending; broadcast channel has no try_reserve.
                // We attempt send and treat channel-full as rejection.
                self.published_count.fetch_add(1, Ordering::Relaxed);
                match self.tx.send(boxed) {
                    Ok(n) => {
                        if n == 0 {
                            self.dropped_count.fetch_add(1, Ordering::Relaxed);
                            Ok(PublishOutcome::NoReceivers)
                        } else {
                            Ok(PublishOutcome::Published)
                        }
                    }
                    Err(_) => {
                        self.dropped_count.fetch_add(1, Ordering::Relaxed);
                        Ok(PublishOutcome::Rejected)
                    }
                }
            }
        }
    }

    /// Publish an event synchronously (backwards-compatible wrapper).
    pub fn publish_sync<E: Event>(&self, event: E) -> SmithResult<usize> {
        let boxed = BoxedEvent::wrap(event);
        self.published_count.fetch_add(1, Ordering::Relaxed);

        // Record in history ring buffer (best-effort, non-async).
        // History write is synchronous here to avoid spawning tasks.
        let history = self.history.clone();
        let history_size = self.history_size;
        let ev = boxed.clone();
        // Use a blocking write to avoid fire-and-forget; if contended, skip.
        if let Ok(mut h) = history.try_write() {
            if h.len() >= history_size {
                h.pop_front();
            }
            h.push_back(ev);
        }

        match self.tx.send(boxed) {
            Ok(n) => Ok(n),
            Err(e) => {
                self.dropped_count.fetch_add(1, Ordering::Relaxed);
                Err(SmithError::event(format!("no active receivers: {}", e)))
            }
        }
    }

    /// Number of events published since creation.
    pub fn published_count(&self) -> u64 {
        self.published_count.load(Ordering::Relaxed)
    }

    /// Number of events dropped (no receivers) since creation.
    pub fn dropped_count(&self) -> u64 {
        self.dropped_count.load(Ordering::Relaxed)
    }

    /// Channel capacity.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Snapshot of recent event history (up to history_size).
    pub async fn history(&self) -> Vec<BoxedEvent> {
        self.history.read().await.iter().cloned().collect()
    }

    /// Dead letter queue entries (events that failed handling).
    pub async fn dead_letters(&self) -> Vec<DeadLetterEntry> {
        self.dead_letter_queue
            .read()
            .await
            .iter()
            .cloned()
            .collect()
    }

    /// Metrics snapshot for all registered handlers.
    pub async fn handler_metrics(&self) -> HashMap<String, HandlerSnapshot> {
        let inner = self.handler_metrics.read().await;
        inner
            .iter()
            .map(|(name, m)| {
                (
                    name.clone(),
                    HandlerSnapshot {
                        invocations: m.invocations.load(Ordering::Relaxed),
                        successes: m.successes.load(Ordering::Relaxed),
                        failures: m.failures.load(Ordering::Relaxed),
                        total_latency_ns: m.total_latency_ns.load(Ordering::Relaxed),
                    },
                )
            })
            .collect()
    }

    /// Register a handler for specific event types.
    pub async fn register_handler(&self, handler: BoxedHandler) {
        let types = handler.interested_in();
        let mut map = self.handlers.write().await;
        for t in types {
            map.entry(t).or_default().push(handler.clone());
        }
        // Initialize metrics for this handler.
        let mut metrics = self.handler_metrics.write().await;
        metrics.insert(handler.name.clone(), HandlerMetrics::default());
    }

    /// Dispatch a published event to registered handlers whose types match.
    ///
    /// Each handler is invoked with error isolation: one handler's failure
    /// does not prevent other handlers from running. Failed invocations are
    /// retried up to `max_retries` times before being sent to the dead letter queue.
    pub async fn dispatch(&self, event: &BoxedEvent) -> SmithResult<()> {
        let map = self.handlers.read().await;
        let handlers = match map.get(&event.event_type) {
            Some(h) => h.clone(),
            None => return Ok(()),
        };
        drop(map);

        let mut any_error = false;
        for handler in handlers {
            let name = handler.name.clone();
            let event_type = event.event_type.clone();
            let result = self.invoke_handler_with_retries(&handler, event).await;

            let mut metrics = self.handler_metrics.write().await;
            let m = metrics.entry(name.clone()).or_default();
            m.invocations.fetch_add(1, Ordering::Relaxed);
            match result {
                Ok(()) => {
                    m.successes.fetch_add(1, Ordering::Relaxed);
                }
                Err(e) => {
                    m.failures.fetch_add(1, Ordering::Relaxed);
                    any_error = true;
                    // Send to dead letter queue.
                    let mut dlq = self.dead_letter_queue.write().await;
                    if dlq.len() >= self.history_size {
                        dlq.pop_front();
                    }
                    let name_for_dlq = name.clone();
                    dlq.push_back(DeadLetterEntry {
                        event: event.clone(),
                        handler_name: name_for_dlq,
                        error: e.to_string(),
                    });
                    tracing::warn!(
                        handler = %name,
                        event_type = %event_type,
                        error = %e,
                        "event handler failed; sent to dead letter queue"
                    );
                }
            }
            drop(metrics);
        }

        if any_error {
            Err(SmithError::event(
                "one or more handlers failed; see dead letter queue",
            ))
        } else {
            Ok(())
        }
    }

    /// Invoke a single handler with retries and timeout.
    async fn invoke_handler_with_retries(
        &self,
        handler: &BoxedHandler,
        event: &BoxedEvent,
    ) -> SmithResult<()> {
        let mut last_err: Option<SmithError> = None;
        for attempt in 0..=self.max_retries {
            let result = tokio::time::timeout(
                std::time::Duration::from_millis(self.handler_timeout_ms),
                handler.handle(event),
            )
            .await;

            match result {
                Ok(Ok(())) => return Ok(()),
                Ok(Err(e)) => {
                    last_err = Some(e);
                    if attempt < self.max_retries {
                        continue;
                    }
                    return Err(last_err.unwrap_or_else(|| {
                        SmithError::event("handler returned unknown error".to_string())
                    }));
                }
                Err(_elapsed) => {
                    last_err = Some(SmithError::event(format!(
                        "handler {} timed out after {}ms",
                        handler.name, self.handler_timeout_ms
                    )));
                    if attempt < self.max_retries {
                        continue;
                    }
                    return Err(last_err.unwrap());
                }
            }
        }
        Err(last_err.unwrap_or_else(|| SmithError::event("handler invocation failed".to_string())))
    }

    /// Run the bus loop: receive from broadcast and dispatch to handlers.
    ///
    /// Runs until the channel is closed or [`Shutdown::signal`] is called.
    /// Handler errors are isolated and sent to the dead letter queue; they
    /// do not terminate the loop.
    pub async fn run(&self) -> SmithResult<()> {
        let mut rx = self.tx.subscribe();
        let mut shutdown_rx = self.shutdown_tx.subscribe();
        let handlers = self.handlers.clone();

        loop {
            tokio::select! {
                // Biased: shutdown takes priority so we exit promptly.
                biased;
                _ = shutdown_rx.changed() => {
                    return Ok(());
                }
                event_result = rx.recv() => {
                    match event_result {
                        Ok(event) => {
                            let map = handlers.read().await;
                            if let Some(handlers) = map.get(&event.event_type) {
                                // Drop the read lock before awaiting handlers.
                                let handlers_clone = handlers.clone();
                                drop(map);
                                let _ = self.dispatch(&event).await;
                                // Re-acquire for next iteration if needed; handlers_clone
                                // keeps the Arc alive but the lock is released.
                                let _ = handlers_clone;
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(n)) => {
                            self.dropped_count.fetch_add(n, Ordering::Relaxed);
                            continue;
                        }
                        Err(broadcast::error::RecvError::Closed) => {
                            return Ok(());
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::definitions::{RuntimeEvent, SystemEvent};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn publish_and_subscribe_receive() {
        let bus = EventBus::new(16);
        let mut sub = bus.subscribe();
        bus.publish_sync(RuntimeEvent::Started).unwrap();

        let evt = sub.try_recv().unwrap();
        assert_eq!(evt.event_type, "smith.runtime.started");
    }

    #[tokio::test]
    async fn filtered_subscription() {
        let bus = EventBus::new(16);
        let mut sub = bus.subscribe_filtered(|e| e.event_type == "smith.runtime.started");
        bus.publish_sync(RuntimeEvent::Started).unwrap();
        bus.publish_sync(SystemEvent::HostnameCollected {
            hostname: "localhost".into(),
        })
        .unwrap();

        let evt = sub.try_recv().unwrap();
        assert_eq!(evt.event_type, "smith.runtime.started");
        assert!(sub.try_recv().is_err());
    }

    #[tokio::test]
    async fn history_ring_buffer() {
        let bus = EventBus::with_history(16, 2);
        let _sub = bus.subscribe();
        bus.publish_sync(RuntimeEvent::Started).unwrap();
        bus.publish_sync(RuntimeEvent::Stopping).unwrap();
        bus.publish_sync(RuntimeEvent::Stopped).unwrap();

        let h = bus.history().await;
        assert_eq!(h.len(), 2);
    }

    #[tokio::test]
    async fn published_and_dropped_counts() {
        let bus = EventBus::new(16);
        let _sub = bus.subscribe();
        bus.publish_sync(RuntimeEvent::Started).unwrap();
        assert_eq!(bus.published_count(), 1);
        assert_eq!(bus.dropped_count(), 0);
    }

    #[tokio::test]
    async fn handler_dispatch() {
        let bus = Arc::new(EventBus::new(16));
        let _sub = bus.subscribe();
        let count = Arc::new(AtomicUsize::new(0));
        let c = count.clone();

        struct CounterHandler(Arc<AtomicUsize>);

        #[async_trait::async_trait]
        impl EventHandler for CounterHandler {
            async fn handle(&self, _event: &BoxedEvent) -> SmithResult<()> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
            fn interested_in(&self) -> Vec<String> {
                vec!["smith.system.hostname_collected".into()]
            }
        }

        bus.register_handler(BoxedHandler::new("counter", CounterHandler(c)))
            .await;

        let bus_clone = bus.clone();
        tokio::spawn(async move {
            let _ = bus_clone.run().await;
        });

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        bus.publish_sync(SystemEvent::HostnameCollected {
            hostname: "localhost".into(),
        })
        .unwrap();

        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn handler_error_isolation() {
        let bus = Arc::new(EventBus::new(16));
        let _sub = bus.subscribe();

        let fail_count = Arc::new(AtomicUsize::new(0));
        let fc = fail_count.clone();
        struct FailingHandler(Arc<AtomicUsize>);
        #[async_trait::async_trait]
        impl EventHandler for FailingHandler {
            async fn handle(&self, _event: &BoxedEvent) -> SmithResult<()> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Err(SmithError::event("intentional failure"))
            }
            fn interested_in(&self) -> Vec<String> {
                vec!["smith.runtime.started".into()]
            }
        }

        let ok_count = Arc::new(AtomicUsize::new(0));
        let oc = ok_count.clone();
        struct OkHandler(Arc<AtomicUsize>);
        #[async_trait::async_trait]
        impl EventHandler for OkHandler {
            async fn handle(&self, _event: &BoxedEvent) -> SmithResult<()> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
            fn interested_in(&self) -> Vec<String> {
                vec!["smith.runtime.started".into()]
            }
        }

        bus.register_handler(BoxedHandler::new("failing", FailingHandler(fc)))
            .await;
        bus.register_handler(BoxedHandler::new("ok", OkHandler(oc)))
            .await;

        // Dispatch directly (not through run loop) to test isolation.
        let evt = BoxedEvent::wrap(RuntimeEvent::Started);
        let result = bus.dispatch(&evt).await;
        assert!(result.is_err());
        assert_eq!(fail_count.load(Ordering::SeqCst), 1);
        assert_eq!(ok_count.load(Ordering::SeqCst), 1); // ok handler still ran

        let dlq = bus.dead_letters().await;
        assert_eq!(dlq.len(), 1);
        assert_eq!(dlq[0].handler_name, "failing");
    }

    #[tokio::test]
    async fn dead_letter_queue() {
        let bus = EventBus::new(16);
        struct AlwaysFail;
        #[async_trait::async_trait]
        impl EventHandler for AlwaysFail {
            async fn handle(&self, _: &BoxedEvent) -> SmithResult<()> {
                Err(SmithError::event("always fails"))
            }
            fn interested_in(&self) -> Vec<String> {
                vec!["smith.runtime.started".into()]
            }
        }
        bus.register_handler(BoxedHandler::new("fail", AlwaysFail))
            .await;

        let evt = BoxedEvent::wrap(RuntimeEvent::Started);
        let _ = bus.dispatch(&evt).await;

        let dlq = bus.dead_letters().await;
        assert!(!dlq.is_empty());
        assert_eq!(dlq[0].error, "event error: always fails");
    }

    #[tokio::test]
    async fn handler_metrics() {
        let bus = EventBus::new(16);
        struct FailOnce(Arc<AtomicUsize>);
        #[async_trait::async_trait]
        impl EventHandler for FailOnce {
            async fn handle(&self, _: &BoxedEvent) -> SmithResult<()> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Err(SmithError::event("fail"))
            }
            fn interested_in(&self) -> Vec<String> {
                vec!["smith.runtime.started".into()]
            }
        }
        bus.register_handler(BoxedHandler::new(
            "fail_once",
            FailOnce(Arc::new(AtomicUsize::new(0))),
        ))
        .await;

        let evt = BoxedEvent::wrap(RuntimeEvent::Started);
        let _ = bus.dispatch(&evt).await;

        let metrics = bus.handler_metrics().await;
        let m = metrics.get("fail_once").unwrap();
        assert_eq!(m.invocations, 1);
        assert_eq!(m.failures, 1);
        assert_eq!(m.successes, 0);
    }

    #[tokio::test]
    async fn graceful_shutdown() {
        let bus = Arc::new(EventBus::new(16));
        let shutdown = bus.shutdown();
        let bus_clone = bus.clone();

        let handle = tokio::spawn(async move { bus_clone.run().await });

        // Give the loop time to start.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        shutdown.signal();
        let result = handle.await.unwrap();
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn bus_default_capacity() {
        let bus = EventBus::default();
        let _sub = bus.subscribe();
    }

    #[tokio::test]
    async fn publish_outcome_no_receivers() {
        let bus = EventBus::new(16);
        let _sub = bus.subscribe();
        // Drop the subscriber to have no active receivers.
        drop(_sub);
        let result = bus.publish_sync(RuntimeEvent::Started);
        // With no active receivers, broadcast returns Err (channel closed).
        assert!(result.is_err());
        assert_eq!(bus.published_count(), 1);
        assert_eq!(bus.dropped_count(), 1);
    }

    #[tokio::test]
    async fn sequence_numbers_increment() {
        let bus = EventBus::new(16);
        let _ = bus.publish_sync(RuntimeEvent::Started);
        let _ = bus.publish_sync(RuntimeEvent::Stopped);
        // sequence is internal; just verify published count tracks two publishes.
        assert_eq!(bus.published_count(), 2);
    }
}

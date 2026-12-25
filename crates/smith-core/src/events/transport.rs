//! Event transport.
//!
//! Event bus with publishing and asynchronous subscriptions using Tokio
//! channels. Transport is separate from definitions and handlers.

use crate::errors::{SmithError, SmithResult};
use crate::events::definitions::{BoxedEvent, Event};
use crate::events::handlers::{BoxedHandler, EventHandler};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::{RwLock, broadcast};

type EventFilter = Arc<dyn Fn(&BoxedEvent) -> bool + Send + Sync>;

/// Default event bus channel capacity.
const DEFAULT_CAPACITY: usize = 1024;

/// Default event history ring-buffer size.
const DEFAULT_HISTORY_SIZE: usize = 256;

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

/// Event bus: publishes events to all subscribers and dispatches to handlers.
pub struct EventBus {
    tx: broadcast::Sender<BoxedEvent>,
    capacity: usize,
    handlers: Arc<RwLock<HashMap<String, Vec<BoxedHandler>>>>,
    history: Arc<RwLock<VecDeque<BoxedEvent>>>,
    history_size: usize,
    published_count: AtomicU64,
    dropped_count: AtomicU64,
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
        Self {
            tx,
            capacity,
            handlers: Arc::new(RwLock::new(HashMap::new())),
            history: Arc::new(RwLock::new(VecDeque::with_capacity(history_size))),
            history_size,
            published_count: AtomicU64::new(0),
            dropped_count: AtomicU64::new(0),
        }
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
    pub fn publish<E: Event>(&self, event: E) -> SmithResult<usize> {
        let boxed = BoxedEvent::wrap(event);
        self.published_count.fetch_add(1, Ordering::Relaxed);

        // Record in history ring buffer.
        let history = self.history.clone();
        let history_size = self.history_size;
        let ev = boxed.clone();
        tokio::spawn(async move {
            let mut h = history.write().await;
            if h.len() >= history_size {
                h.pop_front();
            }
            h.push_back(ev);
        });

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

    /// Register a handler for specific event types.
    pub async fn register_handler(&self, handler: BoxedHandler) {
        let types = handler.interested_in();
        let mut map = self.handlers.write().await;
        for t in types {
            map.entry(t).or_default().push(handler.clone());
        }
    }

    /// Dispatch a published event to registered handlers whose types match.
    pub async fn dispatch(&self, event: &BoxedEvent) -> SmithResult<()> {
        let map = self.handlers.read().await;
        if let Some(handlers) = map.get(&event.event_type) {
            for handler in handlers {
                handler.handle(event).await?;
            }
        }
        Ok(())
    }

    /// Run the bus loop: receive from broadcast and dispatch to handlers.
    /// Runs until all receivers gone.
    pub async fn run(&self) -> SmithResult<()> {
        let mut rx = self.tx.subscribe();
        let handlers = self.handlers.clone();
        while let Ok(event) = rx.recv().await {
            let map = handlers.read().await;
            if let Some(handlers) = map.get(&event.event_type) {
                for handler in handlers {
                    let _ = handler.handle(&event).await;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::definitions::{RuntimeEvent, SystemEvent};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn publish_and_subscribe_receive() {
        let bus = EventBus::new(16);
        let mut sub = bus.subscribe();
        bus.publish(RuntimeEvent::Started).unwrap();

        let evt = sub.try_recv().unwrap();
        assert_eq!(evt.event_type, "smith.runtime.started");
    }

    #[tokio::test]
    async fn filtered_subscription() {
        let bus = EventBus::new(16);
        let mut sub = bus.subscribe_filtered(|e| e.event_type == "smith.runtime.started");
        bus.publish(RuntimeEvent::Started).unwrap();
        bus.publish(SystemEvent::HostnameCollected {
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
        bus.publish(RuntimeEvent::Started).unwrap();
        bus.publish(RuntimeEvent::Stopping).unwrap();
        bus.publish(RuntimeEvent::Stopped).unwrap();

        // Give history task a moment
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let h = bus.history().await;
        assert_eq!(h.len(), 2);
    }

    #[tokio::test]
    async fn published_and_dropped_counts() {
        let bus = EventBus::new(16);
        let _sub = bus.subscribe();
        bus.publish(RuntimeEvent::Started).unwrap();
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

        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        bus.publish(SystemEvent::HostnameCollected {
            hostname: "localhost".into(),
        })
        .unwrap();

        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn bus_default_capacity() {
        let bus = EventBus::default();
        let _sub = bus.subscribe();
    }
}

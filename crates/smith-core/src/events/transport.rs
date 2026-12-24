//! Event transport.
//!
//! Event bus with publishing and asynchronous subscriptions using Tokio
//! channels. Transport is separate from definitions and handlers.

use crate::errors::{SmithError, SmithResult};
use crate::events::definitions::{BoxedEvent, Event};
use crate::events::handlers::{BoxedHandler, EventHandler};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::{RwLock, broadcast};

/// Subscription handle. Dropping it unsubscribes.
pub struct Subscription {
    _rx: broadcast::Receiver<BoxedEvent>,
}

impl Subscription {
    /// Try to receive the next event without waiting.
    pub fn try_recv(&mut self) -> Result<BoxedEvent, broadcast::error::TryRecvError> {
        self._rx.try_recv()
    }

    /// Receive the next event asynchronously.
    pub async fn recv(&mut self) -> Result<BoxedEvent, broadcast::error::RecvError> {
        self._rx.recv().await
    }
}

/// Event bus: publishes events to all subscribers and dispatches to handlers.
pub struct EventBus {
    tx: broadcast::Sender<BoxedEvent>,
    handlers: Arc<RwLock<HashMap<String, Vec<BoxedHandler>>>>,
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new(1024)
    }
}

impl EventBus {
    /// Create a new event bus with the given channel capacity.
    pub fn new(capacity: usize) -> Self {
        let (tx, _) = broadcast::channel(capacity);
        Self {
            tx,
            handlers: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Subscribe to all events on the bus.
    pub fn subscribe(&self) -> Subscription {
        Subscription {
            _rx: self.tx.subscribe(),
        }
    }

    /// Publish an event to all subscribers.
    pub fn publish<E: Event>(&self, event: E) -> SmithResult<usize> {
        let boxed = BoxedEvent::wrap(event);
        let n = self
            .tx
            .send(boxed)
            .map_err(|e| SmithError::event(format!("no active receivers: {}", e)))?;
        Ok(n)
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
    /// Runs until the sender side is dropped / all receivers gone.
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

        // Broadcast receiver gets it
        let evt = sub.try_recv().unwrap();
        assert_eq!(evt.event_type, "smith.runtime.started");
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

        // Let the bus loop subscribe before publishing
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        bus.publish(SystemEvent::HostnameCollected {
            hostname: "localhost".into(),
        })
        .unwrap();

        // Give the bus loop a moment to dispatch
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }
    #[test]
    fn bus_default_capacity() {
        let bus = EventBus::default();
        let _sub = bus.subscribe();
    }
}

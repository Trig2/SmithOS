//! Event handlers.
//!
//! Handler trait for processing events asynchronously.

use crate::errors::SmithResult;
use crate::events::definitions::BoxedEvent;
use async_trait::async_trait;
use std::sync::Arc;

/// Handle a boxed event asynchronously.
#[async_trait]
pub trait EventHandler: Send + Sync {
    /// Handle an event. Returning an error does not stop the bus.
    async fn handle(&self, event: &BoxedEvent) -> SmithResult<()>;
    /// The event types this handler is interested in (for filtering).
    fn interested_in(&self) -> Vec<String> {
        vec![]
    }
}

/// A boxed, type-erased handler.
#[derive(Clone)]
pub struct BoxedHandler {
    pub name: String,
    pub handler: Arc<dyn EventHandler>,
}

impl BoxedHandler {
    pub fn new(name: impl Into<String>, handler: impl EventHandler + 'static) -> Self {
        Self {
            name: name.into(),
            handler: Arc::new(handler),
        }
    }
}

#[async_trait]
impl EventHandler for BoxedHandler {
    async fn handle(&self, event: &BoxedEvent) -> SmithResult<()> {
        self.handler.handle(event).await
    }
    fn interested_in(&self) -> Vec<String> {
        self.handler.interested_in()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::definitions::{BoxedEvent, RuntimeEvent};

    struct CountHandler;

    #[async_trait]
    impl EventHandler for CountHandler {
        async fn handle(&self, _event: &BoxedEvent) -> SmithResult<()> {
            Ok(())
        }
        fn interested_in(&self) -> Vec<String> {
            vec!["smith.runtime.started".into()]
        }
    }

    #[tokio::test]
    async fn handler_interested_in() {
        let h = BoxedHandler::new("count", CountHandler);
        assert!(
            h.interested_in()
                .contains(&"smith.runtime.started".to_string())
        );
        let evt = BoxedEvent::wrap(RuntimeEvent::Started);
        h.handle(&evt).await.unwrap();
    }
}

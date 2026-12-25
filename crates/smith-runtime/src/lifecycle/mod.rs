//! Lifecycle trait for subsystems.

use async_trait::async_trait;
use smith_core::errors::SmithResult;

/// A subsystem that can be started and stopped.
#[async_trait]
pub trait Lifecycle: Send + Sync {
    /// Name of the subsystem.
    fn name(&self) -> &str;
    /// Start the subsystem.
    async fn start(&self) -> SmithResult<()>;
    /// Stop the subsystem gracefully.
    async fn stop(&self) -> SmithResult<()>;
    /// Whether the subsystem is running.
    async fn is_running(&self) -> bool;
    /// Health status of the subsystem.
    async fn health(&self) -> smith_core::logging::HealthStatus;
}

/// Default no-op Lifecycle implementation base.
#[derive(Debug, Default)]
pub struct LifecycleState {
    running: std::sync::atomic::AtomicBool,
}

impl LifecycleState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_running(&self, running: bool) {
        self.running
            .store(running, std::sync::atomic::Ordering::SeqCst);
    }

    pub fn is_running(&self) -> bool {
        self.running.load(std::sync::atomic::Ordering::SeqCst)
    }
}

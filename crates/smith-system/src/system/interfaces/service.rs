//! Service awareness interfaces.
//! Focused contracts for service discovery and monitoring.

use async_trait::async_trait;
use smith_core::errors::SmithResult;
use smith_core::types::service::{ServiceInfo, ServiceSnapshot};
use std::time::Duration;

/// Discovers and collects service information.
#[async_trait]
pub trait ServiceDiscovery: Send + Sync {
    /// List all service names known to the service manager.
    async fn list_services(&self) -> SmithResult<Vec<String>>;
    /// Collect information about a single service.
    async fn service_info(&self, name: &str) -> SmithResult<Option<ServiceInfo>>;
    /// Take a full service snapshot.
    async fn snapshot(&self) -> SmithResult<ServiceSnapshot>;
}

/// Samples service state over time.
#[async_trait]
pub trait ServiceMonitor: Send + Sync {
    /// Check whether a service is active.
    async fn is_active(&self, name: &str) -> SmithResult<Option<bool>>;
    /// Configuration for monitoring intervals.
    fn config(&self) -> &ServiceMonitorConfig;
}

/// Configuration for service monitoring intervals.
#[derive(Debug, Clone)]
pub struct ServiceMonitorConfig {
    pub discovery_interval: Duration,
    pub state_interval: Duration,
}

impl Default for ServiceMonitorConfig {
    fn default() -> Self {
        Self {
            discovery_interval: std::time::Duration::from_secs(30),
            state_interval: std::time::Duration::from_secs(30),
        }
    }
}

/// Service provider abstraction. Keeps systemd-specific implementation behind
/// this interface so other service managers can be added later.
#[async_trait]
pub trait ServiceProvider: Send + Sync {
    /// Name of the service manager (e.g. "systemd").
    fn name(&self) -> &str;
    /// Whether the service manager is available on this system.
    async fn available(&self) -> SmithResult<bool>;
    /// List all service names.
    async fn list_units(&self) -> SmithResult<Vec<String>>;
    /// Get info for a single service.
    async fn get_service(&self, name: &str) -> SmithResult<Option<ServiceInfo>>;
}

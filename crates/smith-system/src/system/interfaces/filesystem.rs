//! Filesystem awareness interfaces.
//! Focused contracts for filesystem discovery and monitoring.

use async_trait::async_trait;
use smith_core::errors::SmithResult;
use smith_core::types::filesystem::{FilesystemInfo, FilesystemSnapshot};
use std::time::Duration;

/// Discovers and collects mounted filesystem information.
#[async_trait]
pub trait FilesystemDiscovery: Send + Sync {
    /// List all mount points.
    async fn list_mounts(&self) -> SmithResult<Vec<String>>;
    /// Collect information about a single mount point.
    async fn filesystem_info(&self, mount_point: &str) -> SmithResult<Option<FilesystemInfo>>;
    /// Take a full filesystem snapshot.
    async fn snapshot(&self) -> SmithResult<FilesystemSnapshot>;
}

/// Samples filesystem usage over time.
#[async_trait]
pub trait FilesystemMonitor: Send + Sync {
    /// Check capacity usage for a mount point.
    async fn check_capacity(&self, mount_point: &str) -> SmithResult<Option<FilesystemInfo>>;
    /// Configuration for monitoring intervals.
    fn config(&self) -> &FilesystemMonitorConfig;
}

/// Configuration for filesystem monitoring intervals.
#[derive(Debug, Clone)]
pub struct FilesystemMonitorConfig {
    pub discovery_interval: Duration,
    pub capacity_interval: Duration,
}

impl Default for FilesystemMonitorConfig {
    fn default() -> Self {
        Self {
            discovery_interval: std::time::Duration::from_secs(30),
            capacity_interval: std::time::Duration::from_secs(60),
        }
    }
}

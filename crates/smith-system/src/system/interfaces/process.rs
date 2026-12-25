//! Process awareness interfaces.
//! Focused contracts for process discovery and monitoring.

use async_trait::async_trait;
use smith_core::errors::SmithResult;
use smith_core::types::process::{ProcessInfo, ProcessSnapshot};
use std::time::Duration;

/// Discovers and collects process information.
#[async_trait]
pub trait ProcessDiscovery: Send + Sync {
    /// List all PIDs currently on the system.
    async fn list_pids(&self) -> SmithResult<Vec<u32>>;
    /// Collect information about a single process.
    async fn process_info(&self, pid: u32) -> SmithResult<Option<ProcessInfo>>;
    /// Take a full process snapshot.
    async fn snapshot(&self) -> SmithResult<ProcessSnapshot>;
}

/// Samples process resource usage over time.
#[async_trait]
pub trait ProcessMonitor: Send + Sync {
    /// CPU usage percent for a process over an interval.
    async fn cpu_usage(&self, pid: u32) -> SmithResult<Option<f64>>;
    /// Current memory usage in bytes for a process.
    async fn memory_usage(&self, pid: u32) -> SmithResult<Option<u64>>;
    /// Configuration for monitoring intervals.
    fn config(&self) -> &ProcessMonitorConfig;
}

/// Configuration for process monitoring intervals.
#[derive(Debug, Clone)]
pub struct ProcessMonitorConfig {
    pub discovery_interval: Duration,
    pub resource_interval: Duration,
}

impl Default for ProcessMonitorConfig {
    fn default() -> Self {
        Self {
            discovery_interval: std::time::Duration::from_secs(15),
            resource_interval: std::time::Duration::from_secs(15),
        }
    }
}

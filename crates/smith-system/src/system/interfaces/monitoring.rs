//! Resource monitoring interface.
//! Focused contract for sampling system resource usage.

use async_trait::async_trait;
use smith_core::errors::SmithResult;
use smith_core::types::resources::{
    CpuMeasurement, DiskMeasurement, LoadMeasurement, MemoryMeasurement, SwapMeasurement,
};
use std::time::Duration;

/// Configuration for resource monitoring intervals.
#[derive(Debug, Clone)]
pub struct MonitorConfig {
    pub cpu_interval: Duration,
    pub memory_interval: Duration,
    pub swap_interval: Duration,
    pub disk_interval: Duration,
    pub load_interval: Duration,
}

impl Default for MonitorConfig {
    fn default() -> Self {
        Self {
            cpu_interval: std::time::Duration::from_secs(10),
            memory_interval: std::time::Duration::from_secs(10),
            swap_interval: std::time::Duration::from_secs(30),
            disk_interval: std::time::Duration::from_secs(30),
            load_interval: std::time::Duration::from_secs(10),
        }
    }
}

/// Samples system resource usage.
#[async_trait]
pub trait ResourceMonitor: Send + Sync {
    /// Sample CPU usage.
    async fn sample_cpu(&self) -> SmithResult<CpuMeasurement>;
    /// Sample memory usage.
    async fn sample_memory(&self) -> SmithResult<MemoryMeasurement>;
    /// Sample swap usage.
    async fn sample_swap(&self) -> SmithResult<SwapMeasurement>;
    /// Sample disk usage for a mount point.
    async fn sample_disk(&self, mount_point: &str) -> SmithResult<DiskMeasurement>;
    /// Sample system load.
    async fn sample_load(&self) -> SmithResult<LoadMeasurement>;
    /// The monitoring configuration.
    fn config(&self) -> &MonitorConfig;
}

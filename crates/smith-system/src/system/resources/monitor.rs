//! System resource monitor.
//! Aggregates the per-resource monitors into a single `ResourceMonitor`.

use crate::system::interfaces::monitoring::{MonitorConfig, ResourceMonitor};
use crate::system::resources::cpu_monitor::CpuMonitor;
use crate::system::resources::disk_monitor::sample_disk;
use crate::system::resources::memory_monitor::{sample_memory, sample_swap};
use crate::system::resources::system_load::sample_load;
use async_trait::async_trait;
use smith_core::errors::SmithResult;
use smith_core::types::resources::{
    CpuMeasurement, DiskMeasurement, LoadMeasurement, MemoryMeasurement, SwapMeasurement,
};

/// Aggregates CPU, memory, swap, disk, and load sampling.
#[derive(Debug)]
pub struct SystemResourceMonitor {
    config: MonitorConfig,
    cpu: CpuMonitor,
}

impl SystemResourceMonitor {
    pub fn new(config: MonitorConfig) -> Self {
        Self {
            config,
            cpu: CpuMonitor::new(),
        }
    }

    pub fn with_cpu(mut self, cpu: CpuMonitor) -> Self {
        self.cpu = cpu;
        self
    }
}

impl Default for SystemResourceMonitor {
    fn default() -> Self {
        Self::new(MonitorConfig::default())
    }
}

#[async_trait]
impl ResourceMonitor for SystemResourceMonitor {
    async fn sample_cpu(&self) -> SmithResult<CpuMeasurement> {
        let usage = self.cpu.sample()?;
        Ok(CpuMeasurement::new(usage))
    }

    async fn sample_memory(&self) -> SmithResult<MemoryMeasurement> {
        sample_memory()
    }

    async fn sample_swap(&self) -> SmithResult<SwapMeasurement> {
        sample_swap()
    }

    async fn sample_disk(&self, mount_point: &str) -> SmithResult<DiskMeasurement> {
        sample_disk(mount_point)
    }

    async fn sample_load(&self) -> SmithResult<LoadMeasurement> {
        sample_load()
    }

    fn config(&self) -> &MonitorConfig {
        &self.config
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn resource_monitor_samples() {
        let m = SystemResourceMonitor::default();
        let cpu = m.sample_cpu().await.unwrap();
        assert!(cpu.usage_percent >= 0.0);
        let mem = m.sample_memory().await.unwrap();
        assert!(mem.used_percent.is_none() || mem.used_percent.unwrap() <= 100.0);
        let load = m.sample_load().await.unwrap();
        assert!(load.load1 >= 0.0);
    }
}

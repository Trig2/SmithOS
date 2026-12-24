//! Default system information collectors.
//! - `SystemCollector` implements `SystemAwareness` (v0.1 snapshot).
//! - `HardwareCollector` implements `HardwareDiscovery` (v0.2 hardware profile).

use crate::errors::SmithResult;
pub mod v01;
use crate::system::hardware::{cpu, devices, memory, storage};
use crate::system::info::{CpuInfo, HardwareDevice, HardwareProfile, MemoryInfo, StorageInfo};
use crate::system::interfaces::HardwareDiscovery;
use async_trait::async_trait;
pub use v01::SystemCollector;

/// Collects hardware information using the v0.2 discovery modules.
#[derive(Debug, Clone, Default)]
pub struct HardwareCollector;

impl HardwareCollector {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl HardwareDiscovery for HardwareCollector {
    async fn discover_cpu(&self) -> SmithResult<CpuInfo> {
        Ok(cpu::parse_cpu().unwrap_or_default())
    }

    async fn discover_memory(&self) -> SmithResult<MemoryInfo> {
        Ok(memory::parse_memory().unwrap_or_default())
    }

    async fn discover_storage(&self) -> SmithResult<Vec<StorageInfo>> {
        Ok(storage::parse_storage())
    }

    async fn discover_devices(&self) -> SmithResult<Vec<HardwareDevice>> {
        Ok(devices::discover_devices())
    }

    async fn discover_hardware(&self) -> SmithResult<HardwareProfile> {
        let cpu = self.discover_cpu().await?;
        let memory = self.discover_memory().await?;
        let mut profile = HardwareProfile::new(cpu, memory);
        profile.storage = self.discover_storage().await?;
        profile.devices = self.discover_devices().await?;
        Ok(profile)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn hardware_collector_constructs() {
        let _c = HardwareCollector;
        let _c = HardwareCollector;
    }

    #[tokio::test]
    async fn discover_hardware_returns_profile() {
        let c = HardwareCollector::new();
        let profile = c.discover_hardware().await.unwrap();
        assert!(profile.cpu.architecture.is_some());
    }
}

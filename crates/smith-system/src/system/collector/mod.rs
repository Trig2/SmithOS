//! Default system information collectors.
//! - `SystemCollector` implements `SystemAwareness` (v0.1 snapshot).
//! - `HardwareCollector` implements `HardwareDiscovery` (v0.2 hardware profile).

use smith_core::errors::SmithResult;
pub mod v01;
use crate::system::hardware::{battery, cpu, devices, dmi, memory, storage, temperature};
use crate::system::info::{
    BatteryInfo, CpuInfo, DmiInfo, HardwareDevice, HardwareProfile, MemoryInfo, StorageInfo,
    TemperatureReading,
};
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

    async fn discover_dmi(&self) -> SmithResult<DmiInfo> {
        Ok(dmi::discover_dmi())
    }

    async fn discover_batteries(&self) -> SmithResult<Vec<BatteryInfo>> {
        Ok(battery::discover_batteries())
    }

    async fn discover_temperatures(&self) -> SmithResult<Vec<TemperatureReading>> {
        Ok(temperature::discover_temperatures())
    }

    async fn discover_hardware(&self) -> SmithResult<HardwareProfile> {
        let cpu = self.discover_cpu().await?;
        let memory = self.discover_memory().await?;
        let mut profile = HardwareProfile::new(cpu, memory);
        profile.storage = self.discover_storage().await?;
        profile.devices = self.discover_devices().await?;
        profile.dmi = self.discover_dmi().await?;
        profile.batteries = self.discover_batteries().await?;
        profile.temperatures = self.discover_temperatures().await?;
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

    #[tokio::test]
    async fn discover_dmi_returns_value() {
        let c = HardwareCollector::new();
        let dmi = c.discover_dmi().await.unwrap();
        // DMI may or may not be available; just ensure no panic.
        let _ = dmi.sys_vendor;
    }

    #[tokio::test]
    async fn discover_batteries_returns_empty_when_missing() {
        let c = HardwareCollector::new();
        let batteries = c.discover_batteries().await.unwrap();
        // /sys/class/power_supply may not exist; empty is valid.
        let _ = batteries.len();
    }

    #[tokio::test]
    async fn discover_temperatures_returns_empty_when_missing() {
        let c = HardwareCollector::new();
        let temps = c.discover_temperatures().await.unwrap();
        // /sys/class/hwmon may not exist; empty is valid.
        let _ = temps.len();
    }
}

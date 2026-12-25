//! Hardware discovery interface.
//! Focused contract for read-only hardware discovery.

use crate::system::info::{
    BatteryInfo, CpuInfo, DmiInfo, HardwareDevice, HardwareProfile, MemoryInfo, StorageInfo,
    TemperatureReading,
};
use async_trait::async_trait;
use smith_core::errors::SmithResult;

/// Discovers hardware information in a read-only fashion.
#[async_trait]
pub trait HardwareDiscovery: Send + Sync {
    /// Discover CPU information.
    async fn discover_cpu(&self) -> SmithResult<CpuInfo>;
    /// Discover memory information (including swap).
    async fn discover_memory(&self) -> SmithResult<MemoryInfo>;
    /// Discover mounted filesystems and their capacity.
    async fn discover_storage(&self) -> SmithResult<Vec<StorageInfo>>;
    /// Discover block, network, graphics and other devices.
    async fn discover_devices(&self) -> SmithResult<Vec<HardwareDevice>>;
    /// Discover DMI / system board information.
    async fn discover_dmi(&self) -> SmithResult<DmiInfo> {
        Ok(crate::system::hardware::dmi::discover_dmi())
    }
    /// Discover battery information.
    async fn discover_batteries(&self) -> SmithResult<Vec<BatteryInfo>> {
        Ok(crate::system::hardware::battery::discover_batteries())
    }
    /// Discover temperature sensor readings.
    async fn discover_temperatures(&self) -> SmithResult<Vec<TemperatureReading>> {
        Ok(crate::system::hardware::temperature::discover_temperatures())
    }
    /// Run a full hardware discovery and return an aggregate profile.
    async fn discover_hardware(&self) -> SmithResult<HardwareProfile>;
}

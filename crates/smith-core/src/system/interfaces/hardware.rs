//! Hardware discovery interface.
//! Focused contract for read-only hardware discovery.

use crate::errors::SmithResult;
use crate::system::info::{CpuInfo, HardwareDevice, HardwareProfile, MemoryInfo, StorageInfo};
use async_trait::async_trait;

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
    /// Run a full hardware discovery and return an aggregate profile.
    async fn discover_hardware(&self) -> SmithResult<HardwareProfile>;
}

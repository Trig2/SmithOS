//! Data models for system information.
//! All read-only.
//!
//! The v0.1 snapshot models (`HostnameInfo`, `OsInfo`, `CpuInfo`, `MemoryInfo`,
//! `UptimeInfo`, `SystemSnapshot`) are preserved and extended with optional
//! fields. New v0.2 hardware models live below.

use serde::{Deserialize, Serialize};

/// Hostname information.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostnameInfo {
    pub hostname: String,
}

/// Operating system information.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsInfo {
    pub os_type: String,
    pub os_release: String,
    pub os_version: Option<String>,
    pub architecture: String,
}

/// CPU information (where available).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CpuInfo {
    pub vendor_id: Option<String>,
    pub brand: Option<String>,
    pub architecture: Option<String>,
    pub logical_cores: Option<usize>,
    pub physical_cores: Option<usize>,
    pub frequency_mhz: Option<f64>,
    /// CPU capabilities / flags safely discoverable from /proc/cpuinfo.
    pub capabilities: Option<Vec<String>>,
}

/// Memory information.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MemoryInfo {
    pub total_bytes: Option<u64>,
    pub available_bytes: Option<u64>,
    pub used_bytes: Option<u64>,
    pub swap_total_bytes: Option<u64>,
    pub swap_used_bytes: Option<u64>,
}

/// System uptime.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UptimeInfo {
    pub uptime_secs: u64,
}

/// Aggregate system snapshot.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SystemSnapshot {
    pub hostname: Option<HostnameInfo>,
    pub os: Option<OsInfo>,
    pub cpu: Option<CpuInfo>,
    pub memory: Option<MemoryInfo>,
    pub uptime: Option<UptimeInfo>,
}

// v0.2 hardware discovery models
// ---------------------------------------------------------------------------

/// Information about a mounted filesystem.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageInfo {
    pub device: String,
    pub mount_point: String,
    pub filesystem_type: String,
    pub total_bytes: Option<u64>,
    pub available_bytes: Option<u64>,
    pub used_bytes: Option<u64>,
}

/// A block device.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockDevice {
    pub name: String,
    pub size_bytes: Option<u64>,
    pub model: Option<String>,
    pub removable: Option<bool>,
    pub read_only: Option<bool>,
}

/// A network interface.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkInterface {
    pub name: String,
    pub mac_address: Option<String>,
    pub ipv4_addresses: Vec<String>,
    pub ipv6_addresses: Vec<String>,
    pub oper_state: Option<String>,
    pub speed_mbps: Option<u64>,
    pub mtu: Option<u32>,
}

/// A graphics device.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphicsDevice {
    pub name: Option<String>,
    pub vendor: Option<String>,
    pub pci_id: Option<String>,
    pub driver: Option<String>,
}

/// A hardware device (block, network, graphics, or other).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum HardwareDevice {
    Block(BlockDevice),
    Network(NetworkInterface),
    Graphics(GraphicsDevice),
    Other { name: String, class: Option<String> },
}

/// Aggregate hardware profile produced by a discovery run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardwareProfile {
    pub cpu: CpuInfo,
    pub memory: MemoryInfo,
    pub storage: Vec<StorageInfo>,
    pub devices: Vec<HardwareDevice>,
    pub discovered_at: chrono::DateTime<chrono::Utc>,
}

impl HardwareProfile {
    pub fn new(cpu: CpuInfo, memory: MemoryInfo) -> Self {
        Self {
            cpu,
            memory,
            storage: Vec::new(),
            devices: Vec::new(),
            discovered_at: chrono::Utc::now(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_info_default_is_none() {
        let cpu = CpuInfo::default();
        assert!(cpu.brand.is_none());
        assert!(cpu.capabilities.is_none());
    }

    #[test]
    fn memory_info_default_is_none() {
        let mem = MemoryInfo::default();
        assert!(mem.total_bytes.is_none());
        assert!(mem.swap_total_bytes.is_none());
    }

    #[test]
    fn hardware_profile_new() {
        let profile = HardwareProfile::new(CpuInfo::default(), MemoryInfo::default());
        assert!(profile.storage.is_empty());
        assert!(profile.devices.is_empty());
    }
}

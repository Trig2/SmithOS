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

/// A USB device.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsbDevice {
    pub bus: String,
    pub device: String,
    pub vendor_id: Option<String>,
    pub product_id: Option<String>,
    pub manufacturer: Option<String>,
    pub product: Option<String>,
    pub serial: Option<String>,
}

/// An audio device.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AudioDevice {
    pub name: String,
    pub card: Option<String>,
    pub driver: Option<String>,
}

/// A Bluetooth device.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BluetoothDevice {
    pub name: String,
    pub address: Option<String>,
    pub connected: bool,
    pub paired: bool,
}

/// A printer device.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrinterDevice {
    pub name: String,
    pub status: Option<String>,
    pub uri: Option<String>,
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
    Usb(UsbDevice),
    Audio(AudioDevice),
    Bluetooth(BluetoothDevice),
    Printer(PrinterDevice),
    Other { name: String, class: Option<String> },
}

/// DMI / system board information (read-only from /sys/class/dmi/id).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DmiInfo {
    pub sys_vendor: Option<String>,
    pub product_name: Option<String>,
    pub product_version: Option<String>,
    pub board_vendor: Option<String>,
    pub board_name: Option<String>,
    pub board_version: Option<String>,
    pub bios_vendor: Option<String>,
    pub bios_version: Option<String>,
    pub bios_release_date: Option<String>,
    /// Chassis type (e.g. desktop, laptop).
    pub chassis_type: Option<String>,
}

/// Battery information (read-only from /sys/class/power_supply).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BatteryInfo {
    pub name: String,
    pub status: Option<String>, // Charging, Discharging, Unknown, Full
    pub energy_now_wh: Option<f64>,
    pub energy_full_wh: Option<f64>,
    pub energy_full_design_wh: Option<f64>,
    pub power_now_w: Option<f64>,
    pub voltage_now_v: Option<f64>,
    pub cycle_count: Option<u32>,
    pub present: bool,
}

/// Temperature reading from a hardware monitoring sensor.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TemperatureReading {
    pub sensor: String,
    pub temp_celsius: f64,
    pub temp_max_celsius: Option<f64>,
    pub temp_crit_celsius: Option<f64>,
}

/// Kernel security subsystem status (AppArmor, SELinux, etc.).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct KernelSecurityInfo {
    pub apparmor_enabled: Option<bool>,
    pub apparmor_profiles: Option<u64>,
    pub selinux_enabled: Option<bool>,
    pub selinux_mode: Option<String>,
    pub yama_ptrace_scope: Option<u32>,
}

/// Secure Boot status information.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SecureBootInfo {
    pub secure_boot_enabled: Option<bool>,
    pub platform_mode: Option<String>,
    pub setup_mode: Option<String>,
}

/// Disk encryption (LUKS) status for a device.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskEncryptionInfo {
    pub device: String,
    pub encrypted: bool,
    pub encryption_type: Option<String>,
}

/// Aggregate hardware profile produced by a discovery run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardwareProfile {
    pub cpu: CpuInfo,
    pub memory: MemoryInfo,
    pub storage: Vec<StorageInfo>,
    pub devices: Vec<HardwareDevice>,
    pub dmi: DmiInfo,
    pub batteries: Vec<BatteryInfo>,
    pub temperatures: Vec<TemperatureReading>,
    pub discovered_at: chrono::DateTime<chrono::Utc>,
}

impl HardwareProfile {
    pub fn new(cpu: CpuInfo, memory: MemoryInfo) -> Self {
        Self {
            cpu,
            memory,
            storage: Vec::new(),
            devices: Vec::new(),
            dmi: DmiInfo::default(),
            batteries: Vec::new(),
            temperatures: Vec::new(),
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

//! Data models for system information.
//! All read-only.

pub mod models;

pub use models::{
    AudioDevice, BatteryInfo, BlockDevice, BluetoothDevice, CpuInfo, DiskEncryptionInfo, DmiInfo,
    GraphicsDevice, HardwareDevice, HardwareProfile, HostnameInfo, KernelSecurityInfo, MemoryInfo,
    NetworkInterface, OsInfo, PrinterDevice, SecureBootInfo, StorageInfo, SystemSnapshot,
    TemperatureReading, UptimeInfo, UsbDevice,
};

//! Data models for system information.
//! All read-only.

pub mod models;

pub use models::{
    BlockDevice, CpuInfo, GraphicsDevice, HardwareDevice, HardwareProfile, HostnameInfo,
    MemoryInfo, NetworkInterface, OsInfo, StorageInfo, SystemSnapshot, UptimeInfo,
};

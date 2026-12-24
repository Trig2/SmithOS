//! System awareness interfaces.
//! Focused traits for individual capabilities.

pub mod filesystem;
pub mod hardware;
pub mod monitoring;
pub mod process;
pub mod service;
pub mod system_awareness;

pub use filesystem::FilesystemDiscovery;
pub use filesystem::FilesystemMonitor;
pub use filesystem::FilesystemMonitorConfig;
pub use hardware::HardwareDiscovery;
pub use monitoring::{MonitorConfig, ResourceMonitor};
pub use process::ProcessDiscovery;
pub use process::ProcessMonitor;
pub use process::ProcessMonitorConfig;
pub use service::ServiceDiscovery;
pub use service::ServiceMonitor;
pub use service::ServiceMonitorConfig;
pub use service::ServiceProvider;
pub use system_awareness::SystemAwareness;

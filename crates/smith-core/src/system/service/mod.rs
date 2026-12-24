//! Service awareness.
//! Read-only discovery and monitoring of OS services (initially systemd).
//! Submodules:
//! - `models` - ServiceInfo, ServiceSnapshot, service state enums
//! - `systemd` - systemd D-Bus service provider (behind `systemd` feature)

pub mod event_monitor;
pub mod models;

/// systemd D-Bus service provider.
/// Only available when the `systemd` feature is enabled. When disabled, the
/// `ServiceProvider` trait remains defined but no systemd implementation is
/// compiled in, so SMITH functions normally without systemd/zbus.
#[cfg(feature = "systemd")]
pub mod systemd;

pub use models::{
    ServiceActiveState, ServiceEnablement, ServiceInfo, ServiceLoadState, ServiceSnapshot,
    ServiceSubState,
};

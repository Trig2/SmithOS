//! Filesystem awareness.
//! Read-only discovery and monitoring of mounted filesystems.
//! Submodules:
//! - `models` - FilesystemInfo, FilesystemSnapshot
//! - `collector` - FilesystemCollector (discovery + monitoring)

pub mod collector;
pub mod event_monitor;
pub mod models;

pub use collector::FilesystemCollector;
pub use models::{FilesystemInfo, FilesystemSnapshot};

//! Process awareness.
//! Read-only discovery and monitoring of processes via /proc.
//! Submodules:
//! - `models` - ProcessInfo, ProcessSnapshot, ProcessState
//! - `collector` - ProcessCollector (discovery + monitoring)

pub mod collector;
pub mod event_monitor;
pub mod models;

pub use collector::ProcessCollector;
pub use models::{ProcessInfo, ProcessSnapshot, ProcessState};

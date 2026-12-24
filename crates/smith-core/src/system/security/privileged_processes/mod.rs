//! Privileged process awareness.
//! Read-only discovery of security-relevant process information.
//! Reuses existing process discovery; does not duplicate /proc parsing.
//! Associates Linux capability data with processes by PID.

pub mod collector;
pub mod models;

pub use collector::{associate_capabilities_by_pid, discover_privileged_processes};
pub use models::{
    PrivilegedProcess, PrivilegedProcessDiscoveryOutcome, PrivilegedProcessDiscoveryResult,
    PrivilegedProcessSnapshot,
};

//! Privilege awareness: sudo access and Linux capabilities.
//! All read-only: inspects sudoers files and /proc/<pid>/status.
//! Never executes sudo, never modifies sudoers, never collects passwords.

pub mod capabilities;
pub mod sudo;

pub use capabilities::discover_capabilities;
pub use sudo::discover_sudo_access;

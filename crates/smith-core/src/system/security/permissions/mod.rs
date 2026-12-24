//! Filesystem permission awareness.
//! Read-only permission inspection for explicit paths.

pub mod inspector;

pub use inspector::inspect_permissions;

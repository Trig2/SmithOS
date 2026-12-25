//! Configuration contracts and TOML loading for SMITH OS.
//!
//! This crate is deliberately independent of the runtime and other SMITH
//! subsystems so configuration can be consumed throughout the workspace.

pub mod defaults;
pub mod loader;
pub mod models;

pub use loader::{load_config, load_config_or_default, ConfigError, ConfigResult};
pub use models::*;

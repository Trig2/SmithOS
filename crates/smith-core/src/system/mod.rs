//! System awareness.
//!
//! Read-only interfaces for collecting system information.
//! Submodules:
//! - `collector` - default collectors (v0.1 snapshot + v0.2 hardware)
//! - `filesystem` - filesystem discovery and monitoring
//! - `hardware` - per-category discovery parsing (cpu, memory, storage, devices)
//! - `info` - data models for system information (v0.1 snapshot + v0.2 hardware)
//! - `interfaces` - focused traits (hardware discovery, resource monitoring, process, service, filesystem, network)
//! - `monitoring` - scheduler and threshold evaluation
//! - `network` - network discovery, monitoring, statistics and connectivity
//! - `process` - process discovery and monitoring
//! - `resources` - resource monitors (cpu, memory, swap, disk, load)
//! - `security` - identity, privilege, and permission awareness
//! - `service` - service discovery and monitoring

pub mod collector;
pub mod filesystem;
pub mod hardware;
pub mod info;
pub mod interfaces;
pub mod monitoring;
pub mod network;
pub mod process;
pub mod resources;
pub mod security;
pub mod service;

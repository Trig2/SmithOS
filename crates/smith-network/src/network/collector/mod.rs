//! Network collection.
//! Platform-specific collection of network state.

pub mod address;
pub mod connections;
pub mod connectivity;
pub mod dns;
pub mod interface;
pub mod linux;
pub mod route;
pub mod statistics;

pub use linux::LinuxNetworkCollector;

//! Application services coordinating content discovery and intelligence workflows.

pub mod discovery;

pub use discovery::{ContentDiscoveryService, DiscoveryFailure, DiscoveryReport};

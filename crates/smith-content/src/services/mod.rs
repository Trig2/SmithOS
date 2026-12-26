//! Application services coordinating content discovery and intelligence workflows.

pub mod discovery;\npub mod scheduler;

pub use discovery::{ContentDiscoveryService, DiscoveryFailure, DiscoveryReport};\npub use scheduler::DiscoveryScheduler;

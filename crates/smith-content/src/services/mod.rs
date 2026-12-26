//! Application services coordinating content discovery and intelligence workflows.

pub mod discovery;
pub mod scheduler;

pub use discovery::{ContentDiscoveryService, DiscoveryFailure, DiscoveryReport};
pub use scheduler::DiscoveryScheduler;

//! Application services coordinating content discovery and intelligence workflows.

pub mod discovery;
pub mod interactions;
pub mod scheduler;

pub use discovery::{ContentDiscoveryService, DiscoveryFailure, DiscoveryReport};
pub use interactions::InteractionTrackingService;
pub use scheduler::DiscoveryScheduler;

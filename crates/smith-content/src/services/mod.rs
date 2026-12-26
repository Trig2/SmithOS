//! Application services coordinating content discovery and intelligence workflows.

pub mod discovery;
pub mod interactions;
pub mod interest_learning;
pub mod interest_decay;
pub mod profile_management;
pub mod scheduler;

pub use discovery::{ContentDiscoveryService, DiscoveryFailure, DiscoveryReport};
pub use interactions::InteractionTrackingService;
pub use interest_decay::{InterestDecayPolicy, InterestDecayService};
pub use interest_learning::{
    InteractionSignalPolicy, InteractionSignalWeights, InterestLearningReport,
    InterestLearningService, InterestSignalDraft,
};
pub use profile_management::ProfileManagementService;
pub use scheduler::DiscoveryScheduler;

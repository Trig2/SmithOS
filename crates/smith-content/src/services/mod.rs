//! Application services coordinating content discovery and intelligence workflows.

pub mod discovery;
pub mod interactions;
pub mod interest_learning;
pub mod interest_decay;
pub mod profile_management;
pub mod recommendation_candidates;
pub mod recommendation_generation;
pub mod recommendation_ranking;
pub mod recommendation_scoring;
pub mod scheduler;

pub use discovery::{ContentDiscoveryService, DiscoveryFailure, DiscoveryReport};
pub use interactions::InteractionTrackingService;
pub use interest_decay::{InterestDecayPolicy, InterestDecayService};
pub use interest_learning::{
    InteractionSignalPolicy, InteractionSignalWeights, InterestLearningReport,
    InterestLearningService, InterestSignalDraft,
};
pub use profile_management::ProfileManagementService;
pub use recommendation_generation::{
    RecommendationGenerationPolicy, RecommendationGenerationReport,
    RecommendationGenerationRequest, RecommendationGenerationService,
};
pub use recommendation_candidates::{
    CandidateGenerationPolicy, CandidateGenerationReport, CandidateGenerationRequest,
    RecommendationCandidateService,
};
pub use recommendation_ranking::{
    RankedContent, RecommendationRankingPolicy, RecommendationRankingReport,
    RecommendationRankingService,
};
pub use recommendation_scoring::{RecommendationScorer, RecommendationScoringWeights};
pub use scheduler::DiscoveryScheduler;

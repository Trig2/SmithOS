//! Outbound ports implemented by discovery and persistence adapters.

pub mod content_repository;
pub mod interaction_repository;
pub mod interest_learning_repository;
pub mod interest_signal_repository;
pub mod profile_repository;
pub mod recommendation_repository;
pub mod source_provider;
pub mod source_repository;

pub use content_repository::ContentRepository;
pub use interaction_repository::InteractionRepository;
pub use interest_learning_repository::{
    InterestLearningEvidence, InterestLearningOutcome, InterestLearningRepository,
};
pub use interest_signal_repository::InterestSignalRepository;
pub use profile_repository::{InterestDecayOutcome, ProfileRepository};
pub use recommendation_repository::RecommendationRepository;
pub use source_provider::ContentSourceProvider;
pub use source_repository::SourceRepository;

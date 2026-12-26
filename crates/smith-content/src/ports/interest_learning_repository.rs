use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::{
    domain::{InterestOrigin, SignalPolarity},
    errors::ContentResult,
};

/// One normalized piece of evidence to apply to a dynamic interest.
#[derive(Debug, Clone, PartialEq)]
pub struct InterestLearningEvidence {
    pub interest_description: String,
    pub polarity: SignalPolarity,
    pub strength: f32,
    pub origin: InterestOrigin,
    pub evidence: String,
}

/// Result of one atomic interest-learning operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterestLearningOutcome {
    pub signals_created: usize,
    pub interests_created: usize,
    pub interests_updated: usize,
    pub skipped_personalization_disabled: bool,
    pub already_processed: bool,
}

/// Applies interaction evidence atomically and idempotently for one profile.
#[async_trait]
pub trait InterestLearningRepository: Send + Sync {
    async fn apply_interaction(
        &self,
        profile_id: Uuid,
        interaction_id: Uuid,
        observed_at: DateTime<Utc>,
        evidence: &[InterestLearningEvidence],
    ) -> ContentResult<InterestLearningOutcome>;
}

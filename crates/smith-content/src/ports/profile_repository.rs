use chrono::{DateTime, Utc};
use crate::{domain::ContentProfile, errors::ContentResult};
use async_trait::async_trait;
use uuid::Uuid;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InterestDecayOutcome {
    pub interests_processed: usize,
    pub interests_decayed: usize,
    pub interests_deactivated: usize,
    pub explicit_interests_protected: usize,
    pub skipped_personalization_disabled: bool,
}

#[async_trait]
pub trait ProfileRepository: Send + Sync {
    async fn get(&self, profile_id: Uuid) -> ContentResult<Option<ContentProfile>>;
    async fn save(&self, profile: &ContentProfile) -> ContentResult<()>;
    async fn delete(&self, profile_id: Uuid) -> ContentResult<bool>;

    /// Applies elapsed-time confidence decay atomically for one profile.
    async fn decay_interests(
        &self,
        profile_id: Uuid,
        now: DateTime<Utc>,
        half_life_seconds: u64,
        inactivity_seconds: u64,
        inactive_confidence_threshold: f32,
    ) -> ContentResult<InterestDecayOutcome>;
}

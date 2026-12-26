//! Deterministic, time-based confidence decay for inferred interests.

use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use uuid::Uuid;

use crate::{
    errors::{ContentError, ContentResult},
    ports::{InterestDecayOutcome, ProfileRepository},
};

/// Controls how quickly inferred interests lose confidence when not reinforced.
#[derive(Debug, Clone, PartialEq)]
pub struct InterestDecayPolicy {
    /// Confidence is halved after this many seconds without reinforcement.
    pub half_life_seconds: u64,
    /// An interest must be this inactive before it can be deactivated.
    pub inactivity_seconds: u64,
    /// An inactive interest is deactivated only when confidence is at or below this value.
    pub inactive_confidence_threshold: f32,
}

impl Default for InterestDecayPolicy {
    fn default() -> Self {
        Self {
            half_life_seconds: Duration::days(30).num_seconds() as u64,
            inactivity_seconds: Duration::days(90).num_seconds() as u64,
            inactive_confidence_threshold: 0.15,
        }
    }
}

impl InterestDecayPolicy {
    pub fn validate(&self) -> ContentResult<()> {
        if self.half_life_seconds == 0 || self.inactivity_seconds == 0 {
            return Err(ContentError::Configuration(
                "interest decay durations must be greater than zero".into(),
            ));
        }
        if !self.inactive_confidence_threshold.is_finite()
            || !(0.0..=1.0).contains(&self.inactive_confidence_threshold)
        {
            return Err(ContentError::Configuration(
                "inactive confidence threshold must be between 0.0 and 1.0".into(),
            ));
        }
        Ok(())
    }
}

/// Applies decay through the repository's atomic profile operation.
pub struct InterestDecayService {
    repository: Arc<dyn ProfileRepository>,
    policy: InterestDecayPolicy,
}

impl InterestDecayService {
    pub fn new(
        repository: Arc<dyn ProfileRepository>,
        policy: InterestDecayPolicy,
    ) -> ContentResult<Self> {
        policy.validate()?;
        Ok(Self { repository, policy })
    }

    /// Uses the current UTC time. Prefer `decay_profile_at` in deterministic tests.
    pub async fn decay_profile(&self, profile_id: Uuid) -> ContentResult<InterestDecayOutcome> {
        self.decay_profile_at(profile_id, Utc::now()).await
    }

    /// Applies only the elapsed time since each interest's last decay timestamp.
    pub async fn decay_profile_at(
        &self,
        profile_id: Uuid,
        now: DateTime<Utc>,
    ) -> ContentResult<InterestDecayOutcome> {
        self.repository
            .decay_interests(
                profile_id,
                now,
                self.policy.half_life_seconds,
                self.policy.inactivity_seconds,
                self.policy.inactive_confidence_threshold,
            )
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        domain::{ContentProfile, Interest, InterestOrigin},
        ports::ProfileRepository,
        storage::{SqliteDatabase, SqliteProfileRepository},
    };
    use std::time::Duration as StdDuration;

    fn run_async(test: impl std::future::Future<Output = ()>) {
        tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(test);
    }

    #[test]
    fn defaults_are_valid_and_invalid_policies_are_rejected() {
        assert!(InterestDecayPolicy::default().validate().is_ok());
        assert!(InterestDecayPolicy {
            half_life_seconds: 0,
            ..InterestDecayPolicy::default()
        }.validate().is_err());
        assert!(InterestDecayPolicy {
            inactive_confidence_threshold: f32::NAN,
            ..InterestDecayPolicy::default()
        }.validate().is_err());
    }

    #[test]
    fn decay_is_time_based_idempotent_and_preserves_explicit_interests() {
        run_async(async {
            let database = SqliteDatabase::open(":memory:", StdDuration::from_secs(1)).unwrap();
            let repository = Arc::new(SqliteProfileRepository::new(database));
            let base = Utc::now();
            let mut profile = ContentProfile::default();

            let mut inferred = Interest::new(
                "systems programming",
                InterestOrigin::InferredFromInteraction { interaction_id: Uuid::new_v4() },
            );
            inferred.confidence = 0.8;
            inferred.first_observed_at = base - Duration::days(60);
            inferred.last_observed_at = base - Duration::days(60);
            inferred.last_decay_at = base - Duration::days(30);

            let mut explicit = Interest::new("Rust", InterestOrigin::ExplicitUser);
            explicit.confidence = 1.0;
            explicit.last_decay_at = base - Duration::days(30);

            profile.interests = vec![inferred.clone(), explicit.clone()];
            repository.save(&profile).await.unwrap();

            let policy = InterestDecayPolicy {
                half_life_seconds: Duration::days(30).num_seconds() as u64,
                inactivity_seconds: Duration::days(90).num_seconds() as u64,
                inactive_confidence_threshold: 0.15,
            };
            let service = InterestDecayService::new(repository.clone(), policy).unwrap();

            let first = service.decay_profile_at(profile.id, base).await.unwrap();
            assert_eq!(first.interests_processed, 1);
            assert_eq!(first.interests_decayed, 1);
            assert_eq!(first.explicit_interests_protected, 1);

            let updated = repository.get(profile.id).await.unwrap().unwrap();
            let learned = updated.interests.iter().find(|item| item.id == inferred.id).unwrap();
            let declared = updated.interests.iter().find(|item| item.id == explicit.id).unwrap();
            assert!((learned.confidence - 0.4).abs() < 0.0001);
            assert_eq!(declared.confidence, 1.0);
            assert_eq!(declared.last_decay_at, explicit.last_decay_at);

            let replay = service.decay_profile_at(profile.id, base).await.unwrap();
            assert_eq!(replay.interests_processed, 0);
            assert_eq!(replay.interests_decayed, 0);
        });
    }

    #[test]
    fn disabled_personalization_skips_decay_without_mutating_interests() {
        run_async(async {
            let database = SqliteDatabase::open(":memory:", StdDuration::from_secs(1)).unwrap();
            let repository = Arc::new(SqliteProfileRepository::new(database));
            let now = Utc::now();
            let mut profile = ContentProfile {
                personalization_enabled: false,
                ..ContentProfile::default()
            };
            let mut interest = Interest::new(
                "systems",
                InterestOrigin::InferredFromInteraction { interaction_id: Uuid::new_v4() },
            );
            interest.confidence = 0.8;
            interest.last_decay_at = now - Duration::days(30);
            profile.interests.push(interest.clone());
            repository.save(&profile).await.unwrap();

            let service = InterestDecayService::new(
                repository.clone(),
                InterestDecayPolicy::default(),
            ).unwrap();
            let outcome = service.decay_profile_at(profile.id, now).await.unwrap();

            assert!(outcome.skipped_personalization_disabled);
            assert_eq!(outcome.interests_processed, 0);
            let stored = repository.get(profile.id).await.unwrap().unwrap();
            assert_eq!(stored.interests[0], interest);
        });
    }

    #[test]
    fn deactivates_only_old_low_confidence_interests() {
        run_async(async {
            let database = SqliteDatabase::open(":memory:", StdDuration::from_secs(1)).unwrap();
            let repository = Arc::new(SqliteProfileRepository::new(database));
            let now = Utc::now();
            let mut profile = ContentProfile::default();

            let mut stale = Interest::new(
                "old topic",
                InterestOrigin::InferredFromInteraction { interaction_id: Uuid::new_v4() },
            );
            stale.confidence = 0.1;
            stale.last_observed_at = now - Duration::days(120);
            stale.last_decay_at = now - Duration::days(1);

            let mut recent = Interest::new(
                "recent topic",
                InterestOrigin::InferredFromInteraction { interaction_id: Uuid::new_v4() },
            );
            recent.confidence = 0.1;
            recent.last_observed_at = now - Duration::days(2);
            recent.last_decay_at = now - Duration::days(1);

            profile.interests = vec![stale.clone(), recent.clone()];
            repository.save(&profile).await.unwrap();

            let service = InterestDecayService::new(
                repository.clone(),
                InterestDecayPolicy::default(),
            ).unwrap();
            let result = service.decay_profile_at(profile.id, now).await.unwrap();
            assert_eq!(result.interests_deactivated, 1);

            let updated = repository.get(profile.id).await.unwrap().unwrap();
            assert!(!updated.interests.iter().find(|item| item.id == stale.id).unwrap().active);
            assert!(updated.interests.iter().find(|item| item.id == recent.id).unwrap().active);
        });
    }
}

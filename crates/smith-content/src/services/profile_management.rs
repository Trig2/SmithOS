//! User-facing controls for inspecting and managing content personalization profiles.

use std::sync::Arc;

use chrono::Utc;
use uuid::Uuid;

use crate::{
    domain::{ContentProfile, Interest, InterestOrigin},
    errors::{ContentError, ContentResult},
    ports::ProfileRepository,
};

/// Manages explicit preferences and user controls for a content profile.
pub struct ProfileManagementService {
    profiles: Arc<dyn ProfileRepository>,
}

impl ProfileManagementService {
    pub fn new(profiles: Arc<dyn ProfileRepository>) -> Self {
        Self { profiles }
    }

    /// Returns a profile without creating one as a side effect.
    pub async fn get_profile(&self, profile_id: Uuid) -> ContentResult<Option<ContentProfile>> {
        self.profiles.get(profile_id).await
    }

    /// Enables or disables all interest-based personalization for this profile.
    pub async fn set_personalization_enabled(
        &self,
        profile_id: Uuid,
        enabled: bool,
    ) -> ContentResult<ContentProfile> {
        let mut profile = self.load_or_default(profile_id).await?;
        profile.personalization_enabled = enabled;
        self.persist(profile).await
    }

    /// Controls exploratory recommendations independently of personalization.
    pub async fn set_exploration_enabled(
        &self,
        profile_id: Uuid,
        enabled: bool,
    ) -> ContentResult<ContentProfile> {
        let mut profile = self.load_or_default(profile_id).await?;
        profile.exploration_enabled = enabled;
        self.persist(profile).await
    }

    /// Adds or confirms a user-declared interest.
    ///
    /// An explicit preference takes precedence over inferred or contextual
    /// evidence with the same normalized description.
    pub async fn set_explicit_interest(
        &self,
        profile_id: Uuid,
        description: &str,
    ) -> ContentResult<ContentProfile> {
        let description = normalize_description(description)?;
        let mut profile = self.load_or_default(profile_id).await?;

        if let Some(interest) = profile.interests.iter_mut().find(|interest| {
            normalize_for_match(&interest.description) == normalize_for_match(&description)
        }) {
            interest.description = description;
            interest.origin = InterestOrigin::ExplicitUser;
            interest.confidence = 1.0;
            interest.active = true;
            interest.last_observed_at = Utc::now();
        } else {
            let mut interest = Interest::new(description, InterestOrigin::ExplicitUser);
            interest.confidence = 1.0;
            profile.interests.push(interest);
        }

        self.persist(profile).await
    }

    /// Corrects an existing interest's description and marks the correction explicit.
    pub async fn correct_interest(
        &self,
        profile_id: Uuid,
        interest_id: Uuid,
        corrected_description: &str,
    ) -> ContentResult<ContentProfile> {
        let corrected_description = normalize_description(corrected_description)?;
        let mut profile = self.load_or_default(profile_id).await?;

        let duplicate = profile.interests.iter().any(|interest| {
            interest.id != interest_id
                && normalize_for_match(&interest.description)
                    == normalize_for_match(&corrected_description)
        });
        if duplicate {
            return Err(ContentError::InvalidProfile(
                "another interest already uses that description".into(),
            ));
        }

        let interest = profile.interests.iter_mut()
            .find(|interest| interest.id == interest_id)
            .ok_or_else(|| ContentError::NotFound {
                entity: "interest",
                id: interest_id.to_string(),
            })?;

        interest.description = corrected_description;
        interest.origin = InterestOrigin::ExplicitUser;
        interest.confidence = 1.0;
        interest.active = true;
        interest.last_observed_at = Utc::now();

        self.persist(profile).await
    }

    /// Removes an interest. Its associated evidence is removed by the repository's
    /// foreign-key cascade, while the rest of the profile remains intact.
    pub async fn remove_interest(
        &self,
        profile_id: Uuid,
        interest_id: Uuid,
    ) -> ContentResult<bool> {
        let Some(mut profile) = self.profiles.get(profile_id).await? else {
            return Ok(false);
        };
        let original_len = profile.interests.len();
        profile.interests.retain(|interest| interest.id != interest_id);
        if profile.interests.len() == original_len {
            return Ok(false);
        }
        self.persist(profile).await?;
        Ok(true)
    }

    /// Resets profile controls and removes all explicit, inferred, and contextual
    /// interests. The profile identity remains stable.
    pub async fn reset_profile(&self, profile_id: Uuid) -> ContentResult<ContentProfile> {
        let mut profile = self.load_or_default(profile_id).await?;
        profile.interests.clear();
        profile.personalization_enabled = true;
        profile.exploration_enabled = true;
        self.persist(profile).await
    }

    async fn load_or_default(&self, profile_id: Uuid) -> ContentResult<ContentProfile> {
        Ok(self.profiles.get(profile_id).await?.unwrap_or_else(|| ContentProfile {
            id: profile_id,
            ..ContentProfile::default()
        }))
    }

    async fn persist(&self, mut profile: ContentProfile) -> ContentResult<ContentProfile> {
        profile.updated_at = Utc::now();
        self.profiles.save(&profile).await?;
        Ok(profile)
    }
}

fn normalize_description(description: &str) -> ContentResult<String> {
    let normalized = description.split_whitespace().collect::<Vec<_>>().join(" ");
    if normalized.is_empty() {
        return Err(ContentError::InvalidProfile(
            "interest description cannot be empty".into(),
        ));
    }
    if normalized.chars().count() > 512 {
        return Err(ContentError::InvalidProfile(
            "interest description cannot exceed 512 characters".into(),
        ));
    }
    Ok(normalized)
}

fn normalize_for_match(description: &str) -> String {
    description.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        domain::{InterestOrigin, SignalPolarity},
        ports::{InterestSignalRepository, ProfileRepository},
        storage::{SqliteDatabase, SqliteInterestSignalRepository, SqliteProfileRepository},
    };
    use std::{sync::Arc, time::Duration};

    async fn setup() -> (
        ProfileManagementService,
        SqliteProfileRepository,
        SqliteInterestSignalRepository,
    ) {
        let database = SqliteDatabase::open(":memory:", Duration::from_secs(1)).unwrap();
        let profiles = SqliteProfileRepository::new(database.clone());
        let signals = SqliteInterestSignalRepository::new(database);
        (
            ProfileManagementService::new(Arc::new(profiles.clone())),
            profiles,
            signals,
        )
    }

    #[tokio::test]
    async fn explicit_preferences_override_inferred_interests() {
        let (service, profiles, _,) = setup().await;
        let profile_id = Uuid::new_v4();
        let mut profile = ContentProfile { id: profile_id, ..ContentProfile::default() };
        let mut inferred = Interest::new(
            "rust programming",
            InterestOrigin::InferredFromInteraction { interaction_id: Uuid::new_v4() },
        );
        inferred.confidence = 0.42;
        profile.interests.push(inferred);
        profiles.save(&profile).await.unwrap();

        let updated = service.set_explicit_interest(profile_id, " Rust   Programming ").await.unwrap();
        assert_eq!(updated.interests.len(), 1);
        assert_eq!(updated.interests[0].origin, InterestOrigin::ExplicitUser);
        assert_eq!(updated.interests[0].confidence, 1.0);
        assert_eq!(updated.interests[0].description, "Rust Programming");
    }

    #[tokio::test]
    async fn controls_can_be_changed_independently() {
        let (service, _, _) = setup().await;
        let profile_id = Uuid::new_v4();

        let profile = service.set_personalization_enabled(profile_id, false).await.unwrap();
        assert!(!profile.personalization_enabled);
        assert!(profile.exploration_enabled);

        let profile = service.set_exploration_enabled(profile_id, false).await.unwrap();
        assert!(!profile.personalization_enabled);
        assert!(!profile.exploration_enabled);
    }

    #[tokio::test]
    async fn corrections_are_explicit_and_reject_duplicate_descriptions() {
        let (service, _, _) = setup().await;
        let profile_id = Uuid::new_v4();
        let profile = service.set_explicit_interest(profile_id, "Rust").await.unwrap();
        let rust_id = profile.interests[0].id;
        let profile = service.set_explicit_interest(profile_id, "Python").await.unwrap();
        let python_id = profile.interests.iter().find(|interest| interest.description == "Python").unwrap().id;

        let corrected = service.correct_interest(profile_id, rust_id, "Rust systems programming").await.unwrap();
        assert_eq!(corrected.interests.iter().find(|interest| interest.id == rust_id).unwrap().origin, InterestOrigin::ExplicitUser);
        assert!(service.correct_interest(profile_id, python_id, "rust systems programming").await.is_err());
        assert!(service.correct_interest(profile_id, Uuid::new_v4(), "Unknown").await.is_err());
    }

    #[tokio::test]
    async fn removing_interest_also_removes_its_evidence() {
        let (service, _, signals) = setup().await;
        let profile_id = Uuid::new_v4();
        let profile = service.set_explicit_interest(profile_id, "Rust").await.unwrap();
        let interest_id = profile.interests[0].id;
        let signal = crate::domain::InterestSignal::new(
            interest_id,
            SignalPolarity::Positive,
            1.0,
            InterestOrigin::ExplicitUser,
        ).unwrap();
        signals.record(&signal).await.unwrap();

        assert!(service.remove_interest(profile_id, interest_id).await.unwrap());
        assert!(!service.remove_interest(profile_id, interest_id).await.unwrap());
        assert!(signals.list_recent(10).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn reset_clears_interests_and_restores_default_controls() {
        let (service, _, _) = setup().await;
        let profile_id = Uuid::new_v4();
        service.set_personalization_enabled(profile_id, false).await.unwrap();
        service.set_exploration_enabled(profile_id, false).await.unwrap();
        service.set_explicit_interest(profile_id, "Rust").await.unwrap();

        let reset = service.reset_profile(profile_id).await.unwrap();
        assert_eq!(reset.id, profile_id);
        assert!(reset.interests.is_empty());
        assert!(reset.personalization_enabled);
        assert!(reset.exploration_enabled);
    }

    #[tokio::test]
    async fn rejects_empty_and_oversized_interest_descriptions() {
        let (service, _, _) = setup().await;
        let profile_id = Uuid::new_v4();
        assert!(service.set_explicit_interest(profile_id, "  ").await.is_err());
        assert!(service.set_explicit_interest(profile_id, &"x".repeat(513)).await.is_err());
    }
}

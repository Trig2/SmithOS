//! Deterministic mapping from recorded interactions to interest evidence.

use std::{collections::HashSet, sync::Arc};

use uuid::Uuid;

use crate::{
    domain::{
        ContentInteraction, ContentItem, InterestOrigin, InteractionKind,
        InteractionProvenance, SignalPolarity,
    },
    errors::{ContentError, ContentResult},
    ports::{InterestLearningEvidence, InterestLearningRepository},
};

/// A category-level signal before it is associated with a persisted interest.
///
/// Keeping this intermediate value independent of a profile lets the policy
/// remain deterministic and easy to test without mutating user data.
#[derive(Debug, Clone, PartialEq)]
pub struct InterestSignalDraft {
    pub interest_description: String,
    pub polarity: SignalPolarity,
    pub strength: f32,
    pub origin: InterestOrigin,
    pub evidence: String,
}

/// Configurable strengths for interaction-derived evidence.
#[derive(Debug, Clone, PartialEq)]
pub struct InteractionSignalWeights {
    pub opened: f32,
    pub read_base: f32,
    pub read_bonus_per_minute: f32,
    pub read_max: f32,
    pub completed: f32,
    pub saved: f32,
    pub shared: f32,
    pub searched: f32,
    pub skipped: f32,
    pub not_interested: f32,
    pub explicitly_requested: f32,
}

impl Default for InteractionSignalWeights {
    fn default() -> Self {
        Self {
            opened: 0.10,
            read_base: 0.15,
            read_bonus_per_minute: 0.08,
            read_max: 0.75,
            completed: 0.85,
            saved: 0.95,
            shared: 0.75,
            searched: 0.65,
            skipped: 0.20,
            not_interested: 1.0,
            explicitly_requested: 0.90,
        }
    }
}

impl InteractionSignalWeights {
    pub fn validate(&self) -> Result<(), &'static str> {
        let values = [
            self.opened,
            self.read_base,
            self.read_bonus_per_minute,
            self.read_max,
            self.completed,
            self.saved,
            self.shared,
            self.searched,
            self.skipped,
            self.not_interested,
            self.explicitly_requested,
        ];
        if values.iter().any(|value| !value.is_finite() || !(0.0..=1.0).contains(value)) {
            return Err("interaction signal weights must be finite values between 0.0 and 1.0");
        }
        if self.read_max < self.read_base {
            return Err("read_max cannot be lower than read_base");
        }
        Ok(())
    }
}

/// Maps engagement events to explainable category-level evidence.
///
/// This policy does not create or update interests, persist signals, or
/// interpret content as belonging to a predefined taxonomy.
#[derive(Debug, Clone, Default)]
pub struct InteractionSignalPolicy {
    weights: InteractionSignalWeights,
}

impl InteractionSignalPolicy {
    pub fn new(weights: InteractionSignalWeights) -> Result<Self, &'static str> {
        weights.validate()?;
        Ok(Self { weights })
    }

    pub fn weights(&self) -> &InteractionSignalWeights {
        &self.weights
    }

    /// Produce one draft per unique, non-empty category on the content item.
    ///
    /// Category matching is case-insensitive for deduplication, while the
    /// first category's trimmed spelling is retained for display.
    pub fn map_interaction(
        &self,
        interaction: &ContentInteraction,
        content: &ContentItem,
    ) -> Vec<InterestSignalDraft> {
        let Some((polarity, strength)) = self.signal_strength(interaction) else {
            return Vec::new();
        };

        if strength <= 0.0 {
            return Vec::new();
        }

        let origin = match &interaction.provenance {
            InteractionProvenance::AuthorizedContext { source } => {
                InterestOrigin::AuthorizedContext {
                    source: source.clone(),
                }
            }
            InteractionProvenance::SystemGenerated => return Vec::new(),
            InteractionProvenance::ExplicitUserAction
            | InteractionProvenance::PassiveObservation { .. } => {
                InterestOrigin::InferredFromInteraction {
                    interaction_id: interaction.id,
                }
            }
        };

        let evidence = format!(
            "interaction:{};duration_secs={}",
            interaction_kind_name(interaction.kind),
            interaction.duration_secs.unwrap_or(0)
        );

        let mut seen = HashSet::new();
        content
            .categories
            .iter()
            .filter_map(|category| {
                let label = category.label.trim();
                if label.is_empty() || !seen.insert(label.to_lowercase()) {
                    return None;
                }

                Some(InterestSignalDraft {
                    interest_description: label.to_owned(),
                    polarity,
                    strength,
                    origin: origin.clone(),
                    evidence: evidence.clone(),
                })
            })
            .collect()
    }

    fn signal_strength(
        &self,
        interaction: &ContentInteraction,
    ) -> Option<(SignalPolarity, f32)> {
        use InteractionKind as Kind;
        use SignalPolarity::{Negative, Positive};

        let (polarity, strength) = match interaction.kind {
            Kind::Impression => return None,
            Kind::Opened => (Positive, self.weights.opened),
            Kind::Read => {
                let minutes = interaction.duration_secs.unwrap_or(0) as f32 / 60.0;
                let strength = (self.weights.read_base
                    + minutes * self.weights.read_bonus_per_minute)
                    .min(self.weights.read_max);
                (Positive, strength)
            }
            Kind::Completed => (Positive, self.weights.completed),
            Kind::Saved => (Positive, self.weights.saved),
            Kind::Shared => (Positive, self.weights.shared),
            Kind::Searched => (Positive, self.weights.searched),
            Kind::Skipped => (Negative, self.weights.skipped),
            Kind::NotInterested => (Negative, self.weights.not_interested),
            Kind::ExplicitlyRequested => (Positive, self.weights.explicitly_requested),
        };

        Some((polarity, strength))
    }
}

/// Result of applying one interaction to a user's interest profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterestLearningReport {
    pub profile_id: Uuid,
    pub signals_created: usize,
    pub interests_created: usize,
    pub interests_updated: usize,
    pub skipped_personalization_disabled: bool,
    pub already_processed: bool,
}

/// Converts deterministic evidence drafts into one atomic repository operation.
pub struct InterestLearningService {
    repository: Arc<dyn InterestLearningRepository>,
    policy: InteractionSignalPolicy,
}

impl InterestLearningService {
    pub fn new(
        repository: Arc<dyn InterestLearningRepository>,
        policy: InteractionSignalPolicy,
    ) -> Self {
        Self { repository, policy }
    }

    /// Learn from an interaction and the content categories associated with it.
    pub async fn learn_from_interaction(
        &self,
        profile_id: Uuid,
        interaction: &ContentInteraction,
        content: &ContentItem,
    ) -> ContentResult<InterestLearningReport> {
        if interaction.content_id != content.id {
            return Err(ContentError::InvalidContent(
                "interaction content ID does not match the supplied content item".into(),
            ));
        }

        let evidence = self.policy.map_interaction(interaction, content)
            .into_iter()
            .map(|draft| InterestLearningEvidence {
                interest_description: draft.interest_description,
                polarity: draft.polarity,
                strength: draft.strength,
                origin: draft.origin,
                evidence: draft.evidence,
            })
            .collect::<Vec<_>>();

        let outcome = self.repository.apply_interaction(
            profile_id,
            interaction.id,
            interaction.occurred_at,
            &evidence,
        ).await?;

        Ok(InterestLearningReport {
            profile_id,
            signals_created: outcome.signals_created,
            interests_created: outcome.interests_created,
            interests_updated: outcome.interests_updated,
            skipped_personalization_disabled: outcome.skipped_personalization_disabled,
            already_processed: outcome.already_processed,
        })
    }
}

fn interaction_kind_name(kind: InteractionKind) -> &'static str {
    use InteractionKind as Kind;
    match kind {
        Kind::Impression => "impression",
        Kind::Opened => "opened",
        Kind::Read => "read",
        Kind::Completed => "completed",
        Kind::Saved => "saved",
        Kind::Shared => "shared",
        Kind::Searched => "searched",
        Kind::Skipped => "skipped",
        Kind::NotInterested => "not_interested",
        Kind::ExplicitlyRequested => "explicitly_requested",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ports::{InterestSignalRepository, ProfileRepository},
        domain::{
            CategoryOrigin, ContentCategory, ContentProfile, ContentType, Interest,
            InterestOrigin,
        },
        storage::{SqliteDatabase, SqliteInterestLearningRepository, SqliteInterestSignalRepository, SqliteProfileRepository},
    };
    use std::{sync::Arc, time::Duration};
    use uuid::Uuid;

    fn content_with_categories(labels: &[&str]) -> ContentItem {
        let mut content = ContentItem::new(
            Uuid::new_v4(),
            "https://example.test/item",
            "A test item",
            ContentType::Article,
        );
        content.categories = labels
            .iter()
            .map(|label| ContentCategory::new(*label, CategoryOrigin::Provider))
            .collect();
        content
    }

    fn interaction(kind: InteractionKind) -> ContentInteraction {
        ContentInteraction::new(
            Uuid::new_v4(),
            kind,
            InteractionProvenance::ExplicitUserAction,
        )
    }

    #[test]
    fn defaults_are_valid_and_weights_are_bounded() {
        assert!(InteractionSignalWeights::default().validate().is_ok());
        assert!(InteractionSignalPolicy::default().weights().validate().is_ok());
    }

    #[test]
    fn rejects_invalid_weights_and_inconsistent_read_bounds() {
        let invalid = InteractionSignalWeights {
            opened: f32::NAN,
            ..InteractionSignalWeights::default()
        };
        assert!(InteractionSignalPolicy::new(invalid).is_err());

        let invalid = InteractionSignalWeights {
            read_base: 0.8,
            read_max: 0.5,
            ..InteractionSignalWeights::default()
        };
        assert!(InteractionSignalPolicy::new(invalid).is_err());
    }

    #[test]
    fn opened_is_weak_positive_evidence() {
        let content = content_with_categories(&["Rust"]);
        let event = interaction(InteractionKind::Opened);
        let signals = InteractionSignalPolicy::default().map_interaction(&event, &content);

        assert_eq!(signals.len(), 1);
        assert_eq!(signals[0].polarity, SignalPolarity::Positive);
        assert_eq!(signals[0].strength, 0.10);
        assert_eq!(
            signals[0].origin,
            InterestOrigin::InferredFromInteraction {
                interaction_id: event.id
            }
        );
    }

    #[test]
    fn read_strength_increases_with_duration_and_is_capped() {
        let content = content_with_categories(&["systems"]);
        let policy = InteractionSignalPolicy::default();

        let mut short_read = interaction(InteractionKind::Read);
        short_read.duration_secs = Some(30);
        let mut long_read = short_read.clone();
        long_read.duration_secs = Some(3_600);

        let short = policy.map_interaction(&short_read, &content);
        let long = policy.map_interaction(&long_read, &content);

        assert!(long[0].strength > short[0].strength);
        assert_eq!(long[0].strength, policy.weights().read_max);
    }

    #[test]
    fn negative_feedback_produces_negative_evidence() {
        let content = content_with_categories(&["machine learning"]);
        let event = interaction(InteractionKind::NotInterested);
        let signals = InteractionSignalPolicy::default().map_interaction(&event, &content);

        assert_eq!(signals[0].polarity, SignalPolarity::Negative);
        assert_eq!(signals[0].strength, 1.0);
    }

    #[test]
    fn saved_and_completed_are_stronger_than_opened() {
        let content = content_with_categories(&["Rust"]);
        let policy = InteractionSignalPolicy::default();

        let opened = policy.map_interaction(&interaction(InteractionKind::Opened), &content);
        let completed = policy.map_interaction(&interaction(InteractionKind::Completed), &content);
        let saved = policy.map_interaction(&interaction(InteractionKind::Saved), &content);

        assert!(completed[0].strength > opened[0].strength);
        assert!(saved[0].strength > completed[0].strength);
    }

    #[test]
    fn impression_and_system_generated_events_do_not_infer_interests() {
        let content = content_with_categories(&["Rust"]);
        let policy = InteractionSignalPolicy::default();

        let impression = policy.map_interaction(&interaction(InteractionKind::Impression), &content);
        let system_event = ContentInteraction::new(
            Uuid::new_v4(),
            InteractionKind::Saved,
            InteractionProvenance::SystemGenerated,
        );

        assert!(impression.is_empty());
        assert!(policy.map_interaction(&system_event, &content).is_empty());
    }

    #[test]
    fn preserves_authorized_context_provenance() {
        let content = content_with_categories(&["distributed systems"]);
        let event = ContentInteraction::new(
            Uuid::new_v4(),
            InteractionKind::Read,
            InteractionProvenance::AuthorizedContext {
                source: "approved_project".into(),
            },
        );
        let signals = InteractionSignalPolicy::default().map_interaction(&event, &content);

        assert_eq!(
            signals[0].origin,
            InterestOrigin::AuthorizedContext {
                source: "approved_project".into()
            }
        );
    }

    #[test]
    fn ignores_empty_and_duplicate_category_labels() {
        let content = content_with_categories(&["Rust", " rust ", "", "Systems"]);
        let signals = InteractionSignalPolicy::default()
            .map_interaction(&interaction(InteractionKind::Saved), &content);

        assert_eq!(
            signals
                .iter()
                .map(|signal| signal.interest_description.as_str())
                .collect::<Vec<_>>(),
            vec!["Rust", "Systems"]
        );
    }

    #[test]
    fn content_without_categories_produces_no_interest_signals() {
        let content = content_with_categories(&[]);
        let signals = InteractionSignalPolicy::default()
            .map_interaction(&interaction(InteractionKind::Saved), &content);

        assert!(signals.is_empty());
    }

    async fn learning_service() -> (
        InterestLearningService,
        SqliteProfileRepository,
        SqliteInterestSignalRepository,
        Uuid,
    ) {
        let database = SqliteDatabase::open(":memory:", Duration::from_secs(1)).unwrap();
        let profiles = SqliteProfileRepository::new(database.clone());
        let signals = SqliteInterestSignalRepository::new(database.clone());
        let profile_id = Uuid::new_v4();
        let learning = SqliteInterestLearningRepository::new(database);
        let service = InterestLearningService::new(
            Arc::new(learning),
            InteractionSignalPolicy::default(),
        );
        (service, profiles, signals, profile_id)
    }

    fn interaction_for(content: &ContentItem, kind: InteractionKind) -> ContentInteraction {
        ContentInteraction::new(
            content.id,
            kind,
            InteractionProvenance::ExplicitUserAction,
        )
    }

    #[test]
    fn creates_and_updates_dynamic_interests_and_persists_evidence() {
        tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(async {
            let (service, profiles, signals, profile_id) = learning_service().await;
            let content = content_with_categories(&["Rust"]);
            let opened = interaction_for(&content, InteractionKind::Opened);
            let first = service.learn_from_interaction(profile_id, &opened, &content).await.unwrap();

            assert_eq!(first.interests_created, 1);
            assert_eq!(first.interests_updated, 0);
            assert_eq!(first.signals_created, 1);

            let mut equivalent_content = content.clone();
            equivalent_content.categories = vec![ContentCategory::new(
                " rust ",
                CategoryOrigin::Provider,
            )];
            let saved = interaction_for(&equivalent_content, InteractionKind::Saved);
            let second = service
                .learn_from_interaction(profile_id, &saved, &equivalent_content)
                .await
                .unwrap();

            assert_eq!(second.interests_created, 0);
            assert_eq!(second.interests_updated, 1);
            assert_eq!(second.signals_created, 1);

            let profile = profiles.get(profile_id).await.unwrap().unwrap();
            assert_eq!(profile.interests.len(), 1);
            assert_eq!(profile.interests[0].positive_evidence_count, 2);
            assert!((profile.interests[0].confidence - 0.955).abs() < 0.0001);
            assert_eq!(signals.list_for_interest(profile.interests[0].id, 10).await.unwrap().len(), 2);
        });
    }

    #[test]
    fn replaying_an_interaction_does_not_apply_evidence_twice() {
        tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(async {
            let (service, profiles, signals, profile_id) = learning_service().await;
            let content = content_with_categories(&["Rust"]);
            let event = interaction_for(&content, InteractionKind::Saved);

            let first = service.learn_from_interaction(profile_id, &event, &content).await.unwrap();
            let replay = service.learn_from_interaction(profile_id, &event, &content).await.unwrap();

            assert_eq!(first.signals_created, 1);
            assert!(!first.already_processed);
            assert_eq!(replay.signals_created, 0);
            assert!(replay.already_processed);
            let profile = profiles.get(profile_id).await.unwrap().unwrap();
            assert_eq!(profile.interests[0].positive_evidence_count, 1);
            assert_eq!(signals.list_recent(10).await.unwrap().len(), 1);
        });
    }

    #[test]
    fn concurrent_replays_apply_evidence_only_once() {
        tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(async {
            let (service, profiles, signals, profile_id) = learning_service().await;
            let content = content_with_categories(&["Rust"]);
            let event = interaction_for(&content, InteractionKind::Saved);

            let (first, second) = tokio::join!(
                service.learn_from_interaction(profile_id, &event, &content),
                service.learn_from_interaction(profile_id, &event, &content),
            );
            let reports = [first.unwrap(), second.unwrap()];
            assert_eq!(reports.iter().filter(|report| report.already_processed).count(), 1);
            assert_eq!(reports.iter().map(|report| report.signals_created).sum::<usize>(), 1);

            let profile = profiles.get(profile_id).await.unwrap().unwrap();
            assert_eq!(profile.interests[0].positive_evidence_count, 1);
            assert_eq!(signals.list_recent(10).await.unwrap().len(), 1);
        });
    }

    #[test]
    fn profile_signals_and_idempotency_record_roll_back_together() {
        tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(async {
            let database = SqliteDatabase::open(":memory:", Duration::from_secs(1)).unwrap();
            let profiles = SqliteProfileRepository::new(database.clone());
            let signals = SqliteInterestSignalRepository::new(database.clone());
            database.lock().unwrap().execute_batch(
                "CREATE TRIGGER reject_learning_signal
                 BEFORE INSERT ON content_interest_signals
                 BEGIN SELECT RAISE(ABORT, 'forced signal failure'); END;"
            ).unwrap();

            let service = InterestLearningService::new(
                Arc::new(SqliteInterestLearningRepository::new(database.clone())),
                InteractionSignalPolicy::default(),
            );
            let profile_id = Uuid::new_v4();
            let content = content_with_categories(&["Rust"]);
            let event = interaction_for(&content, InteractionKind::Saved);

            assert!(service.learn_from_interaction(profile_id, &event, &content).await.is_err());
            assert_eq!(profiles.get(profile_id).await.unwrap(), None);
            assert!(signals.list_recent(10).await.unwrap().is_empty());
            let processed: i64 = database.lock().unwrap().query_row(
                "SELECT COUNT(*) FROM content_processed_learning_interactions",
                [],
                |row| row.get(0),
            ).unwrap();
            assert_eq!(processed, 0);
        });
    }

    #[test]
    fn one_interaction_can_be_learned_by_multiple_profiles() {
        tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(async {
            let (service, profiles, signals, first_profile_id) = learning_service().await;
            let second_profile_id = Uuid::new_v4();
            let content = content_with_categories(&["Rust"]);
            let event = interaction_for(&content, InteractionKind::Saved);

            let first = service.learn_from_interaction(first_profile_id, &event, &content).await.unwrap();
            let second = service.learn_from_interaction(second_profile_id, &event, &content).await.unwrap();

            assert!(!first.already_processed);
            assert!(!second.already_processed);
            let first_profile = profiles.get(first_profile_id).await.unwrap().unwrap();
            let second_profile = profiles.get(second_profile_id).await.unwrap().unwrap();
            assert_eq!(first_profile.interests.len(), 1);
            assert_eq!(second_profile.interests.len(), 1);
            assert_eq!(signals.list_recent(10).await.unwrap().len(), 2);
        });
    }

    #[test]
    fn interactions_without_evidence_do_not_create_empty_profiles() {
        tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(async {
            let (service, profiles, signals, profile_id) = learning_service().await;
            let content = content_with_categories(&[]);
            let event = interaction_for(&content, InteractionKind::Impression);

            let report = service.learn_from_interaction(profile_id, &event, &content).await.unwrap();

            assert_eq!(report.signals_created, 0);
            assert_eq!(profiles.get(profile_id).await.unwrap(), None);
            assert!(signals.list_recent(10).await.unwrap().is_empty());
        });
    }

    #[test]
    fn learning_does_not_replace_an_explicit_interest_origin() {
        tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(async {
            let (service, profiles, _, profile_id) = learning_service().await;
            let mut profile = ContentProfile {
                id: profile_id,
                ..ContentProfile::default()
            };
            let mut explicit = Interest::new("Rust", InterestOrigin::ExplicitUser);
            explicit.confidence = 1.0;
            profile.interests.push(explicit);
            profiles.save(&profile).await.unwrap();

            let content = content_with_categories(&["rust"]);
            for kind in [InteractionKind::Saved, InteractionKind::NotInterested] {
                let event = interaction_for(&content, kind);
                service.learn_from_interaction(profile_id, &event, &content).await.unwrap();
            }

            let updated = profiles.get(profile_id).await.unwrap().unwrap();
            assert_eq!(updated.interests.len(), 1);
            assert_eq!(updated.interests[0].origin, InterestOrigin::ExplicitUser);
            assert_eq!(updated.interests[0].confidence, 1.0);
            assert_eq!(updated.interests[0].positive_evidence_count, 1);
            assert_eq!(updated.interests[0].negative_evidence_count, 1);
        });
    }

    #[test]
    fn disabled_personalization_does_not_change_profile_or_write_signals() {
        tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(async {
            let (service, profiles, signals, profile_id) = learning_service().await;
            let profile = ContentProfile {
                id: profile_id,
                personalization_enabled: false,
                ..ContentProfile::default()
            };
            profiles.save(&profile).await.unwrap();

            let content = content_with_categories(&["Rust"]);
            let event = interaction_for(&content, InteractionKind::Saved);
            let report = service.learn_from_interaction(profile_id, &event, &content).await.unwrap();

            assert!(report.skipped_personalization_disabled);
            assert_eq!(profiles.get(profile_id).await.unwrap(), Some(profile));
            assert!(signals.list_recent(10).await.unwrap().is_empty());
        });
    }

    #[test]
    fn rejects_interactions_for_a_different_content_item() {
        tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(async {
            let (service, profiles, signals, profile_id) = learning_service().await;
            let content = content_with_categories(&["Rust"]);
            let other_content = content_with_categories(&["Python"]);
            let event = interaction_for(&other_content, InteractionKind::Saved);

            assert!(service
                .learn_from_interaction(profile_id, &event, &content)
                .await
                .is_err());
            assert_eq!(profiles.get(profile_id).await.unwrap(), None);
            assert!(signals.list_recent(10).await.unwrap().is_empty());
        });
    }
}

//! Application-level orchestration for generating and persisting recommendations.

use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use uuid::Uuid;

use crate::{
    domain::ContentRecommendation,
    errors::{ContentError, ContentResult},
    ports::{InteractionRepository, ProfileRepository, RecommendationRepository},
};

use super::{
    CandidateGenerationPolicy, CandidateGenerationReport, CandidateGenerationRequest,
    RecommendationCandidateService, RecommendationRankingReport, RecommendationRankingService,
};

const MAX_INTERACTION_HISTORY: usize = 10_000;

/// Controls the amount of recommendation history loaded and persisted per run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecommendationGenerationPolicy {
    /// Maximum number of ranked items persisted by one generation run.
    pub max_recommendations: usize,
    /// Maximum number of recent interactions used to calculate novelty.
    pub interaction_history_limit: usize,
    /// Optional lifetime for generated recommendations.
    pub recommendation_ttl_secs: Option<u64>,
}

impl Default for RecommendationGenerationPolicy {
    fn default() -> Self {
        Self {
            max_recommendations: 10,
            interaction_history_limit: 500,
            recommendation_ttl_secs: Some(7 * 24 * 60 * 60),
        }
    }
}

impl RecommendationGenerationPolicy {
    pub fn validate(&self) -> ContentResult<()> {
        if self.max_recommendations == 0 {
            return Err(ContentError::Configuration(
                "maximum recommendations must be greater than zero".into(),
            ));
        }
        if self.interaction_history_limit == 0
            || self.interaction_history_limit > MAX_INTERACTION_HISTORY
        {
            return Err(ContentError::Configuration(format!(
                "interaction history limit must be between 1 and {MAX_INTERACTION_HISTORY}"
            )));
        }
        if self
            .recommendation_ttl_secs
            .is_some_and(|seconds| seconds > i64::MAX as u64)
        {
            return Err(ContentError::Configuration(
                "recommendation lifetime exceeds the supported time range".into(),
            ));
        }
        Ok(())
    }
}

/// User and candidate exclusions supplied for one generation run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecommendationGenerationRequest {
    /// When absent, ranking runs without a user-specific profile.
    pub profile_id: Option<Uuid>,
    /// Content already shown or explicitly dismissed by the caller.
    pub excluded_content_ids: Vec<Uuid>,
}

/// Result of one recommendation run, including candidate and ranking diagnostics.
#[derive(Debug, Clone, PartialEq)]
pub struct RecommendationGenerationReport {
    pub candidates: CandidateGenerationReport,
    pub ranking: RecommendationRankingReport,
    /// The top recommendations successfully persisted by this run.
    pub recommendations: Vec<ContentRecommendation>,
}

/// Coordinates candidate retrieval, personalization, ranking, and persistence.
///
/// The service deliberately does not implement candidate filtering or scoring;
/// those remain owned by their dedicated services. Persistence is sequential
/// because the repository contract currently exposes single-record writes.
pub struct RecommendationGenerationService {
    candidates: RecommendationCandidateService,
    ranking: RecommendationRankingService,
    profiles: Arc<dyn ProfileRepository>,
    interactions: Arc<dyn InteractionRepository>,
    recommendations: Arc<dyn RecommendationRepository>,
    policy: RecommendationGenerationPolicy,
}

impl RecommendationGenerationService {
    pub fn new(
        candidates: RecommendationCandidateService,
        ranking: RecommendationRankingService,
        profiles: Arc<dyn ProfileRepository>,
        interactions: Arc<dyn InteractionRepository>,
        recommendations: Arc<dyn RecommendationRepository>,
        policy: RecommendationGenerationPolicy,
    ) -> ContentResult<Self> {
        policy.validate()?;
        if policy.max_recommendations > candidates.policy().max_candidates {
            return Err(ContentError::Configuration(
                "maximum recommendations cannot exceed the candidate result limit".into(),
            ));
        }

        Ok(Self {
            candidates,
            ranking,
            profiles,
            interactions,
            recommendations,
            policy,
        })
    }

    pub fn policy(&self) -> &RecommendationGenerationPolicy {
        &self.policy
    }

    pub async fn generate(
        &self,
        request: &RecommendationGenerationRequest,
    ) -> ContentResult<RecommendationGenerationReport> {
        self.generate_at(request, Utc::now()).await
    }

    /// Deterministic-time variant for tests and reproducible scheduled runs.
    pub async fn generate_at(
        &self,
        request: &RecommendationGenerationRequest,
        now: DateTime<Utc>,
    ) -> ContentResult<RecommendationGenerationReport> {
        let candidate_request = CandidateGenerationRequest {
            excluded_content_ids: request.excluded_content_ids.clone(),
        };
        let candidates = self
            .candidates
            .generate_at(&candidate_request, now)
            .await?;

        let profile = match request.profile_id {
            Some(profile_id) => Some(
                self.profiles
                    .get(profile_id)
                    .await?
                    .ok_or_else(|| ContentError::NotFound {
                        entity: "content profile",
                        id: profile_id.to_string(),
                    })?,
            ),
            None => None,
        };

        let recent_interactions = self
            .interactions
            .list_recent(self.policy.interaction_history_limit)
            .await?;

        let ranking = self.ranking.rank_at(
            &candidates.candidates,
            profile.as_ref(),
            &recent_interactions,
            now,
        )?;

        let expires_at = self
            .policy
            .recommendation_ttl_secs
            .map(|seconds| {
                let duration = Duration::try_seconds(seconds as i64).ok_or_else(|| {
                    ContentError::Configuration(
                        "recommendation lifetime exceeds the supported time range".into(),
                    )
                })?;
                now.checked_add_signed(duration).ok_or_else(|| {
                    ContentError::Configuration(
                        "recommendation expiration is outside the supported time range".into(),
                    )
                })
            })
            .transpose()?;

        let mut persisted = Vec::with_capacity(
            self.policy.max_recommendations.min(ranking.ranked.len()),
        );

        for ranked in ranking.ranked.iter().take(self.policy.max_recommendations) {
            let recommendation = ContentRecommendation {
                id: Uuid::new_v4(),
                content_id: ranked.item.id,
                score: ranked.score.total,
                reasons: ranked.reasons.clone(),
                generated_at: now,
                expires_at,
            };
            self.recommendations.save(&recommendation).await?;
            persisted.push(recommendation);
        }

        Ok(RecommendationGenerationReport {
            candidates,
            ranking,
            recommendations: persisted,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        domain::{
            CategoryOrigin, ContentCategory, ContentItem, ContentProfile, ContentSource,
            ContentType, SourceStatus,
        },
        ports::{
            ContentRepository, InteractionRepository, ProfileRepository,
            RecommendationRepository, SourceRepository,
        },
        storage::sqlite::{
            SqliteContentRepository, SqliteDatabase, SqliteInteractionRepository,
            SqliteProfileRepository, SqliteRecommendationRepository, SqliteSourceRepository,
        },
        CandidateGenerationPolicy,
    };
    use std::time::Duration as StdDuration;

    fn run_async(test: impl std::future::Future<Output = ()>) {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(test);
    }

    async fn setup() -> (SqliteDatabase, Arc<SqliteContentRepository>, Uuid) {
        let database =
            SqliteDatabase::open(":memory:", StdDuration::from_secs(1)).unwrap();
        let sources = SqliteSourceRepository::new(database.clone());
        let mut source = ContentSource::new(
            "Recommendation orchestration source",
            "https://example.test",
            "feed",
        );
        source.status = SourceStatus::Active;
        sources.save(&source).await.unwrap();

        (
            database.clone(),
            Arc::new(SqliteContentRepository::new(database)),
            source.id,
        )
    }

    async fn insert_item(
        repository: &SqliteContentRepository,
        source_id: Uuid,
        title: &str,
        category: &str,
        now: DateTime<Utc>,
    ) -> ContentItem {
        let mut item = ContentItem::new(
            source_id,
            format!("https://example.test/{}", title.replace(' ', "-")),
            title,
            ContentType::Article,
        );
        item.discovered_at = now;
        item.updated_at = now;
        item.categories = vec![ContentCategory::new(
            category,
            CategoryOrigin::Provider,
        )];
        repository.insert(&item).await.unwrap();
        item
    }

    fn service(
        database: &SqliteDatabase,
        content: Arc<SqliteContentRepository>,
        policy: RecommendationGenerationPolicy,
    ) -> RecommendationGenerationService {
        let candidates = RecommendationCandidateService::new(
            content as Arc<dyn ContentRepository>,
            CandidateGenerationPolicy::default(),
        )
        .unwrap();
        RecommendationGenerationService::new(
            candidates,
            RecommendationRankingService::default(),
            Arc::new(SqliteProfileRepository::new(database.clone()))
                as Arc<dyn ProfileRepository>,
            Arc::new(SqliteInteractionRepository::new(database.clone()))
                as Arc<dyn InteractionRepository>,
            Arc::new(SqliteRecommendationRepository::new(database.clone()))
                as Arc<dyn RecommendationRepository>,
            policy,
        )
        .unwrap()
    }

    #[test]
    fn rejects_invalid_generation_limits() {
        assert!(
            RecommendationGenerationPolicy {
                max_recommendations: 0,
                ..RecommendationGenerationPolicy::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            RecommendationGenerationPolicy {
                interaction_history_limit: MAX_INTERACTION_HISTORY + 1,
                ..RecommendationGenerationPolicy::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            RecommendationGenerationPolicy {
                recommendation_ttl_secs: Some(u64::MAX),
                ..RecommendationGenerationPolicy::default()
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn generates_explainable_recommendations_and_persists_the_selected_items() {
        run_async(async {
            let (database, content, source_id) = setup().await;
            let now = Utc::now();
            let rust = insert_item(&content, source_id, "Rust systems", "Rust", now).await;
            let python =
                insert_item(&content, source_id, "Python systems", "Python", now).await;
            let excluded =
                insert_item(&content, source_id, "Excluded item", "Other", now).await;

            let mut profile = ContentProfile::default();
            profile.interests.push(crate::domain::Interest::new(
                "Rust",
                crate::domain::InterestOrigin::ExplicitUser,
            ));
            let profile_repository = SqliteProfileRepository::new(database.clone());
            profile_repository.save(&profile).await.unwrap();

            let service = service(
                &database,
                content,
                RecommendationGenerationPolicy {
                    max_recommendations: 2,
                    recommendation_ttl_secs: Some(3_600),
                    ..RecommendationGenerationPolicy::default()
                },
            );
            let report = service
                .generate_at(
                    &RecommendationGenerationRequest {
                        profile_id: Some(profile.id),
                        excluded_content_ids: vec![excluded.id],
                    },
                    now,
                )
                .await
                .unwrap();

            assert_eq!(report.candidates.scanned, 3);
            assert_eq!(report.candidates.eligible_count(), 2);
            assert_eq!(report.ranking.ranked.len(), 2);
            assert_eq!(report.recommendations.len(), 2);
            assert_eq!(report.recommendations[0].content_id, rust.id);
            assert!(report.recommendations[0]
                .reasons
                .contains(&crate::domain::RecommendationReason::ExplicitPreference));
            assert_eq!(
                report.recommendations[0].expires_at,
                Some(now + Duration::seconds(3_600))
            );

            let stored = SqliteRecommendationRepository::new(database)
                .list_recent(10)
                .await
                .unwrap();
            let mut stored_ids = stored.iter().map(|item| item.content_id).collect::<Vec<_>>();
            let mut generated_ids = report
                .recommendations
                .iter()
                .map(|item| item.content_id)
                .collect::<Vec<_>>();
            stored_ids.sort_unstable();
            generated_ids.sort_unstable();
            assert_eq!(stored_ids, generated_ids);
            assert!(stored.iter().all(|item| item.content_id != excluded.id));
            assert!(stored.iter().any(|item| item.content_id == python.id));
        });
    }

    #[test]
    fn rejects_a_requested_profile_that_does_not_exist() {
        run_async(async {
            let (database, content, _) = setup().await;
            let service = service(
                &database,
                content,
                RecommendationGenerationPolicy::default(),
            );
            let missing_profile = Uuid::new_v4();

            let error = service
                .generate_at(
                    &RecommendationGenerationRequest {
                        profile_id: Some(missing_profile),
                        ..RecommendationGenerationRequest::default()
                    },
                    Utc::now(),
                )
                .await
                .unwrap_err();

            assert!(matches!(
                error,
                ContentError::NotFound {
                    entity: "content profile",
                    ..
                }
            ));
        });
    }
}

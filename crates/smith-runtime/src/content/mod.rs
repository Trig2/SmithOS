//! Runtime-facing application boundary for SMITH content discovery.
//!
//! The desktop shell must consume this API rather than constructing content
//! repositories or invoking recommendation internals directly.

use std::{collections::HashMap, sync::Arc};

use chrono::{DateTime, Utc};
use uuid::Uuid;

use smith_content::{
    domain::{
        ContentInteraction, ContentItem, ContentRecommendation, InteractionKind,
        InteractionProvenance,
    },
    errors::ContentResult,
    ports::{
        ContentRepository, InteractionRepository, ProfileRepository,
        RecommendationRepository,
    },
    services::{
        CandidateGenerationPolicy, RankedContent, RecommendationCandidateService,
        RecommendationScoringWeights,
        RecommendationGenerationPolicy, RecommendationGenerationRequest,
        RecommendationGenerationService, RecommendationRankingPolicy,
        RecommendationRankingService, InteractionTrackingService,
    },
};

/// Runtime configuration for the content application boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentApplicationConfig {
    pub candidates: CandidateGenerationPolicy,
    pub ranking: RecommendationRankingPolicy,
    pub generation: RecommendationGenerationPolicy,
}

impl Default for ContentApplicationConfig {
    fn default() -> Self {
        Self {
            candidates: CandidateGenerationPolicy::default(),
            ranking: RecommendationRankingPolicy::default(),
            generation: RecommendationGenerationPolicy::default(),
        }
    }
}

/// A content item paired with the recommendation that placed it in the feed.
#[derive(Debug, Clone, PartialEq)]
pub struct ContentFeedEntry {
    pub item: ContentItem,
    pub recommendation: ContentRecommendation,
}

/// UI-neutral result of generating one personalized content feed.
#[derive(Debug, Clone, PartialEq)]
pub struct ContentFeed {
    pub generated_at: DateTime<Utc>,
    pub entries: Vec<ContentFeedEntry>,
    pub candidates_scanned: usize,
    pub eligible_candidates: usize,
}

/// Application boundary used by runtime transports and desktop adapters.
///
/// This type deliberately exposes domain-level operations and normalized
/// content, while keeping SQLite, candidate filtering, scoring and ranking
/// behind the runtime boundary.
pub struct ContentApplicationService {
    content: Arc<dyn ContentRepository>,
    generation: RecommendationGenerationService,
    interactions: InteractionTrackingService,
}

impl ContentApplicationService {
    pub fn new(
        content: Arc<dyn ContentRepository>,
        profiles: Arc<dyn ProfileRepository>,
        interaction_repository: Arc<dyn InteractionRepository>,
        recommendations: Arc<dyn RecommendationRepository>,
        config: ContentApplicationConfig,
    ) -> ContentResult<Self> {
        let candidates = RecommendationCandidateService::new(
            content.clone(),
            config.candidates,
        )?;
        let ranking = RecommendationRankingService::new(
            RecommendationScoringWeights::default(),
            config.ranking,
        )?;
        let generation = RecommendationGenerationService::new(
            candidates,
            ranking,
            profiles,
            interaction_repository.clone(),
            recommendations,
            config.generation,
        )?;
        let interactions =
            InteractionTrackingService::new(content.clone(), interaction_repository);

        Ok(Self {
            content,
            generation,
            interactions,
        })
    }

    /// Generate, persist and return a feed in recommendation order.
    pub async fn generate_feed(
        &self,
        profile_id: Option<Uuid>,
        excluded_content_ids: Vec<Uuid>,
    ) -> ContentResult<ContentFeed> {
        let report = self
            .generation
            .generate(&RecommendationGenerationRequest {
                profile_id,
                excluded_content_ids,
            })
            .await?;

        let ranked_by_id: HashMap<Uuid, RankedContent> = report
            .ranking
            .ranked
            .into_iter()
            .map(|ranked| (ranked.item.id, ranked))
            .collect();

        let entries = report
            .recommendations
            .into_iter()
            .filter_map(|recommendation| {
                ranked_by_id
                    .get(&recommendation.content_id)
                    .map(|ranked| ContentFeedEntry {
                        item: ranked.item.clone(),
                        recommendation,
                    })
            })
            .collect();

        Ok(ContentFeed {
            generated_at: Utc::now(),
            entries,
            candidates_scanned: report.candidates.scanned,
            eligible_candidates: report.candidates.eligible_count(),
        })
    }

    /// Retrieve a content item by its stable identifier.
    pub async fn get_content(&self, content_id: Uuid) -> ContentResult<Option<ContentItem>> {
        self.content.get(content_id).await
    }

    /// Record an explicit or authorized interaction with known content.
    pub async fn record_interaction(
        &self,
        content_id: Uuid,
        kind: InteractionKind,
        provenance: InteractionProvenance,
        duration_secs: Option<u64>,
        context: Option<String>,
    ) -> ContentResult<ContentInteraction> {
        self.interactions
            .record(content_id, kind, provenance, duration_secs, context)
            .await
    }
}

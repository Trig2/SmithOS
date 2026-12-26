//! Deterministic, explainable ranking and selection of eligible content candidates.

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::{
    domain::{
        ContentInteraction, ContentItem, ContentProfile, InteractionKind, RecommendationFeatures,
        RecommendationReason, RecommendationScoreBreakdown,
    },
    errors::{ContentError, ContentResult},
    processing::assess_quality,
};

use super::{RecommendationScorer, RecommendationScoringWeights};

/// Bounds the time horizon used by freshness scoring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecommendationRankingPolicy {
    pub freshness_half_life_secs: u64,
    pub max_interaction_history: usize,
}

impl Default for RecommendationRankingPolicy {
    fn default() -> Self {
        Self {
            freshness_half_life_secs: 14 * 24 * 60 * 60,
            max_interaction_history: 500,
        }
    }
}

impl RecommendationRankingPolicy {
    pub fn validate(&self) -> ContentResult<()> {
        if self.freshness_half_life_secs == 0 || self.max_interaction_history == 0 {
            return Err(ContentError::Configuration(
                "ranking freshness half-life and interaction history limit must be greater than zero".into(),
            ));
        }
        Ok(())
    }
}

/// A ranked item with its normalized features and explainable score.
#[derive(Debug, Clone, PartialEq)]
pub struct RankedContent {
    pub item: ContentItem,
    pub rank: usize,
    pub features: RecommendationFeatures,
    pub score: RecommendationScoreBreakdown,
    pub reasons: Vec<RecommendationReason>,
}

/// Ranking output retains the number of unique candidates considered.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RecommendationRankingReport {
    pub candidates_considered: usize,
    pub duplicate_candidates_ignored: usize,
    pub ranked: Vec<RankedContent>,
}

/// Ranks eligible candidates without performing retrieval or persistence.
///
/// Diversity is applied greedily: each next selection is scored against the
/// categories already represented in the result. Ties are broken by content
/// UUID, making output stable for identical inputs and timestamps.
pub struct RecommendationRankingService {
    scorer: RecommendationScorer,
    policy: RecommendationRankingPolicy,
}

impl Default for RecommendationRankingService {
    fn default() -> Self {
        Self {
            scorer: RecommendationScorer::default(),
            policy: RecommendationRankingPolicy::default(),
        }
    }
}

impl RecommendationRankingService {
    pub fn new(
        weights: RecommendationScoringWeights,
        policy: RecommendationRankingPolicy,
    ) -> ContentResult<Self> {
        policy.validate()?;
        Ok(Self {
            scorer: RecommendationScorer::new(weights)?,
            policy,
        })
    }

    pub fn policy(&self) -> &RecommendationRankingPolicy {
        &self.policy
    }

    pub fn rank(
        &self,
        candidates: &[ContentItem],
        profile: Option<&ContentProfile>,
        recent_interactions: &[ContentInteraction],
    ) -> ContentResult<RecommendationRankingReport> {
        self.rank_at(candidates, profile, recent_interactions, Utc::now())
    }

    /// Deterministic-time variant for tests and reproducible recommendation runs.
    pub fn rank_at(
        &self,
        candidates: &[ContentItem],
        profile: Option<&ContentProfile>,
        recent_interactions: &[ContentInteraction],
        now: DateTime<Utc>,
    ) -> ContentResult<RecommendationRankingReport> {
        let history = recent_interactions
            .iter()
            .take(self.policy.max_interaction_history)
            .fold(HashMap::<Uuid, InteractionKind>::new(), |mut map, event| {
                map.entry(event.content_id).or_insert(event.kind);
                map
            });

        let mut seen = HashSet::new();
        let mut prepared = Vec::with_capacity(candidates.len());
        let mut duplicate_candidates_ignored = 0;

        for item in candidates {
            if !seen.insert(item.id) {
                duplicate_candidates_ignored += 1;
                continue;
            }

            let relevance = relevance_score(item, profile);
            let freshness = freshness_score(item, now, self.policy.freshness_half_life_secs);
            let quality = assess_quality(item).score as f32 / 100.0;
            let novelty = novelty_score(item, &history);
            let exploration = exploration_score(relevance, novelty, profile);
            let features = RecommendationFeatures {
                relevance,
                freshness,
                quality,
                novelty,
                diversity: 1.0,
                exploration,
            };
            features.validate().map_err(|message| {
                ContentError::InvalidContent(format!("ranking generated invalid features: {message}"))
            })?;
            prepared.push((item.clone(), features));
        }

        let candidates_considered = prepared.len();
        let mut ranked = Vec::with_capacity(candidates_considered);
        let mut selected_categories = Vec::<String>::new();

        while !prepared.is_empty() {
            let mut best_index = 0;
            let mut best_score: Option<RecommendationScoreBreakdown> = None;
            let mut best_features = RecommendationFeatures {
                relevance: 0.0,
                freshness: 0.0,
                quality: 0.0,
                novelty: 0.0,
                diversity: 0.0,
                exploration: 0.0,
            };

            for (index, (item, base_features)) in prepared.iter().enumerate() {
                let mut features = *base_features;
                features.diversity = diversity_score(item, &selected_categories);
                let score = self.scorer.score(features)?;
                let replace = match best_score {
                    None => true,
                    Some(current) => {
                        score.total > current.total
                            || (score.total == current.total
                                && item.id.as_bytes() < prepared[best_index].0.id.as_bytes())
                    }
                };
                if replace {
                    best_index = index;
                    best_score = Some(score);
                    best_features = features;
                }
            }

            let (item, _) = prepared.remove(best_index);
            let score = best_score.expect("a non-empty candidate set always has a best score");
            let reasons = recommendation_reasons(&item, profile, best_features);
            selected_categories.extend(
                item.categories
                    .iter()
                    .map(|category| normalize(&category.label))
                    .filter(|label| !label.is_empty()),
            );
            ranked.push(RankedContent {
                item,
                rank: ranked.len() + 1,
                features: best_features,
                score,
                reasons,
            });
        }

        Ok(RecommendationRankingReport {
            candidates_considered,
            duplicate_candidates_ignored,
            ranked,
        })
    }
}

fn relevance_score(item: &ContentItem, profile: Option<&ContentProfile>) -> f32 {
    let Some(profile) = profile.filter(|profile| profile.personalization_enabled) else {
        return 0.5;
    };

    let active_interests = profile.interests.iter().filter(|interest| interest.active);
    let mut positive: f32 = 0.0;
    let mut negative: f32 = 0.0;
    let mut explicit_match = false;

    for interest in active_interests {
        let similarity = item
            .categories
            .iter()
            .map(|category| text_similarity(&category.label, &interest.description))
            .fold(0.0_f32, f32::max);
        if similarity <= 0.0 {
            continue;
        }

        match &interest.origin {
            crate::domain::InterestOrigin::ExplicitUser => {
                explicit_match = true;
                positive = positive.max(similarity);
            }
            crate::domain::InterestOrigin::InferredFromInteraction { .. }
            | crate::domain::InterestOrigin::AuthorizedContext { .. } => {
                if interest.negative_evidence_count > interest.positive_evidence_count {
                    negative = negative.max(similarity * interest.confidence);
                } else {
                    positive = positive.max(similarity * interest.confidence);
                }
            }
        }
    }

    if explicit_match {
        return 1.0;
    }
    (0.25 + positive * 0.75 - negative * 0.65).clamp(0.0, 1.0)
}

fn freshness_score(item: &ContentItem, now: DateTime<Utc>, half_life_secs: u64) -> f32 {
    let published = item.published_at.unwrap_or(item.discovered_at);
    let age_secs = now.signed_duration_since(published).num_seconds().max(0) as f64;
    2.0_f64.powf(-age_secs / half_life_secs as f64) as f32
}

fn novelty_score(item: &ContentItem, history: &HashMap<Uuid, InteractionKind>) -> f32 {
    match history.get(&item.id) {
        None => 1.0,
        Some(InteractionKind::Impression) => 0.35,
        Some(InteractionKind::Skipped) => 0.15,
        Some(
            InteractionKind::Opened
            | InteractionKind::Read
            | InteractionKind::Completed
            | InteractionKind::Saved
            | InteractionKind::Shared
            | InteractionKind::Searched
            | InteractionKind::NotInterested
            | InteractionKind::ExplicitlyRequested,
        ) => 0.0,
    }
}

fn exploration_score(
    relevance: f32,
    novelty: f32,
    profile: Option<&ContentProfile>,
) -> f32 {
    if profile.is_some_and(|profile| !profile.exploration_enabled) {
        return 0.0;
    }
    // Exploration rewards unseen material, but relevance remains a separate
    // weighted dimension and negative interests still reduce the final score.
    (novelty * (1.0 - relevance * 0.5)).clamp(0.0, 1.0)
}

fn diversity_score(item: &ContentItem, selected_categories: &[String]) -> f32 {
    let labels = item
        .categories
        .iter()
        .map(|category| normalize(&category.label))
        .filter(|label| !label.is_empty())
        .collect::<Vec<_>>();
    if labels.is_empty() || selected_categories.is_empty() {
        return 1.0;
    }
    let overlap = labels
        .iter()
        .filter(|label| selected_categories.iter().any(|selected| selected == *label))
        .count() as f32
        / labels.len() as f32;
    (1.0 - overlap).clamp(0.0, 1.0)
}

fn recommendation_reasons(
    item: &ContentItem,
    profile: Option<&ContentProfile>,
    features: RecommendationFeatures,
) -> Vec<RecommendationReason> {
    let mut reasons = Vec::new();
    if let Some(profile) = profile.filter(|profile| profile.personalization_enabled) {
        for interest in profile.interests.iter().filter(|interest| interest.active) {
            if item.categories.iter().any(|category| {
                text_similarity(&category.label, &interest.description) >= 0.8
            }) {
                if matches!(&interest.origin, crate::domain::InterestOrigin::ExplicitUser) {
                    reasons.push(RecommendationReason::ExplicitPreference);
                } else {
                    reasons.push(RecommendationReason::InterestMatch {
                        interest_id: interest.id,
                        description: interest.description.clone(),
                    });
                }
            }
        }
    }
    if features.freshness >= 0.75 {
        reasons.push(RecommendationReason::FreshContent);
    }
    if features.exploration >= 0.5 {
        reasons.push(RecommendationReason::Exploration);
    }
    if features.diversity >= 0.75 {
        reasons.push(RecommendationReason::Diversity);
    }
    if features.quality >= 0.7 {
        reasons.push(RecommendationReason::EditorialQuality);
    }
    reasons
}

fn text_similarity(left: &str, right: &str) -> f32 {
    let left = tokens(left);
    let right = tokens(right);
    if left.is_empty() || right.is_empty() {
        return 0.0;
    }
    if left == right {
        return 1.0;
    }
    let intersection = left.intersection(&right).count() as f32;
    let union = left.union(&right).count() as f32;
    if union == 0.0 { 0.0 } else { intersection / union }
}

fn tokens(value: &str) -> HashSet<String> {
    normalize(value)
        .split_whitespace()
        .filter(|token| token.len() > 1)
        .map(str::to_owned)
        .collect()
}

fn normalize(value: &str) -> String {
    value
        .chars()
        .flat_map(char::to_lowercase)
        .map(|character| if character.is_alphanumeric() { character } else { ' ' })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{
        CategoryOrigin, ContentCategory, ContentType, Interest, InterestOrigin,
        InteractionProvenance,
    };

    fn item(title: &str, category: &str, discovered_at: DateTime<Utc>) -> ContentItem {
        let mut item = ContentItem::new(
            Uuid::new_v4(),
            format!("https://example.test/{}", title.replace(' ', "-")),
            title,
            ContentType::Article,
        );
        item.discovered_at = discovered_at;
        item.categories = vec![ContentCategory::new(category, CategoryOrigin::Provider)];
        item
    }

    fn profile_with_interest(description: &str, origin: InterestOrigin, confidence: f32) -> ContentProfile {
        let mut profile = ContentProfile::default();
        let mut interest = Interest::new(description, origin);
        interest.confidence = confidence;
        profile.interests.push(interest);
        profile
    }

    #[test]
    fn ranks_matching_explicit_preferences_ahead_of_unrelated_candidates() {
        let now = Utc::now();
        let preferred = item("Preferred", "Rust programming", now);
        let unrelated = item("Unrelated", "Gardening", now);
        let profile = profile_with_interest("Rust programming", crate::domain::InterestOrigin::ExplicitUser, 1.0);
        let report = RecommendationRankingService::default()
            .rank_at(&[unrelated.clone(), preferred.clone()], Some(&profile), &[], now)
            .unwrap();

        assert_eq!(report.ranked[0].item.id, preferred.id);
        assert!(report.ranked[0].reasons.contains(&RecommendationReason::ExplicitPreference));
    }

    #[test]
    fn negative_inferred_evidence_reduces_relevance() {
        let now = Utc::now();
        let positive = item("Positive", "Rust", now);
        let negative = item("Negative", "Python", now);
        let mut profile = ContentProfile::default();
        let mut rust = Interest::new("Rust", InterestOrigin::InferredFromInteraction { interaction_id: Uuid::new_v4() });
        rust.confidence = 0.9;
        let mut python = Interest::new("Python", InterestOrigin::InferredFromInteraction { interaction_id: Uuid::new_v4() });
        python.confidence = 0.9;
        python.negative_evidence_count = 3;
        profile.interests.extend([rust, python]);

        let report = RecommendationRankingService::default()
            .rank_at(&[negative.clone(), positive.clone()], Some(&profile), &[], now)
            .unwrap();
        let positive_score = report.ranked.iter().find(|entry| entry.item.id == positive.id).unwrap().features.relevance;
        let negative_score = report.ranked.iter().find(|entry| entry.item.id == negative.id).unwrap().features.relevance;
        assert!(positive_score > negative_score);
    }

    #[test]
    fn disabled_personalization_and_exploration_are_respected() {
        let now = Utc::now();
        let candidate = item("Candidate", "Rust", now);
        let mut profile = profile_with_interest("Rust", InterestOrigin::ExplicitUser, 1.0);
        profile.personalization_enabled = false;
        profile.exploration_enabled = false;

        let report = RecommendationRankingService::default()
            .rank_at(&[candidate], Some(&profile), &[], now)
            .unwrap();
        assert_eq!(report.ranked[0].features.relevance, 0.5);
        assert_eq!(report.ranked[0].features.exploration, 0.0);
    }

    #[test]
    fn recent_interactions_reduce_novelty() {
        let now = Utc::now();
        let candidate = item("Candidate", "Rust", now);
        let mut event = ContentInteraction::new(
            candidate.id,
            InteractionKind::Opened,
            InteractionProvenance::ExplicitUserAction,
        );
        event.occurred_at = now;
        let report = RecommendationRankingService::default()
            .rank_at(&[candidate], None, &[event], now)
            .unwrap();
        assert_eq!(report.ranked[0].features.novelty, 0.0);
    }

    #[test]
    fn diversity_selection_prefers_a_new_category_when_scores_are_close() {
        let now = Utc::now();
        let first = item("First Rust", "Rust", now);
        let second = item("Second Rust", "Rust", now);
        let different = item("Different Python", "Python", now);
        let report = RecommendationRankingService::default()
            .rank_at(&[first.clone(), second.clone(), different.clone()], None, &[], now)
            .unwrap();

        assert_eq!(report.ranked.len(), 3);
        assert_ne!(report.ranked[1].item.categories[0].label, report.ranked[0].item.categories[0].label);
    }

    #[test]
    fn ranking_is_deterministic_and_ignores_duplicate_ids() {
        let now = Utc::now();
        let first = item("First", "Rust", now);
        let second = item("Second", "Python", now);
        let candidates = [first.clone(), second.clone(), first.clone()];
        let service = RecommendationRankingService::default();
        let one = service.rank_at(&candidates, None, &[], now).unwrap();
        let two = service.rank_at(&candidates, None, &[], now).unwrap();

        assert_eq!(one, two);
        assert_eq!(one.candidates_considered, 2);
        assert_eq!(one.duplicate_candidates_ignored, 1);
    }

    #[test]
    fn rejects_invalid_ranking_policy() {
        assert!(RecommendationRankingService::new(
            RecommendationScoringWeights::default(),
            RecommendationRankingPolicy {
                freshness_half_life_secs: 0,
                ..RecommendationRankingPolicy::default()
            },
        ).is_err());
    }
}

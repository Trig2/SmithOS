use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A content selection together with its explainability metadata.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContentRecommendation {
    pub id: Uuid,
    pub content_id: Uuid,
    pub score: f32,
    pub reasons: Vec<RecommendationReason>,
    pub generated_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
}

impl ContentRecommendation {
    pub fn new(content_id: Uuid, score: f32, reasons: Vec<RecommendationReason>) -> Result<Self, &'static str> {
        if !score.is_finite() || !(0.0..=1.0).contains(&score) {
            return Err("recommendation score must be between 0.0 and 1.0");
        }
        Ok(Self { id: Uuid::new_v4(), content_id, score, reasons, generated_at: Utc::now(), expires_at: None })
    }
}

/// Normalized, independently computed signals used to score one candidate.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct RecommendationFeatures {
    pub relevance: f32,
    pub freshness: f32,
    pub quality: f32,
    pub novelty: f32,
    pub diversity: f32,
    pub exploration: f32,
}

impl RecommendationFeatures {
    /// Ensures every feature is a finite normalized value in the inclusive 0..=1 range.
    pub fn validate(&self) -> Result<(), &'static str> {
        let values = [
            self.relevance,
            self.freshness,
            self.quality,
            self.novelty,
            self.diversity,
            self.exploration,
        ];
        if values.iter().any(|value| !value.is_finite() || !(0.0..=1.0).contains(value)) {
            return Err("recommendation features must be finite values between 0.0 and 1.0");
        }
        Ok(())
    }
}

/// Auditable result of applying normalized scoring weights to candidate features.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct RecommendationScoreBreakdown {
    pub relevance: f32,
    pub freshness: f32,
    pub quality: f32,
    pub novelty: f32,
    pub diversity: f32,
    pub exploration: f32,
    pub relevance_contribution: f32,
    pub freshness_contribution: f32,
    pub quality_contribution: f32,
    pub novelty_contribution: f32,
    pub diversity_contribution: f32,
    pub exploration_contribution: f32,
    pub total: f32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "detail", rename_all = "snake_case")]
pub enum RecommendationReason {
    InterestMatch { interest_id: Uuid, description: String },
    FreshContent,
    Exploration,
    Diversity,
    ExplicitPreference,
    EditorialQuality,
}

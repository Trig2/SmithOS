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

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Derived, user-controllable content personalization profile.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContentProfile {
    pub id: Uuid,
    pub interests: Vec<Interest>,
    pub personalization_enabled: bool,
    pub exploration_enabled: bool,
    pub updated_at: DateTime<Utc>,
}

impl Default for ContentProfile {
    fn default() -> Self {
        Self { id: Uuid::new_v4(), interests: Vec::new(), personalization_enabled: true, exploration_enabled: true, updated_at: Utc::now() }
    }
}

/// A dynamically named interest; no fixed topic taxonomy is imposed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Interest {
    pub id: Uuid,
    pub description: String,
    pub confidence: f32,
    pub origin: super::interest::InterestOrigin,
    pub positive_evidence_count: u64,
    pub negative_evidence_count: u64,
    pub first_observed_at: DateTime<Utc>,
    pub last_observed_at: DateTime<Utc>,
    /// Last time confidence decay was applied to this interest.
    #[serde(default = "default_interest_timestamp")]
    pub last_decay_at: DateTime<Utc>,
    pub active: bool,
}

fn default_interest_timestamp() -> DateTime<Utc> {
    Utc::now()
}

impl Interest {
    pub fn new(description: impl Into<String>, origin: super::interest::InterestOrigin) -> Self {
        let now = Utc::now();
        Self { id: Uuid::new_v4(), description: description.into(), confidence: 0.0, origin, positive_evidence_count: 0, negative_evidence_count: 0, first_observed_at: now, last_observed_at: now, last_decay_at: now, active: true }
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        if self.description.trim().is_empty() { return Err("interest description cannot be empty"); }
        if !self.confidence.is_finite() || !(0.0..=1.0).contains(&self.confidence) { return Err("interest confidence must be between 0.0 and 1.0"); }
        Ok(())
    }
}

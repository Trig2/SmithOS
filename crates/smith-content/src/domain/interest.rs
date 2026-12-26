use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Evidence that supports or opposes a dynamically learned interest.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InterestSignal {
    pub id: Uuid,
    pub interest_id: Uuid,
    pub polarity: SignalPolarity,
    /// Evidence strength in the inclusive range 0.0..=1.0.
    pub strength: f32,
    pub origin: InterestOrigin,
    pub evidence: Option<String>,
    pub observed_at: DateTime<Utc>,
}

impl InterestSignal {
    pub fn new(interest_id: Uuid, polarity: SignalPolarity, strength: f32, origin: InterestOrigin) -> Result<Self, &'static str> {
        if !strength.is_finite() || !(0.0..=1.0).contains(&strength) {
            return Err("interest signal strength must be between 0.0 and 1.0");
        }
        Ok(Self { id: Uuid::new_v4(), interest_id, polarity, strength, origin, evidence: None, observed_at: Utc::now() })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignalPolarity {
    Positive,
    Negative,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "detail", rename_all = "snake_case")]
pub enum InterestOrigin {
    ExplicitUser,
    InferredFromInteraction { interaction_id: Uuid },
    AuthorizedContext { source: String },
}

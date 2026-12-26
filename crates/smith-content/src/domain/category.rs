use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A dynamically discovered content label; deliberately not a fixed taxonomy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContentCategory {
    pub id: Uuid,
    pub label: String,
    pub confidence: Option<f32>,
    pub origin: CategoryOrigin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CategoryOrigin {
    Provider,
    Inferred,
    User,
}

impl ContentCategory {
    pub fn new(label: impl Into<String>, origin: CategoryOrigin) -> Self {
        Self { id: Uuid::new_v4(), label: label.into(), confidence: None, origin }
    }
}

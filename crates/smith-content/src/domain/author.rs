use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// An author or publisher credited for a content item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentAuthor {
    pub id: Uuid,
    pub name: String,
    pub profile_url: Option<String>,
}

impl ContentAuthor {
    pub fn new(name: impl Into<String>) -> Self {
        Self { id: Uuid::new_v4(), name: name.into(), profile_url: None }
    }
}

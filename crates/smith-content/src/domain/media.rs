use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Media attached to a content item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentMedia {
    pub id: Uuid,
    pub kind: MediaKind,
    pub url: String,
    pub alt_text: Option<String>,
    pub mime_type: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaKind {
    Image,
    Video,
    Audio,
    Thumbnail,
    Other,
}

impl ContentMedia {
    pub fn new(kind: MediaKind, url: impl Into<String>) -> Self {
        Self { id: Uuid::new_v4(), kind, url: url.into(), alt_text: None, mime_type: None }
    }
}

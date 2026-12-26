use super::{ContentAuthor, ContentCategory, ContentMedia, ContentSource};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Normalized content item independent of its discovery provider.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContentItem {
    pub id: Uuid,
    pub source_id: Uuid,
    pub external_id: Option<String>,
    pub canonical_url: String,
    pub title: String,
    pub description: Option<String>,
    pub body: Option<String>,
    pub content_type: ContentType,
    pub authors: Vec<ContentAuthor>,
    pub categories: Vec<ContentCategory>,
    pub media: Vec<ContentMedia>,
    pub language: Option<String>,
    pub published_at: Option<DateTime<Utc>>,
    pub discovered_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub status: ContentStatus,
}

impl ContentItem {
    pub fn new(source_id: Uuid, canonical_url: impl Into<String>, title: impl Into<String>, content_type: ContentType) -> Self {
        let now = Utc::now();
        Self {
            id: Uuid::new_v4(), source_id, external_id: None,
            canonical_url: canonical_url.into(), title: title.into(),
            description: None, body: None, content_type, authors: Vec::new(),
            categories: Vec::new(), media: Vec::new(), language: None,
            published_at: None, discovered_at: now, updated_at: now,
            status: ContentStatus::Available,
        }
    }

    /// Basic invariant checks suitable for ingestion boundaries.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.canonical_url.trim().is_empty() { return Err("canonical URL cannot be empty"); }
        if self.title.trim().is_empty() { return Err("title cannot be empty"); }
        if self.canonical_url.len() > 8192 { return Err("canonical URL exceeds 8192 characters"); }
        Ok(())
    }

    pub fn from_source(source: &ContentSource, canonical_url: impl Into<String>, title: impl Into<String>, content_type: ContentType) -> Self {
        Self::new(source.id, canonical_url, title, content_type)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentType {
    Article,
    ResearchPaper,
    Tutorial,
    Documentation,
    Project,
    News,
    Video,
    Podcast,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentStatus {
    Available,
    Archived,
    Unavailable,
    Removed,
}

//! Provider-independent content and personalization domain models.

pub mod author;
pub mod category;
pub mod content;
pub mod interaction;
pub mod interest;
pub mod media;
pub mod profile;
pub mod recommendation;
pub mod source;

pub use author::ContentAuthor;
pub use category::{CategoryOrigin, ContentCategory};
pub use content::{ContentItem, ContentStatus, ContentType};
pub use interaction::{ContentInteraction, InteractionKind, InteractionProvenance};
pub use interest::{InterestOrigin, InterestSignal, SignalPolarity};
pub use media::{ContentMedia, MediaKind};
pub use profile::{ContentProfile, Interest};
pub use recommendation::{
    ContentRecommendation, RecommendationFeatures, RecommendationReason,
    RecommendationScoreBreakdown,
};
pub use source::{ContentSource, SourceStatus};

#[cfg(test)]
mod tests;

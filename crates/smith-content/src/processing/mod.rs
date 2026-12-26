//! Provider-independent content normalization, validation, deduplication, and assessment.

mod deduplication;
mod quality;
mod validation;

pub use deduplication::{DuplicateMatch, DuplicateReason};
pub use quality::{QualityAssessment, QualitySignal};
pub use validation::ValidationPolicy;

use crate::{domain::ContentItem, errors::{ContentError, ContentResult}};
use std::collections::HashSet;

/// A normalized content item together with its explainable quality assessment.
#[derive(Debug, Clone, PartialEq)]
pub struct ProcessedContent {
    pub item: ContentItem,
    pub quality: QualityAssessment,
}

/// Summary of a processing pass. Rejected and duplicate records are reported
/// separately so callers can decide whether to log, retry, or discard them.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ProcessingReport {
    pub accepted: Vec<ProcessedContent>,
    pub duplicates: Vec<DuplicateMatch>,
    pub rejected: Vec<ProcessingRejection>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessingRejection {
    pub item_id: String,
    pub reason: String,
}

/// Stateless processor. Persistence and source fetching are intentionally outside
/// this type so the same rules apply to every provider.
#[derive(Debug, Clone, Default)]
pub struct ContentProcessor {
    policy: ValidationPolicy,
}

impl ContentProcessor {
    pub fn new(policy: ValidationPolicy) -> Self {
        Self { policy }
    }

    pub fn process(
        &self,
        incoming: impl IntoIterator<Item = ContentItem>,
        existing: &[ContentItem],
    ) -> ContentResult<ProcessingReport> {
        let mut report = ProcessingReport::default();
        let mut seen_keys = HashSet::new();

        for mut item in incoming {
            let item_id = item.id.to_string();
            if let Err(error) = validation::normalize_and_validate(&mut item, &self.policy) {
                report.rejected.push(ProcessingRejection {
                    item_id,
                    reason: error.to_string(),
                });
                continue;
            }

            let duplicate = deduplication::find_duplicate(&item, existing)
                .or_else(|| {
                    report.accepted.iter().find_map(|accepted| {
                        deduplication::compare(&item, &accepted.item)
                    })
                });

            if let Some(found) = duplicate {
                report.duplicates.push(found);
                continue;
            }

            let keys = deduplication::identity_keys(&item);
            if keys.iter().any(|key| !seen_keys.insert(key.clone())) {
                report.duplicates.push(DuplicateMatch::for_item(
                    &item,
                    DuplicateReason::RepeatedWithinBatch,
                ));
                continue;
            }

            let quality = quality::assess(&item);
            report.accepted.push(ProcessedContent { item, quality });
        }

        Ok(report)
    }
}

impl Default for ValidationPolicy {
    fn default() -> Self {
        Self {
            max_title_chars: 512,
            max_url_chars: 8192,
            max_description_chars: 20_000,
            max_body_chars: 500_000,
            max_authors: 100,
            max_categories: 100,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{ContentItem, ContentType};

    fn item(url: &str, title: &str) -> ContentItem {
        ContentItem::new(uuid::Uuid::new_v4(), url, title, ContentType::Article)
    }

    #[test]
    fn normalizes_and_assesses_valid_items() {
        let mut content = item("https://Example.com/article/?utm_source=feed#section", "  A   useful   article  ");
        content.description = Some("  A description.  ".into());
        let report = ContentProcessor::default().process([content], &[]).unwrap();
        assert_eq!(report.accepted.len(), 1);
        assert_eq!(report.accepted[0].item.title, "A useful article");
        assert_eq!(report.accepted[0].item.canonical_url, "https://example.com/article/");
        assert!(!report.accepted[0].quality.signals.is_empty());
    }

    #[test]
    fn rejects_invalid_records_without_aborting_batch() {
        let valid = item("https://example.com/ok", "Valid");
        let invalid = item("javascript:alert(1)", "Invalid URL");
        let report = ContentProcessor::default().process([valid, invalid], &[]).unwrap();
        assert_eq!(report.accepted.len(), 1);
        assert_eq!(report.rejected.len(), 1);
    }

    #[test]
    fn detects_duplicates_by_canonical_url() {
        let original = item("https://example.com/article?utm_source=a", "Article");
        let duplicate = item("https://example.com/article?utm_source=b#top", "Article copy");
        let report = ContentProcessor::default().process([duplicate], &[original]).unwrap();
        assert_eq!(report.duplicates.len(), 1);
        assert_eq!(report.duplicates[0].reason, DuplicateReason::CanonicalUrl);
    }

    #[test]
    fn detects_duplicate_items_inside_a_batch() {
        let first = item("https://example.com/same", "First");
        let second = item("https://example.com/same?utm_campaign=x", "Second");
        let report = ContentProcessor::default().process([first, second], &[]).unwrap();
        assert_eq!(report.accepted.len(), 1);
        assert_eq!(report.duplicates.len(), 1);
    }
}

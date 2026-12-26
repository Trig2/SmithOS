//! Bounded candidate retrieval and eligibility filtering for recommendations.

use std::{collections::HashSet, sync::Arc};

use chrono::{DateTime, Duration, Utc};
use uuid::Uuid;

const MAX_CANDIDATE_SCAN_ITEMS: usize = 10_000;

use crate::{
    domain::{ContentItem, ContentStatus, ContentType},
    errors::{ContentError, ContentResult},
    ports::ContentRepository,
};

/// Limits and optional constraints applied before recommendation scoring.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateGenerationPolicy {
    /// Maximum number of recent records inspected in one generation pass.
    pub max_scan_items: usize,
    /// Maximum number of eligible candidates returned.
    pub max_candidates: usize,
    /// Optional maximum age, measured from publication time or discovery time.
    pub max_age_secs: Option<u64>,
    /// Empty means every content type is eligible.
    pub allowed_content_types: Vec<ContentType>,
    /// Empty means every language is eligible; values are matched case-insensitively.
    pub allowed_languages: Vec<String>,
}

impl Default for CandidateGenerationPolicy {
    fn default() -> Self {
        Self {
            max_scan_items: 500,
            max_candidates: 50,
            max_age_secs: None,
            allowed_content_types: Vec::new(),
            allowed_languages: Vec::new(),
        }
    }
}

impl CandidateGenerationPolicy {
    pub fn validate(&self) -> ContentResult<()> {
        if self.max_scan_items == 0 || self.max_candidates == 0 {
            return Err(ContentError::Configuration(
                "candidate scan and result limits must be greater than zero".into(),
            ));
        }
        if self.max_scan_items > MAX_CANDIDATE_SCAN_ITEMS {
            return Err(ContentError::Configuration(format!(
                "candidate scan limit cannot exceed {MAX_CANDIDATE_SCAN_ITEMS}"
            )));
        }
        if self.max_candidates > self.max_scan_items {
            return Err(ContentError::Configuration(
                "candidate result limit cannot exceed the scan limit".into(),
            ));
        }
        if self.max_age_secs.is_some_and(|age| age > i64::MAX as u64) {
            return Err(ContentError::Configuration(
                "candidate maximum age exceeds the supported time range".into(),
            ));
        }
        if self.allowed_languages.iter().any(|language| language.trim().is_empty()) {
            return Err(ContentError::Configuration(
                "allowed candidate languages cannot contain empty values".into(),
            ));
        }
        Ok(())
    }
}

/// Per-request exclusions supplied by the caller, such as items already shown
/// in the current feed page or items the user explicitly dismissed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CandidateGenerationRequest {
    pub excluded_content_ids: Vec<Uuid>,
}

/// Counts why records were filtered, making candidate generation observable
/// without exposing recommendation internals to the desktop shell.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CandidateGenerationReport {
    pub scanned: usize,
    pub rejected_unavailable: usize,
    pub rejected_excluded: usize,
    pub rejected_too_old: usize,
    pub rejected_content_type: usize,
    pub rejected_language: usize,
    pub omitted_result_limit: usize,
    pub candidates: Vec<ContentItem>,
}

impl CandidateGenerationReport {
    pub fn eligible_count(&self) -> usize {
        self.candidates.len()
    }
}

/// Retrieves a bounded recent content window and applies deterministic
/// eligibility rules before any personalization or scoring takes place.
pub struct RecommendationCandidateService {
    content_repository: Arc<dyn ContentRepository>,
    policy: CandidateGenerationPolicy,
}

impl RecommendationCandidateService {
    pub fn new(
        content_repository: Arc<dyn ContentRepository>,
        policy: CandidateGenerationPolicy,
    ) -> ContentResult<Self> {
        policy.validate()?;
        Ok(Self {
            content_repository,
            policy,
        })
    }

    pub fn policy(&self) -> &CandidateGenerationPolicy {
        &self.policy
    }

    pub async fn generate(
        &self,
        request: &CandidateGenerationRequest,
    ) -> ContentResult<CandidateGenerationReport> {
        self.generate_at(request, Utc::now()).await
    }

    /// Deterministic-time variant for tests and scheduled recommendation runs.
    pub async fn generate_at(
        &self,
        request: &CandidateGenerationRequest,
        now: DateTime<Utc>,
    ) -> ContentResult<CandidateGenerationReport> {
        let items = self
            .content_repository
            .list_recent(self.policy.max_scan_items)
            .await?;
        let excluded: HashSet<Uuid> = request.excluded_content_ids.iter().copied().collect();
        let cutoff = self
            .policy
            .max_age_secs
            .map(|seconds| {
                let duration = Duration::try_seconds(seconds as i64).ok_or_else(|| {
                    ContentError::Configuration(
                        "candidate maximum age exceeds the supported time range".into(),
                    )
                })?;
                now.checked_sub_signed(duration).ok_or_else(|| {
                    ContentError::Configuration(
                        "candidate age cutoff is outside the supported time range".into(),
                    )
                })
            })
            .transpose()?;
        let allowed_languages: HashSet<String> = self
            .policy
            .allowed_languages
            .iter()
            .map(|language| language.trim().to_ascii_lowercase())
            .collect();

        let mut report = CandidateGenerationReport {
            scanned: items.len(),
            ..CandidateGenerationReport::default()
        };

        for item in items {
            if item.status != ContentStatus::Available {
                report.rejected_unavailable += 1;
                continue;
            }
            if excluded.contains(&item.id) {
                report.rejected_excluded += 1;
                continue;
            }
            if cutoff.is_some_and(|cutoff| item.published_at.unwrap_or(item.discovered_at) < cutoff) {
                report.rejected_too_old += 1;
                continue;
            }
            if !self.policy.allowed_content_types.is_empty()
                && !self.policy.allowed_content_types.contains(&item.content_type)
            {
                report.rejected_content_type += 1;
                continue;
            }
            if !allowed_languages.is_empty()
                && !item.language.as_ref().is_some_and(|language| {
                    allowed_languages.contains(&language.trim().to_ascii_lowercase())
                })
            {
                report.rejected_language += 1;
                continue;
            }

            if report.candidates.len() >= self.policy.max_candidates {
                report.omitted_result_limit += 1;
            } else {
                report.candidates.push(item);
            }
        }

        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        domain::{ContentSource, SourceStatus},
        ports::SourceRepository,
        storage::sqlite::{SqliteContentRepository, SqliteDatabase, SqliteSourceRepository},
    };
    use std::time::Duration as StdDuration;

    fn run_async(test: impl std::future::Future<Output = ()>) {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(test);
    }

    async fn setup() -> (Arc<SqliteContentRepository>, Uuid) {
        let database = SqliteDatabase::open(":memory:", StdDuration::from_secs(1)).unwrap();
        let sources = SqliteSourceRepository::new(database.clone());
        let mut source = ContentSource::new("Candidate test source", "https://example.test", "feed");
        source.status = SourceStatus::Active;
        sources.save(&source).await.unwrap();
        (Arc::new(SqliteContentRepository::new(database)), source.id)
    }

    async fn insert_item(
        repository: &SqliteContentRepository,
        source_id: Uuid,
        title: &str,
        content_type: ContentType,
        discovered_at: DateTime<Utc>,
    ) -> ContentItem {
        let mut item = ContentItem::new(
            source_id,
            format!("https://example.test/{}", title.replace(' ', "-")),
            title,
            content_type,
        );
        item.discovered_at = discovered_at;
        item.updated_at = discovered_at;
        repository.insert(&item).await.unwrap();
        item
    }

    #[test]
    fn rejects_invalid_candidate_limits_and_constraints() {
        assert!(CandidateGenerationPolicy {
            max_scan_items: 0,
            ..CandidateGenerationPolicy::default()
        }.validate().is_err());
        assert!(CandidateGenerationPolicy {
            max_scan_items: 10,
            max_candidates: 11,
            ..CandidateGenerationPolicy::default()
        }.validate().is_err());
        assert!(CandidateGenerationPolicy {
            allowed_languages: vec![" ".into()],
            ..CandidateGenerationPolicy::default()
        }.validate().is_err());
        assert!(CandidateGenerationPolicy {
            max_scan_items: MAX_CANDIDATE_SCAN_ITEMS + 1,
            ..CandidateGenerationPolicy::default()
        }.validate().is_err());
    }

    #[test]
    fn filters_unavailable_excluded_old_type_and_language_candidates() {
        run_async(async {
            let (repository, source_id) = setup().await;
            let now = Utc::now();
            let eligible = insert_item(&repository, source_id, "eligible", ContentType::Article, now).await;
            let old = insert_item(
                &repository,
                source_id,
                "old",
                ContentType::Article,
                now - chrono::Duration::days(10),
            ).await;
            let wrong_type = insert_item(&repository, source_id, "project", ContentType::Project, now).await;
            let mut wrong_language = insert_item(&repository, source_id, "french", ContentType::Article, now).await;
            wrong_language.language = Some("fr".into());
            repository.update(&wrong_language).await.unwrap();
            let mut excluded = insert_item(&repository, source_id, "excluded", ContentType::Article, now).await;
            excluded.language = Some("en".into());
            repository.update(&excluded).await.unwrap();
            let mut unavailable = insert_item(&repository, source_id, "archived", ContentType::Article, now).await;
            unavailable.status = ContentStatus::Archived;
            repository.update(&unavailable).await.unwrap();

            let mut english = eligible.clone();
            english.language = Some("EN".into());
            repository.update(&english).await.unwrap();

            let service = RecommendationCandidateService::new(
                repository.clone(),
                CandidateGenerationPolicy {
                    max_scan_items: 20,
                    max_candidates: 10,
                    max_age_secs: Some(chrono::Duration::days(2).num_seconds() as u64),
                    allowed_content_types: vec![ContentType::Article],
                    allowed_languages: vec!["en".into()],
                },
            ).unwrap();

            let report = service.generate_at(
                &CandidateGenerationRequest {
                    excluded_content_ids: vec![excluded.id],
                },
                now,
            ).await.unwrap();

            assert_eq!(report.scanned, 6);
            assert_eq!(report.eligible_count(), 1);
            assert_eq!(report.candidates[0].id, eligible.id);
            assert_eq!(report.rejected_unavailable, 1);
            assert_eq!(report.rejected_excluded, 1);
            assert_eq!(report.rejected_too_old, 1);
            assert_eq!(report.rejected_content_type, 1);
            assert_eq!(report.rejected_language, 1);
            assert_ne!(old.id, eligible.id);
            assert_ne!(wrong_type.id, eligible.id);
            assert_ne!(wrong_language.id, eligible.id);
        });
    }

    #[test]
    fn respects_candidate_result_limit_and_keeps_recent_order() {
        run_async(async {
            let (repository, source_id) = setup().await;
            let now = Utc::now();
            let first = insert_item(&repository, source_id, "first", ContentType::Article, now).await;
            let second = insert_item(
                &repository,
                source_id,
                "second",
                ContentType::Article,
                now + chrono::Duration::seconds(1),
            ).await;

            let service = RecommendationCandidateService::new(
                repository,
                CandidateGenerationPolicy {
                    max_scan_items: 10,
                    max_candidates: 1,
                    ..CandidateGenerationPolicy::default()
                },
            ).unwrap();
            let report = service.generate_at(&CandidateGenerationRequest::default(), now).await.unwrap();

            assert_eq!(report.eligible_count(), 1);
            assert_eq!(report.candidates[0].id, second.id);
            assert_ne!(report.candidates[0].id, first.id);
            assert_eq!(report.omitted_result_limit, 1);
        });
    }

    #[test]
    fn empty_language_and_type_filters_allow_all_available_content() {
        run_async(async {
            let (repository, source_id) = setup().await;
            let item = insert_item(&repository, source_id, "any-content", ContentType::Project, Utc::now()).await;
            let service = RecommendationCandidateService::new(
                repository,
                CandidateGenerationPolicy::default(),
            ).unwrap();
            let report = service.generate(&CandidateGenerationRequest::default()).await.unwrap();
            assert_eq!(report.candidates, vec![item]);
        });
    }
}

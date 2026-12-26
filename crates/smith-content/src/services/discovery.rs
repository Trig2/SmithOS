//! Orchestration for fetching, processing, deduplicating, and persisting content.

use std::{collections::{HashMap, HashSet}, sync::Arc};

use chrono::Utc;

use crate::{
    domain::{ContentItem, ContentSource, SourceStatus},
    errors::{ContentError, ContentResult},
    ports::{ContentRepository, ContentSourceProvider, SourceRepository},
    processing::{ContentProcessor, DuplicateMatch, ProcessingRejection},
};

/// Outcome of one discovery cycle across the configured sources.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiscoveryReport {
    pub sources_considered: usize,
    pub sources_succeeded: usize,
    pub items_fetched: usize,
    pub items_persisted: usize,
    pub duplicates: Vec<DuplicateMatch>,
    pub rejected: Vec<ProcessingRejection>,
    pub failures: Vec<DiscoveryFailure>,
}

/// A source-specific failure. A failed source does not abort the rest of a cycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryFailure {
    pub source_id: String,
    pub message: String,
}

/// Coordinates source providers, content processing, deduplication, and persistence.
pub struct ContentDiscoveryService {
    sources: Arc<dyn SourceRepository>,
    content: Arc<dyn ContentRepository>,
    processor: ContentProcessor,
    providers: HashMap<String, Arc<dyn ContentSourceProvider>>,
    max_sources_per_cycle: usize,
    max_items_per_source: usize,
}

impl ContentDiscoveryService {
    pub fn new(
        sources: Arc<dyn SourceRepository>,
        content: Arc<dyn ContentRepository>,
        processor: ContentProcessor,
        max_sources_per_cycle: usize,
        max_items_per_source: usize,
    ) -> ContentResult<Self> {
        if max_sources_per_cycle == 0 || max_items_per_source == 0 {
            return Err(ContentError::Configuration(
                "discovery source and item limits must be greater than zero".into(),
            ));
        }

        Ok(Self {
            sources,
            content,
            processor,
            providers: HashMap::new(),
            max_sources_per_cycle,
            max_items_per_source,
        })
    }

    /// Registers a provider under its own identifier and any source identifiers it supports.
    /// For example, the feed adapter can be registered for "feed", "rss", "atom", and "json_feed".
    pub fn register_provider(
        &mut self,
        provider: Arc<dyn ContentSourceProvider>,
        aliases: &[&str],
    ) -> ContentResult<()> {
        let mut identifiers = Vec::with_capacity(aliases.len() + 1);
        identifiers.push(provider.provider_id().to_ascii_lowercase());
        identifiers.extend(aliases.iter().map(|alias| alias.to_ascii_lowercase()));

        if identifiers.iter().any(|identifier| identifier.trim().is_empty()) {
            return Err(ContentError::Configuration(
                "provider identifiers and aliases cannot be empty".into(),
            ));
        }
        let unique_identifiers = identifiers.iter().collect::<HashSet<_>>();
        if unique_identifiers.len() != identifiers.len()
            || identifiers.iter().any(|identifier| self.providers.contains_key(identifier))
        {
            return Err(ContentError::Configuration(
                "a provider identifier or alias is already registered".into(),
            ));
        }

        for identifier in identifiers {
            self.providers.insert(identifier, Arc::clone(&provider));
        }
        Ok(())
    }

    /// Discovers content from active sources, continuing when an individual source fails.
    pub async fn discover_all(&self) -> ContentResult<DiscoveryReport> {
        let sources = self.sources.list_active_for_discovery(self.max_sources_per_cycle).await?;
        let mut report = DiscoveryReport::default();

        for source in sources {
            report.sources_considered += 1;
            self.discover_one(&source, &mut report).await;
        }

        Ok(report)
    }

    /// Discovers content from one configured source.
    pub async fn discover_source(&self, source_id: uuid::Uuid) -> ContentResult<DiscoveryReport> {
        let source = self.sources.get(source_id).await?
            .ok_or_else(|| ContentError::NotFound {
                entity: "content source",
                id: source_id.to_string(),
            })?;

        let mut report = DiscoveryReport {
            sources_considered: 1,
            ..DiscoveryReport::default()
        };

        if source.status != SourceStatus::Active {
            report.failures.push(DiscoveryFailure {
                source_id: source.id.to_string(),
                message: "content source is not active".into(),
            });
            return Ok(report);
        }

        self.discover_one(&source, &mut report).await;
        Ok(report)
    }

    async fn mark_source_failed(
        &self,
        source: &ContentSource,
        message: &str,
        report: &mut DiscoveryReport,
    ) {
        let mut updated = source.clone();
        updated.failure_count = updated.failure_count.saturating_add(1);
        updated.last_error = Some(message.chars().take(1_000).collect());

        // Exponential backoff starts at 30 seconds and is capped at six hours.
        let exponent = updated.failure_count.saturating_sub(1).min(10);
        let delay_seconds = 30_u64.saturating_mul(1_u64 << exponent).min(6 * 60 * 60);
        updated.next_retry_at = Some(
            Utc::now() + chrono::Duration::seconds(delay_seconds as i64),
        );

        if let Err(error) = self.sources.save(&updated).await {
            report.failures.push(DiscoveryFailure {
                source_id: source.id.to_string(),
                message: format!("failed to persist source retry state: {error}"),
            });
        }
    }

    async fn discover_one(&self, source: &ContentSource, report: &mut DiscoveryReport) {
        let provider_key = source.provider.to_ascii_lowercase();
        let Some(provider) = self.providers.get(&provider_key) else {
            let message = format!("no provider registered for '{}'", source.provider);
            self.mark_source_failed(source, &message, report).await;
            report.failures.push(DiscoveryFailure {
                source_id: source.id.to_string(),
                message,
            });
            return;
        };

        let incoming = match provider.fetch(source, self.max_items_per_source).await {
            Ok(items) => items,
            Err(error) => {
                let message = error.to_string();
                self.mark_source_failed(source, &message, report).await;
                report.failures.push(DiscoveryFailure {
                    source_id: source.id.to_string(),
                    message,
                });
                return;
            }
        };

        report.sources_succeeded += 1;
        report.items_fetched += incoming.len();

        let mut updated_source = source.clone();
        updated_source.last_fetched_at = Some(Utc::now());
        updated_source.failure_count = 0;
        updated_source.last_error = None;
        updated_source.next_retry_at = None;
        if let Err(error) = self.sources.save(&updated_source).await {
            report.failures.push(DiscoveryFailure {
                source_id: source.id.to_string(),
                message: format!("failed to update source fetch timestamp: {error}"),
            });
        }

        if incoming.iter().any(|item| item.source_id != source.id) {
            report.failures.push(DiscoveryFailure {
                source_id: source.id.to_string(),
                message: "provider returned content associated with a different source".into(),
            });
            return;
        }

        let normalized = match self.processor.process(incoming, &[]) {
            Ok(processed) => processed,
            Err(error) => {
                report.failures.push(DiscoveryFailure {
                    source_id: source.id.to_string(),
                    message: error.to_string(),
                });
                return;
            }
        };

        let mut existing = HashMap::<uuid::Uuid, ContentItem>::new();
        for processed in &normalized.accepted {
            let item = &processed.item;
            let by_url = self.content.find_by_canonical_url(&item.canonical_url).await;
            match by_url {
                Ok(Some(existing_item)) => {
                    existing.insert(existing_item.id, existing_item);
                }
                Ok(None) => {}
                Err(error) => {
                    report.failures.push(DiscoveryFailure {
                        source_id: source.id.to_string(),
                        message: format!("content lookup failed: {error}"),
                    });
                    return;
                }
            }

            if let Some(external_id) = item.external_id.as_deref() {
                match self.content.find_by_source_external_id(source.id, external_id).await {
                    Ok(Some(existing_item)) => {
                        existing.insert(existing_item.id, existing_item);
                    }
                    Ok(None) => {}
                    Err(error) => {
                        report.failures.push(DiscoveryFailure {
                            source_id: source.id.to_string(),
                            message: format!("external ID lookup failed: {error}"),
                        });
                        return;
                    }
                }
            }
        }

        let existing = existing.into_values().collect::<Vec<_>>();
        let processed = match self.processor.process(
            normalized.accepted.into_iter().map(|item| item.item),
            &existing,
        ) {
            Ok(processed) => processed,
            Err(error) => {
                report.failures.push(DiscoveryFailure {
                    source_id: source.id.to_string(),
                    message: error.to_string(),
                });
                return;
            }
        };

        report.duplicates.extend(normalized.duplicates);
        report.duplicates.extend(processed.duplicates);
        report.rejected.extend(normalized.rejected);
        report.rejected.extend(processed.rejected);

        for accepted in processed.accepted {
            match self.content.insert(&accepted.item).await {
                Ok(()) => report.items_persisted += 1,
                Err(error) => report.failures.push(DiscoveryFailure {
                    source_id: source.id.to_string(),
                    message: format!(
                        "failed to persist '{}' ({}): {error}",
                        accepted.item.title, accepted.item.id
                    ),
                }),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        domain::{ContentType, ContentSource},
        ports::{ContentRepository, SourceRepository},
        storage::sqlite::{SqliteContentRepository, SqliteDatabase, SqliteSourceRepository},
    };
    use async_trait::async_trait;
    use std::time::Duration;

    struct StaticProvider {
        items: Vec<ContentItem>,
    }

    #[async_trait]
    impl ContentSourceProvider for StaticProvider {
        fn provider_id(&self) -> &'static str {
            "mock"
        }

        async fn fetch(&self, source: &ContentSource, limit: usize) -> ContentResult<Vec<ContentItem>> {
            Ok(self.items.iter()
                .filter(|item| item.source_id == source.id)
                .take(limit)
                .cloned()
                .collect())
        }
    }

    fn run_async(test: impl std::future::Future<Output = ()>) {
        tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(test);
    }

    async fn setup() -> (
        ContentDiscoveryService,
        uuid::Uuid,
        Arc<SqliteContentRepository>,
    ) {
        let database = SqliteDatabase::open(":memory:", Duration::from_secs(1)).unwrap();
        let source_repository = Arc::new(SqliteSourceRepository::new(database.clone()));
        let content_repository = Arc::new(SqliteContentRepository::new(database));
        let source = ContentSource::new("Test source", "https://example.test", "mock");
        source_repository.save(&source).await.unwrap();

        let item = ContentItem::new(
            source.id,
            "https://example.test/article?utm_source=feed",
            "A useful article",
            ContentType::Article,
        );
        let mut service = ContentDiscoveryService::new(
            source_repository,
            content_repository.clone(),
            ContentProcessor::default(),
            20,
            25,
        ).unwrap();
        service.register_provider(Arc::new(StaticProvider { items: vec![item] }), &[]).unwrap();

        (service, source.id, content_repository)
    }

    #[test]
    fn discovers_persists_and_deduplicates_content_on_subsequent_runs() {
        run_async(async {
            let (service, source_id, content) = setup().await;

            let first = service.discover_source(source_id).await.unwrap();
            assert_eq!(first.sources_succeeded, 1);
            assert_eq!(first.items_fetched, 1);
            assert_eq!(first.items_persisted, 1);
            assert!(first.duplicates.is_empty());
            assert!(first.failures.is_empty());

            let second = service.discover_source(source_id).await.unwrap();
            assert_eq!(second.items_persisted, 0);
            assert_eq!(second.duplicates.len(), 1);
            assert_eq!(content.list_recent(10).await.unwrap().len(), 1);
        });
    }

    #[test]
    fn reports_missing_provider_without_failing_the_discovery_cycle() {
        run_async(async {
            let database = SqliteDatabase::open(":memory:", Duration::from_secs(1)).unwrap();
            let sources = Arc::new(SqliteSourceRepository::new(database.clone()));
            let content = Arc::new(SqliteContentRepository::new(database));
            let source = ContentSource::new("Unconfigured source", "https://example.test", "unknown");
            sources.save(&source).await.unwrap();

            let service = ContentDiscoveryService::new(
                sources.clone(),
                content,
                ContentProcessor::default(),
                10,
                10,
            ).unwrap();

            let report = service.discover_all().await.unwrap();
            assert_eq!(report.sources_considered, 1);
            assert_eq!(report.sources_succeeded, 0);
            assert_eq!(report.failures.len(), 1);
            assert!(report.failures[0].message.contains("no provider registered"));

            let stored = sources.get(source.id).await.unwrap().unwrap();
            assert_eq!(stored.failure_count, 1);
            assert!(stored.last_error.is_some());
            assert!(stored.next_retry_at.is_some());

            let next_cycle = service.discover_all().await.unwrap();
            assert_eq!(next_cycle.sources_considered, 0);
        });
    }

    #[test]
    fn rejects_duplicate_provider_aliases_case_insensitively() {
        run_async(async {
            let (mut service, _, _) = setup().await;
            let provider = Arc::new(StaticProvider { items: Vec::new() });
            assert!(service.register_provider(provider, &["rss", "RSS"]).is_err());
        });
    }

    #[test]
    fn rejects_zero_discovery_limits() {
        run_async(async {
            let database = SqliteDatabase::open(":memory:", Duration::from_secs(1)).unwrap();
            let sources = Arc::new(SqliteSourceRepository::new(database.clone()));
            let content = Arc::new(SqliteContentRepository::new(database));

            assert!(ContentDiscoveryService::new(
                sources,
                content,
                ContentProcessor::default(),
                0,
                10,
            ).is_err());
        });
    }
}

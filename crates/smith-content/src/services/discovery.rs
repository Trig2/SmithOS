//! Orchestration for fetching, processing, deduplicating, and persisting content.

use std::{collections::HashMap, sync::Arc};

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
        if identifiers.iter().any(|identifier| self.providers.contains_key(identifier)) {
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
        let sources = self.sources.list(self.max_sources_per_cycle).await?;
        let mut report = DiscoveryReport::default();

        for source in sources.into_iter().filter(|source| source.status == SourceStatus::Active) {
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

    async fn discover_one(&self, source: &ContentSource, report: &mut DiscoveryReport) {
        let provider_key = source.provider.to_ascii_lowercase();
        let Some(provider) = self.providers.get(&provider_key) else {
            report.failures.push(DiscoveryFailure {
                source_id: source.id.to_string(),
                message: format!("no provider registered for '{}'", source.provider),
            });
            return;
        };

        let incoming = match provider.fetch(source, self.max_items_per_source).await {
            Ok(items) => items,
            Err(error) => {
                report.failures.push(DiscoveryFailure {
                    source_id: source.id.to_string(),
                    message: error.to_string(),
                });
                return;
            }
        };

        report.sources_succeeded += 1;
        report.items_fetched += incoming.len();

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

//! Intelligence provider interfaces.
//! Trait for future AI providers and reasoning engines.

use crate::errors::SmithResult;
use crate::intelligence::models::{IntelligenceRequest, IntelligenceResponse};
use async_trait::async_trait;

/// An intelligence provider (LLM, reasoning engine, etc.).
/// Providers are registered externally; the core runtime never depends on one.
#[async_trait]
pub trait IntelligenceProvider: Send + Sync {
    /// Unique provider name.
    fn name(&self) -> &str;
    /// Complete a chat request.
    async fn complete(&self, request: IntelligenceRequest) -> SmithResult<IntelligenceResponse>;
    /// Whether this provider is currently available.
    async fn health_check(&self) -> SmithResult<bool>;
}

/// Registry of intelligence providers.
#[derive(Default)]
pub struct ProviderRegistry {
    providers: Vec<Box<dyn IntelligenceProvider>>,
}

impl ProviderRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a provider. No credentials are stored here.
    pub fn register(&mut self, provider: Box<dyn IntelligenceProvider>) {
        self.providers.push(provider);
    }

    /// Get a provider by name.
    pub fn get(&self, name: &str) -> Option<&(dyn IntelligenceProvider + 'static)> {
        self.providers
            .iter()
            .find(|p| p.name() == name)
            .map(|p| p.as_ref())
    }

    /// Default provider, if one is set by name.
    pub fn default_provider(
        &self,
        name: Option<&str>,
    ) -> Option<&(dyn IntelligenceProvider + 'static)> {
        let name = name.unwrap_or("");
        if name.is_empty() {
            self.providers.first().map(|p| p.as_ref())
        } else {
            self.get(name)
        }
    }

    pub fn provider_names(&self) -> Vec<String> {
        self.providers
            .iter()
            .map(|p| p.name().to_string())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intelligence::models::IntelligenceRequest;

    struct MockProvider;

    #[async_trait]
    impl IntelligenceProvider for MockProvider {
        fn name(&self) -> &str {
            "mock"
        }
        async fn complete(
            &self,
            _request: IntelligenceRequest,
        ) -> SmithResult<IntelligenceResponse> {
            Ok(IntelligenceResponse {
                content: "ok".into(),
                finish_reason: None,
                usage: None,
                provider: "mock".into(),
                model: "mock-model".into(),
            })
        }
        async fn health_check(&self) -> SmithResult<bool> {
            Ok(true)
        }
    }

    #[tokio::test]
    async fn registry_register_and_get() {
        let mut reg = ProviderRegistry::new();
        reg.register(Box::new(MockProvider));
        assert_eq!(reg.provider_names(), vec!["mock".to_string()]);
        let p = reg.get("mock").unwrap();
        assert_eq!(p.name(), "mock");
        assert!(p.health_check().await.unwrap());
    }

    #[tokio::test]
    async fn registry_missing_provider() {
        let reg = ProviderRegistry::new();
        assert!(reg.get("nonexistent").is_none());
    }
}

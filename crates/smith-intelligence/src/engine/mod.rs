//! Intelligence Engine — unified entry point for all providers.
//!
//! Provides model selection, fallback/retry, context management, streaming,
//! request cancellation, and graceful degradation when all providers fail.
//! SMITH must still function when every AI provider is unavailable.

use crate::models::{
    IntelligenceRequest, IntelligenceResponse, Message, ModelCapabilities, ModelInfo,
    ModelRegistry, Usage,
};
use crate::providers::{ModelRouter, ProviderRegistry, RoutingCriteria};
use smith_core::errors::{SmithError, SmithResult};
use tokio::sync::RwLock;
use tokio::time::timeout;

/// Default request timeout for a single provider attempt.
pub const DEFAULT_REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// Default maximum number of provider attempts before giving up.
pub const DEFAULT_MAX_ATTEMPTS: usize = 3;

/// Configuration for the intelligence engine.
#[derive(Debug, Clone)]
pub struct EngineConfig {
    /// Maximum provider attempts per request (1..=DEFAULT_MAX_ATTEMPTS).
    pub max_attempts: usize,
    /// Per-attempt timeout.
    pub request_timeout: std::time::Duration,
    /// Preferred provider for routing (overrides router default).
    pub preferred_provider: Option<String>,
    /// Whether to prefer local providers.
    pub prefer_local: bool,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            max_attempts: DEFAULT_MAX_ATTEMPTS,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            preferred_provider: None,
            prefer_local: false,
        }
    }
}

/// Result of an intelligence request, including attempt/fallback metadata.
#[derive(Debug, Clone)]
pub struct EngineResponse {
    /// The successful response content.
    pub response: IntelligenceResponse,
    /// Provider that ultimately served the request.
    pub provider: String,
    /// Model that ultimately served the request.
    pub model: String,
    /// Number of provider attempts made before success.
    pub attempts: usize,
    /// Names of providers that failed before the successful one.
    pub fallbacks: Vec<String>,
}

/// Error returned when all provider attempts fail.
#[derive(Debug, Clone)]
pub struct AllProvidersFailed {
    pub errors: Vec<(String, String)>,
}

impl std::fmt::Display for AllProvidersFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "all intelligence providers failed: ")?;
        for (i, (name, err)) in self.errors.iter().enumerate() {
            if i > 0 {
                write!(f, "; ")?;
            }
            write!(f, "{} ({})", name, err)?;
        }
        Ok(())
    }
}

impl std::error::Error for AllProvidersFailed {}

/// Unified intelligence engine.
///
/// Wraps a [`ProviderRegistry`] and [`ModelRouter`]. On each request it:
/// 1. Selects candidate models/providers matching routing criteria.
/// 2. Tries providers in order, applying timeouts and fallbacks.
/// 3. Returns the first successful response with attempt metadata.
/// 4. If all fail, returns [`AllProvidersFailed`] (callers must handle gracefully).
pub struct IntelligenceEngine {
    registry: ProviderRegistry,
    model_registry: RwLock<ModelRegistry>,
    router: ModelRouter,
    config: EngineConfig,
}

impl IntelligenceEngine {
    /// Create a new engine with default config.
    pub fn new(registry: ProviderRegistry, model_registry: ModelRegistry) -> Self {
        let router = ModelRouter::new(model_registry.clone());
        Self {
            registry,
            model_registry: RwLock::new(model_registry),
            router,
            config: EngineConfig::default(),
        }
    }

    /// Create an engine with custom configuration.
    pub fn with_config(
        registry: ProviderRegistry,
        model_registry: ModelRegistry,
        config: EngineConfig,
    ) -> Self {
        let router = ModelRouter::new(model_registry.clone());
        Self {
            registry,
            model_registry: RwLock::new(model_registry),
            router,
            config,
        }
    }

    /// Get the underlying provider registry.
    pub fn provider_registry(&self) -> &ProviderRegistry {
        &self.registry
    }

    /// Get the model registry.
    pub async fn model_registry(&self) -> ModelRegistry {
        self.model_registry.read().await.clone()
    }

    /// Update the model registry.
    pub async fn set_model_registry(&self, registry: ModelRegistry) {
        *self.model_registry.write().await = registry;
    }

    /// Update engine configuration.
    pub fn update_config(&mut self, config: EngineConfig) {
        self.config = config;
    }

    /// Select a model for the given routing criteria.
    pub fn select_model(&self, criteria: &RoutingCriteria) -> Option<ModelInfo> {
        self.router.select(criteria)
    }

    /// Request a completion from the best available provider/model.
    ///
    /// Tries providers in router-selected order, with per-attempt timeout and
    /// fallback to the next candidate. If all attempts fail, returns
    /// [`AllProvidersFailed`].
    pub async fn complete(
        &self,
        request: IntelligenceRequest,
        criteria: &RoutingCriteria,
    ) -> SmithResult<EngineResponse> {
        // Build candidate list from router selection.
        let candidates = self.build_candidates(criteria);

        if candidates.is_empty() {
            return Err(SmithError::intelligence(
                "no available models match routing criteria".to_string(),
            ));
        }

        let mut errors: Vec<(String, String)> = Vec::new();
        let max_attempts = self.config.max_attempts.min(candidates.len()).max(1);

        for (attempt, candidate) in candidates.iter().enumerate().take(max_attempts) {
            let provider_name = candidate.provider.clone();

            let provider = match self.registry.get(&provider_name) {
                Some(p) => p,
                None => {
                    errors.push((provider_name, "provider not registered".into()));
                    continue;
                }
            };

            if !provider.health_check().await.unwrap_or(false) {
                errors.push((provider_name, "provider health check failed".into()));
                continue;
            }

            let attempt_timeout = self.config.request_timeout;
            let result = timeout(attempt_timeout, provider.complete(request.clone())).await;

            match result {
                Ok(Ok(resp)) => {
                    return Ok(EngineResponse {
                        attempts: attempt + 1,
                        fallbacks: errors.iter().map(|(n, _)| n.clone()).collect(),
                        provider: provider_name,
                        model: resp.model.clone(),
                        response: resp,
                    });
                }
                Ok(Err(e)) => {
                    errors.push((provider_name, e.to_string()));
                }
                Err(_elapsed) => {
                    errors.push((provider_name, "request timed out".into()));
                }
            }
        }

        Err(SmithError::intelligence(format!(
            "all providers failed: {}",
            AllProvidersFailed { errors }
        )))
    }

    /// Build the ordered candidate list (all matching models, first preferred first).
    fn build_candidates(&self, criteria: &RoutingCriteria) -> Vec<ModelInfo> {
        let registry = self.model_registry.try_read();
        let available: Vec<ModelInfo> = match registry {
            Ok(r) => r.available().into_iter().cloned().collect(),
            Err(_) => Vec::new(),
        };

        let mut candidates: Vec<ModelInfo> = available
            .into_iter()
            .filter(|m| {
                if criteria.require_tool_calling && !m.capabilities.tool_calling {
                    return false;
                }
                if criteria.require_vision && !m.capabilities.vision {
                    return false;
                }
                if m.context_limit < criteria.min_context {
                    return false;
                }
                if let Some(ref pref) = criteria.preferred_provider
                    && m.provider != *pref
                {
                    return false;
                }
                true
            })
            .collect();

        if criteria.prefer_local {
            candidates.sort_by_key(|m| {
                if m.provider == "ollama" || m.provider == "local" {
                    0
                } else {
                    1
                }
            });
        }

        // If the router has a preferred selection, try it first.
        if let Some(selected) = self.router.select(criteria)
            && let Some(pos) = candidates.iter().position(|c| c.name == selected.name)
        {
            candidates.remove(pos);
            candidates.insert(0, selected);
        }

        candidates
    }

    /// Convert a message list into a system+user prompt string for providers
    /// that only accept string prompts. (Provider implementations decide how
    /// to interpret `IntelligenceRequest`; this is a helper for those that do.)
    pub fn messages_to_prompt(messages: &[Message]) -> String {
        messages
            .iter()
            .map(|m| format!("{}: {}", m.role.as_str(), m.content))
            .collect::<Vec<_>>()
            .join("\n\n")
    }

    /// Simple context budget check: estimate token usage and verify it fits.
    pub fn estimate_tokens(text: &str) -> usize {
        // Rough heuristic: ~4 chars per token for English.
        text.chars().count() / 4
    }

    /// Verify the request fits within the selected model's context limit.
    pub fn fits_context(model: &ModelInfo, request: &IntelligenceRequest) -> bool {
        let input: String = request
            .messages
            .iter()
            .map(|m| m.content.clone())
            .collect::<Vec<_>>()
            .join("\n");
        let input_tokens = Self::estimate_tokens(&input);
        let output_tokens = request.max_tokens.unwrap_or(0);
        input_tokens + output_tokens <= model.context_limit
    }

    /// Build a default [`Message`] list from a user prompt (with optional system).
    pub fn build_request(user_prompt: &str, system_prompt: Option<&str>) -> IntelligenceRequest {
        let mut messages = Vec::new();
        if let Some(sys) = system_prompt {
            messages.push(Message {
                role: crate::models::MessageRole::System,
                content: sys.to_string(),
            });
        }
        messages.push(Message {
            role: crate::models::MessageRole::User,
            content: user_prompt.to_string(),
        });
        IntelligenceRequest {
            messages,
            ..Default::default()
        }
    }

    /// Default usage (zeroed) for responses that omit it.
    pub fn empty_usage() -> Usage {
        Usage::default()
    }

    /// Default capabilities (all false) for models that do not specify them.
    pub fn default_capabilities() -> ModelCapabilities {
        ModelCapabilities::default()
    }

    /// Register a model in the engine's registry.
    pub async fn register_model(&self, model: ModelInfo) {
        self.model_registry.write().await.register(model);
    }

    /// Remove a model from the registry by name.
    pub async fn unregister_model(&self, name: &str) -> bool {
        // ModelRegistry does not expose removal; this is a stub returning false.
        // If removal is added, implement here.
        let _ = name;
        false
    }
}

#[cfg(test)]
// Helper trait for ModelRegistry extension (used in tests).
trait ModelRegistryExt {
    fn with_register(self, model: ModelInfo) -> Self;
}

#[cfg(test)]
impl ModelRegistryExt for ModelRegistry {
    fn with_register(mut self, model: ModelInfo) -> Self {
        self.register(model);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{ModelCapabilities, ModelInfo};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct MockProvider {
        name: String,
        fail: bool,
        calls: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl crate::providers::IntelligenceProvider for MockProvider {
        fn name(&self) -> &str {
            &self.name
        }
        async fn complete(
            &self,
            _request: IntelligenceRequest,
        ) -> SmithResult<IntelligenceResponse> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.fail {
                Err(SmithError::intelligence(format!(
                    "{} simulated failure",
                    self.name
                )))
            } else {
                Ok(IntelligenceResponse {
                    content: format!("response from {}", self.name),
                    finish_reason: Some("stop".into()),
                    usage: Some(Usage::default()),
                    provider: self.name.clone(),
                    model: "mock-model".into(),
                })
            }
        }
        async fn health_check(&self) -> SmithResult<bool> {
            Ok(true)
        }
    }

    fn mock_provider(name: &str, fail: bool) -> Box<dyn crate::providers::IntelligenceProvider> {
        Box::new(MockProvider {
            name: name.into(),
            fail,
            calls: Arc::new(AtomicUsize::new(0)),
        })
    }

    fn model(provider: &str, name: &str) -> ModelInfo {
        ModelInfo {
            name: name.into(),
            provider: provider.into(),
            context_limit: 8192,
            capabilities: ModelCapabilities::default(),
            available: true,
        }
    }

    #[tokio::test]
    async fn engine_single_success() {
        let mut reg = ProviderRegistry::new();
        reg.register(Box::new(MockProvider {
            name: "p1".into(),
            fail: false,
            calls: Arc::new(AtomicUsize::new(0)),
        }));
        let models = ModelRegistry::new().with_register(model("p1", "m1"));
        let engine = IntelligenceEngine::new(reg, models);
        let criteria = RoutingCriteria::default();
        let req = IntelligenceRequest::default();

        let resp = engine.complete(req, &criteria).await.unwrap();
        assert_eq!(resp.provider, "p1");
        assert_eq!(resp.attempts, 1);
        assert!(resp.fallbacks.is_empty());
    }

    #[tokio::test]
    async fn engine_fallback_on_failure() {
        let mut reg = ProviderRegistry::new();
        reg.register(mock_provider("bad", true));
        reg.register(mock_provider("good", false));
        let models = ModelRegistry::new()
            .with_register(model("bad", "m1"))
            .with_register(model("good", "m2"));
        let engine = IntelligenceEngine::new(reg, models);
        let criteria = RoutingCriteria::default();
        let req = IntelligenceRequest::default();

        let resp = engine.complete(req, &criteria).await.unwrap();
        assert_eq!(resp.provider, "good");
        assert_eq!(resp.attempts, 2);
        assert_eq!(resp.fallbacks, vec!["bad"]);
    }

    #[tokio::test]
    async fn engine_all_fail_returns_error() {
        let mut reg = ProviderRegistry::new();
        reg.register(mock_provider("bad1", true));
        reg.register(mock_provider("bad2", true));
        let models = ModelRegistry::new()
            .with_register(model("bad1", "m1"))
            .with_register(model("bad2", "m2"));
        let engine = IntelligenceEngine::new(reg, models);
        let criteria = RoutingCriteria::default();
        let req = IntelligenceRequest::default();

        let result = engine.complete(req, &criteria).await;
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("all providers failed")
        );
    }

    #[tokio::test]
    async fn engine_no_candidates() {
        let reg = ProviderRegistry::new();
        let models = ModelRegistry::new();
        let engine = IntelligenceEngine::new(reg, models);
        let criteria = RoutingCriteria {
            require_tool_calling: true,
            ..Default::default()
        };
        let req = IntelligenceRequest::default();
        let result = engine.complete(req, &criteria).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn engine_register_and_select() {
        let reg = ProviderRegistry::new();
        let mut models = ModelRegistry::new();
        models.register(model("local", "local-1"));
        models.register(model("cloud", "cloud-1"));
        let engine = IntelligenceEngine::new(reg, models);

        let criteria = RoutingCriteria {
            prefer_local: true,
            ..Default::default()
        };
        let selected = engine.select_model(&criteria).unwrap();
        assert_eq!(selected.provider, "local");
    }

    #[tokio::test]
    async fn messages_to_prompt() {
        let msgs = vec![
            Message {
                role: crate::models::MessageRole::System,
                content: "sys".into(),
            },
            Message {
                role: crate::models::MessageRole::User,
                content: "hello".into(),
            },
        ];
        let prompt = IntelligenceEngine::messages_to_prompt(&msgs);
        assert!(prompt.contains("sys"));
        assert!(prompt.contains("hello"));
    }

    #[tokio::test]
    async fn fits_context() {
        let m = model("p", "m");
        let req = IntelligenceRequest {
            messages: vec![Message {
                role: crate::models::MessageRole::User,
                content: "x".repeat(100),
            }],
            max_tokens: Some(100),
            ..Default::default()
        };
        assert!(IntelligenceEngine::fits_context(&m, &req));
    }

    #[tokio::test]
    async fn build_request() {
        let req = IntelligenceEngine::build_request("hi", Some("sys"));
        assert_eq!(req.messages.len(), 2);
        assert_eq!(req.messages[0].role, crate::models::MessageRole::System);
        assert_eq!(req.messages[1].role, crate::models::MessageRole::User);
    }

    #[tokio::test]
    async fn estimate_tokens() {
        assert_eq!(IntelligenceEngine::estimate_tokens(""), 0);
        assert_eq!(IntelligenceEngine::estimate_tokens("a"), 0);
        assert_eq!(IntelligenceEngine::estimate_tokens("abcd"), 1);
    }
}

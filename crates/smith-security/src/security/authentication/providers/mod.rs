//! Authentication discovery providers.
//! Provider-based architecture for authentication event discovery.
//! Supports systemd journal (preferred) with log-file fallback.

use smith_core::errors::SmithResult;
use smith_core::types::authentication::AuthDiscoveryResult;

pub mod journal;
pub mod log_files;

/// A provider of authentication discovery events.
///
/// Providers are tried in priority order. The first available provider
/// is used; if it returns zero events, the next available provider is
/// consulted as a fallback.
pub trait AuthProvider: Send + Sync {
    /// Human-readable provider name (e.g. "journal", "log_files").
    fn name(&self) -> &str;

    /// Whether this provider can currently be used (source exists,
    /// permissions allow, etc.).
    fn is_available(&self) -> bool;

    /// Discover authentication events from this provider's source.
    ///
    /// Returns `Ok(AuthDiscoveryResult)` with an appropriate outcome.
    /// Must not return `Err` for expected source-unavailable conditions;
    /// use the outcome field instead.
    fn discover(&self) -> SmithResult<AuthDiscoveryResult>;
}

/// Result of trying all providers in sequence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderDiscoveryResult {
    /// Events collected from all providers.
    pub events: Vec<smith_core::types::authentication::AuthEvent>,
    /// Which providers were attempted and their outcomes.
    pub provider_results: Vec<ProviderAttempt>,
    /// Aggregate outcome across all providers.
    pub outcome: smith_core::types::authentication::AuthDiscoveryOutcome,
}

/// Outcome of a single provider attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderAttempt {
    /// Provider name.
    pub provider: String,
    /// Whether the provider was available.
    pub available: bool,
    /// Events from this provider.
    pub event_count: usize,
    /// Outcome from this provider.
    pub outcome: smith_core::types::authentication::AuthDiscoveryOutcome,
}

impl ProviderDiscoveryResult {
    pub fn new() -> Self {
        Self {
            events: Vec::new(),
            provider_results: Vec::new(),
            outcome: smith_core::types::authentication::AuthDiscoveryOutcome::Unavailable,
        }
    }
}

impl Default for ProviderDiscoveryResult {
    fn default() -> Self {
        Self::new()
    }
}

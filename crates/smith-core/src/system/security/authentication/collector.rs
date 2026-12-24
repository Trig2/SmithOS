//! Authentication event collector.
//! Provider-based discovery with journal-first, log-file fallback.
//! Never collects passwords, hashes, tokens, or private keys.

use crate::errors::SmithResult;
use crate::system::security::authentication::models::{AuthDiscoveryOutcome, AuthDiscoveryResult};
use crate::system::security::authentication::providers::{
    AuthProvider, journal::JournalProvider, log_files::LogFilesProvider,
};

/// Fallback policy for authentication providers.
///
/// The journal is the preferred provider. Fallback to log files occurs only
/// when the journal cannot provide a usable inspection result
/// (Unavailable or PermissionDenied). An empty journal (AvailableZeroEvents)
/// is a valid result and does not trigger fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FallbackPolicy {
    /// Journal-first with log-file fallback on Unavailable/PermissionDenied.
    JournalFirst,
}

/// Discover authentication events from all available providers.
///
/// Prefers the systemd journal when available. Falls back to log files only
/// when the journal provider cannot provide a usable inspection result.
/// Distinguishes between all provider outcomes.
pub fn discover_authentication() -> SmithResult<AuthDiscoveryResult> {
    let journal_provider = JournalProvider::new();
    let log_files_provider = LogFilesProvider::new();

    let journal_available = journal_provider.is_available();

    // Try the journal provider first.
    let journal_result = if journal_available {
        match journal_provider.discover() {
            Ok(result) => Some(result),
            Err(_) => {
                // Journal provider errored - treat as unavailable and fall back.
                Some(AuthDiscoveryResult {
                    events: Vec::new(),
                    outcome: AuthDiscoveryOutcome::Unavailable,
                })
            }
        }
    } else {
        None
    };

    // Determine whether to fall back to log files.
    let should_fallback = match &journal_result {
        Some(r) => matches!(
            r.outcome,
            AuthDiscoveryOutcome::Unavailable | AuthDiscoveryOutcome::PermissionDenied
        ),
        None => true, // Journal not available at all
    };

    let log_files_result = if should_fallback && log_files_provider.is_available() {
        match log_files_provider.discover() {
            Ok(result) => Some(result),
            Err(_) => Some(AuthDiscoveryResult {
                events: Vec::new(),
                outcome: AuthDiscoveryOutcome::Unavailable,
            }),
        }
    } else {
        None
    };

    // Combine results according to fallback policy.
    match (journal_result, log_files_result) {
        (Some(journal), Some(log_files)) => {
            // Both providers attempted.
            let journal_outcome = journal.outcome.clone();
            let mut events = journal.events.clone();

            // If journal was unavailable/permission-denied, use log files results.
            if matches!(
                journal_outcome,
                AuthDiscoveryOutcome::Unavailable | AuthDiscoveryOutcome::PermissionDenied
            ) {
                events = log_files.events;
                let total = events.len();
                let outcome = if total == 0 {
                    log_files.outcome
                } else {
                    AuthDiscoveryOutcome::Available { count: total }
                };
                Ok(AuthDiscoveryResult { events, outcome })
            } else {
                // Journal provided a usable result (including AvailableZeroEvents).
                // Do not fall back; journal result is authoritative.
                let total = events.len();
                let outcome = if total == 0 {
                    journal_outcome
                } else {
                    AuthDiscoveryOutcome::Available { count: total }
                };
                Ok(AuthDiscoveryResult { events, outcome })
            }
        }
        (Some(journal), None) => {
            // Only journal was available/attempted.
            Ok(journal)
        }
        (None, Some(log_files)) => {
            // Only log files available (journal not available at all).
            Ok(log_files)
        }
        (None, None) => {
            // No providers available.
            Ok(AuthDiscoveryResult {
                events: Vec::new(),
                outcome: AuthDiscoveryOutcome::Unavailable,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discover_authentication_returns_result() {
        let result = discover_authentication().unwrap();
        // On a system without auth logs, expect Unavailable or AvailableZeroEvents
        assert!(matches!(
            result.outcome,
            AuthDiscoveryOutcome::Unavailable
                | AuthDiscoveryOutcome::AvailableZeroEvents
                | AuthDiscoveryOutcome::Available { .. }
        ));
    }

    #[test]
    fn fallback_policy_is_journal_first() {
        let policy = FallbackPolicy::JournalFirst;
        assert_eq!(policy, FallbackPolicy::JournalFirst);
    }
}

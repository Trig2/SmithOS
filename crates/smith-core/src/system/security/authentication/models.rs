//! Authentication event models.
//! Read-only discovery of authentication-related activity from log files.
//! Never collects passwords, hashes, tokens, or private keys.

use serde::{Deserialize, Serialize};

/// Type of authentication event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthEventType {
    /// Successful authentication (login, sudo, ssh).
    SuccessfulAuthentication,
    /// Failed authentication (bad password, rejected key).
    FailedAuthentication,
    /// Login session opened.
    LoginSession,
    /// Logout session closed.
    LogoutSession,
    /// SSH authentication activity.
    SshAuthentication,
    /// Account authentication failure (locked account, expired password).
    AccountFailure,
    /// Unknown or unclassified event.
    Unknown,
}

/// Read-only authentication event metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthEvent {
    /// Event timestamp, if parseable.
    pub timestamp: Option<chrono::DateTime<chrono::Utc>>,
    /// Type of authentication event.
    pub event_type: AuthEventType,
    /// Username involved, if any.
    pub username: Option<String>,
    /// Source of the event (e.g. "ssh", "sudo", "login", "sshd").
    pub source: Option<String>,
    /// Sanitized message fragment (no credentials).
    pub message: Option<String>,
    /// Source file where the event was found.
    pub source_file: Option<String>,
}

/// Outcome of authentication discovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthDiscoveryOutcome {
    /// Events were discovered and returned.
    Available { count: usize },
    /// Log files exist but contain no matching events.
    AvailableZeroEvents,
    /// Authentication log sources unavailable.
    Unavailable,
    /// Permission denied reading log files.
    PermissionDenied,
    /// Some log lines parsed, others skipped.
    PartiallyInspected { inspected: usize, skipped: usize },
    /// Malformed log data encountered.
    MalformedData { valid: usize, malformed: usize },
}

/// Result of authentication discovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthDiscoveryResult {
    pub events: Vec<AuthEvent>,
    pub outcome: AuthDiscoveryOutcome,
}

impl AuthDiscoveryResult {
    pub fn new() -> Self {
        Self {
            events: Vec::new(),
            outcome: AuthDiscoveryOutcome::Unavailable,
        }
    }
}

impl Default for AuthDiscoveryResult {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_event_new() {
        let e = AuthEvent {
            timestamp: None,
            event_type: AuthEventType::FailedAuthentication,
            username: Some("alice".into()),
            source: Some("ssh".into()),
            message: Some("Failed password".into()),
            source_file: Some("/var/log/auth.log".into()),
        };
        assert_eq!(e.event_type, AuthEventType::FailedAuthentication);
        assert_eq!(e.username, Some("alice".into()));
        assert_eq!(e.source, Some("ssh".into()));
    }

    #[test]
    fn auth_event_successful() {
        let e = AuthEvent {
            timestamp: None,
            event_type: AuthEventType::SuccessfulAuthentication,
            username: Some("bob".into()),
            source: Some("sudo".into()),
            message: None,
            source_file: None,
        };
        assert_eq!(e.event_type, AuthEventType::SuccessfulAuthentication);
        assert_eq!(e.username, Some("bob".into()));
    }

    #[test]
    fn auth_discovery_outcome_available() {
        let outcome = AuthDiscoveryOutcome::Available { count: 5 };
        match outcome {
            AuthDiscoveryOutcome::Available { count } => assert_eq!(count, 5),
            _ => panic!("Expected Available outcome"),
        }
    }

    #[test]
    fn auth_discovery_outcome_unavailable() {
        assert_eq!(
            AuthDiscoveryOutcome::Unavailable,
            AuthDiscoveryOutcome::Unavailable
        );
    }

    #[test]
    fn auth_discovery_outcome_zero_events() {
        assert_eq!(
            AuthDiscoveryOutcome::AvailableZeroEvents,
            AuthDiscoveryOutcome::AvailableZeroEvents
        );
    }
}

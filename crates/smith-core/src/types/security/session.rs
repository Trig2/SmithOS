//! Session identity models.
//! Read-only active login session information.

use serde::{Deserialize, Serialize};

/// Type of login session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SessionType {
    /// Graphical session (X11/Wayland).
    Graphical,
    /// Text / terminal session.
    Terminal,
    /// SSH or remote session.
    Remote,
    /// Unknown or not yet classified.
    Unknown,
}

/// State of a login session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SessionState {
    /// Session is active.
    Active,
    /// Session is idle or disconnected.
    Idle,
    /// Session state unknown.
    Unknown,
}

/// Read-only active login session information.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    /// Session identifier (e.g. from logind or audit).
    pub session_id: String,
    /// Username associated with the session, if known.
    pub username: Option<String>,
    /// Numeric UID associated with the session, if known.
    pub uid: Option<u32>,
    /// Seat the session is bound to, if any.
    pub seat: Option<String>,
    /// Session type.
    pub session_type: SessionType,
    /// Session state.
    pub state: SessionState,
    /// Source of session information (e.g. "logind", "utmp").
    pub source: String,
}

impl Session {
    /// Construct a new `Session`.
    pub fn new(
        session_id: impl Into<String>,
        username: Option<String>,
        uid: Option<u32>,
        seat: Option<String>,
        session_type: SessionType,
        state: SessionState,
        source: impl Into<String>,
    ) -> Self {
        Self {
            session_id: session_id.into(),
            username,
            uid,
            seat,
            session_type,
            state,
            source: source.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_new() {
        let s = Session::new(
            "c1",
            Some("alice".into()),
            Some(1000),
            Some("seat0".into()),
            SessionType::Graphical,
            SessionState::Active,
            "logind",
        );
        assert_eq!(s.session_id, "c1");
        assert_eq!(s.username, Some("alice".into()));
        assert_eq!(s.uid, Some(1000));
        assert_eq!(s.seat, Some("seat0".into()));
        assert_eq!(s.session_type, SessionType::Graphical);
        assert_eq!(s.state, SessionState::Active);
        assert_eq!(s.source, "logind");
    }

    #[test]
    fn session_unknown() {
        let s = Session::new(
            "unknown",
            None,
            None,
            None,
            SessionType::Unknown,
            SessionState::Unknown,
            "utmp",
        );
        assert!(s.username.is_none());
        assert!(s.uid.is_none());
        assert_eq!(s.session_type, SessionType::Unknown);
    }
}

// === Session discovery outcome models ===

/// Outcome of session discovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SessionDiscoveryOutcome {
    /// Sessions were discovered and returned.
    Available { count: usize },
    /// Session directory exists but contains no sessions.
    AvailableZeroSessions,
    /// Session directory does not exist (logind not running).
    Unavailable,
    /// Session directory exists but could not be read (permission denied).
    PermissionDenied,
    /// Some sessions were read, others were skipped (malformed/unreadable).
    PartiallyInspected { inspected: usize, skipped: usize },
    /// Malformed session data was encountered with no valid sessions.
    MalformedData { valid: usize, malformed: usize },
}

/// Result of session discovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionDiscoveryResult {
    pub sessions: Vec<Session>,
    pub outcome: SessionDiscoveryOutcome,
}

impl SessionDiscoveryResult {
    pub fn new() -> Self {
        Self {
            sessions: Vec::new(),
            outcome: SessionDiscoveryOutcome::Unavailable,
        }
    }
}

impl Default for SessionDiscoveryResult {
    fn default() -> Self {
        Self::new()
    }
}

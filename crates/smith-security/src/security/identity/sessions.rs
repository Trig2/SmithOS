//! Login session discovery.
//! Prefers structured logind session files under `/run/systemd/sessions/`
//! over parsing command output. Falls back gracefully when logind is
//! unavailable.

use smith_core::errors::SmithResult;
use smith_core::types::security::session::{
    Session, SessionDiscoveryOutcome, SessionDiscoveryResult, SessionState, SessionType,
};

// === Session parsing ===

/// Parse a logind session file (key=value format) into a `Session`.
///
/// Returns an error if the session data is malformed (unrecognized keys,
/// non-numeric UID, etc.).
fn parse_logind_session(session_id: &str, contents: &str) -> Result<Session, SessionParseError> {
    let mut username: Option<String> = None;
    let mut uid: Option<u32> = None;
    let mut seat: Option<String> = None;
    let mut session_type = SessionType::Unknown;
    let mut state = SessionState::Unknown;
    let mut malformed = false;

    for line in contents.lines() {
        let line = line.trim();
        if let Some((key, value)) = line.split_once('=') {
            match key {
                "User" => username = Some(value.to_string()),
                "UID" => {
                    if value.parse::<u32>().is_err() {
                        malformed = true;
                    } else {
                        uid = value.parse().ok();
                    }
                }
                "Seat" => {
                    if !value.is_empty() {
                        seat = Some(value.to_string());
                    }
                }
                "SessionType" => {
                    session_type = match value {
                        "x11" | "wayland" | "mir" => SessionType::Graphical,
                        "tty" | "pts" => SessionType::Terminal,
                        "ssh" => SessionType::Remote,
                        _ => SessionType::Unknown,
                    };
                }
                "State" => {
                    state = match value {
                        "active" => SessionState::Active,
                        "idle" => SessionState::Idle,
                        _ => SessionState::Unknown,
                    };
                }
                _ => {}
            }
        } else if !line.is_empty() && !line.starts_with('#') {
            malformed = true;
        }
    }

    if malformed {
        Err(SessionParseError::Malformed)
    } else {
        Ok(Session::new(
            session_id,
            username,
            uid,
            seat,
            session_type,
            state,
            "logind",
        ))
    }
}

enum SessionParseError {
    Malformed,
}

impl std::fmt::Debug for SessionParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SessionParseError::Malformed")
    }
}

/// Discover active login sessions from logind session files.
///
/// Reads `/run/systemd/sessions/` directory entries. Each file is a
/// key=value session record. Returns an explicit outcome distinguishing
/// between unavailable directory, permission denied, zero sessions, and
/// partially inspected results.
pub fn discover_sessions() -> SmithResult<SessionDiscoveryResult> {
    let sessions_dir = std::path::Path::new("/run/systemd/sessions");
    let entries = match std::fs::read_dir(sessions_dir) {
        Ok(e) => e,
        Err(e) => {
            let outcome = if e.kind() == std::io::ErrorKind::NotFound {
                SessionDiscoveryOutcome::Unavailable
            } else {
                SessionDiscoveryOutcome::PermissionDenied
            };
            return Ok(SessionDiscoveryResult {
                sessions: Vec::new(),
                outcome,
            });
        }
    };

    let mut sessions = Vec::new();
    let mut malformed_count = 0;
    let mut skipped_count = 0;

    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let session_id = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_string();
        let contents = match std::fs::read_to_string(&path) {
            Ok(c) => c,
            Err(_) => {
                skipped_count += 1;
                continue;
            }
        };
        match parse_logind_session(&session_id, &contents) {
            Ok(session) => sessions.push(session),
            Err(SessionParseError::Malformed) => {
                malformed_count += 1;
            }
        }
    }

    let total = sessions.len() + malformed_count + skipped_count;
    let outcome = if total == 0 {
        SessionDiscoveryOutcome::AvailableZeroSessions
    } else if malformed_count > 0 || skipped_count > 0 {
        if sessions.is_empty() {
            SessionDiscoveryOutcome::MalformedData {
                valid: 0,
                malformed: malformed_count,
            }
        } else {
            SessionDiscoveryOutcome::PartiallyInspected {
                inspected: sessions.len(),
                skipped: malformed_count + skipped_count,
            }
        }
    } else {
        SessionDiscoveryOutcome::Available {
            count: sessions.len(),
        }
    };

    Ok(SessionDiscoveryResult { sessions, outcome })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_logind_session_graphical_active() {
        let contents = "User=alice\nUID=1000\nSeat=seat0\nSessionType=x11\nState=active\n";
        let s = parse_logind_session("c1", contents).unwrap();
        assert_eq!(s.session_id, "c1");
        assert_eq!(s.username, Some("alice".into()));
        assert_eq!(s.uid, Some(1000));
        assert_eq!(s.seat, Some("seat0".into()));
        assert_eq!(s.session_type, SessionType::Graphical);
        assert_eq!(s.state, SessionState::Active);
        assert_eq!(s.source, "logind");
    }

    #[test]
    fn parse_logind_session_terminal_idle() {
        let contents = "User=bob\nUID=1001\nSessionType=tty\nState=idle\n";
        let s = parse_logind_session("c2", contents).unwrap();
        assert_eq!(s.session_type, SessionType::Terminal);
        assert_eq!(s.state, SessionState::Idle);
        assert_eq!(s.seat, None);
    }

    #[test]
    fn parse_logind_session_unknown_fields() {
        let contents = "User=carol\n";
        let s = parse_logind_session("c3", contents).unwrap();
        assert_eq!(s.session_type, SessionType::Unknown);
        assert_eq!(s.state, SessionState::Unknown);
        assert_eq!(s.uid, None);
    }

    #[test]
    fn parse_logind_session_empty() {
        let s = parse_logind_session("c4", "").unwrap();
        assert!(s.username.is_none());
        assert_eq!(s.session_type, SessionType::Unknown);
    }

    #[test]
    fn parse_logind_session_malformed_uid() {
        let contents = "User=dave\nUID=notanumber\n";
        assert!(parse_logind_session("c5", contents).is_err());
    }

    #[test]
    fn parse_logind_session_malformed_line() {
        let contents = "User=eve\nthis is just malformed\n";
        assert!(parse_logind_session("c6", contents).is_err());
    }
}

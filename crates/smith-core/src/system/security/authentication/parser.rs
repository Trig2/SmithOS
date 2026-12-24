//! Shared authentication log parsing logic.
//! Extracted from the collector for reuse across providers.
//! Never collects passwords, hashes, tokens, or private keys.

use crate::system::security::authentication::models::{AuthEvent, AuthEventType};

/// Parse a single log line into an `AuthEvent`, or `None` if not an auth event.
///
/// Only extracts metadata: timestamp, event type, username, source, message fragment.
/// Never retains credential material.
pub fn parse_auth_line(line: &str, source_file: &str) -> Option<AuthEvent> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }

    let timestamp = extract_timestamp(trimmed);

    let lower = trimmed.to_lowercase();

    let (event_type, source) = if lower.contains("sshd") || lower.contains("ssh") {
        if lower.contains("accepted") || lower.contains("success") {
            (AuthEventType::SshAuthentication, Some("ssh".to_string()))
        } else if lower.contains("failed") || lower.contains("reject") {
            (AuthEventType::FailedAuthentication, Some("ssh".to_string()))
        } else {
            (AuthEventType::SshAuthentication, Some("ssh".to_string()))
        }
    } else if lower.contains("sudo") {
        if lower.contains("failed") || lower.contains("incorrect") {
            (
                AuthEventType::FailedAuthentication,
                Some("sudo".to_string()),
            )
        } else {
            (
                AuthEventType::SuccessfulAuthentication,
                Some("sudo".to_string()),
            )
        }
    } else if lower.contains("login") || lower.contains("systemd-logind") {
        if lower.contains("session opened") || lower.contains("new session") {
            (AuthEventType::LoginSession, Some("login".to_string()))
        } else if lower.contains("session closed") || lower.contains("removed session") {
            (AuthEventType::LogoutSession, Some("login".to_string()))
        } else if lower.contains("failed") || lower.contains("reject") {
            (
                AuthEventType::FailedAuthentication,
                Some("login".to_string()),
            )
        } else {
            (AuthEventType::LoginSession, Some("login".to_string()))
        }
    } else if lower.contains("account") || lower.contains("password") {
        if lower.contains("expired") || lower.contains("locked") {
            (AuthEventType::AccountFailure, Some("system".to_string()))
        } else {
            (AuthEventType::Unknown, Some("system".to_string()))
        }
    } else if lower.contains("pam_unix") || lower.contains("pam") {
        if lower.contains("authentication failure") || lower.contains("failed") {
            (AuthEventType::FailedAuthentication, Some("pam".to_string()))
        } else if lower.contains("session opened") {
            (AuthEventType::LoginSession, Some("pam".to_string()))
        } else {
            (AuthEventType::Unknown, Some("pam".to_string()))
        }
    } else {
        return None;
    };

    let username = extract_username(trimmed);

    let message = Some(trimmed.chars().take(200).collect::<String>());

    Some(AuthEvent {
        timestamp,
        event_type,
        username,
        source,
        message,
        source_file: Some(source_file.to_string()),
    })
}

/// Extract a timestamp from a syslog-style line prefix.
/// Returns None if no recognizable timestamp is found.
pub fn extract_timestamp(line: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    let _parts: Vec<&str> = line.split_whitespace().take(3).collect();
    // We don't have year information in syslog; store as None to avoid
    // fabricating timestamps.
    None
}

/// Extract a username from an auth log line.
/// Looks for common patterns: "user=alice", "for alice", "user alice", "alice:".
pub fn extract_username(line: &str) -> Option<String> {
    let lower = line.to_lowercase();

    if let Some(bracket_end) = lower.find("]: ") {
        let after_bracket = &line[bracket_end + 3..];
        if let Some(colon_idx) = after_bracket.find(" : ") {
            let before_colon = after_bracket[..colon_idx].trim();
            let name: String = before_colon
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '-' || *c == '_')
                .collect();
            if !name.is_empty() {
                return Some(name);
            }
        }
    }

    if let Some(idx) = lower.find("user=") {
        let rest = &line[idx + 5..];
        let name: String = rest
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        if !name.is_empty() {
            return Some(name);
        }
    }

    if let Some(idx) = lower.find("for ") {
        let rest = &line[idx + 4..];
        let name: String = rest
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        if !name.is_empty() {
            return Some(name);
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_auth_line_ssh_accepted() {
        let line =
            "Dec 22 10:15:30 host sshd[1234]: Accepted password for alice from 10.0.0.1 port 22";
        let e = parse_auth_line(line, "/var/log/auth.log").unwrap();
        assert_eq!(e.event_type, AuthEventType::SshAuthentication);
        assert_eq!(e.source, Some("ssh".into()));
        assert_eq!(e.username, Some("alice".into()));
        assert_eq!(e.source_file, Some("/var/log/auth.log".into()));
    }

    #[test]
    fn parse_auth_line_ssh_failed() {
        let line = "Dec 22 10:15:30 host sshd[1234]: Failed password for bob from 10.0.0.2 port 22";
        let e = parse_auth_line(line, "/var/log/auth.log").unwrap();
        assert_eq!(e.event_type, AuthEventType::FailedAuthentication);
        assert_eq!(e.username, Some("bob".into()));
    }

    #[test]
    fn parse_auth_line_sudo_success() {
        let line = "Dec 22 10:15:30 host sudo[1234]:    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/apt";
        let e = parse_auth_line(line, "/var/log/auth.log").unwrap();
        assert_eq!(e.event_type, AuthEventType::SuccessfulAuthentication);
        assert_eq!(e.source, Some("sudo".into()));
        assert_eq!(e.username, Some("alice".into()));
    }

    #[test]
    fn parse_auth_line_sudo_failed() {
        let line = "Dec 22 10:15:30 host sudo[1234]:    alice : 3 incorrect password attempts";
        let e = parse_auth_line(line, "/var/log/auth.log").unwrap();
        assert_eq!(e.event_type, AuthEventType::FailedAuthentication);
        assert_eq!(e.source, Some("sudo".into()));
    }

    #[test]
    fn parse_auth_line_login_session() {
        let line = "Dec 22 10:15:30 host systemd-logind[1234]: New session 5 of user alice.";
        let e = parse_auth_line(line, "/var/log/auth.log").unwrap();
        assert_eq!(e.event_type, AuthEventType::LoginSession);
        assert_eq!(e.source, Some("login".into()));
    }

    #[test]
    fn parse_auth_line_not_auth() {
        let line = "Dec 22 10:15:30 host kernel: [ 123.456] usb 1-1: new device";
        assert!(parse_auth_line(line, "/var/log/auth.log").is_none());
    }

    #[test]
    fn parse_auth_line_empty() {
        assert!(parse_auth_line("", "/var/log/auth.log").is_none());
    }

    #[test]
    fn extract_username_user_equals() {
        let name = extract_username("sshd[1234]: user=alice authenticated").unwrap();
        assert_eq!(name, "alice");
    }

    #[test]
    fn extract_username_for() {
        let name = extract_username("Failed password for bob from 10.0.0.1").unwrap();
        assert_eq!(name, "bob");
    }

    #[test]
    fn extract_username_none() {
        assert!(extract_username("kernel: usb device").is_none());
    }

    #[test]
    fn parse_account_failure() {
        let line = "Dec 22 10:15:30 host pam_unix[1234]: account expired for alice";
        let e = parse_auth_line(line, "/var/log/secure").unwrap();
        assert_eq!(e.event_type, AuthEventType::AccountFailure);
    }

    #[test]
    fn parse_logout_session() {
        let line = "Dec 22 10:15:30 host systemd-logind[1234]: Removed session 5.";
        let e = parse_auth_line(line, "/var/log/auth.log").unwrap();
        assert_eq!(e.event_type, AuthEventType::LogoutSession);
    }
}

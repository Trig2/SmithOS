//! Parsing of systemd journal entries into authentication events.
//! Extracts only metadata: timestamp, event type, username, source,
//! remote address, process identity. Never retains credential material.

use crate::system::security::authentication::models::{AuthEvent, AuthEventType};
use chrono::{DateTime, Utc};

/// A parsed journal entry with authentication-relevant fields.
#[derive(Debug, Clone)]
pub struct JournalEntry {
    /// Monotonic timestamp in microseconds since epoch, if available.
    pub timestamp_usec: Option<u64>,
    /// SYSLOG_IDENTIFIER (e.g. "sshd", "sudo", "login").
    pub syslog_identifier: Option<String>,
    /// Raw MESSAGE field.
    pub message: Option<String>,
    /// PRIORITY as string (syslog severity).
    pub priority: Option<String>,
    /// _PID of the logging process.
    pub pid: Option<String>,
    /// _UID of the logging process.
    pub uid: Option<String>,
    /// _COMM (command name).
    pub comm: Option<String>,
}

/// Parse a timestamp from the journal's _SOURCE_REALTIME_TIMESTAMP field.
///
/// The field value is microseconds since the Unix epoch as a decimal string.
fn parse_timestamp_usec(value: &str) -> Option<DateTime<Utc>> {
    let usecs: u64 = value.trim().parse().ok()?;
    DateTime::from_timestamp_micros(usecs as i64)
}

/// Classify a journal entry into an authentication event type based on
/// its fields. Only classifies when the available fields support it.
fn classify_entry(entry: &JournalEntry) -> Option<AuthEventType> {
    let syslog_id = entry.syslog_identifier.as_deref().unwrap_or("");
    let message = entry.message.as_deref().unwrap_or("");
    let lower_msg = message.to_lowercase();
    let lower_id = syslog_id.to_lowercase();

    // sshd events
    if lower_id == "sshd" || lower_id.contains("ssh") {
        if lower_msg.contains("accepted") || lower_msg.contains("success") {
            return Some(AuthEventType::SshAuthentication);
        }
        if lower_msg.contains("failed") || lower_msg.contains("reject") {
            return Some(AuthEventType::SshAuthentication);
        }
        // Any sshd activity counts as SSH authentication activity
        return Some(AuthEventType::SshAuthentication);
    }

    // sudo events
    if lower_id == "sudo" || lower_id.contains("sudo") {
        if lower_msg.contains("failed")
            || lower_msg.contains("incorrect")
            || lower_msg.contains("authentication failure")
        {
            return Some(AuthEventType::FailedAuthentication);
        }
        if lower_msg.contains("session opened") || lower_msg.contains("success") {
            return Some(AuthEventType::SuccessfulAuthentication);
        }
        return Some(AuthEventType::SuccessfulAuthentication);
    }

    // systemd-logind / login events
    if lower_id.contains("systemd-logind") || lower_id.contains("login") {
        if lower_msg.contains("session closed") || lower_msg.contains("removed session") {
            return Some(AuthEventType::LogoutSession);
        }
        if lower_msg.contains("session opened") || lower_msg.contains("new session") {
            return Some(AuthEventType::LoginSession);
        }
        if lower_msg.contains("failed") || lower_msg.contains("reject") {
            return Some(AuthEventType::FailedAuthentication);
        }
        return Some(AuthEventType::LoginSession);
    }

    // PAM authentication events
    if lower_id.contains("pam") || lower_msg.contains("pam_unix") {
        if lower_msg.contains("authentication failure") || lower_msg.contains("failed") {
            return Some(AuthEventType::FailedAuthentication);
        }
        if lower_msg.contains("session opened") {
            return Some(AuthEventType::LoginSession);
        }
    }

    // Account/password management events
    if (lower_msg.contains("account") || lower_msg.contains("password"))
        && (lower_msg.contains("expired")
            || lower_msg.contains("locked")
            || lower_msg.contains("disabled"))
    {
        return Some(AuthEventType::AccountFailure);
    }

    None
}

/// Extract a username from journal entry fields.
///
/// Tries common field patterns: _UID mapped via message, explicit username
/// in message, etc. Never returns credential material.
fn extract_username(entry: &JournalEntry) -> Option<String> {
    let message = entry.message.as_deref().unwrap_or("");

    // "for <user>" - sshd failed password pattern
    if let Some(idx) = message.find("for ") {
        let rest = &message[idx + 4..];
        let name: String = rest
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        if !name.is_empty() && name != "root" {
            return Some(name);
        }
    }

    // "user=<user>" pattern
    if let Some(idx) = message.find("user=") {
        let rest = &message[idx + 5..];
        let name: String = rest
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        if !name.is_empty() {
            return Some(name);
        }
    }

    // "<user>:" - sudo pattern
    if let Some(idx) = message.rfind(": ") {
        let after = &message[idx + 2..];
        if let Some(space_idx) = after.find(" ") {
            let name = after[..space_idx].trim();
            if !name.is_empty() && name.len() < 64 {
                return Some(name.to_string());
            }
        }
    }

    None
}

/// Extract a remote address from the journal message.
fn extract_remote_address(message: &str) -> Option<String> {
    // "from <ip>" - common sshd pattern
    if let Some(idx) = message.find("from ") {
        let rest = &message[idx + 5..];
        let end = rest
            .find(|c: char| c.is_whitespace() || c == ',' || c == ':')
            .unwrap_or(rest.len());
        let addr = rest[..end].trim();
        if !addr.is_empty() && addr.len() < 64 {
            return Some(addr.to_string());
        }
    }
    None
}

/// Extract a sanitized message fragment (no credentials).
fn sanitize_message(message: &str) -> String {
    let trimmed = message.trim();
    // Limit to first 300 characters to avoid retaining complete messages.
    let limited: String = trimmed.chars().take(300).collect();
    limited
}

/// Convert a JournalEntry into an AuthEvent.
pub fn entry_to_event(entry: &JournalEntry, source_file: &str) -> Option<AuthEvent> {
    let event_type = classify_entry(entry)?;
    let source = entry.syslog_identifier.clone();
    let username = extract_username(entry);
    let remote_address = entry.message.as_deref().and_then(extract_remote_address);
    let message = entry.message.as_deref().map(sanitize_message);
    let timestamp = entry
        .timestamp_usec
        .and_then(|u| parse_timestamp_usec(&u.to_string()));

    // Enrich source with remote address context when available.
    let source = match (&source, &remote_address) {
        (Some(s), Some(addr)) => Some(format!("{} ({})", s, addr)),
        (Some(s), None) => Some(s.clone()),
        (None, Some(addr)) => Some(format!("unknown ({})", addr)),
        (None, None) => source,
    };

    Some(AuthEvent {
        timestamp,
        event_type,
        username,
        source,
        message,
        source_file: Some(source_file.to_string()),
    })
}

/// Parse a journal entry's raw field data into a JournalEntry.
///
/// Takes field name/value pairs as they would be returned by
/// sd_journal_get_data.
pub fn parse_entry_fields(fields: &[(&str, String)]) -> JournalEntry {
    let mut entry = JournalEntry {
        timestamp_usec: None,
        syslog_identifier: None,
        message: None,
        priority: None,
        pid: None,
        uid: None,
        comm: None,
    };

    for (name, value) in fields {
        match *name {
            "_SOURCE_REALTIME_TIMESTAMP" => {
                entry.timestamp_usec = value.trim().parse().ok();
            }
            "SYSLOG_IDENTIFIER" => entry.syslog_identifier = Some(value.to_string()),
            "MESSAGE" => entry.message = Some(value.to_string()),
            "PRIORITY" => entry.priority = Some(value.to_string()),
            "_PID" => entry.pid = Some(value.to_string()),
            "_UID" => entry.uid = Some(value.to_string()),
            "_COMM" => entry.comm = Some(value.to_string()),
            _ => {}
        }
    }

    entry
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_timestamp_usec_valid() {
        let ts = parse_timestamp_usec("1703284530000000");
        assert!(ts.is_some());
    }

    #[test]
    fn parse_timestamp_usec_invalid() {
        assert!(parse_timestamp_usec("not-a-number").is_none());
        assert!(parse_timestamp_usec("").is_none());
    }

    #[test]
    fn classify_entry_ssh_accepted() {
        let entry = JournalEntry {
            timestamp_usec: None,
            syslog_identifier: Some("sshd".to_string()),
            message: Some("Accepted password for alice from 10.0.0.1 port 22".to_string()),
            priority: None,
            pid: None,
            uid: None,
            comm: None,
        };
        assert_eq!(
            classify_entry(&entry),
            Some(AuthEventType::SshAuthentication)
        );
    }

    #[test]
    fn classify_entry_ssh_failed() {
        let entry = JournalEntry {
            timestamp_usec: None,
            syslog_identifier: Some("sshd".to_string()),
            message: Some("Failed password for bob from 10.0.0.2 port 22".to_string()),
            priority: None,
            pid: None,
            uid: None,
            comm: None,
        };
        assert_eq!(
            classify_entry(&entry),
            Some(AuthEventType::SshAuthentication)
        );
    }

    #[test]
    fn classify_entry_sudo_success() {
        let entry = JournalEntry {
            timestamp_usec: None,
            syslog_identifier: Some("sudo".to_string()),
            message: Some(
                "alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/apt"
                    .to_string(),
            ),
            priority: None,
            pid: None,
            uid: None,
            comm: None,
        };
        assert_eq!(
            classify_entry(&entry),
            Some(AuthEventType::SuccessfulAuthentication)
        );
    }

    #[test]
    fn classify_entry_sudo_failed() {
        let entry = JournalEntry {
            timestamp_usec: None,
            syslog_identifier: Some("sudo".to_string()),
            message: Some("3 incorrect password attempts".to_string()),
            priority: None,
            pid: None,
            uid: None,
            comm: None,
        };
        assert_eq!(
            classify_entry(&entry),
            Some(AuthEventType::FailedAuthentication)
        );
    }

    #[test]
    fn classify_entry_login_session() {
        let entry = JournalEntry {
            timestamp_usec: None,
            syslog_identifier: Some("systemd-logind".to_string()),
            message: Some("New session 5 of user alice.".to_string()),
            priority: None,
            pid: None,
            uid: None,
            comm: None,
        };
        assert_eq!(classify_entry(&entry), Some(AuthEventType::LoginSession));
    }

    #[test]
    fn classify_entry_logout_session() {
        let entry = JournalEntry {
            timestamp_usec: None,
            syslog_identifier: Some("systemd-logind".to_string()),
            message: Some("Removed session 5.".to_string()),
            priority: None,
            pid: None,
            uid: None,
            comm: None,
        };
        assert_eq!(classify_entry(&entry), Some(AuthEventType::LogoutSession));
    }

    #[test]
    fn classify_entry_account_failure() {
        let entry = JournalEntry {
            timestamp_usec: None,
            syslog_identifier: Some("systemd".to_string()),
            message: Some("account expired for alice".to_string()),
            priority: None,
            pid: None,
            uid: None,
            comm: None,
        };
        assert_eq!(classify_entry(&entry), Some(AuthEventType::AccountFailure));
    }

    #[test]
    fn classify_entry_not_auth() {
        let entry = JournalEntry {
            timestamp_usec: None,
            syslog_identifier: Some("kernel".to_string()),
            message: Some("usb 1-1: new device".to_string()),
            priority: None,
            pid: None,
            uid: None,
            comm: None,
        };
        assert_eq!(classify_entry(&entry), None);
    }

    #[test]
    fn extract_username_for_pattern() {
        let entry = JournalEntry {
            timestamp_usec: None,
            syslog_identifier: Some("sshd".to_string()),
            message: Some("Failed password for bob from 10.0.0.1 port 22".to_string()),
            priority: None,
            pid: None,
            uid: None,
            comm: None,
        };
        assert_eq!(extract_username(&entry), Some("bob".to_string()));
    }

    #[test]
    fn test_extract_remote_address() {
        let addr = extract_remote_address("Failed password for bob from 10.0.0.2 port 22");
        assert_eq!(addr, Some("10.0.0.2".to_string()));
    }

    #[test]
    fn sanitize_message_limits_length() {
        let long = "x".repeat(1000);
        let short = sanitize_message(&long);
        assert_eq!(short.len(), 300);
    }

    #[test]
    fn entry_to_event_ssh() {
        let entry = JournalEntry {
            timestamp_usec: Some(1703284530000000),
            syslog_identifier: Some("sshd".to_string()),
            message: Some("Accepted password for alice from 10.0.0.1 port 22".to_string()),
            priority: None,
            pid: None,
            uid: None,
            comm: None,
        };
        let event = entry_to_event(&entry, "/run/log/journal").unwrap();
        assert_eq!(event.event_type, AuthEventType::SshAuthentication);
        assert_eq!(event.username, Some("alice".into()));
        assert_eq!(event.source, Some("sshd (10.0.0.1)".into()));
        assert!(event.timestamp.is_some());
        assert!(event.source_file.is_some());
    }

    #[test]
    fn entry_to_event_non_auth() {
        let entry = JournalEntry {
            timestamp_usec: None,
            syslog_identifier: Some("kernel".to_string()),
            message: Some("usb device".to_string()),
            priority: None,
            pid: None,
            uid: None,
            comm: None,
        };
        assert!(entry_to_event(&entry, "/run/log/journal").is_none());
    }

    #[test]
    fn parse_entry_fields_basic() {
        let fields: Vec<(&str, String)> = vec![
            ("SYSLOG_IDENTIFIER", "sshd".to_string()),
            ("MESSAGE", "Accepted password for alice".to_string()),
            ("_SOURCE_REALTIME_TIMESTAMP", "1703284530000000".to_string()),
        ];
        let entry = parse_entry_fields(&fields);
        assert_eq!(entry.syslog_identifier, Some("sshd".to_string()));
        assert_eq!(
            entry.message,
            Some("Accepted password for alice".to_string())
        );
        assert_eq!(entry.timestamp_usec, Some(1703284530000000));
    }
}

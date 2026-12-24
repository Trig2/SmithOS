//! Systemd journal authentication provider.
//! Reads authentication events from the systemd journal using libsystemd-journal FFI.
//! Read-only: never modifies journal files.
//! Does not collect credentials, hashes, tokens, or private keys.

use crate::errors::SmithResult;
use crate::system::security::authentication::models::{
    AuthDiscoveryOutcome, AuthDiscoveryResult, AuthEvent,
};
use crate::system::security::authentication::providers::AuthProvider;
use crate::system::security::authentication::providers::journal::ffi::JournalHandle;
use crate::system::security::authentication::providers::journal::parser::{
    entry_to_event, parse_entry_fields,
};
use std::path::Path;

mod ffi;
mod parser;

/// Maximum number of journal entries to scan (bounded query).
const MAX_JOURNAL_ENTRIES: u64 = 500;

/// Journal directory locations for availability detection.
const JOURNAL_DIRS: &[&str] = &["/run/log/journal/", "/var/log/journal/"];

/// Journalctl binary locations for availability detection.
const JOURNALCTL_PATHS: &[&str] = &[
    "/usr/bin/journalctl",
    "/bin/journalctl",
    "/usr/sbin/journalctl",
];

/// Source identifier for journal-derived events.
const JOURNAL_SOURCE: &str = "systemd-journal";

/// Systemd journal authentication provider.
///
/// Performs actual read-only journal access using libsystemd-journal FFI.
/// Scans a bounded number of recent entries and extracts authentication
/// metadata. Falls back gracefully when the journal is unavailable,
/// inaccessible, or malformed.
#[derive(Debug, Default)]
pub struct JournalProvider;

impl JournalProvider {
    pub fn new() -> Self {
        Self
    }

    fn journal_dirs_exist(&self) -> bool {
        JOURNAL_DIRS.iter().any(|d| Path::new(d).exists())
    }

    fn journalctl_available(&self) -> bool {
        JOURNALCTL_PATHS.iter().any(|p| Path::new(p).exists())
    }

    /// Scan the journal for authentication events with bounded reads.
    ///
    /// Opens the journal, seeks to the tail, and walks backwards through
    /// at most MAX_JOURNAL_ENTRIES entries. Returns early on unrecoverable
    /// errors (permission denied, journal unavailable).
    fn scan_journal(&self) -> Result<Vec<AuthEvent>, JournalError> {
        let journal = JournalHandle::open_local().map_err(|rc| match rc {
            libc::EACCES | libc::EPERM => JournalError::PermissionDenied,
            libc::ENOENT => JournalError::Unavailable,
            _ => JournalError::InspectionFailed(format!("sd_journal_open failed: {}", rc)),
        })?;

        let _reliable = journal.is_reliable();

        // Seek to the most recent entries first.
        let _ = journal.seek_tail();

        let mut events = Vec::new();
        let mut scanned = 0u64;

        while scanned < MAX_JOURNAL_ENTRIES {
            let rc = journal.previous();
            if rc < 0 {
                // No more entries or end of journal.
                break;
            }

            scanned += 1;

            // Collect relevant fields from the current entry.
            // Use String-owned values to avoid borrow issues with FFI data.
            let mut fields: Vec<(&str, String)> = Vec::new();

            // We read fields one at a time via sd_journal_get_data.
            // The field names are null-terminated C strings.
            for field in [
                "_SOURCE_REALTIME_TIMESTAMP",
                "SYSLOG_IDENTIFIER",
                "MESSAGE",
                "PRIORITY",
                "_PID",
                "_UID",
                "_COMM",
            ] {
                match journal.get_data(field) {
                    Ok(Some(value)) => {
                        fields.push((field, value));
                    }
                    Ok(None) => {
                        // Field not present in this entry - skip.
                    }
                    Err(_rc) => {
                        // Error reading field - skip this field.
                    }
                }
            }

            // Only process entries that have at least a SYSLOG_IDENTIFIER or MESSAGE.
            let has_identifier = fields.iter().any(|(name, _)| *name == "SYSLOG_IDENTIFIER");
            let has_message = fields.iter().any(|(name, _)| *name == "MESSAGE");

            if !has_identifier && !has_message {
                continue;
            }

            let entry = parse_entry_fields(&fields);

            match entry_to_event(&entry, JOURNAL_SOURCE) {
                Some(event) => events.push(event),
                None => {
                    // Entry is not an auth event - skip silently.
                }
            }
        }

        Ok(events)
    }
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
enum JournalError {
    PermissionDenied,
    Unavailable,
    InspectionFailed(String),
    Malformed,
}

impl AuthProvider for JournalProvider {
    fn name(&self) -> &str {
        "journal"
    }

    fn is_available(&self) -> bool {
        self.journal_dirs_exist() || self.journalctl_available()
    }

    fn discover(&self) -> SmithResult<AuthDiscoveryResult> {
        if !self.journal_dirs_exist() && !self.journalctl_available() {
            return Ok(AuthDiscoveryResult {
                events: Vec::new(),
                outcome: AuthDiscoveryOutcome::Unavailable,
            });
        }

        match self.scan_journal() {
            Ok(events) => {
                let count = events.len();
                if count == 0 {
                    Ok(AuthDiscoveryResult {
                        events: Vec::new(),
                        outcome: AuthDiscoveryOutcome::AvailableZeroEvents,
                    })
                } else {
                    Ok(AuthDiscoveryResult {
                        events,
                        outcome: AuthDiscoveryOutcome::Available { count },
                    })
                }
            }
            Err(JournalError::PermissionDenied) => Ok(AuthDiscoveryResult {
                events: Vec::new(),
                outcome: AuthDiscoveryOutcome::PermissionDenied,
            }),
            Err(JournalError::Unavailable) => Ok(AuthDiscoveryResult {
                events: Vec::new(),
                outcome: AuthDiscoveryOutcome::Unavailable,
            }),
            Err(JournalError::Malformed) => Ok(AuthDiscoveryResult {
                events: Vec::new(),
                outcome: AuthDiscoveryOutcome::MalformedData {
                    valid: 0,
                    malformed: 1,
                },
            }),
            Err(JournalError::InspectionFailed(msg)) => {
                tracing::warn!("journal inspection failed: {}", msg);
                Ok(AuthDiscoveryResult {
                    events: Vec::new(),
                    outcome: AuthDiscoveryOutcome::Unavailable,
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn journal_provider_name() {
        let p = JournalProvider::new();
        assert_eq!(p.name(), "journal");
    }

    #[test]
    fn journal_provider_max_entries_constant() {
        const _: () = assert!(MAX_JOURNAL_ENTRIES > 0);
        const _: () = assert!(MAX_JOURNAL_ENTRIES <= 1000);
    }
}

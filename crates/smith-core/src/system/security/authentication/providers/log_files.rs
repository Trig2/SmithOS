//! Log-file authentication provider.
//! Reads /var/log/auth.log and /var/log/secure as fallback when journal
//! is unavailable. Bounded reads, rotated/missing file handling.

use crate::errors::SmithResult;
use crate::system::security::authentication::models::{AuthDiscoveryOutcome, AuthDiscoveryResult};
use crate::system::security::authentication::parser::parse_auth_line;
use crate::system::security::authentication::providers::AuthProvider;
use std::path::Path;

/// Default authentication log file locations, in priority order.
const AUTH_LOG_PATHS: &[&str] = &["/var/log/auth.log", "/var/log/secure"];

/// Maximum bytes to read from a single log file (bounded read).
const MAX_LOG_BYTES: u64 = 2_000_000;

/// Log-file authentication provider.
///
/// Falls back to reading /var/log/auth.log and /var/log/secure when the
/// journal is unavailable. Uses bounded reads and handles rotated or
/// missing files safely.
#[derive(Debug, Default)]
pub struct LogFilesProvider;

impl LogFilesProvider {
    pub fn new() -> Self {
        Self
    }
}

impl AuthProvider for LogFilesProvider {
    fn name(&self) -> &str {
        "log_files"
    }

    fn is_available(&self) -> bool {
        AUTH_LOG_PATHS.iter().any(|p| Path::new(p).exists())
    }

    fn discover(&self) -> SmithResult<AuthDiscoveryResult> {
        let mut events = Vec::new();
        let malformed = 0usize;
        let mut skipped = 0usize;
        let mut any_source_available = false;

        for &path_str in AUTH_LOG_PATHS.iter() {
            let path = Path::new(path_str);
            if !path.exists() {
                continue;
            }

            let metadata = match path.metadata() {
                Ok(m) => m,
                Err(_) => {
                    skipped += 1;
                    continue;
                }
            };

            // Skip files that are too large (bounded read).
            if metadata.len() > MAX_LOG_BYTES {
                skipped += 1;
                continue;
            }

            let contents = match std::fs::read_to_string(path) {
                Ok(c) => c,
                Err(e) => {
                    if e.kind() == std::io::ErrorKind::PermissionDenied {
                        // Permission denied on this source - don't silently
                        // convert to empty results.
                        return Ok(AuthDiscoveryResult {
                            events,
                            outcome: AuthDiscoveryOutcome::PermissionDenied,
                        });
                    }
                    skipped += 1;
                    continue;
                }
            };
            any_source_available = true;

            for line in contents.lines() {
                if let Some(event) = parse_auth_line(line, path_str) {
                    events.push(event);
                } else if !line.trim().is_empty() {
                    skipped += 1;
                }
            }
        }

        let total = events.len() + malformed + skipped;
        let outcome = if !any_source_available {
            AuthDiscoveryOutcome::Unavailable
        } else if total == 0 {
            AuthDiscoveryOutcome::AvailableZeroEvents
        } else if malformed > 0 || skipped > 0 {
            if events.is_empty() {
                AuthDiscoveryOutcome::MalformedData {
                    valid: 0,
                    malformed: malformed + skipped,
                }
            } else {
                AuthDiscoveryOutcome::PartiallyInspected {
                    inspected: events.len(),
                    skipped: malformed + skipped,
                }
            }
        } else {
            AuthDiscoveryOutcome::Available {
                count: events.len(),
            }
        };

        Ok(AuthDiscoveryResult { events, outcome })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_files_provider_name() {
        let p = LogFilesProvider::new();
        assert_eq!(p.name(), "log_files");
    }
}

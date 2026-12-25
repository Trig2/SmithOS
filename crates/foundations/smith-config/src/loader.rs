//! TOML configuration loading.

use crate::models::SmithConfig;
use std::path::Path;
use thiserror::Error;

/// Errors produced while loading configuration.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config: {0}")]
    Read(#[source] std::io::Error),
    #[error("failed to parse config: {0}")]
    Parse(#[source] toml::de::Error),
}

/// Result type for configuration operations.
pub type ConfigResult<T> = Result<T, ConfigError>;

/// Load configuration from a TOML file.
pub fn load_config(path: &Path) -> ConfigResult<SmithConfig> {
    let contents = std::fs::read_to_string(path).map_err(ConfigError::Read)?;
    toml::from_str(&contents).map_err(ConfigError::Parse)
}

/// Load configuration with default fallback if the file does not exist.
///
/// Existing files are always parsed; malformed files are not silently replaced
/// with defaults.
pub fn load_config_or_default(path: &Path) -> ConfigResult<SmithConfig> {
    if path.exists() {
        load_config(path)
    } else {
        Ok(SmithConfig::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::SecurityConfig;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_FILE_ID: AtomicU64 = AtomicU64::new(0);

    fn temporary_path(label: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "smith-config-{label}-{}-{}.toml",
            std::process::id(),
            NEXT_FILE_ID.fetch_add(1, Ordering::Relaxed)
        ))
    }

    #[test]
    fn default_config_round_trips() {
        let config = SmithConfig::default();
        let serialized = toml::to_string(&config).unwrap();
        let parsed: SmithConfig = toml::from_str(&serialized).unwrap();

        assert_eq!(parsed.runtime.startup_timeout_secs, 30);
        assert_eq!(parsed.logging.level, "info");
        assert_eq!(parsed.events.channel_capacity, 1024);
    }

    #[test]
    fn security_inspection_interval_defaults_and_round_trips() {
        let default = SecurityConfig::default();
        assert_eq!(default.inspection_interval_secs, 60);

        let config = SecurityConfig {
            inspection_interval_secs: 7,
            ..default
        };
        let serialized = toml::to_string(&config).unwrap();
        let parsed: SecurityConfig = toml::from_str(&serialized).unwrap();
        assert_eq!(parsed.inspection_interval_secs, 7);
    }

    #[test]
    fn loads_valid_toml_file() {
        let path = temporary_path("valid");
        let serialized = toml::to_string(&SmithConfig::default()).unwrap();
        std::fs::write(&path, serialized).unwrap();

        let loaded = load_config(&path).unwrap();
        assert_eq!(loaded.runtime.shutdown_timeout_secs, 15);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn missing_file_returns_read_error() {
        let path = temporary_path("missing");
        assert!(matches!(load_config(&path), Err(ConfigError::Read(_))));
    }

    #[test]
    fn invalid_toml_returns_parse_error() {
        let path = temporary_path("invalid");
        std::fs::write(&path, "[runtime\nstartup_timeout_secs = ").unwrap();

        assert!(matches!(load_config(&path), Err(ConfigError::Parse(_))));
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn missing_file_falls_back_to_defaults() {
        let path = temporary_path("fallback");
        let loaded = load_config_or_default(&path).unwrap();
        assert_eq!(loaded.runtime.startup_timeout_secs, 30);
    }

    #[test]
    fn existing_invalid_file_does_not_fall_back_to_defaults() {
        let path = temporary_path("invalid-fallback");
        std::fs::write(&path, "not valid TOML = [").unwrap();

        assert!(matches!(
            load_config_or_default(&path),
            Err(ConfigError::Parse(_))
        ));
        std::fs::remove_file(path).unwrap();
    }
}

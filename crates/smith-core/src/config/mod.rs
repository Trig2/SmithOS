//! Compatibility facade for the standalone `smith-config` crate.
//!
//! Existing users of `smith_core::config` keep the original API and error
//! type while new code can depend directly on `smith-config`.

pub use smith_config::models::*;

use crate::errors::{SmithError, SmithResult};
use std::path::Path;

/// Load configuration from a TOML file using the legacy SMITH error type.
pub fn load_config(path: &Path) -> SmithResult<SmithConfig> {
    smith_config::loader::load_config(path)
        .map_err(|error| SmithError::config(error.to_string()))
}

/// Load configuration with default fallback using the legacy SMITH error type.
pub fn load_config_or_default(path: &Path) -> SmithResult<SmithConfig> {
    smith_config::loader::load_config_or_default(path)
        .map_err(|error| SmithError::config(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compatibility_loader_preserves_legacy_error_display() {
        let path = std::env::temp_dir().join(format!(
            "smith-config-compat-missing-{}.toml",
            std::process::id()
        ));
        let error = load_config(&path).unwrap_err();
        assert!(error.to_string().starts_with("configuration error: failed to read config:"));
    }

    #[test]
    fn compatibility_default_fallback_is_preserved() {
        let path = std::env::temp_dir().join(format!(
            "smith-config-compat-fallback-{}.toml",
            std::process::id()
        ));
        let config = load_config_or_default(&path).unwrap();
        assert_eq!(config.runtime.startup_timeout_secs, 30);
    }
}

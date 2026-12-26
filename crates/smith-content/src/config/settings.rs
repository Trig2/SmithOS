use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Top-level settings for the content subsystem.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ContentSettings {
    pub storage: StorageSettings,
    pub discovery: DiscoverySettings,
    pub cache: CacheSettings,
    pub personalization: PersonalizationSettings,
    pub network: NetworkSettings,
    pub max_items_per_source: usize,
}
impl Default for ContentSettings {
    fn default() -> Self {
        Self { storage: StorageSettings::default(), discovery: DiscoverySettings::default(), cache: CacheSettings::default(), personalization: PersonalizationSettings::default(), network: NetworkSettings::default(), max_items_per_source: 100 }
    }
}
impl ContentSettings {
    pub fn validate(&self) -> Result<(), String> {
        if self.max_items_per_source == 0 { return Err("max_items_per_source must be greater than zero".into()); }
        if self.discovery.interval_secs == 0 { return Err("discovery interval must be greater than zero".into()); }
        if self.cache.ttl_secs == 0 { return Err("cache TTL must be greater than zero".into()); }
        if self.cache.max_entries == 0 { return Err("cache max_entries must be greater than zero".into()); }
        if self.storage.busy_timeout_ms == 0 { return Err("database busy timeout must be greater than zero".into()); }
        if self.network.request_timeout_secs == 0 { return Err("network request timeout must be greater than zero".into()); }
        if self.network.max_response_bytes == 0 { return Err("maximum response size must be greater than zero".into()); }
        if !self.personalization.minimum_confidence.is_finite() || !(0.0..=1.0).contains(&self.personalization.minimum_confidence) { return Err("minimum confidence must be between 0.0 and 1.0".into()); }
        Ok(())
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
/// Database path is resolved by the storage adapter; relative paths are interpreted
/// against the subsystem data directory (not the process working directory).
pub struct StorageSettings { pub database_path: PathBuf, pub busy_timeout_ms: u64 }
impl Default for StorageSettings {
    fn default() -> Self { Self { database_path: PathBuf::from("content.db"), busy_timeout_ms: 5_000 } }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DiscoverySettings { pub enabled: bool, pub interval_secs: u64, pub discover_feeds: bool }
impl Default for DiscoverySettings {
    fn default() -> Self { Self { enabled: true, interval_secs: 1_800, discover_feeds: true } }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CacheSettings { pub enabled: bool, pub ttl_secs: u64, pub max_entries: usize }
impl Default for CacheSettings {
    fn default() -> Self { Self { enabled: true, ttl_secs: 3_600, max_entries: 2_000 } }
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PersonalizationSettings { pub enabled: bool, pub exploration_enabled: bool, pub minimum_confidence: f32, pub profile_retention_days: u32 }
impl Default for PersonalizationSettings {
    fn default() -> Self { Self { enabled: true, exploration_enabled: true, minimum_confidence: 0.25, profile_retention_days: 365 } }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkSettings { pub enabled: bool, pub request_timeout_secs: u64, pub max_response_bytes: usize, pub respect_robots_txt: bool }
impl Default for NetworkSettings {
    fn default() -> Self { Self { enabled: true, request_timeout_secs: 20, max_response_bytes: 5 * 1024 * 1024, respect_robots_txt: true } }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn defaults_are_valid() {
        let settings = ContentSettings::default();
        assert!(settings.validate().is_ok());
        assert!(settings.personalization.enabled);
        assert!(settings.network.respect_robots_txt);
    }
    #[test]
    fn rejects_invalid_limits_and_confidence() {
        let settings = ContentSettings { max_items_per_source: 0, ..ContentSettings::default() };
        assert!(settings.validate().is_err());
        let settings = ContentSettings { personalization: PersonalizationSettings { minimum_confidence: 2.0, ..PersonalizationSettings::default() }, ..ContentSettings::default() };
        assert!(settings.validate().is_err());
    }
    #[test]
    fn settings_round_trip_json() {
        let settings = ContentSettings::default();
        let encoded = serde_json::to_string(&settings).unwrap();
        let decoded: ContentSettings = serde_json::from_str(&encoded).unwrap();
        assert_eq!(settings, decoded);
    }
}

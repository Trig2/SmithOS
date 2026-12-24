//! Configuration module.
//!
//! TOML-based configuration loading for SMITH subsystems.

use crate::errors::SmithResult;
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Root configuration for the SMITH runtime.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SmithConfig {
    pub runtime: RuntimeConfig,
    pub logging: LoggingConfig,
    pub events: EventsConfig,
    pub system: SystemConfig,
    pub network: NetworkConfig,
    pub security: SecurityConfig,
    pub intelligence: IntelligenceConfig,
    pub memory: MemoryConfig,
    pub planning: PlanningConfig,
    pub execution: ExecutionConfig,
    pub permission: PermissionConfig,
}

/// Runtime lifecycle configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeConfig {
    pub startup_timeout_secs: u64,
    pub shutdown_timeout_secs: u64,
}

#[allow(clippy::derivable_impls)]
impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            startup_timeout_secs: 30,
            shutdown_timeout_secs: 15,
        }
    }
}

/// Logging configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoggingConfig {
    pub level: String,
    pub format: String,
    pub file: Option<String>,
}

#[allow(clippy::derivable_impls)]
impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: "info".into(),
            format: "plain".into(),
            file: None,
        }
    }
}

/// Events engine configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventsConfig {
    pub channel_capacity: usize,
}

#[allow(clippy::derivable_impls)]
impl Default for EventsConfig {
    fn default() -> Self {
        Self {
            channel_capacity: 1024,
        }
    }
}

/// System awareness configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemConfig {
    pub collect_hostname: bool,
    pub collect_os_info: bool,
    pub collect_cpu_info: bool,
    pub collect_memory_info: bool,
    pub collect_uptime: bool,
}

#[allow(clippy::derivable_impls)]
impl Default for SystemConfig {
    fn default() -> Self {
        Self {
            collect_hostname: true,
            collect_os_info: true,
            collect_cpu_info: true,
            collect_memory_info: true,
            collect_uptime: true,
        }
    }
}

/// Network awareness configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkConfig {
    pub enabled: bool,
    pub discovery_interval_secs: u64,
    pub routes_interval_secs: u64,
    pub dns_interval_secs: u64,
    pub statistics_interval_secs: u64,
    pub connections_interval_secs: u64,
    pub connectivity_interval_secs: u64,
    pub connectivity_check_target: Option<String>,
    pub connectivity_check_timeout_secs: u64,
    pub enable_connections: bool,
    pub enable_process_lookup: bool,
    pub enable_connectivity_probe: bool,
    pub statistics_byte_threshold: u64,
}

#[allow(clippy::derivable_impls)]
impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            discovery_interval_secs: 30,
            routes_interval_secs: 60,
            dns_interval_secs: 60,
            statistics_interval_secs: 15,
            connections_interval_secs: 30,
            connectivity_interval_secs: 60,
            connectivity_check_target: None,
            connectivity_check_timeout_secs: 3,
            enable_connections: true,
            enable_process_lookup: true,
            enable_connectivity_probe: false,
            statistics_byte_threshold: 1024,
        }
    }
}

/// Security awareness configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityConfig {
    pub enabled: bool,
    pub system_uid_max: u32,
    pub discover_users: bool,
    pub discover_groups: bool,
    pub discover_sessions: bool,
    pub inspect_sudo: bool,
    pub inspect_capabilities: bool,
    pub inspect_permissions: bool,
    pub inspect_privileged_processes: bool,
    pub discover_authentication: bool,
    pub inspect_firewall: bool,
    pub discover_listening_services: bool,
    #[serde(default)]
    pub inspection_interval_secs: u64,
}

#[allow(clippy::derivable_impls)]
impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            system_uid_max: 999,
            discover_users: true,
            discover_groups: true,
            discover_sessions: true,
            inspect_sudo: true,
            inspect_capabilities: true,
            inspect_permissions: false,
            inspect_privileged_processes: false,
            discover_authentication: false,
            inspect_firewall: false,
            discover_listening_services: false,
            inspection_interval_secs: 60,
        }
    }
}

/// Intelligence provider configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntelligenceConfig {
    pub default_provider: Option<String>,
    pub provider_timeout_secs: u64,
}

#[allow(clippy::derivable_impls)]
impl Default for IntelligenceConfig {
    fn default() -> Self {
        Self {
            default_provider: None,
            provider_timeout_secs: 30,
        }
    }
}

/// Memory store configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryConfig {
    pub persistence_path: Option<String>,
    pub max_entries: usize,
}

#[allow(clippy::derivable_impls)]
impl Default for MemoryConfig {
    fn default() -> Self {
        Self {
            persistence_path: None,
            max_entries: 10_000,
        }
    }
}

/// Planning configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlanningConfig {
    pub max_tasks: usize,
    pub max_steps_per_plan: usize,
}

#[allow(clippy::derivable_impls)]
impl Default for PlanningConfig {
    fn default() -> Self {
        Self {
            max_tasks: 1000,
            max_steps_per_plan: 100,
        }
    }
}

/// Execution configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionConfig {
    pub require_explicit_authorization: bool,
    pub allow_shell_execution: bool,
}

#[allow(clippy::derivable_impls)]
impl Default for ExecutionConfig {
    fn default() -> Self {
        Self {
            require_explicit_authorization: true,
            allow_shell_execution: false,
        }
    }
}

/// Permission management configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PermissionConfig {
    pub default_deny: bool,
    pub record_decisions: bool,
}

#[allow(clippy::derivable_impls)]
impl Default for PermissionConfig {
    fn default() -> Self {
        Self {
            default_deny: true,
            record_decisions: true,
        }
    }
}

/// Load configuration from a TOML file.
pub fn load_config(path: &Path) -> SmithResult<SmithConfig> {
    let contents = std::fs::read_to_string(path)
        .map_err(|e| crate::errors::SmithError::config(format!("failed to read config: {}", e)))?;
    toml::from_str(&contents)
        .map_err(|e| crate::errors::SmithError::config(format!("failed to parse config: {}", e)))
}

/// Load configuration with default fallback if the file does not exist.
pub fn load_config_or_default(path: &Path) -> SmithResult<SmithConfig> {
    if path.exists() {
        load_config(path)
    } else {
        Ok(SmithConfig::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_round_trips() {
        let cfg = SmithConfig::default();
        let toml_str = toml::to_string(&cfg).unwrap();
        let parsed: SmithConfig = toml::from_str(&toml_str).unwrap();
        assert_eq!(parsed.runtime.startup_timeout_secs, 30);
        assert_eq!(parsed.logging.level, "info");
    }

    #[test]
    fn security_config_inspection_interval_defaults_and_round_trips() {
        let default: SecurityConfig = SecurityConfig::default();
        assert_eq!(default.inspection_interval_secs, 60);

        let config = SecurityConfig {
            inspection_interval_secs: 7,
            ..SecurityConfig::default()
        };
        let serialized = toml::to_string(&config).unwrap();
        let parsed: SecurityConfig = toml::from_str(&serialized).unwrap();
        assert_eq!(parsed.inspection_interval_secs, 7);
    }
}

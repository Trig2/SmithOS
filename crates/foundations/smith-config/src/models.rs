//! Strongly typed configuration models.

use serde::{Deserialize, Serialize};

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

/// Logging configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoggingConfig {
    pub level: String,
    pub format: String,
    pub file: Option<String>,
}

/// Events engine configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventsConfig {
    pub channel_capacity: usize,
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

/// Intelligence provider configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntelligenceConfig {
    pub default_provider: Option<String>,
    pub provider_timeout_secs: u64,
}

/// Memory store configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryConfig {
    pub persistence_path: Option<String>,
    pub max_entries: usize,
}

/// Planning configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlanningConfig {
    pub max_tasks: usize,
    pub max_steps_per_plan: usize,
}

/// Execution configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionConfig {
    pub require_explicit_authorization: bool,
    pub allow_shell_execution: bool,
}

/// Permission management configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PermissionConfig {
    pub default_deny: bool,
    pub record_decisions: bool,
}

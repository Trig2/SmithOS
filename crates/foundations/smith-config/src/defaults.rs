//! Default values for configuration models.

use crate::models::{
    EventsConfig, ExecutionConfig, IntelligenceConfig, LoggingConfig, MemoryConfig, NetworkConfig,
    PermissionConfig, PlanningConfig, RuntimeConfig, SecurityConfig, SystemConfig,
};

#[allow(clippy::derivable_impls)]
impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            startup_timeout_secs: 30,
            shutdown_timeout_secs: 15,
        }
    }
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

#[allow(clippy::derivable_impls)]
impl Default for EventsConfig {
    fn default() -> Self {
        Self {
            channel_capacity: 1024,
        }
    }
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

#[allow(clippy::derivable_impls)]
impl Default for IntelligenceConfig {
    fn default() -> Self {
        Self {
            default_provider: None,
            provider_timeout_secs: 30,
        }
    }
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

#[allow(clippy::derivable_impls)]
impl Default for PlanningConfig {
    fn default() -> Self {
        Self {
            max_tasks: 1000,
            max_steps_per_plan: 100,
        }
    }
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

#[allow(clippy::derivable_impls)]
impl Default for PermissionConfig {
    fn default() -> Self {
        Self {
            default_deny: true,
            record_decisions: true,
        }
    }
}

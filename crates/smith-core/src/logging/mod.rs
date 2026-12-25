//! Logging and diagnostics.
//!
//! Initializes tracing with env-filter and exposes application health
//! information independent of any desktop interface.

use crate::errors::SmithError;
use crate::errors::SmithResult;
use tracing::info;
use tracing_subscriber::{EnvFilter, FmtSubscriber};

/// Initialize the global tracing subscriber.
///
/// Safe to call multiple times; subsequent calls are no-ops because the
/// global subscriber is set only once.
static INIT: std::sync::Once = std::sync::Once::new();
static INIT_ERROR: std::sync::OnceLock<String> = std::sync::OnceLock::new();

pub fn init_logging(level: &str) -> SmithResult<()> {
    INIT.call_once(|| {
        if tracing::dispatcher::has_been_set() {
            return;
        }
        let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(level));
        let subscriber = FmtSubscriber::builder().with_env_filter(filter).finish();
        if let Err(error) = tracing::subscriber::set_global_default(subscriber) {
            let _ = INIT_ERROR.set(error.to_string());
            return;
        }
        info!(level = %level, "SMITH logging initialized");
    });
    match INIT_ERROR.get() {
        Some(message) => Err(SmithError::internal(format!(
            "failed to set tracing subscriber: {message}"
        ))),
        None => Ok(()),
    }
}

/// Application health snapshot.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Health {
    pub status: HealthStatus,
    pub uptime_secs: u64,
    pub version: &'static str,
    pub subsystems: Vec<SubsystemHealth>,
}

/// Overall health status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum HealthStatus {
    Healthy,
    Degraded,
    Unhealthy,
}

/// Health of an individual subsystem.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SubsystemHealth {
    pub name: String,
    pub status: HealthStatus,
    pub detail: Option<String>,
}

impl Health {
    pub fn new() -> Self {
        Self {
            status: HealthStatus::Healthy,
            uptime_secs: 0,
            version: env!("CARGO_PKG_VERSION"),
            subsystems: Vec::new(),
        }
    }

    pub fn with_uptime(mut self, secs: u64) -> Self {
        self.uptime_secs = secs;
        self
    }

    pub fn add_subsystem(mut self, name: impl Into<String>, status: HealthStatus) -> Self {
        self.subsystems.push(SubsystemHealth {
            name: name.into(),
            status,
            detail: None,
        });
        self
    }

    pub fn add_subsystem_detail(
        mut self,
        name: impl Into<String>,
        status: HealthStatus,
        detail: impl Into<String>,
    ) -> Self {
        self.subsystems.push(SubsystemHealth {
            name: name.into(),
            status,
            detail: Some(detail.into()),
        });
        self
    }

    pub fn overall_status(&self) -> HealthStatus {
        let mut has_unhealthy = false;
        let mut has_degraded = false;
        for sub in &self.subsystems {
            match sub.status {
                HealthStatus::Unhealthy => has_unhealthy = true,
                HealthStatus::Degraded => has_degraded = true,
                HealthStatus::Healthy => {}
            }
        }
        if has_unhealthy {
            HealthStatus::Unhealthy
        } else if has_degraded {
            HealthStatus::Degraded
        } else {
            HealthStatus::Healthy
        }
    }
}

impl Default for Health {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_default_is_healthy() {
        let h = Health::new();
        assert_eq!(h.overall_status(), HealthStatus::Healthy);
        assert_eq!(h.version, env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn health_unhealthy_propagates() {
        let h = Health::new()
            .add_subsystem("events", HealthStatus::Healthy)
            .add_subsystem("runtime", HealthStatus::Unhealthy);
        assert_eq!(h.overall_status(), HealthStatus::Unhealthy);
    }

    #[test]
    fn health_degraded_propagates() {
        let h = Health::new().add_subsystem("events", HealthStatus::Degraded);
        assert_eq!(h.overall_status(), HealthStatus::Degraded);
    }
}

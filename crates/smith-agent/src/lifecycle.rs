//! Agent lifecycle state and status.

use smith_core::logging::HealthStatus;

/// Agent lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentState {
    Uninitialized,
    Starting,
    Running,
    Degraded,
    Stopping,
    Stopped,
}

/// Agent status report.
#[derive(Debug, Clone)]
pub struct AgentStatus {
    pub state: AgentState,
    pub health: HealthStatus,
    pub uptime_secs: u64,
    pub pending_tasks: usize,
    pub active_tasks: usize,
}

impl AgentState {
    pub fn is_running(&self) -> bool {
        matches!(self, AgentState::Running | AgentState::Degraded)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn running_states() {
        assert!(AgentState::Running.is_running());
        assert!(AgentState::Degraded.is_running());
        assert!(!AgentState::Stopped.is_running());
        assert!(!AgentState::Uninitialized.is_running());
    }
}

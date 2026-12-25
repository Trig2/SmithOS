//! Autonomy levels and policy for the agent.

/// Autonomy levels for the agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum AutonomyLevel {
    /// Observe: monitor and understand only.
    Observe = 0,
    /// Suggest: recommend actions but don't execute.
    #[default]
    Suggest = 1,
    /// Prepare: prepare executable plans.
    Prepare = 2,
    /// Execute with approval: perform tasks with user approval.
    ExecuteWithApproval = 3,
    /// Bounded autonomy: perform predefined low-risk tasks under policy.
    BoundedAutonomy = 4,
}

/// Policy controlling what the agent can do autonomously.
#[derive(Debug, Clone)]
pub struct AutonomyPolicy {
    pub level: AutonomyLevel,
    /// Maximum risk level allowed for autonomous execution.
    pub max_autonomous_risk: smith_planning::plans::RiskLevel,
    /// Whether user confirmation is required for all actions.
    pub require_confirmation: bool,
}

impl Default for AutonomyPolicy {
    fn default() -> Self {
        Self {
            level: AutonomyLevel::Suggest,
            max_autonomous_risk: smith_planning::plans::RiskLevel::Low,
            require_confirmation: true,
        }
    }
}

impl AutonomyPolicy {
    /// Check if an action is allowed at the current autonomy level.
    pub fn allows(&self, risk: smith_planning::plans::RiskLevel) -> bool {
        let risk_rank = match risk {
            smith_planning::plans::RiskLevel::Low => 0,
            smith_planning::plans::RiskLevel::Moderate => 1,
            smith_planning::plans::RiskLevel::High => 2,
            smith_planning::plans::RiskLevel::Critical => 3,
        };
        let max_rank = match self.max_autonomous_risk {
            smith_planning::plans::RiskLevel::Low => 0,
            smith_planning::plans::RiskLevel::Moderate => 1,
            smith_planning::plans::RiskLevel::High => 2,
            smith_planning::plans::RiskLevel::Critical => 3,
        };
        risk_rank <= max_rank && !self.require_confirmation
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_level_is_suggest() {
        assert_eq!(AutonomyPolicy::default().level, AutonomyLevel::Suggest);
    }

    #[test]
    fn observe_does_not_allow_execute() {
        let policy = AutonomyPolicy::default();
        assert!(!policy.allows(smith_planning::plans::RiskLevel::Low));
    }
}

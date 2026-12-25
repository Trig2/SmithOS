//! Planning Engine — convert user instructions into structured, verifiable plans.
//!
//! Provides:
//! - Intent recognition (heuristic classification of a request)
//! - Task decomposition (generate steps from an intent)
//! - Dependency analysis (topological execution order)
//! - Risk assessment (per-task risk level)
//! - Resource estimation (step/time estimates)
//! - Preconditions and expected outcomes per task
//! - Failure handling (recovery strategies)
//! - User confirmation requirement
//!
//! Plans are structured data, not natural-language descriptions.

use crate::plans::{RiskLevel, TaskId, TaskStatus};
use serde::{Deserialize, Serialize};
use smith_core::errors::SmithError;
use std::collections::{HashMap, VecDeque};
use std::time::Duration;
use uuid::Uuid;

/// Default user-confirmation requirement for a plan.
pub const DEFAULT_REQUIRES_CONFIRMATION: bool = false;

/// Precondition that must hold before a step can run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Precondition {
    pub description: String,
    pub satisfied: bool,
}

/// Expected outcome of a step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpectedOutcome {
    pub description: String,
    /// Whether a failure is recoverable by retrying.
    pub retryable: bool,
    /// Number of allowed retries.
    pub max_retries: u32,
}

/// Failure handling strategy for a step.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum FailureStrategy {
    /// Abort the whole plan.
    #[default]
    Abort,
    /// Skip this step and continue.
    Skip,
    /// Retry up to N times, then fall back to a strategy.
    Retry {
        max_retries: u32,
        on_failure: Box<FailureStrategy>,
    },
}

/// Estimated cost of a step.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ResourceEstimate {
    pub estimated_duration: Duration,
    pub estimated_cpu_percent: Option<f64>,
    pub estimated_memory_bytes: Option<u64>,
    pub estimated_disk_bytes: Option<u64>,
}

/// A plan step enriched with planning metadata (preconditions, expected outcome,
/// failure strategy, resource estimate). Stored alongside the base `Step`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlanStep {
    pub id: Uuid,
    pub description: String,
    pub status: TaskStatus,
    pub depends_on: Vec<Uuid>,
    pub preconditions: Vec<Precondition>,
    pub expected_outcome: Option<ExpectedOutcome>,
    pub failure_strategy: FailureStrategy,
    pub resource_estimate: ResourceEstimate,
}

impl PlanStep {
    pub fn new(description: impl Into<String>, depends_on: Vec<Uuid>) -> Self {
        Self {
            id: Uuid::new_v4(),
            description: description.into(),
            status: TaskStatus::Pending,
            depends_on,
            preconditions: Vec::new(),
            expected_outcome: None,
            failure_strategy: FailureStrategy::Abort,
            resource_estimate: ResourceEstimate::default(),
        }
    }

    pub fn with_precondition(mut self, description: impl Into<String>, satisfied: bool) -> Self {
        self.preconditions.push(Precondition {
            description: description.into(),
            satisfied,
        });
        self
    }

    pub fn with_expected_outcome(
        mut self,
        description: impl Into<String>,
        retryable: bool,
        max_retries: u32,
    ) -> Self {
        self.expected_outcome = Some(ExpectedOutcome {
            description: description.into(),
            retryable,
            max_retries,
        });
        self
    }

    pub fn with_failure_strategy(mut self, strategy: FailureStrategy) -> Self {
        self.failure_strategy = strategy;
        self
    }

    pub fn with_resource_estimate(mut self, estimate: ResourceEstimate) -> Self {
        self.resource_estimate = estimate;
        self
    }
}

/// A task enriched with planning metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlannedTask {
    pub task_id: TaskId,
    pub title: String,
    pub description: Option<String>,
    pub status: TaskStatus,
    pub steps: Vec<PlanStep>,
    pub depends_on: Vec<TaskId>,
    pub risk_level: RiskLevel,
    pub requires_confirmation: bool,
    /// Whether the whole plan requires user confirmation before execution.
    pub plan_requires_confirmation: bool,
    /// Expected outcome for the task as a whole.
    pub expected_outcome: Option<ExpectedOutcome>,
}

impl PlannedTask {
    pub fn new(title: impl Into<String>) -> Self {
        Self {
            task_id: TaskId::new(),
            title: title.into(),
            description: None,
            status: TaskStatus::Pending,
            steps: Vec::new(),
            depends_on: Vec::new(),
            risk_level: RiskLevel::Low,
            requires_confirmation: DEFAULT_REQUIRES_CONFIRMATION,
            plan_requires_confirmation: DEFAULT_REQUIRES_CONFIRMATION,
            expected_outcome: None,
        }
    }

    pub fn with_description(mut self, d: impl Into<String>) -> Self {
        self.description = Some(d.into());
        self
    }

    pub fn with_risk_level(mut self, r: RiskLevel) -> Self {
        self.risk_level = r;
        self
    }

    pub fn with_confirmation(mut self, required: bool) -> Self {
        self.requires_confirmation = required;
        self
    }

    pub fn add_step(&mut self, step: PlanStep) {
        self.steps.push(step);
    }

    pub fn set_plan_requires_confirmation(&mut self, required: bool) {
        self.plan_requires_confirmation = required;
    }

    pub fn set_expected_outcome(&mut self, outcome: ExpectedOutcome) {
        self.expected_outcome = Some(outcome);
    }
}

/// A full plan with planning metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlannedPlan {
    pub id: Uuid,
    pub title: String,
    pub description: Option<String>,
    pub tasks: Vec<PlannedTask>,
    /// Whether execution requires explicit user confirmation before starting.
    pub requires_confirmation: bool,
}

impl PlannedPlan {
    pub fn new(title: impl Into<String>) -> Self {
        Self {
            id: Uuid::new_v4(),
            title: title.into(),
            description: None,
            tasks: Vec::new(),
            requires_confirmation: DEFAULT_REQUIRES_CONFIRMATION,
        }
    }

    pub fn add_task(&mut self, task: PlannedTask) {
        self.tasks.push(task);
    }

    /// Topologically order task indices based on dependencies.
    pub fn execution_order(&self) -> Result<Vec<usize>, SmithError> {
        let n = self.tasks.len();
        let mut in_degree = vec![0usize; n];
        let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
        let id_to_idx: HashMap<TaskId, usize> = self
            .tasks
            .iter()
            .enumerate()
            .map(|(i, t)| (t.task_id, i))
            .collect();

        for (i, task) in self.tasks.iter().enumerate() {
            for dep in &task.depends_on {
                if let Some(&j) = id_to_idx.get(dep) {
                    adj[j].push(i);
                    in_degree[i] += 1;
                } else {
                    return Err(SmithError::planning(format!(
                        "task {} depends on unknown task {}",
                        i, dep
                    )));
                }
            }
        }

        let mut queue: VecDeque<usize> = (0..n).filter(|&i| in_degree[i] == 0).collect();
        let mut order = Vec::with_capacity(n);
        while let Some(i) = queue.pop_front() {
            order.push(i);
            for &j in &adj[i] {
                in_degree[j] -= 1;
                if in_degree[j] == 0 {
                    queue.push_back(j);
                }
            }
        }

        if order.len() != n {
            return Err(SmithError::planning(
                "dependency cycle detected in plan".to_string(),
            ));
        }
        Ok(order)
    }

    /// Total estimated duration for the plan (sequential sum, assumes no parallelism).
    pub fn estimated_duration(&self) -> Duration {
        self.tasks
            .iter()
            .flat_map(|t| t.steps.iter())
            .map(|s| s.resource_estimate.estimated_duration)
            .sum()
    }

    /// Highest risk level among tasks.
    pub fn max_risk(&self) -> RiskLevel {
        let mut max = RiskLevel::Low;
        let order = [
            RiskLevel::Low,
            RiskLevel::Moderate,
            RiskLevel::High,
            RiskLevel::Critical,
        ];
        for t in &self.tasks {
            let rank = order.iter().position(|r| *r == t.risk_level).unwrap_or(0);
            let max_rank = order.iter().position(|r| *r == max).unwrap_or(0);
            if rank > max_rank {
                max = t.risk_level;
            }
        }
        max
    }

    /// Whether any task requires confirmation.
    pub fn any_confirmation_required(&self) -> bool {
        self.requires_confirmation
            || self
                .tasks
                .iter()
                .any(|t| t.requires_confirmation || t.plan_requires_confirmation)
    }
}

/// Intent classification for a user request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Intent {
    /// Inspect/analyze system state.
    Inspect,
    /// Execute a change.
    Execute,
    /// Find/explain something.
    Explain,
    /// Manage configuration.
    Configure,
    /// Unknown intent.
    Unknown,
}

impl Intent {
    /// Heuristic intent classification.
    pub fn classify(text: &str) -> Self {
        let lower = text.to_lowercase();
        let inspect_kw = [
            "why", "what", "how is", "inspect", "check", "status", "diagnos", "analyze", "analyse",
        ];
        let explain_kw = ["explain", "what does", "meaning", "understand"];
        let execute_kw = [
            "fix", "restart", "stop", "start", "install", "remove", "delete", "change", "set",
            "update",
        ];
        let configure_kw = ["configure", "config", "settings", "preference", "default"];

        if configure_kw.iter().any(|k| lower.contains(k)) {
            Intent::Configure
        } else if execute_kw.iter().any(|k| lower.contains(k)) {
            Intent::Execute
        } else if inspect_kw.iter().any(|k| lower.contains(k)) {
            Intent::Inspect
        } else if explain_kw.iter().any(|k| lower.contains(k)) {
            Intent::Explain
        } else {
            Intent::Unknown
        }
    }
}

/// Resource estimator: produces rough estimates per step.
pub struct ResourceEstimator;

impl ResourceEstimator {
    /// Estimate resources for a step description.
    pub fn estimate(description: &str) -> ResourceEstimate {
        let lower = description.to_lowercase();
        let mut estimate = ResourceEstimate {
            estimated_duration: Duration::from_millis(100),
            ..Default::default()
        };

        if lower.contains("install") || lower.contains("update") {
            estimate.estimated_duration = Duration::from_secs(30);
            estimate.estimated_memory_bytes = Some(256 * 1024 * 1024);
        } else if lower.contains("restart") || lower.contains("stop") || lower.contains("start") {
            estimate.estimated_duration = Duration::from_secs(5);
        } else if lower.contains("inspect") || lower.contains("check") || lower.contains("analyze")
        {
            estimate.estimated_duration = Duration::from_secs(2);
        } else if lower.contains("delete") || lower.contains("remove") {
            estimate.estimated_duration = Duration::from_secs(10);
        } else {
            estimate.estimated_duration = Duration::from_secs(1);
        }

        estimate
    }
}

/// Risk assessor: assigns risk level based on step content and plan size.
pub struct RiskAssessor;

impl RiskAssessor {
    /// Assess risk for a step description.
    pub fn assess_step(description: &str) -> RiskLevel {
        let lower = description.to_lowercase();
        let high_kw = [
            "delete",
            "remove",
            "format",
            "wipe",
            "destroy",
            "shutdown",
            "reboot",
            "overwrite",
            "encrypt",
        ];
        let moderate_kw = [
            "install",
            "update",
            "restart",
            "stop",
            "change",
            "configure",
            "set",
        ];
        let low_kw = [
            "inspect", "check", "list", "show", "status", "read", "analyze", "analyse",
        ];

        if high_kw.iter().any(|k| lower.contains(k)) {
            RiskLevel::High
        } else if moderate_kw.iter().any(|k| lower.contains(k)) {
            RiskLevel::Moderate
        } else if low_kw.iter().any(|k| lower.contains(k)) {
            RiskLevel::Low
        } else {
            RiskLevel::Moderate
        }
    }

    /// Assess risk for the whole plan (max of steps, bumped for size).
    pub fn assess_plan(step_count: usize, max_step_risk: RiskLevel) -> RiskLevel {
        let order = [
            RiskLevel::Low,
            RiskLevel::Moderate,
            RiskLevel::High,
            RiskLevel::Critical,
        ];
        let mut max_rank = order.iter().position(|r| *r == max_step_risk).unwrap_or(0);
        // Bump risk if many steps (complex plan).
        if step_count > 10 {
            max_rank = (max_rank + 1).min(3);
        }
        order[max_rank]
    }
}

/// Intent recognizer: classifies a user request into an [`Intent`].
pub struct IntentRecognizer;

impl IntentRecognizer {
    /// Recognize the intent of a user request.
    pub fn recognize(text: &str) -> Intent {
        Intent::classify(text)
    }
}

/// Task decomposer: builds a plan from an intent and a description.
pub struct TaskDecomposer;

impl TaskDecomposer {
    /// Decompose a user request into a plan (heuristic).
    ///
    /// For `Inspect`/`Explain` intents, produces read-only inspection tasks.
    /// For `Execute`/`Configure`, produces a mutation task with a verification step.
    /// Returns a `PlannedPlan`.
    pub fn decompose(request: &str) -> PlannedPlan {
        let intent = IntentRecognizer::recognize(request);
        let mut plan = PlannedPlan::new(format!("Plan for: {}", request));
        plan.description = Some(format!("Intent: {:?}", intent));

        match intent {
            Intent::Inspect | Intent::Explain => {
                let mut task = PlannedTask::new("Collect system information")
                    .with_description("Read-only inspection of relevant subsystems.")
                    .with_risk_level(RiskLevel::Low);
                task.add_step(
                    PlanStep::new("Inspect system health and resources", vec![])
                        .with_expected_outcome("Current resource and health metrics.", false, 0)
                        .with_failure_strategy(FailureStrategy::Abort),
                );
                task.add_step(
                    PlanStep::new("Identify the relevant cause", vec![])
                        .with_expected_outcome("Diagnosis or explanation produced.", false, 0)
                        .with_failure_strategy(FailureStrategy::Abort),
                );
                plan.add_task(task);
            }
            Intent::Execute | Intent::Configure => {
                let mut task = PlannedTask::new("Perform the requested operation")
                    .with_description("Execute the requested change, then verify.")
                    .with_risk_level(RiskAssessor::assess_step(request))
                    .with_confirmation(true);
                task.add_step(
                    PlanStep::new("Preconditions and safety checks", vec![])
                        .with_expected_outcome("Preconditions met; operation safe to run.", true, 1)
                        .with_failure_strategy(FailureStrategy::Retry {
                            max_retries: 1,
                            on_failure: Box::new(FailureStrategy::Abort),
                        })
                        .with_resource_estimate(ResourceEstimator::estimate(request)),
                );
                task.add_step(
                    PlanStep::new("Execute the requested operation", vec![])
                        .with_expected_outcome("Operation completed.", true, 2)
                        .with_failure_strategy(FailureStrategy::Retry {
                            max_retries: 2,
                            on_failure: Box::new(FailureStrategy::Abort),
                        })
                        .with_resource_estimate(ResourceEstimator::estimate(request)),
                );
                task.add_step(
                    PlanStep::new("Verify the result", vec![])
                        .with_expected_outcome("Verification confirms the outcome.", false, 0)
                        .with_failure_strategy(FailureStrategy::Abort),
                );
                plan.add_task(task);
            }
            Intent::Unknown => {
                let mut task = PlannedTask::new("Clarify the request")
                    .with_description("The intent could not be determined; ask for clarification.")
                    .with_risk_level(RiskLevel::Low);
                task.add_step(
                    PlanStep::new("Request clarification", vec![])
                        .with_expected_outcome("User provides a clearer request.", false, 0)
                        .with_failure_strategy(FailureStrategy::Abort),
                );
                plan.add_task(task);
            }
        }

        plan
    }
}

/// The Planning Engine: recognizes intent, decomposes plans, assesses risk,
/// estimates resources, and orders execution.
pub struct PlanningEngine {
    /// Whether the engine requires confirmation for any plan containing high/critical risk.
    pub auto_confirm_high_risk: bool,
}

impl Default for PlanningEngine {
    fn default() -> Self {
        Self {
            auto_confirm_high_risk: true,
        }
    }
}

impl PlanningEngine {
    pub fn new() -> Self {
        Self::default()
    }

    /// Generate a plan from a user request.
    pub fn plan(&self, request: &str) -> PlannedPlan {
        let mut plan = TaskDecomposer::decompose(request);

        // Enrich tasks with risk assessment and resource estimates.
        for task in plan.tasks.iter_mut() {
            for step in task.steps.iter_mut() {
                let step_risk = RiskAssessor::assess_step(&step.description);
                let rank = [
                    RiskLevel::Low,
                    RiskLevel::Moderate,
                    RiskLevel::High,
                    RiskLevel::Critical,
                ]
                .iter()
                .position(|r| *r == step_risk)
                .unwrap_or(0);
                let max_rank = [
                    RiskLevel::Low,
                    RiskLevel::Moderate,
                    RiskLevel::High,
                    RiskLevel::Critical,
                ]
                .iter()
                .position(|r| *r == task.risk_level)
                .unwrap_or(0);
                if rank > max_rank {
                    task.risk_level = step_risk;
                }
                if step.resource_estimate.estimated_duration.is_zero() {
                    step.resource_estimate = ResourceEstimator::estimate(&step.description);
                }
            }
            let max_risk = RiskAssessor::assess_plan(task.steps.len(), task.risk_level);
            task.risk_level = max_risk;
        }

        // Plan-level risk is the max of task risks.
        let overall_max = plan
            .tasks
            .iter()
            .map(|t| t.risk_level)
            .max_by_key(|r| {
                [
                    RiskLevel::Low,
                    RiskLevel::Moderate,
                    RiskLevel::High,
                    RiskLevel::Critical,
                ]
                .iter()
                .position(|x| *x == *r)
                .unwrap_or(0)
            })
            .unwrap_or(RiskLevel::Low);

        // Require confirmation if any task does, or if high/critical risk and auto-confirm enabled.
        plan.requires_confirmation = plan.any_confirmation_required()
            || (self.auto_confirm_high_risk
                && matches!(overall_max, RiskLevel::High | RiskLevel::Critical));

        plan
    }

    /// Execution order for a plan (dependency-respecting, cycle-checked).
    pub fn execution_order(&self, plan: &PlannedPlan) -> Result<Vec<usize>, SmithError> {
        plan.execution_order()
    }

    /// Total estimated duration for a plan.
    pub fn estimated_duration(&self, plan: &PlannedPlan) -> Duration {
        plan.estimated_duration()
    }

    /// Whether execution of a plan requires user confirmation.
    pub fn requires_confirmation(&self, plan: &PlannedPlan) -> bool {
        plan.requires_confirmation
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intent_classify_inspect() {
        assert_eq!(Intent::classify("why is my computer slow"), Intent::Inspect);
        assert_eq!(Intent::classify("check disk usage"), Intent::Inspect);
    }

    #[test]
    fn intent_classify_execute() {
        assert_eq!(Intent::classify("restart the service"), Intent::Execute);
        assert_eq!(Intent::classify("install update"), Intent::Execute);
    }

    #[test]
    fn intent_classify_configure() {
        assert_eq!(Intent::classify("set the default theme"), Intent::Configure);
    }

    #[test]
    fn intent_classify_unknown() {
        assert_eq!(Intent::classify("xyzzy"), Intent::Unknown);
    }

    #[test]
    fn decomposer_inspect_creates_readonly() {
        let plan = TaskDecomposer::decompose("why is my computer slow");
        assert_eq!(plan.tasks.len(), 1);
        assert_eq!(plan.tasks[0].risk_level, RiskLevel::Low);
        assert!(
            plan.tasks[0]
                .steps
                .iter()
                .all(|s| !matches!(s.failure_strategy, FailureStrategy::Retry { .. }))
        );
    }

    #[test]
    fn decomposer_execute_requires_confirmation() {
        let plan = TaskDecomposer::decompose("restart the service");
        assert_eq!(plan.tasks.len(), 1);
        assert_eq!(plan.tasks[0].risk_level, RiskLevel::Moderate);
        assert!(plan.tasks[0].requires_confirmation);
        assert!(
            plan.tasks[0]
                .steps
                .iter()
                .any(|s| matches!(s.failure_strategy, FailureStrategy::Retry { .. }))
        );
    }

    #[test]
    fn decomposer_unknown_clarifies() {
        let plan = TaskDecomposer::decompose("xyzzy");
        assert_eq!(plan.tasks.len(), 1);
        assert_eq!(plan.tasks[0].title, "Clarify the request");
    }

    #[test]
    fn plan_execution_order_respects_deps() {
        let mut plan = PlannedPlan::new("test");
        let a = PlannedTask::new("a");
        let mut b = PlannedTask::new("b");
        let mut c = PlannedTask::new("c");
        b.depends_on = vec![a.task_id];
        c.depends_on = vec![b.task_id];
        plan.add_task(a);
        plan.add_task(b);
        plan.add_task(c);

        let order = plan.execution_order().unwrap();
        assert_eq!(order, vec![0, 1, 2]);
    }

    #[test]
    fn plan_execution_order_cycle_errors() {
        let mut plan = PlannedPlan::new("test");
        let mut a = PlannedTask::new("a");
        let mut b = PlannedTask::new("b");
        a.depends_on = vec![b.task_id];
        b.depends_on = vec![a.task_id];
        plan.add_task(a);
        plan.add_task(b);

        assert!(plan.execution_order().is_err());
    }

    #[test]
    fn risk_assessor_high_for_delete() {
        assert_eq!(
            RiskAssessor::assess_step("delete the file"),
            RiskLevel::High
        );
        assert_eq!(
            RiskAssessor::assess_step("restart the service"),
            RiskLevel::Moderate
        );
        assert_eq!(
            RiskAssessor::assess_step("inspect the system"),
            RiskLevel::Low
        );
    }

    #[test]
    fn resource_estimator_estimates() {
        let e = ResourceEstimator::estimate("install update");
        assert_eq!(e.estimated_duration, Duration::from_secs(30));
        let e2 = ResourceEstimator::estimate("inspect");
        assert_eq!(e2.estimated_duration, Duration::from_secs(2));
    }

    #[test]
    fn engine_plan_and_confirm() {
        let engine = PlanningEngine::new();
        let plan = engine.plan("restart the service");
        assert!(engine.requires_confirmation(&plan));
        assert_eq!(engine.execution_order(&plan).unwrap(), vec![0]);
        assert!(engine.estimated_duration(&plan) > Duration::ZERO);
    }

    #[test]
    fn engine_inspect_no_confirmation() {
        let engine = PlanningEngine::new();
        let plan = engine.plan("check disk usage");
        assert!(!engine.requires_confirmation(&plan));
    }

    #[test]
    fn engine_high_risk_requires_confirmation() {
        let engine = PlanningEngine::new();
        let plan = engine.plan("delete the important file");
        assert!(engine.requires_confirmation(&plan));
        assert_eq!(plan.max_risk(), RiskLevel::High);
    }
}

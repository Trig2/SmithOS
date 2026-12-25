//! Data models for tasks and plans.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Unique task identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TaskId(pub Uuid);

impl TaskId {
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }
}

impl Default for TaskId {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Display for TaskId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Task status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TaskStatus {
    Pending,
    InProgress,
    Completed,
    Failed,
    Cancelled,
}

/// Risk level for a task or plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RiskLevel {
    Low,
    Moderate,
    High,
    Critical,
}

/// A single planned step within a task.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Step {
    pub id: Uuid,
    pub description: String,
    pub status: TaskStatus,
    pub depends_on: Vec<Uuid>,
}

/// Execution progress for a task.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct Progress {
    pub total_steps: usize,
    pub completed_steps: usize,
    pub percent: f64,
}

impl Progress {
    pub fn new(total_steps: usize, completed_steps: usize) -> Self {
        let percent = if total_steps == 0 {
            0.0
        } else {
            (completed_steps as f64 / total_steps as f64) * 100.0
        };
        Self {
            total_steps,
            completed_steps,
            percent,
        }
    }
}

/// A task within a plan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Task {
    pub id: TaskId,
    pub title: String,
    pub description: Option<String>,
    pub status: TaskStatus,
    pub steps: Vec<Step>,
    pub depends_on: Vec<TaskId>,
    pub progress: Progress,
    pub risk_level: RiskLevel,
}

impl Task {
    pub fn new(title: impl Into<String>) -> Self {
        Self {
            id: TaskId::new(),
            title: title.into(),
            description: None,
            status: TaskStatus::Pending,
            steps: Vec::new(),
            depends_on: Vec::new(),
            progress: Progress::new(0, 0),
            risk_level: RiskLevel::Low,
        }
    }

    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    pub fn with_risk_level(mut self, risk: RiskLevel) -> Self {
        self.risk_level = risk;
        self
    }

    pub fn add_step(mut self, description: impl Into<String>, depends_on: Vec<Uuid>) -> Self {
        self.steps.push(Step {
            id: Uuid::new_v4(),
            description: description.into(),
            status: TaskStatus::Pending,
            depends_on,
        });
        self.progress = Progress::new(self.steps.len(), self.progress.completed_steps);
        self
    }

    pub fn progress(&self) -> Progress {
        let completed = self
            .steps
            .iter()
            .filter(|s| s.status == TaskStatus::Completed)
            .count();
        Progress::new(self.steps.len(), completed)
    }
}

/// A plan containing tasks.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Plan {
    pub id: Uuid,
    pub title: String,
    pub description: Option<String>,
    pub tasks: Vec<Task>,
}

impl Plan {
    pub fn new(title: impl Into<String>) -> Self {
        Self {
            id: Uuid::new_v4(),
            title: title.into(),
            description: None,
            tasks: Vec::new(),
        }
    }

    pub fn add_task(mut self, task: Task) -> Self {
        self.tasks.push(task);
        self
    }

    /// Topological execution order based on task dependencies.
    /// Returns task indices in dependency-respecting order.
    pub fn execution_order(&self) -> Vec<usize> {
        let n = self.tasks.len();
        let mut in_degree = vec![0usize; n];
        let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
        for (i, task) in self.tasks.iter().enumerate() {
            for dep in &task.depends_on {
                if let Some(j) = self.tasks.iter().position(|t| t.id == *dep) {
                    adj[j].push(i);
                    in_degree[i] += 1;
                }
            }
        }
        let mut queue: Vec<usize> = (0..n).filter(|&i| in_degree[i] == 0).collect();
        let mut order = Vec::with_capacity(n);
        while let Some(i) = queue.pop() {
            order.push(i);
            for &j in &adj[i] {
                in_degree[j] -= 1;
                if in_degree[j] == 0 {
                    queue.push(j);
                }
            }
        }
        order
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task_progress() {
        let task = Task::new("t")
            .add_step("step1", vec![])
            .add_step("step2", vec![]);
        assert_eq!(task.progress.total_steps, 2);
        assert_eq!(task.progress.percent, 0.0);
    }

    #[test]
    fn plan_contains_tasks() {
        let plan = Plan::new("p").add_task(Task::new("a"));
        assert_eq!(plan.tasks.len(), 1);
    }
}

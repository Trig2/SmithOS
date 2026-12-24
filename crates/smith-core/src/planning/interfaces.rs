//! Planning management interfaces.
//! No autonomous AI planning; just CRUD and status tracking.

use crate::errors::SmithResult;
use crate::planning::models::{Plan, Progress, Task, TaskId};
use async_trait::async_trait;

/// Manage tasks and plans.
#[async_trait]
pub trait Planner: Send + Sync {
    /// Create a new task.
    async fn create_task(&self, task: Task) -> SmithResult<TaskId>;
    /// Update a task's status.
    async fn set_status(
        &self,
        id: TaskId,
        status: crate::planning::models::TaskStatus,
    ) -> SmithResult<()>;
    /// Add a step to a task.
    async fn add_step(
        &self,
        id: TaskId,
        description: String,
        depends_on: Vec<uuid::Uuid>,
    ) -> SmithResult<()>;
    /// Get task progress.
    async fn progress(&self, id: TaskId) -> SmithResult<Progress>;
    /// Create a plan.
    async fn create_plan(&self, plan: Plan) -> SmithResult<uuid::Uuid>;
    /// List all task ids.
    async fn task_ids(&self) -> SmithResult<Vec<TaskId>>;
}

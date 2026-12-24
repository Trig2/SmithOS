//! In-memory planner implementation.
//! Task/plan CRUD and status tracking. No autonomous planning.

use crate::errors::SmithResult;
use crate::planning::interfaces::Planner;
use crate::planning::models::{Plan, Progress, Task, TaskId};
use async_trait::async_trait;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use uuid::Uuid;

/// In-memory planner.
#[derive(Debug, Clone, Default)]
pub struct InMemoryPlanner {
    tasks: Arc<RwLock<HashMap<TaskId, Task>>>,
    plans: Arc<RwLock<HashMap<Uuid, Plan>>>,
}

impl InMemoryPlanner {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl Planner for InMemoryPlanner {
    async fn create_task(&self, task: Task) -> SmithResult<TaskId> {
        let id = task.id;
        self.tasks.write().unwrap().insert(id, task);
        Ok(id)
    }

    async fn set_status(
        &self,
        id: TaskId,
        status: crate::planning::models::TaskStatus,
    ) -> SmithResult<()> {
        let mut map = self.tasks.write().unwrap();
        match map.get_mut(&id) {
            Some(t) => {
                t.status = status;
                Ok(())
            }
            None => Err(crate::errors::SmithError::planning(format!(
                "task not found: {}",
                id
            ))),
        }
    }

    async fn add_step(
        &self,
        id: TaskId,
        description: String,
        depends_on: Vec<Uuid>,
    ) -> SmithResult<()> {
        let mut map = self.tasks.write().unwrap();
        match map.get_mut(&id) {
            Some(t) => {
                t.steps.push(crate::planning::models::Step {
                    id: Uuid::new_v4(),
                    description,
                    status: crate::planning::models::TaskStatus::Pending,
                    depends_on,
                });
                let completed = t
                    .steps
                    .iter()
                    .filter(|s| s.status == crate::planning::models::TaskStatus::Completed)
                    .count();
                t.progress = Progress::new(t.steps.len(), completed);
                Ok(())
            }
            None => Err(crate::errors::SmithError::planning(format!(
                "task not found: {}",
                id
            ))),
        }
    }

    async fn progress(&self, id: TaskId) -> SmithResult<Progress> {
        let map = self.tasks.read().unwrap();
        match map.get(&id) {
            Some(t) => Ok(t.progress()),
            None => Err(crate::errors::SmithError::planning(format!(
                "task not found: {}",
                id
            ))),
        }
    }

    async fn create_plan(&self, plan: Plan) -> SmithResult<Uuid> {
        let id = plan.id;
        self.plans.write().unwrap().insert(id, plan);
        Ok(id)
    }

    async fn task_ids(&self) -> SmithResult<Vec<TaskId>> {
        let map = self.tasks.read().unwrap();
        Ok(map.keys().cloned().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::planning::models::TaskStatus;

    #[tokio::test]
    async fn create_and_progress() {
        let p = InMemoryPlanner::new();
        let task = Task::new("t").add_step("s1", vec![]);
        let id = p.create_task(task).await.unwrap();
        let prog = p.progress(id).await.unwrap();
        assert_eq!(prog.total_steps, 1);
        p.set_status(id, TaskStatus::Completed).await.unwrap();
        assert_eq!(p.task_ids().await.unwrap(), vec![id]);
    }
}

//! Task scheduling: background, scheduled, event-triggered, long-running.

use smith_core::errors::{SmithError, SmithResult};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use uuid::Uuid;

/// A background task.
#[derive(Debug, Clone)]
pub struct BackgroundTask {
    pub id: Uuid,
    pub name: String,
    pub description: String,
    pub status: TaskStatus,
}

/// A scheduled task.
#[derive(Debug, Clone)]
pub struct ScheduledTask {
    pub id: Uuid,
    pub name: String,
    pub schedule: String,
    pub status: TaskStatus,
}

/// Task status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskStatus {
    Pending,
    Running,
    Completed,
    Failed,
    Cancelled,
}

/// Task scheduler managing background and scheduled tasks.
pub struct TaskScheduler {
    background: RwLock<HashMap<Uuid, BackgroundTask>>,
    scheduled: RwLock<HashMap<Uuid, ScheduledTask>>,
}

impl Default for TaskScheduler {
    fn default() -> Self {
        Self::new()
    }
}

impl TaskScheduler {
    pub fn new() -> Self {
        Self {
            background: RwLock::new(HashMap::new()),
            scheduled: RwLock::new(HashMap::new()),
        }
    }

    /// Register a background task.
    pub async fn register_background(
        &self,
        name: impl Into<String>,
        description: impl Into<String>,
    ) -> Uuid {
        let task = BackgroundTask {
            id: Uuid::new_v4(),
            name: name.into(),
            description: description.into(),
            status: TaskStatus::Pending,
        };
        let id = task.id;
        self.background.write().unwrap().insert(id, task);
        id
    }

    /// List background tasks.
    pub async fn background_tasks(&self) -> Vec<BackgroundTask> {
        self.background.read().unwrap().values().cloned().collect()
    }

    /// Register a scheduled task.
    pub async fn register_scheduled(
        &self,
        name: impl Into<String>,
        schedule: impl Into<String>,
    ) -> Uuid {
        let task = ScheduledTask {
            id: Uuid::new_v4(),
            name: name.into(),
            schedule: schedule.into(),
            status: TaskStatus::Pending,
        };
        let id = task.id;
        self.scheduled.write().unwrap().insert(id, task);
        id
    }

    /// List scheduled tasks.
    pub async fn scheduled_tasks(&self) -> Vec<ScheduledTask> {
        self.scheduled.read().unwrap().values().cloned().collect()
    }

    /// Cancel a background task.
    pub async fn cancel_background(&self, id: Uuid) -> SmithResult<()> {
        let mut map = self.background.write().unwrap();
        if let Some(t) = map.get_mut(&id) {
            t.status = TaskStatus::Cancelled;
            Ok(())
        } else {
            Err(SmithError::system("task not found"))
        }
    }

    /// Cancel a scheduled task.
    pub async fn cancel_scheduled(&self, id: Uuid) -> SmithResult<()> {
        let mut map = self.scheduled.write().unwrap();
        if let Some(t) = map.get_mut(&id) {
            t.status = TaskStatus::Cancelled;
            Ok(())
        } else {
            Err(SmithError::system("task not found"))
        }
    }

    /// Count active (pending or running) tasks.
    pub async fn active_count(&self) -> usize {
        let bg = self.background.read().unwrap();
        let sched = self.scheduled.read().unwrap();
        bg.values()
            .filter(|t| matches!(t.status, TaskStatus::Pending | TaskStatus::Running))
            .count()
            + sched
                .values()
                .filter(|t| matches!(t.status, TaskStatus::Pending | TaskStatus::Running))
                .count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn register_background() {
        let sched = TaskScheduler::new();
        let id = sched.register_background("test", "desc").await;
        let tasks = sched.background_tasks().await;
        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0].name, "test");
        assert_eq!(tasks[0].id, id);
    }

    #[tokio::test]
    async fn register_scheduled() {
        let sched = TaskScheduler::new();
        let _id = sched.register_scheduled("nightly", "0 0 * * *").await;
        let tasks = sched.scheduled_tasks().await;
        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0].schedule, "0 0 * * *");
    }

    #[tokio::test]
    async fn cancel_background() {
        let sched = TaskScheduler::new();
        let id = sched.register_background("test", "desc").await;
        sched.cancel_background(id).await.unwrap();
        let tasks = sched.background_tasks().await;
        assert_eq!(tasks[0].status, TaskStatus::Cancelled);
    }

    #[tokio::test]
    async fn active_count() {
        let sched = TaskScheduler::new();
        sched.register_background("bg1", "desc").await;
        sched.register_scheduled("sched1", "* * * * *").await;
        assert_eq!(sched.active_count().await, 2);
    }
}

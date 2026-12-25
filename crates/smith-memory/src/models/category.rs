//! Memory categories and structured metadata.
//!
//! Phase 5 (Memory Engine) defines five memory categories:
//! - User: preferences, frequently used applications, workflows, user-approved facts
//! - System: hardware characteristics, installed software, configuration, known problems
//! - Task: active/completed tasks, task history, execution state, recovery info
//! - Project: project context, dev environments, relevant files, previous work
//! - Operational: events, decisions, task outcomes, automation history, system changes

use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// Top-level memory categories from the roadmap (Phase 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MemoryCategory {
    User,
    System,
    Task,
    Project,
    Operational,
}

impl MemoryCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            MemoryCategory::User => "user",
            MemoryCategory::System => "system",
            MemoryCategory::Task => "task",
            MemoryCategory::Project => "project",
            MemoryCategory::Operational => "operational",
        }
    }
}

/// Structured metadata attached to every memory record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryMetadata {
    pub category: MemoryCategory,
    pub tags: HashSet<String>,
    pub source: Option<String>,
    pub sensitive: bool,
    pub expires_at: Option<chrono::DateTime<chrono::Utc>>,
    pub permissions: HashSet<String>,
}

impl Default for MemoryMetadata {
    fn default() -> Self {
        Self {
            category: MemoryCategory::Operational,
            tags: HashSet::new(),
            source: None,
            sensitive: false,
            expires_at: None,
            permissions: HashSet::new(),
        }
    }
}

/// A memory entry paired with its metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryRecord {
    pub key: String,
    pub value: crate::models::MemoryValue,
    pub metadata: MemoryMetadata,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

impl MemoryRecord {
    pub fn new(
        key: impl Into<String>,
        value: crate::models::MemoryValue,
        category: MemoryCategory,
    ) -> Self {
        let now = chrono::Utc::now();
        Self {
            key: key.into(),
            value,
            metadata: MemoryMetadata {
                category,
                ..Default::default()
            },
            created_at: now,
            updated_at: now,
        }
    }

    pub fn with_metadata(mut self, metadata: MemoryMetadata) -> Self {
        self.metadata = metadata;
        self
    }

    pub fn is_expired(&self) -> bool {
        match self.metadata.expires_at {
            Some(expires) => chrono::Utc::now() > expires,
            None => false,
        }
    }

    pub fn is_sensitive(&self) -> bool {
        self.metadata.sensitive
    }
}

/// Typed accessors for each memory category.
pub mod categories {
    #[allow(unused_imports)]
    use super::*;

    /// User memory: preferences, frequently used applications, preferred workflows,
    /// user-approved facts.
    pub struct UserMemory;

    impl UserMemory {
        pub fn preference(key: impl Into<String>) -> String {
            format!("user:preference:{}", key.into())
        }
        pub fn application(key: impl Into<String>) -> String {
            format!("user:application:{}", key.into())
        }
        pub fn workflow(key: impl Into<String>) -> String {
            format!("user:workflow:{}", key.into())
        }
        pub fn fact(key: impl Into<String>) -> String {
            format!("user:fact:{}", key.into())
        }
    }

    /// System memory: hardware characteristics, installed software, system
    /// configuration, known problems, previous troubleshooting results.
    pub struct SystemMemory;

    impl SystemMemory {
        pub fn hardware(key: impl Into<String>) -> String {
            format!("system:hardware:{}", key.into())
        }
        pub fn software(key: impl Into<String>) -> String {
            format!("system:software:{}", key.into())
        }
        pub fn configuration(key: impl Into<String>) -> String {
            format!("system:configuration:{}", key.into())
        }
        pub fn known_problem(key: impl Into<String>) -> String {
            format!("system:known_problem:{}", key.into())
        }
        pub fn troubleshooting(key: impl Into<String>) -> String {
            format!("system:troubleshooting:{}", key.into())
        }
    }

    /// Task memory: active tasks, completed tasks, task history, execution state,
    /// recovery information.
    pub struct TaskMemory;

    impl TaskMemory {
        pub fn active(key: impl Into<String>) -> String {
            format!("task:active:{}", key.into())
        }
        pub fn completed(key: impl Into<String>) -> String {
            format!("task:completed:{}", key.into())
        }
        pub fn history(key: impl Into<String>) -> String {
            format!("task:history:{}", key.into())
        }
        pub fn execution_state(key: impl Into<String>) -> String {
            format!("task:execution_state:{}", key.into())
        }
        pub fn recovery(key: impl Into<String>) -> String {
            format!("task:recovery:{}", key.into())
        }
    }

    /// Project memory: project context, development environments, relevant files,
    /// previous work, project-specific instructions.
    pub struct ProjectMemory;

    impl ProjectMemory {
        pub fn context(key: impl Into<String>) -> String {
            format!("project:context:{}", key.into())
        }
        pub fn environment(key: impl Into<String>) -> String {
            format!("project:environment:{}", key.into())
        }
        pub fn file(key: impl Into<String>) -> String {
            format!("project:file:{}", key.into())
        }
        pub fn previous_work(key: impl Into<String>) -> String {
            format!("project:previous_work:{}", key.into())
        }
        pub fn instruction(key: impl Into<String>) -> String {
            format!("project:instruction:{}", key.into())
        }
    }

    /// Operational memory: events, decisions, task outcomes, automation history,
    /// system changes.
    pub struct OperationalMemory;

    impl OperationalMemory {
        pub fn event(key: impl Into<String>) -> String {
            format!("operational:event:{}", key.into())
        }
        pub fn decision(key: impl Into<String>) -> String {
            format!("operational:decision:{}", key.into())
        }
        pub fn outcome(key: impl Into<String>) -> String {
            format!("operational:outcome:{}", key.into())
        }
        pub fn automation(key: impl Into<String>) -> String {
            format!("operational:automation:{}", key.into())
        }
        pub fn system_change(key: impl Into<String>) -> String {
            format!("operational:system_change:{}", key.into())
        }
    }
}

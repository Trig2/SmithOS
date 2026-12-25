//! SMITH Agent — persistent OS-level agent integration.
//!
//! Combines all previous systems into a unified agent:
//! - Lifecycle: start/stop/health
//! - Event Engine connection
//! - Memory loading
//! - Intelligence provider initialization
//! - Planning and execution with permissions
//! - Autonomous operation (background/scheduled/event-triggered tasks)
//! - Autonomy levels (Observe/Suggest/Prepare/Execute/BoundedAutonomy)
pub mod agent;
pub mod autonomy;
pub mod capabilities;
pub mod lifecycle;
pub mod tasks;

pub use agent::SmithAgent;
pub use autonomy::{AutonomyLevel, AutonomyPolicy};
pub use lifecycle::{AgentState, AgentStatus};
pub use tasks::{BackgroundTask, ScheduledTask, TaskScheduler};

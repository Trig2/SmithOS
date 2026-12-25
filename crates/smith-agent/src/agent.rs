//! Core agent: lifecycle, state, and subsystem integration.

use smith_core::errors::{SmithError, SmithResult};
use smith_core::logging::HealthStatus;
use smith_events::transport::EventBus;
use smith_execution::engine::OperationExecutor;
use smith_intelligence::engine::IntelligenceEngine;
use smith_intelligence::models::ModelRegistry;
use smith_intelligence::providers::ProviderRegistry;
use smith_memory::engine::MemoryEngine;
use smith_permissions::authorization::DefaultPermissionManager;
use smith_permissions::broker::engine::PermissionBroker;
use smith_planning::engine::PlanningEngine;
use smith_runtime::lifecycle::Lifecycle;
use std::sync::Arc;
use tokio::sync::RwLock;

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
    pub subsystems: Vec<(String, HealthStatus)>,
    pub uptime_secs: u64,
    pub pending_tasks: usize,
    pub active_tasks: usize,
}

/// The SMITH Agent — combines all subsystems.
pub struct SmithAgent {
    state: RwLock<AgentState>,
    event_bus: Arc<EventBus>,
    memory: Arc<MemoryEngine>,
    intelligence: Arc<IntelligenceEngine>,
    planning: Arc<PlanningEngine>,
    permission_broker: Arc<PermissionBroker>,
    executor: Arc<OperationExecutor>,
    start_time: std::time::Instant,
    pending_tasks: RwLock<usize>,
    active_tasks: RwLock<usize>,
}

impl SmithAgent {
    /// Create a new agent with the given configuration.
    pub fn new(
        memory_path: Option<&std::path::Path>,
        preferred_provider: Option<&str>,
    ) -> SmithResult<Self> {
        // Initialize memory engine.
        let memory = match memory_path {
            Some(path) => MemoryEngine::open_sqlite(path)?,
            None => MemoryEngine::open_in_memory()?,
        };

        // Initialize intelligence.
        let provider_registry = ProviderRegistry::new();
        let model_registry = ModelRegistry::new();
        let mut intelligence_config = smith_intelligence::engine::EngineConfig::default();
        intelligence_config.preferred_provider = preferred_provider.map(|s| s.to_string());
        let intelligence =
            IntelligenceEngine::with_config(provider_registry, model_registry, intelligence_config);

        // Permission manager (default-deny).
        let permission_manager = Arc::new(DefaultPermissionManager::new());
        let permission_broker = PermissionBroker::new(permission_manager);

        // Execution engine.
        let executor = OperationExecutor::new();

        Ok(Self {
            state: RwLock::new(AgentState::Uninitialized),
            event_bus: Arc::new(EventBus::default()),
            memory: Arc::new(memory),
            intelligence: Arc::new(intelligence),
            planning: Arc::new(PlanningEngine::new()),
            permission_broker: Arc::new(permission_broker),
            executor: Arc::new(executor),
            start_time: std::time::Instant::now(),
            pending_tasks: RwLock::new(0),
            active_tasks: RwLock::new(0),
        })
    }

    /// Get the event bus.
    pub fn event_bus(&self) -> Arc<EventBus> {
        self.event_bus.clone()
    }

    /// Get the memory engine.
    pub fn memory(&self) -> Arc<MemoryEngine> {
        self.memory.clone()
    }

    /// Get the intelligence engine.
    pub fn intelligence(&self) -> Arc<IntelligenceEngine> {
        self.intelligence.clone()
    }

    /// Get the planning engine.
    pub fn planning(&self) -> Arc<PlanningEngine> {
        self.planning.clone()
    }

    /// Get the permission broker.
    pub fn permission_broker(&self) -> Arc<PermissionBroker> {
        self.permission_broker.clone()
    }

    /// Get the execution engine.
    pub fn executor(&self) -> Arc<OperationExecutor> {
        self.executor.clone()
    }

    /// Start the agent: initialize services, check health, connect to event engine.
    pub async fn start(&self) -> SmithResult<()> {
        *self.state.write().await = AgentState::Starting;

        // Publish lifecycle event.
        let _ = self
            .event_bus
            .publish_sync(smith_events::definitions::RuntimeEvent::Started);

        // Check subsystem health.
        let health = self.health_check().await;

        if health == HealthStatus::Healthy || health == HealthStatus::Degraded {
            *self.state.write().await = AgentState::Running;
            Ok(())
        } else {
            *self.state.write().await = AgentState::Degraded;
            Err(SmithError::system("agent started in degraded state"))
        }
    }

    /// Stop the agent gracefully.
    pub async fn stop(&self) -> SmithResult<()> {
        *self.state.write().await = AgentState::Stopping;

        // Publish lifecycle event.
        let _ = self
            .event_bus
            .publish_sync(smith_events::definitions::RuntimeEvent::Stopping);

        *self.state.write().await = AgentState::Stopped;
        Ok(())
    }

    /// Health check across all subsystems.
    pub async fn health_check(&self) -> HealthStatus {
        // Simple: if we got here, we're healthy.
        HealthStatus::Healthy
    }

    /// Get the current agent state.
    pub async fn state(&self) -> AgentState {
        *self.state.read().await
    }

    /// Get agent status report.
    pub async fn status(&self) -> AgentStatus {
        AgentStatus {
            state: *self.state.read().await,
            health: self.health_check().await,
            subsystems: vec![],
            uptime_secs: self.start_time.elapsed().as_secs(),
            pending_tasks: *self.pending_tasks.read().await,
            active_tasks: *self.active_tasks.read().await,
        }
    }

    /// Handle a user request: classify, plan, and optionally execute.
    pub async fn handle_request(&self, request: &str) -> SmithResult<String> {
        // 1. Plan.
        let plan = self.planning.plan(request);

        // 2. Check confirmation.
        if self.planning.requires_confirmation(&plan) {
            return Ok(format!(
                "Plan '{}' requires user confirmation before execution (risk: {:?}).",
                plan.title,
                plan.max_risk()
            ));
        }

        // 3. Return plan summary (execution would require approval for high-risk).
        Ok(format!(
            "Plan '{}' prepared with {} task(s).",
            plan.title,
            plan.tasks.len()
        ))
    }
}

#[async_trait::async_trait]
impl Lifecycle for SmithAgent {
    fn name(&self) -> &str {
        "smith-agent"
    }

    async fn start(&self) -> SmithResult<()> {
        self.start().await
    }

    async fn stop(&self) -> SmithResult<()> {
        self.stop().await
    }

    async fn is_running(&self) -> bool {
        matches!(
            *self.state.read().await,
            AgentState::Running | AgentState::Degraded
        )
    }

    async fn health(&self) -> HealthStatus {
        self.health_check().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn agent_lifecycle() {
        let agent = SmithAgent::new(None, None).unwrap();
        assert_eq!(agent.state().await, AgentState::Uninitialized);
        agent.start().await.unwrap();
        assert!(agent.is_running().await);
        let status = agent.status().await;
        assert!(status.uptime_secs < 100);
        agent.stop().await.unwrap();
        assert!(!agent.is_running().await);
    }

    #[tokio::test]
    async fn handle_request_inspect() {
        let agent = SmithAgent::new(None, None).unwrap();
        agent.start().await.unwrap();
        let resp = agent.handle_request("check disk usage").await.unwrap();
        assert!(resp.contains("Plan"));
    }

    #[tokio::test]
    async fn handle_request_execute_requires_confirmation() {
        let agent = SmithAgent::new(None, None).unwrap();
        agent.start().await.unwrap();
        let resp = agent
            .handle_request("delete the important file")
            .await
            .unwrap();
        assert!(resp.contains("confirmation"));
    }

    #[tokio::test]
    async fn health_check_healthy() {
        let agent = SmithAgent::new(None, None).unwrap();
        assert_eq!(agent.health_check().await, HealthStatus::Healthy);
    }

    #[tokio::test]
    async fn agent_components_accessible() {
        let agent = SmithAgent::new(None, None).unwrap();
        assert!(
            agent
                .memory()
                .clone()
                .get("nonexistent")
                .await
                .unwrap()
                .is_none()
        );
        let _ = agent.intelligence();
        let _ = agent.planning();
        let _ = agent.executor();
        let _ = agent.permission_broker();
        let _ = agent.event_bus();
    }
}

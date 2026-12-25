//! Agent capabilities: conversation, system assistance, file ops, etc.

use smith_core::errors::SmithResult;

/// Capability types the agent can provide.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Capability {
    Conversation,
    SystemAssistance,
    DevelopmentAssistance,
    Research,
    FileOperations,
    ApplicationInteraction,
    Troubleshooting,
    TaskExecution,
    Scheduling,
    Automation,
    ContextRetention,
}

impl Capability {
    pub fn as_str(&self) -> &'static str {
        match self {
            Capability::Conversation => "conversation",
            Capability::SystemAssistance => "system_assistance",
            Capability::DevelopmentAssistance => "development_assistance",
            Capability::Research => "research",
            Capability::FileOperations => "file_operations",
            Capability::ApplicationInteraction => "application_interaction",
            Capability::Troubleshooting => "troubleshooting",
            Capability::TaskExecution => "task_execution",
            Capability::Scheduling => "scheduling",
            Capability::Automation => "automation",
            Capability::ContextRetention => "context_retention",
        }
    }
}

/// A capability handler.
#[async_trait::async_trait]
pub trait CapabilityHandler: Send + Sync {
    fn capability(&self) -> Capability;
    async fn handle(&self, request: &str) -> SmithResult<String>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_as_str() {
        assert_eq!(Capability::Conversation.as_str(), "conversation");
        assert_eq!(Capability::FileOperations.as_str(), "file_operations");
    }
}

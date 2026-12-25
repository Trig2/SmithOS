//! Data models for intelligence requests/responses.
//! No provider-specific fields or credentials.

use serde::{Deserialize, Serialize};

/// A single message in a conversation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Message {
    pub role: MessageRole,
    pub content: String,
}

/// Role of a message participant.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum MessageRole {
    System,
    User,
    Assistant,
    Tool,
}

impl MessageRole {
    /// String form of the role.
    pub fn as_str(&self) -> &'static str {
        match self {
            MessageRole::System => "system",
            MessageRole::User => "user",
            MessageRole::Assistant => "assistant",
            MessageRole::Tool => "tool",
        }
    }
}

/// Request sent to an intelligence provider.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IntelligenceRequest {
    pub messages: Vec<Message>,
    pub max_tokens: Option<usize>,
    pub temperature: Option<f32>,
    pub metadata: Option<serde_json::Value>,
}

/// Response from an intelligence provider.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntelligenceResponse {
    pub content: String,
    pub finish_reason: Option<String>,
    pub usage: Option<Usage>,
    pub provider: String,
    pub model: String,
}

/// Token usage information.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Usage {
    pub prompt_tokens: Option<usize>,
    pub completion_tokens: Option<usize>,
    pub total_tokens: Option<usize>,
}

/// Capability flags for a model.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModelCapabilities {
    pub tool_calling: bool,
    pub vision: bool,
    pub streaming: bool,
    pub code: bool,
}

/// A registered model entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelInfo {
    pub name: String,
    pub provider: String,
    pub context_limit: usize,
    pub capabilities: ModelCapabilities,
    pub available: bool,
}

/// Registry of known models.
#[derive(Debug, Clone, Default)]
pub struct ModelRegistry {
    models: Vec<ModelInfo>,
}

impl ModelRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, model: ModelInfo) {
        self.models.push(model);
    }

    pub fn get(&self, name: &str) -> Option<&ModelInfo> {
        self.models.iter().find(|m| m.name == name)
    }

    pub fn list(&self) -> &[ModelInfo] {
        &self.models
    }

    pub fn available(&self) -> Vec<&ModelInfo> {
        self.models.iter().filter(|m| m.available).collect()
    }

    pub fn find_capable(&self, caps: &ModelCapabilities) -> Vec<&ModelInfo> {
        self.models
            .iter()
            .filter(|m| {
                m.available
                    && (!caps.tool_calling || m.capabilities.tool_calling)
                    && (!caps.vision || m.capabilities.vision)
                    && (!caps.streaming || m.capabilities.streaming)
                    && (!caps.code || m.capabilities.code)
            })
            .collect()
    }
}

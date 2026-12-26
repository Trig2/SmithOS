use thiserror::Error;
/// Errors produced by content validation, providers, repositories, and configuration.
#[derive(Debug, Error)]
pub enum ContentError {
    #[error("invalid content: {0}")] InvalidContent(String),
    #[error("invalid source: {0}")] InvalidSource(String),
    #[error("invalid profile: {0}")] InvalidProfile(String),
    #[error("entity not found: {entity} ({id})")] NotFound { entity: &'static str, id: String },
    #[error("content provider '{provider}' failed: {message}")] Provider { provider: String, message: String },
    #[error("content repository failed: {0}")] Repository(String),
    #[error("interaction repository failed: {0}")] InteractionRepository(String),
    #[error("profile repository failed: {0}")] ProfileRepository(String),
    #[error("serialization failed: {0}")] Serialization(#[from] serde_json::Error),
    #[error("configuration error: {0}")] Configuration(String),
}
pub type ContentResult<T> = Result<T, ContentError>;

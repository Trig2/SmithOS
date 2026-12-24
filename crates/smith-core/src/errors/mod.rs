//! Error types for every domain.
//!
//! Uses thiserror for domain-specific errors and anywhere anyhow is more
//! appropriate at application boundaries.

use thiserror::Error;

/// Top-level SMITH error.
#[derive(Debug, Error)]
pub enum SmithError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("event error: {0}")]
    Event(String),

    #[error("system awareness error: {0}")]
    System(String),

    #[error("intelligence error: {0}")]
    Intelligence(String),

    #[error("memory error: {0}")]
    Memory(String),

    #[error("planning error: {0}")]
    Planning(String),

    #[error("execution error: {0}")]
    Execution(String),

    #[error("permission error: {0}")]
    Permission(String),

    #[error("runtime lifecycle error: {0}")]
    Runtime(String),

    #[error("monitoring error: {0}")]
    Monitoring(String),

    #[error("process error: {0}")]
    Process(String),

    #[error("service error: {0}")]
    Service(String),

    #[error("filesystem error: {0}")]
    Filesystem(String),

    #[error("network error: {0}")]
    Network(String),

    #[error("security error: {0}")]
    Security(String),

    #[error("internal error: {0}")]
    Internal(String),

    #[error("not implemented: {0}")]
    NotImplemented(String),
}

impl SmithError {
    pub fn config(msg: impl Into<String>) -> Self {
        Self::Config(msg.into())
    }
    pub fn event(msg: impl Into<String>) -> Self {
        Self::Event(msg.into())
    }
    pub fn system(msg: impl Into<String>) -> Self {
        Self::System(msg.into())
    }
    pub fn intelligence(msg: impl Into<String>) -> Self {
        Self::Intelligence(msg.into())
    }
    pub fn memory(msg: impl Into<String>) -> Self {
        Self::Memory(msg.into())
    }
    pub fn planning(msg: impl Into<String>) -> Self {
        Self::Planning(msg.into())
    }
    pub fn execution(msg: impl Into<String>) -> Self {
        Self::Execution(msg.into())
    }
    pub fn permission(msg: impl Into<String>) -> Self {
        Self::Permission(msg.into())
    }
    pub fn runtime(msg: impl Into<String>) -> Self {
        Self::Runtime(msg.into())
    }
    pub fn monitoring(msg: impl Into<String>) -> Self {
        Self::Monitoring(msg.into())
    }
    pub fn process(msg: impl Into<String>) -> Self {
        Self::Process(msg.into())
    }
    pub fn service(msg: impl Into<String>) -> Self {
        Self::Service(msg.into())
    }
    pub fn filesystem(msg: impl Into<String>) -> Self {
        Self::Filesystem(msg.into())
    }
    pub fn network(msg: impl Into<String>) -> Self {
        Self::Network(msg.into())
    }

    pub fn security(msg: impl Into<String>) -> Self {
        Self::Security(msg.into())
    }

    pub fn internal(msg: impl Into<String>) -> Self {
        Self::Internal(msg.into())
    }
    pub fn not_implemented(msg: impl Into<String>) -> Self {
        Self::NotImplemented(msg.into())
    }
}

/// Convenience result type used throughout the SMITH core crate.
pub type SmithResult<T> = Result<T, SmithError>;

impl From<std::io::Error> for SmithError {
    fn from(e: std::io::Error) -> Self {
        Self::internal(format!("io error: {}", e))
    }
}

impl From<toml::de::Error> for SmithError {
    fn from(e: toml::de::Error) -> Self {
        Self::config(format!("toml parse error: {}", e))
    }
}

impl From<toml::ser::Error> for SmithError {
    fn from(e: toml::ser::Error) -> Self {
        Self::config(format!("toml serialize error: {}", e))
    }
}

impl From<serde_json::Error> for SmithError {
    fn from(e: serde_json::Error) -> Self {
        Self::internal(format!("json error: {}", e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_display() {
        let err = SmithError::config("missing key");
        assert_eq!(err.to_string(), "configuration error: missing key");
    }

    #[test]
    fn error_kind_helpers() {
        assert!(matches!(SmithError::event("boom"), SmithError::Event(_)));
        assert!(matches!(
            SmithError::not_implemented("x"),
            SmithError::NotImplemented(_)
        ));
        assert!(matches!(
            SmithError::network("boom"),
            SmithError::Network(_)
        ));
    }
}

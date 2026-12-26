//! Versioned, transport-neutral request and response types for SMITH IPC.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

/// Current wire-protocol version.
pub const IPC_PROTOCOL_VERSION: u16 = 1;

/// Maximum accepted method name length.
pub const MAX_METHOD_LENGTH: usize = 128;

/// A single request sent to a SMITH service.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IpcRequest {
    pub version: u16,
    pub id: Uuid,
    pub method: String,
    #[serde(default = "empty_params")]
    pub params: Value,
}

fn empty_params() -> Value {
    Value::Object(serde_json::Map::new())
}

impl IpcRequest {
    /// Construct a request using the current protocol version.
    pub fn new(method: impl Into<String>, params: Value) -> Self {
        Self {
            version: IPC_PROTOCOL_VERSION,
            id: Uuid::new_v4(),
            method: method.into(),
            params,
        }
    }

    /// Validate fields that must be checked before dispatch.
    pub fn validate(&self) -> Result<(), IpcProtocolError> {
        if self.version != IPC_PROTOCOL_VERSION {
            return Err(IpcProtocolError::UnsupportedVersion {
                received: self.version,
                supported: IPC_PROTOCOL_VERSION,
            });
        }

        let method = self.method.trim();
        if method.is_empty() || method.len() > MAX_METHOD_LENGTH {
            return Err(IpcProtocolError::InvalidMethod);
        }

        Ok(())
    }
}

/// A successful or failed service response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IpcResponse {
    pub version: u16,
    pub id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<IpcError>,
}

impl IpcResponse {
    pub fn success(id: Uuid, result: Value) -> Self {
        Self {
            version: IPC_PROTOCOL_VERSION,
            id: Some(id),
            result: Some(result),
            error: None,
        }
    }

    pub fn failure(id: Option<Uuid>, error: IpcError) -> Self {
        Self {
            version: IPC_PROTOCOL_VERSION,
            id,
            result: None,
            error: Some(error),
        }
    }
}

/// Machine-readable error returned over IPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcError {
    pub code: i32,
    pub message: String,
}

impl IpcError {
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn parse_error() -> Self {
        Self::new(-32700, "Invalid JSON request")
    }

    pub fn invalid_request(message: impl Into<String>) -> Self {
        Self::new(-32600, message)
    }

    pub fn method_not_found(method: &str) -> Self {
        Self::new(-32601, format!("Unknown method: {method}"))
    }

    pub fn internal_error() -> Self {
        Self::new(-32603, "Internal service error")
    }
}

/// Errors raised while validating the wire protocol.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IpcProtocolError {
    #[error("unsupported IPC protocol version {received}; supported version is {supported}")]
    UnsupportedVersion { received: u16, supported: u16 },
    #[error("IPC method must contain between 1 and {MAX_METHOD_LENGTH} bytes")]
    InvalidMethod,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_uses_current_version_and_unique_id() {
        let first = IpcRequest::new("content.feed", Value::Null);
        let second = IpcRequest::new("content.feed", Value::Null);

        assert_eq!(first.version, IPC_PROTOCOL_VERSION);
        assert_ne!(first.id, second.id);
        assert!(first.validate().is_ok());
    }

    #[test]
    fn rejects_unsupported_protocol_version() {
        let mut request = IpcRequest::new("content.feed", Value::Null);
        request.version = IPC_PROTOCOL_VERSION + 1;

        assert!(matches!(
            request.validate(),
            Err(IpcProtocolError::UnsupportedVersion { .. })
        ));
    }

    #[test]
    fn rejects_blank_and_oversized_methods() {
        let mut request = IpcRequest::new(" ", Value::Null);
        assert_eq!(request.validate(), Err(IpcProtocolError::InvalidMethod));

        request.method = "x".repeat(MAX_METHOD_LENGTH + 1);
        assert_eq!(request.validate(), Err(IpcProtocolError::InvalidMethod));
    }

    #[test]
    fn response_round_trips_as_json() {
        let response = IpcResponse::success(
            Uuid::new_v4(),
            serde_json::json!({ "ready": true }),
        );
        let encoded = serde_json::to_string(&response).unwrap();
        let decoded: IpcResponse = serde_json::from_str(&encoded).unwrap();

        assert_eq!(decoded, response);
    }
}

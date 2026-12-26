//! QML-facing IPC methods for content discovery and runtime health.
//!
//! This adapter validates the wire payload and delegates all domain work to
//! application services. It never accesses repositories or SQLite directly.

use std::sync::Arc;

use async_trait::async_trait;
use serde::Deserialize;
use serde_json::{Value, json};
use smith_content::{
    domain::{InteractionKind, InteractionProvenance},
    errors::ContentError,
};
use uuid::Uuid;

use crate::{
    content::ContentApplicationService,
    ipc::{IpcError, IpcRequest, IpcResponse},
    runtime::runtime_impl::Runtime,
};

const MAX_EXCLUDED_CONTENT_IDS: usize = 100;

/// Dispatches the supported QML-facing IPC methods.
pub struct ContentIpcHandler {
    content: Arc<ContentApplicationService>,
    runtime: Arc<Runtime>,
}

impl ContentIpcHandler {
    pub fn new(content: Arc<ContentApplicationService>, runtime: Arc<Runtime>) -> Self {
        Self { content, runtime }
    }

    async fn dispatch(&self, request: IpcRequest) -> IpcResponse {
        let id = request.id;
        let result = match request.method.as_str() {
            "content.feed" => self.content_feed(request.params).await,
            "content.get" => self.content_get(request.params).await,
            "content.interact" => self.content_interact(request.params).await,
            "system.health" => self.system_health(request.params),
            method => Err(IpcError::method_not_found(method)),
        };

        match result {
            Ok(value) => IpcResponse::success(id, value),
            Err(error) => IpcResponse::failure(Some(id), error),
        }
    }

    async fn content_feed(&self, params: Value) -> Result<Value, IpcError> {
        let params: FeedParams = parse_params(params)?;
        if params.excluded_content_ids.len() > MAX_EXCLUDED_CONTENT_IDS {
            return Err(IpcError::invalid_request(format!(
                "excluded_content_ids cannot contain more than {MAX_EXCLUDED_CONTENT_IDS} entries"
            )));
        }

        let feed = self
            .content
            .generate_feed(params.profile_id, params.excluded_content_ids)
            .await
            .map_err(map_content_error)?;

        Ok(json!({
            "generated_at": feed.generated_at,
            "entries": feed.entries.into_iter().map(|entry| json!({
                "item": entry.item,
                "recommendation": entry.recommendation
            })).collect::<Vec<_>>(),
            "candidates_scanned": feed.candidates_scanned,
            "eligible_candidates": feed.eligible_candidates
        }))
    }

    async fn content_get(&self, params: Value) -> Result<Value, IpcError> {
        let params: ContentGetParams = parse_params(params)?;
        let item = self
            .content
            .get_content(params.content_id)
            .await
            .map_err(map_content_error)?;

        serde_json::to_value(item).map_err(|_| IpcError::internal_error())
    }

    async fn content_interact(&self, params: Value) -> Result<Value, IpcError> {
        let params: ContentInteractParams = parse_params(params)?;

        // Provenance is assigned by the trusted adapter, not accepted from
        // the client. This endpoint represents an explicit local user action.
        let interaction = self
            .content
            .record_interaction(
                params.content_id,
                params.kind,
                InteractionProvenance::ExplicitUserAction,
                params.duration_secs,
                params.context,
            )
            .await
            .map_err(map_content_error)?;

        serde_json::to_value(interaction).map_err(|_| IpcError::internal_error())
    }

    fn system_health(&self, params: Value) -> Result<Value, IpcError> {
        let _: EmptyParams = parse_params(params)?;
        serde_json::to_value(self.runtime.health()).map_err(|_| IpcError::internal_error())
    }
}

#[async_trait]
impl super::server::IpcRequestHandler for ContentIpcHandler {
    async fn handle(&self, request: IpcRequest) -> IpcResponse {
        self.dispatch(request).await
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct FeedParams {
    profile_id: Option<Uuid>,
    excluded_content_ids: Vec<Uuid>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ContentGetParams {
    content_id: Uuid,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ContentInteractParams {
    content_id: Uuid,
    kind: InteractionKind,
    #[serde(default)]
    duration_secs: Option<u64>,
    #[serde(default)]
    context: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyParams {}

fn parse_params<T: for<'de> Deserialize<'de>>(params: Value) -> Result<T, IpcError> {
    serde_json::from_value(params)
        .map_err(|error| IpcError::invalid_request(format!("Invalid method parameters: {error}")))
}

fn map_content_error(error: ContentError) -> IpcError {
    match error {
        ContentError::NotFound { .. } => IpcError::new(-32004, "Requested content or profile was not found"),
        ContentError::InvalidContent(message)
        | ContentError::InvalidProfile(message)
        | ContentError::InvalidSource(message)
        | ContentError::Configuration(message) => IpcError::invalid_request(message),
        ContentError::Provider { .. }
        | ContentError::Repository(_)
        | ContentError::InteractionRepository(_)
        | ContentError::ProfileRepository(_)
        | ContentError::Serialization(_) => IpcError::internal_error(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn feed_parameters_default_to_unfiltered_feed() {
        let params: FeedParams = parse_params(json!({})).unwrap();
        assert!(params.profile_id.is_none());
        assert!(params.excluded_content_ids.is_empty());
    }

    #[test]
    fn rejects_unknown_or_malformed_parameters() {
        assert!(parse_params::<ContentGetParams>(json!({
            "content_id": "not-a-uuid"
        })).is_err());
        assert!(parse_params::<ContentGetParams>(json!({
            "content_id": Uuid::new_v4(),
            "unexpected": true
        })).is_err());
        assert!(parse_params::<EmptyParams>(json!({"unexpected": true})).is_err());
    }

    #[test]
    fn interaction_kind_uses_snake_case_wire_names() {
        let params: ContentInteractParams = parse_params(json!({
            "content_id": Uuid::new_v4(),
            "kind": "not_interested"
        })).unwrap();
        assert_eq!(params.kind, InteractionKind::NotInterested);
        assert!(params.duration_secs.is_none());
        assert!(params.context.is_none());
    }

    #[test]
    fn content_errors_are_sanitized_for_ipc() {
        let error = map_content_error(ContentError::Repository(
            "database path and driver details".into()
        ));
        assert_eq!(error.code, -32603);
        assert_eq!(error.message, "Internal service error");
    }
}

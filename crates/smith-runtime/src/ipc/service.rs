//! Lifecycle-managed Unix domain socket server.

use crate::lifecycle::Lifecycle;
use crate::ipc::server::{IpcRequestHandler, UnixIpcServer};
use async_trait::async_trait;
use smith_core::{
    errors::{SmithError, SmithResult},
    logging::HealthStatus,
};
use std::{
    io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{sync::watch, task::JoinHandle};

const IPC_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

struct RunningServer {
    shutdown: watch::Sender<bool>,
    task: JoinHandle<io::Result<()>>,
}

/// Owns the IPC server task and exposes it through the runtime lifecycle API.
///
/// The parent directory must already exist and be owned by the service account.
/// Existing socket paths are never removed or replaced automatically.
pub struct IpcServerService {
    socket_path: PathBuf,
    handler: Arc<dyn IpcRequestHandler>,
    running: Mutex<Option<RunningServer>>,
}

impl IpcServerService {
    /// Create a lifecycle service for the given socket path and request handler.
    pub fn new(
        socket_path: impl Into<PathBuf>,
        handler: Arc<dyn IpcRequestHandler>,
    ) -> Self {
        Self {
            socket_path: socket_path.into(),
            handler,
            running: Mutex::new(None),
        }
    }

    /// Return the configured socket path.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    fn task_is_healthy(&self) -> bool {
        self.running
            .lock()
            .unwrap()
            .as_ref()
            .map(|running| !running.task.is_finished())
            .unwrap_or(false)
    }
}

#[async_trait]
impl Lifecycle for IpcServerService {
    fn name(&self) -> &str {
        "smith-ipc"
    }

    async fn start(&self) -> SmithResult<()> {
        let mut running = self.running.lock().unwrap();
        if running.is_some() {
            return Err(SmithError::runtime(
                "IPC server service is already started",
            ));
        }

        let server = UnixIpcServer::bind(&self.socket_path, Arc::clone(&self.handler))
            .map_err(|error| {
                SmithError::system(format!("failed to bind SMITH IPC socket: {error}"))
            })?;
        let (shutdown, shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(server.run(shutdown_rx));

        *running = Some(RunningServer { shutdown, task });
        Ok(())
    }

    async fn stop(&self) -> SmithResult<()> {
        let Some(running) = self.running.lock().unwrap().take() else {
            return Ok(());
        };

        let _ = running.shutdown.send(true);
        let mut task = running.task;

        match tokio::time::timeout(IPC_SHUTDOWN_TIMEOUT, &mut task).await {
            Ok(Ok(Ok(()))) => Ok(()),
            Ok(Ok(Err(error))) => Err(SmithError::system(format!(
                "SMITH IPC server stopped with an error: {error}"
            ))),
            Ok(Err(error)) => Err(SmithError::system(format!(
                "SMITH IPC server task failed: {error}"
            ))),
            Err(_) => {
                task.abort();
                let _ = task.await;
                Err(SmithError::runtime(
                    "timed out while stopping SMITH IPC server",
                ))
            }
        }
    }

    async fn is_running(&self) -> bool {
        self.task_is_healthy()
    }

    async fn health(&self) -> HealthStatus {
        if self.task_is_healthy() {
            HealthStatus::Healthy
        } else {
            HealthStatus::Unhealthy
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::{IpcRequest, IpcResponse};
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;
    use tokio::net::UnixStream;
    use uuid::Uuid;

    struct TestHandler;

    #[async_trait]
    impl IpcRequestHandler for TestHandler {
        async fn handle(&self, request: IpcRequest) -> IpcResponse {
            IpcResponse::success(request.id, json!({ "ok": true }))
        }
    }

    fn socket_path() -> PathBuf {
        std::env::temp_dir().join(format!(
            "smith-ipc-service-{}-{}.sock",
            std::process::id(),
            Uuid::new_v4()
        ))
    }

    fn service(path: PathBuf) -> IpcServerService {
        IpcServerService::new(path, Arc::new(TestHandler))
    }

    #[tokio::test]
    async fn starts_listening_and_stops_cleanly() {
        let path = socket_path();
        let service = service(path.clone());

        service.start().await.unwrap();
        assert!(service.is_running().await);
        assert_eq!(service.health().await, HealthStatus::Healthy);
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let client = UnixStream::connect(&path).await.unwrap();
        drop(client);

        service.stop().await.unwrap();
        assert!(!service.is_running().await);
        assert_eq!(service.health().await, HealthStatus::Unhealthy);
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn rejects_duplicate_start_without_replacing_server() {
        let path = socket_path();
        let service = service(path.clone());

        service.start().await.unwrap();
        let error = service.start().await.unwrap_err();
        assert!(error.to_string().contains("already started"));
        assert!(service.is_running().await);

        service.stop().await.unwrap();
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn bind_failure_preserves_existing_path() {
        let path = socket_path();
        std::fs::write(&path, b"do not replace").unwrap();
        let service = service(path.clone());

        assert!(service.start().await.is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"do not replace");
        assert!(!service.is_running().await);

        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn stop_is_idempotent() {
        let service = service(socket_path());
        service.stop().await.unwrap();
        service.stop().await.unwrap();
    }
}

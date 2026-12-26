//! Asynchronous newline-delimited JSON transport over a Unix domain socket.

use std::{
    io,
    os::unix::fs::{MetadataExt, PermissionsExt, FileTypeExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use async_trait::async_trait;
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    sync::{Semaphore, watch},
    task::JoinSet,
    time::timeout,
};

use super::protocol::{IpcError, IpcRequest, IpcResponse};

/// Maximum size of one JSON request frame, excluding the newline delimiter.
pub const MAX_IPC_FRAME_BYTES: usize = 1024 * 1024;

/// Maximum number of simultaneously active IPC connections.
pub const MAX_IPC_CONNECTIONS: usize = 64;

/// Maximum time allowed to receive the next complete request frame.
pub const IPC_READ_TIMEOUT: Duration = Duration::from_secs(60);

/// Maximum number of requests accepted on one connection before it is closed.
pub const MAX_IPC_REQUESTS_PER_CONNECTION: usize = 128;

/// Handles validated IPC requests independently of the transport.
#[async_trait]
pub trait IpcRequestHandler: Send + Sync + 'static {
    async fn handle(&self, request: IpcRequest) -> IpcResponse;
}

#[derive(Clone, Copy)]
struct SocketIdentity {
    device: u64,
    inode: u64,
}

fn socket_identity(path: &Path) -> io::Result<SocketIdentity> {
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.file_type().is_socket() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "IPC socket path is not a Unix socket",
        ));
    }

    Ok(SocketIdentity {
        device: metadata.dev(),
        inode: metadata.ino(),
    })
}

fn remove_socket_if_owned(path: &Path, identity: SocketIdentity) {
    let Ok(metadata) = std::fs::symlink_metadata(path) else {
        return;
    };

    if metadata.file_type().is_socket()
        && metadata.dev() == identity.device
        && metadata.ino() == identity.inode
    {
        let _ = std::fs::remove_file(path);
    }
}

/// A local IPC server bound to a Unix domain socket.
pub struct UnixIpcServer {
    listener: UnixListener,
    socket_path: PathBuf,
    socket_identity: SocketIdentity,
    handler: Arc<dyn IpcRequestHandler>,
}

impl UnixIpcServer {
    /// Bind a socket restricted to the current user (mode 0600).
    ///
    /// Existing paths are never removed automatically. This avoids deleting
    /// an arbitrary file or another active service's socket.
    pub fn bind(
        path: impl AsRef<Path>,
        handler: Arc<dyn IpcRequestHandler>,
    ) -> io::Result<Self> {
        let socket_path = path.as_ref().to_path_buf();
        let listener = UnixListener::bind(&socket_path)?;
        let socket_identity = match socket_identity(&socket_path) {
            Ok(identity) => identity,
            Err(error) => {
                drop(listener);
                return Err(error);
            }
        };

        if let Err(error) =
            std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))
        {
            drop(listener);
            remove_socket_if_owned(&socket_path, socket_identity);
            return Err(error);
        }

        Ok(Self {
            listener,
            socket_path,
            socket_identity,
            handler,
        })
    }

    /// Run until the shutdown channel changes or all senders are dropped.
    pub async fn run(self, mut shutdown: watch::Receiver<bool>) -> io::Result<()> {
        let mut connections = JoinSet::new();
        let connection_limit = Arc::new(Semaphore::new(MAX_IPC_CONNECTIONS));

        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                accepted = self.listener.accept() => {
                    let (stream, _) = accepted?;
                    let Ok(permit) = Arc::clone(&connection_limit).try_acquire_owned() else {
                        // Refuse excess clients instead of allowing an unbounded
                        // number of connection tasks to accumulate.
                        drop(stream);
                        continue;
                    };
                    let handler = Arc::clone(&self.handler);
                    connections.spawn(async move {
                        let _permit = permit;
                        if let Err(error) = handle_connection(stream, handler).await {
                            tracing::debug!("SMITH IPC connection closed: {error}");
                        }
                    });
                }
                Some(_) = connections.join_next(), if !connections.is_empty() => {}
            }
        }

        connections.abort_all();
        while connections.join_next().await.is_some() {}
        Ok(())
    }

    /// Return the path this server is bound to.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }
}

impl Drop for UnixIpcServer {
    fn drop(&mut self) {
        // Do not unlink a different socket or regular file that replaced the
        // path after this server bound it.
        remove_socket_if_owned(&self.socket_path, self.socket_identity);
    }
}

async fn handle_connection(
    stream: UnixStream,
    handler: Arc<dyn IpcRequestHandler>,
) -> io::Result<()> {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    for _ in 0..MAX_IPC_REQUESTS_PER_CONNECTION {
        let frame = match timeout(IPC_READ_TIMEOUT, read_frame(&mut reader)).await {
            Ok(result) => result?,
            Err(_) => return Ok(()),
        };
        let Some(frame) = frame else {
            return Ok(());
        };

        let response = match serde_json::from_slice::<IpcRequest>(&frame) {
            Ok(request) => match request.validate() {
                Ok(()) => handler.handle(request).await,
                Err(error) => IpcResponse::failure(
                    Some(request.id),
                    IpcError::invalid_request(error.to_string()),
                ),
            },
            Err(_) => IpcResponse::failure(None, IpcError::parse_error()),
        };

        let mut encoded = serde_json::to_vec(&response)
            .map_err(|error| io::Error::other(format!("serialize IPC response: {error}")))?;
        encoded.push(b'\n');
        write_half.write_all(&encoded).await?;
        write_half.flush().await?;
    }

    Ok(())
}

/// Read one bounded newline-delimited frame without allowing unbounded growth.
async fn read_frame<R>(reader: &mut R) -> io::Result<Option<Vec<u8>>>
where
    R: AsyncBufRead + Unpin,
{
    let mut frame = Vec::new();

    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return if frame.is_empty() {
                Ok(None)
            } else {
                Ok(Some(frame))
            };
        }

        let newline = available.iter().position(|byte| *byte == b'\n');
        let consumed = newline.map_or(available.len(), |index| index + 1);
        let payload_len = if newline.is_some() {
            consumed - 1
        } else {
            consumed
        };

        if frame.len().saturating_add(payload_len) > MAX_IPC_FRAME_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "IPC request exceeds maximum frame size",
            ));
        }

        frame.extend_from_slice(&available[..payload_len]);
        reader.consume(consumed);

        if newline.is_some() {
            if frame.last() == Some(&b'\r') {
                frame.pop();
            }
            if frame.is_empty() {
                continue;
            }
            return Ok(Some(frame));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;


    struct EchoHandler;

    #[async_trait]
    impl IpcRequestHandler for EchoHandler {
        async fn handle(&self, request: IpcRequest) -> IpcResponse {
            IpcResponse::success(
                request.id,
                serde_json::json!({ "method": request.method, "params": request.params }),
            )
        }
    }

    fn test_socket_path(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "smith-ipc-{label}-{}-{}.sock",
            std::process::id(),
            uuid::Uuid::new_v4()
        ))
    }

    async fn read_response(reader: &mut BufReader<tokio::net::unix::OwnedReadHalf>) -> IpcResponse {
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        serde_json::from_str(&line).unwrap()
    }

    #[tokio::test]
    async fn unix_server_dispatches_multiple_requests_and_returns_protocol_errors() {
        let path = test_socket_path("integration");
        let server = UnixIpcServer::bind(&path, Arc::new(EchoHandler)).unwrap();
        let metadata = std::fs::metadata(&path).unwrap();
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server_task = tokio::spawn(server.run(shutdown_rx));

        let stream = UnixStream::connect(&path).await.unwrap();
        let (read_half, mut write_half) = stream.into_split();
        let mut reader = BufReader::new(read_half);

        let first = IpcRequest::new("test.echo", serde_json::json!({ "sequence": 1 }));
        let first_id = first.id;
        let second = IpcRequest::new("test.echo", serde_json::json!({ "sequence": 2 }));
        let second_id = second.id;

        let mut first_frame = serde_json::to_vec(&first).unwrap();
        first_frame.push(b'\\n');
        let mut second_frame = serde_json::to_vec(&second).unwrap();
        second_frame.push(b'\\n');
        write_half.write_all(&first_frame).await.unwrap();
        write_half.write_all(&second_frame).await.unwrap();

        let first_response = read_response(&mut reader).await;
        let second_response = read_response(&mut reader).await;
        assert_eq!(first_response.id, Some(first_id));
        assert_eq!(first_response.result.unwrap()["params"]["sequence"], 1);
        assert_eq!(second_response.id, Some(second_id));
        assert_eq!(second_response.result.unwrap()["params"]["sequence"], 2);

        write_half.write_all(b"{invalid json}\\n").await.unwrap();
        let malformed = read_response(&mut reader).await;
        assert_eq!(malformed.id, None);
        assert_eq!(malformed.error.unwrap().code, -32700);

        let mut unsupported = IpcRequest::new("test.echo", serde_json::json!({}));
        unsupported.version = super::super::protocol::IPC_PROTOCOL_VERSION + 1;
        let unsupported_id = unsupported.id;
        let mut frame = serde_json::to_vec(&unsupported).unwrap();
        frame.push(b'\\n');
        write_half.write_all(&frame).await.unwrap();
        let invalid_version = read_response(&mut reader).await;
        assert_eq!(invalid_version.id, Some(unsupported_id));
        assert_eq!(invalid_version.error.unwrap().code, -32600);

        shutdown_tx.send(true).unwrap();
        server_task.await.unwrap().unwrap();
        drop(write_half);
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn reads_multiple_frames_and_skips_blank_lines() {
        let (mut writer, reader) = tokio::io::duplex(128);
        writer.write_all(b"\nfirst\r\nsecond\n").await.unwrap();
        drop(writer);

        let mut reader = BufReader::new(reader);
        assert_eq!(read_frame(&mut reader).await.unwrap(), Some(b"first".to_vec()));
        assert_eq!(read_frame(&mut reader).await.unwrap(), Some(b"second".to_vec()));
        assert_eq!(read_frame(&mut reader).await.unwrap(), None);
    }

    #[tokio::test]
    async fn rejects_oversized_frame() {
        let (mut writer, reader) = tokio::io::duplex(MAX_IPC_FRAME_BYTES + 8);
        let oversized = vec![b'x'; MAX_IPC_FRAME_BYTES + 1];
        writer.write_all(&oversized).await.unwrap();

        let mut reader = BufReader::new(reader);
        let error = read_frame(&mut reader).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn socket_cleanup_does_not_remove_a_replacement_file() {
        let path = std::env::temp_dir().join(format!(
            "smith-ipc-cleanup-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let identity = socket_identity(&path).unwrap();
        drop(listener);

        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, b"replacement").unwrap();

        remove_socket_if_owned(&path, identity);
        assert_eq!(std::fs::read(&path).unwrap(), b"replacement");
        std::fs::remove_file(path).unwrap();
    }
}

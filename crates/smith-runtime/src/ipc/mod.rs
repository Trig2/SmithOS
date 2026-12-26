//! Reusable local IPC boundary for SMITH runtime services.
//!
//! The protocol is transport-neutral; the initial transport is a
//! permission-restricted Unix domain socket using newline-delimited JSON.

pub mod protocol;
#[cfg(unix)]
pub mod service;
#[cfg(unix)]
pub mod content_handler;
#[cfg(unix)]
pub mod server;

pub use protocol::{
    IPC_PROTOCOL_VERSION, IpcError, IpcProtocolError, IpcRequest, IpcResponse,
};
#[cfg(unix)]
pub use content_handler::ContentIpcHandler;
#[cfg(unix)]
pub use server::{IpcRequestHandler, MAX_IPC_FRAME_BYTES, UnixIpcServer};
#[cfg(unix)]
pub use service::IpcServerService;

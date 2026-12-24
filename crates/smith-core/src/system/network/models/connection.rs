//! Network connection models.
//! Read-only snapshots of active sockets and connections.
//! No application payload data is collected or exposed.

use crate::system::network::models::address::AddrFamily;
use serde::{Deserialize, Serialize};

/// Socket transport kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum SocketKind {
    #[default]
    Tcp,
    Udp,
}

/// TCP connection state (from `/proc/net/tcp{,6}` `st` field).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum TcpState {
    #[default]
    Unknown,
    Established,
    SynSent,
    SynRecv,
    FinWait1,
    FinWait2,
    TimeWait,
    Close,
    CloseWait,
    LastAck,
    Listen,
    Closing,
}

impl TcpState {
    /// Parse the hex state byte from `/proc/net/tcp{,6}`.
    pub fn from_hex(st: &str) -> Self {
        match u8::from_str_radix(st.trim(), 16).unwrap_or(0) {
            0x01 => TcpState::Established,
            0x02 => TcpState::SynSent,
            0x03 => TcpState::SynRecv,
            0x04 => TcpState::FinWait1,
            0x05 => TcpState::FinWait2,
            0x06 => TcpState::TimeWait,
            0x07 => TcpState::Close,
            0x08 => TcpState::CloseWait,
            0x09 => TcpState::LastAck,
            0x0A => TcpState::Listen,
            0x0B => TcpState::Closing,
            _ => TcpState::Unknown,
        }
    }

    /// Whether the socket is listening for incoming connections.
    pub fn is_listening(self) -> bool {
        self == TcpState::Listen
    }

    /// Whether this is a TCP state at all.
    pub fn is_tcp(self) -> bool {
        !matches!(self, TcpState::Unknown)
    }
}

/// Generalized connection state shared across TCP and UDP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ConnectionState {
    #[default]
    Unknown,
    Established,
    Listening,
    Connecting,
    Closing,
    Closed,
}

impl ConnectionState {
    /// Whether the connection/socket is accepting new connections.
    pub fn is_listening(self) -> bool {
        self == ConnectionState::Listening
    }
}

/// A network connection or socket endpoint.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetworkConnection {
    /// Socket transport kind.
    pub kind: SocketKind,
    /// Connection state.
    pub state: ConnectionState,
    /// Raw TCP state where applicable.
    pub tcp_state: Option<TcpState>,
    /// Local IP address.
    pub local_address: String,
    /// Local port.
    pub local_port: u16,
    /// Remote IP address, if connected.
    pub remote_address: Option<String>,
    /// Remote port, if connected.
    pub remote_port: Option<u16>,
    /// Socket inode, used to associate with a process.
    pub inode: Option<u64>,
    /// Owning process ID, where accessible.
    pub pid: Option<u32>,
    /// Owning process name, where accessible.
    pub process_name: Option<String>,
    /// Address family.
    pub family: AddrFamily,
}

impl NetworkConnection {
    /// Whether this socket is listening.
    pub fn is_listening(&self) -> bool {
        self.state.is_listening()
    }

    /// Whether this is an established connection (not listening).
    pub fn is_established(&self) -> bool {
        matches!(self.state, ConnectionState::Established)
    }

    /// The local endpoint as `address:port`.
    pub fn local_endpoint(&self) -> String {
        format!("{}:{}", self.local_address, self.local_port)
    }

    /// The remote endpoint as `address:port`, when connected.
    pub fn remote_endpoint(&self) -> Option<String> {
        match (&self.remote_address, self.remote_port) {
            (Some(addr), Some(port)) => Some(format!("{}:{}", addr, port)),
            _ => None,
        }
    }

    /// Whether process ownership could be determined.
    pub fn has_process_info(&self) -> bool {
        self.pid.is_some()
    }
}

impl From<TcpState> for ConnectionState {
    fn from(s: TcpState) -> Self {
        match s {
            TcpState::Listen => ConnectionState::Listening,
            TcpState::Established => ConnectionState::Established,
            TcpState::SynSent | TcpState::SynRecv => ConnectionState::Connecting,
            TcpState::FinWait1
            | TcpState::FinWait2
            | TcpState::LastAck
            | TcpState::Closing
            | TcpState::CloseWait => ConnectionState::Closing,
            TcpState::Close | TcpState::TimeWait => ConnectionState::Closed,
            TcpState::Unknown => ConnectionState::Unknown,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_state_from_hex() {
        assert_eq!(TcpState::from_hex("0A"), TcpState::Listen);
        assert_eq!(TcpState::from_hex("01"), TcpState::Established);
        assert_eq!(TcpState::from_hex("06"), TcpState::TimeWait);
        assert!(matches!(TcpState::from_hex("FF"), TcpState::Unknown));
    }

    #[test]
    fn tcp_state_is_listening() {
        assert!(TcpState::Listen.is_listening());
        assert!(!TcpState::Established.is_listening());
    }

    #[test]
    fn from_tcp_state_listening() {
        assert_eq!(
            ConnectionState::from(TcpState::Listen),
            ConnectionState::Listening
        );
        assert_eq!(
            ConnectionState::from(TcpState::Established),
            ConnectionState::Established
        );
    }

    #[test]
    fn connection_endpoints() {
        let c = NetworkConnection {
            kind: SocketKind::Tcp,
            state: ConnectionState::Established,
            tcp_state: Some(TcpState::Established),
            local_address: "192.168.1.5".into(),
            local_port: 45678,
            remote_address: Some("10.0.0.1".into()),
            remote_port: Some(443),
            inode: Some(12345),
            pid: Some(777),
            process_name: Some("browser".into()),
            family: AddrFamily::IPv4,
        };
        assert!(c.is_established());
        assert!(c.has_process_info());
        assert_eq!(c.local_endpoint(), "192.168.1.5:45678");
        assert_eq!(c.remote_endpoint(), Some("10.0.0.1:443".into()));
    }

    #[test]
    fn listening_udp_no_remote() {
        let c = NetworkConnection {
            kind: SocketKind::Udp,
            state: ConnectionState::Listening,
            tcp_state: None,
            local_address: "0.0.0.0".into(),
            local_port: 53,
            remote_address: None,
            remote_port: None,
            inode: Some(1),
            pid: None,
            process_name: None,
            family: AddrFamily::IPv4,
        };
        assert!(c.is_listening());
        assert!(!c.is_established());
        assert!(!c.has_process_info());
        assert!(c.remote_endpoint().is_none());
    }
}

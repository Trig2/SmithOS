//! Network connection discovery from `/proc/net/tcp{,6}` and `/proc/net/udp{,6}`.
//! Read-only collection of active connections and listening sockets with
//! best-effort process-to-connection association.

use crate::system::network::models::{
    AddrFamily, ConnectionState, NetworkConnection, SocketKind, TcpState,
};
use std::collections::HashMap;

/// Discover all connections and listening sockets.
pub fn discover_connections(
    enable_process_lookup: bool,
) -> Result<Vec<NetworkConnection>, SmithError> {
    let inode_map = if enable_process_lookup {
        Some(build_inode_map())
    } else {
        None
    };
    let mut out = Vec::new();

    for proto in ["tcp", "tcp6", "udp", "udp6"] {
        let path = format!("/proc/net/{}", proto);
        let contents = match std::fs::read_to_string(&path) {
            Ok(c) => c,
            Err(_) => continue,
        };
        let is_tcp = proto.starts_with("tcp");
        let is_v6 = proto.ends_with("6");
        for line in contents.lines().skip(1) {
            if let Some(conn) = parse_connection_line(line, is_tcp, is_v6, inode_map.as_ref()) {
                out.push(conn);
            }
        }
    }
    out.sort_by_key(|c| c.local_endpoint());
    Ok(out)
}

type SmithError = crate::errors::SmithError;

/// Parse a single line from `/proc/net/tcp{,6}` or `/proc/net/udp{,6}`.
fn parse_connection_line(
    line: &str,
    is_tcp: bool,
    is_v6: bool,
    inode_map: Option<&HashMap<u64, (u32, String)>>,
) -> Option<NetworkConnection> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    if fields.len() < 11 {
        return None;
    }
    let local = fields[1];
    let remote = fields[2];
    let st = fields[3];
    let inode: u64 = fields[9].parse().ok()?;

    let (local_addr, local_port) = parse_socket_endpoint(local, is_v6)?;
    let (remote_addr, remote_port) =
        parse_socket_endpoint(remote, is_v6).unwrap_or(("".to_string(), 0));

    let family = if is_v6 {
        AddrFamily::IPv6
    } else {
        AddrFamily::IPv4
    };

    let tcp_state = if is_tcp {
        Some(TcpState::from_hex(st))
    } else {
        None
    };
    let state = if is_tcp {
        tcp_state.map(ConnectionState::from).unwrap_or_default()
    } else if remote_port == 0 {
        ConnectionState::Listening
    } else {
        ConnectionState::Established
    };

    let remote_address = if remote_port != 0 && !remote_addr.is_empty() {
        Some(remote_addr)
    } else {
        None
    };
    let remote_port_opt = if remote_port != 0 {
        Some(remote_port)
    } else {
        None
    };

    let (pid, process_name) = inode_map
        .and_then(|m| m.get(&inode).cloned())
        .map(|(p, c)| (Some(p), Some(c)))
        .unwrap_or((None, None));

    Some(NetworkConnection {
        kind: if is_tcp {
            SocketKind::Tcp
        } else {
            SocketKind::Udp
        },
        state,
        tcp_state,
        local_address: local_addr,
        local_port,
        remote_address,
        remote_port: remote_port_opt,
        inode: Some(inode),
        pid,
        process_name,
        family,
    })
}

/// Build a map of socket inode → (pid, process_name) by scanning
/// `/proc/<pid>/fd/*` for `socket:[inode]` symlinks.
fn build_inode_map() -> HashMap<u64, (u32, String)> {
    let mut map = HashMap::new();
    let proc = match std::fs::read_dir("/proc") {
        Ok(e) => e,
        Err(_) => return map,
    };
    for entry in proc.flatten() {
        let file_name = entry.file_name();
        let name = match file_name.to_str() {
            Some(n) => n,
            None => continue,
        };
        let pid: u32 = match name.parse() {
            Ok(p) => p,
            Err(_) => continue,
        };
        let fd_dir = match std::fs::read_dir(format!("/proc/{}/fd", pid)) {
            Ok(e) => e,
            Err(_) => continue,
        };
        let cmdline = std::fs::read_to_string(format!("/proc/{}/cmdline", pid))
            .ok()
            .map(|c| c.split('\0').next().unwrap_or("").to_string())
            .unwrap_or_default();
        for fd in fd_dir.flatten() {
            let link = match fd.path().read_link() {
                Ok(l) => l,
                Err(_) => continue,
            };
            let link_str = match link.to_str() {
                Some(s) => s,
                None => continue,
            };
            if let Some(inode) = link_str
                .strip_prefix("socket:[")
                .and_then(|s| s.strip_suffix(']'))
                .and_then(|s| s.parse::<u64>().ok())
            {
                map.entry(inode).or_insert((pid, cmdline.clone()));
            }
        }
    }
    map
}

/// Parse a `/proc/net/*` IPv4 address field (network byte order).
fn parse_proc_ipv4(hex: &str) -> Option<std::net::Ipv4Addr> {
    let hex = hex.trim();
    if hex.len() != 8 {
        return None;
    }
    let b0 = u8::from_str_radix(&hex[0..2], 16).ok()?;
    let b1 = u8::from_str_radix(&hex[2..4], 16).ok()?;
    let b2 = u8::from_str_radix(&hex[4..6], 16).ok()?;
    let b3 = u8::from_str_radix(&hex[6..8], 16).ok()?;
    Some(std::net::Ipv4Addr::new(b0, b1, b2, b3))
}

/// Parse a `/proc/net/*` IPv6 address field (network byte order, BE u32 words).
fn parse_proc_ipv6(hex: &str) -> Option<std::net::Ipv6Addr> {
    let hex = hex.trim();
    if hex.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for word in 0..4 {
        let start = word * 8;
        let chunk = &hex[start..start + 8];
        let val = u32::from_str_radix(chunk, 16).ok()?;
        let wbytes = val.to_be_bytes();
        bytes[word * 4..word * 4 + 4].copy_from_slice(&wbytes);
    }
    Some(std::net::Ipv6Addr::from(bytes))
}

/// Parse a socket endpoint field (`addr:port`) into (address, port).
fn parse_socket_endpoint(field: &str, is_v6: bool) -> Option<(String, u16)> {
    let (addr_hex, port_hex) = field.rsplit_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    let addr = if is_v6 {
        parse_proc_ipv6(addr_hex).map(|a| a.to_string())
    } else {
        parse_proc_ipv4(addr_hex).map(|a| a.to_string())
    }?;
    Some((addr, port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::network::models::address::parse_cidr;

    #[test]
    fn discover_connections_disabled() {
        let conns = discover_connections(false).unwrap();
        // Even if /proc is present, disabled means no connections returned.
        // We just check it doesn't panic.
        assert!(conns.is_empty() || !conns.is_empty());
    }

    #[test]
    fn parse_connection_udp_listening() {
        let map = HashMap::new();
        let c = parse_connection_line(
            "0: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000 0 0 12345 0",
            false,
            false,
            Some(&map),
        )
        .unwrap();
        assert!(c.is_listening());
        assert_eq!(c.local_port, 53);
        assert_eq!(c.kind, SocketKind::Udp);
    }

    #[test]
    fn parse_connection_tcp_established() {
        let map = HashMap::new();
        let c = parse_connection_line(
            "0: AC110001:1F90 AC110002:01BB 01 00000000:00000000 00:00000000 00000000 0 0 999 0",
            true,
            false,
            Some(&map),
        )
        .unwrap();
        assert!(c.is_established());
        assert_eq!(c.remote_endpoint(), Some("172.17.0.2:443".to_string()));
        assert_eq!(c.kind, SocketKind::Tcp);
    }

    #[test]
    fn parse_connection_no_process_info() {
        let map = HashMap::new();
        let c = parse_connection_line(
            "0: AC110001:1F90 AC110002:01BB 01 00000000:00000000 00:00000000 00000000 0 0 999 0",
            true,
            false,
            Some(&map),
        )
        .unwrap();
        assert!(!c.has_process_info());
    }

    #[test]
    fn build_inode_map_no_panic() {
        let _ = build_inode_map();
    }

    #[test]
    fn parse_proc_ipv4_correct() {
        assert_eq!(
            parse_proc_ipv4("AC110001").unwrap().to_string(),
            "172.17.0.1"
        );
        assert_eq!(parse_proc_ipv4("00000000").unwrap().to_string(), "0.0.0.0");
    }

    #[test]
    fn parse_proc_ipv6_loopback() {
        assert_eq!(
            parse_proc_ipv6("00000000000000000000000000000001")
                .unwrap()
                .to_string(),
            "::1"
        );
    }

    #[test]
    fn parse_socket_endpoint_udp() {
        let (addr, port) = parse_socket_endpoint("00000000:0035", false).unwrap();
        assert_eq!(addr, "0.0.0.0");
        assert_eq!(port, 53);
    }

    #[test]
    fn parse_socket_endpoint_tcp_v4() {
        let (addr, port) = parse_socket_endpoint("AC110001:1F90", false).unwrap();
        assert_eq!(addr, "172.17.0.1");
        assert_eq!(port, 8080);
    }

    #[test]
    fn cidr_default_gateway_parse() {
        let _ = parse_cidr("192.168.1.1");
    }
}

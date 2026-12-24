//! Netlink socket handling for nftables inspection.
//! Read-only: never modifies firewall rules or configuration.
//! Uses RAII for automatic socket cleanup on all paths.

use libc::{c_int, c_void};

/// Netlink protocol family.
pub const AF_NETLINK: c_int = 16;
/// Netfilter netlink subsystem.
pub const NETLINK_NETFILTER: c_int = 12;
/// nftables subsystem within netfilter.
pub const NFNL_SUBSYS_NFTABLES: c_int = 13;

/// Default receive buffer size.
pub const RECV_BUF_SIZE: usize = 65536;
/// Default poll timeout in milliseconds.
pub const POLL_TIMEOUT_MS: i32 = 1000;

// Netlink message flags
pub const NLM_F_REQUEST: u16 = 0x1;
pub const NLM_F_MULTI: u16 = 0x2;
pub const NLM_F_ACK: u16 = 0x4;
pub const NLM_F_ECHO: u16 = 0x8;
pub const NLM_F_DUMP: u16 = 0x300;
pub const NLM_F_ROOT: u16 = 0x100;
pub const NLM_F_MATCH: u16 = 0x200;

/// Socket address for netlink.
#[repr(C)]
pub struct SockAddrNl {
    nl_family: u16,
    nl_pad: u16,
    nl_pid: u32,
    nl_groups: u32,
}

/// RAII wrapper for a Netlink socket file descriptor.
pub struct NetlinkSocket {
    fd: c_int,
}

impl NetlinkSocket {
    /// Create a new NETLINK_NETFILTER socket.
    pub fn new() -> std::io::Result<Self> {
        let fd = unsafe {
            libc::socket(
                AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                NETLINK_NETFILTER,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self { fd })
    }

    /// Send a netlink message to the kernel.
    pub fn send(&self, buf: &[u8]) -> std::io::Result<usize> {
        let addr = SockAddrNl {
            nl_family: AF_NETLINK as u16,
            nl_pad: 0,
            nl_pid: 0,
            nl_groups: 0,
        };
        let result = unsafe {
            libc::sendto(
                self.fd,
                buf.as_ptr() as *const c_void,
                buf.len(),
                0,
                &addr as *const SockAddrNl as *const libc::sockaddr,
                std::mem::size_of::<SockAddrNl>() as libc::socklen_t,
            )
        };
        if result < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(result as usize)
    }

    /// Receive data from the netlink socket.
    pub fn recv(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        let result = unsafe { libc::recv(self.fd, buf.as_mut_ptr() as *mut c_void, buf.len(), 0) };
        if result < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(result as usize)
    }

    /// Poll for readability on the socket.
    pub fn poll(&self, timeout_ms: i32) -> std::io::Result<i32> {
        let mut pollfd = libc::pollfd {
            fd: self.fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let result = unsafe { libc::poll(&mut pollfd, 1, timeout_ms) };
        if result < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if result > 0 && pollfd.revents & libc::POLLIN == 0 {
            return Err(std::io::Error::other(format!(
                "Netlink socket poll reported non-readable events: {:#x}",
                pollfd.revents
            )));
        }
        Ok(result)
    }
}

impl Drop for NetlinkSocket {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe { libc::close(self.fd) };
        }
    }
}

/// Convert an errno-like raw error code to an nftables outcome.
pub fn errno_to_outcome(
    raw_errno: Option<i32>,
) -> crate::system::security::firewall::nftables::models::NftablesNetlinkOutcome {
    match raw_errno {
        Some(libc::EPERM) | Some(libc::EACCES) => {
            crate::system::security::firewall::nftables::models::NftablesNetlinkOutcome::PermissionDenied
        }
        Some(libc::EAFNOSUPPORT) | Some(libc::EINVAL) => {
            crate::system::security::firewall::nftables::models::NftablesNetlinkOutcome::KernelUnavailable
        }
        Some(libc::ENOENT) => {
            crate::system::security::firewall::nftables::models::NftablesNetlinkOutcome::NoRuleset
        }
        _ => crate::system::security::firewall::nftables::models::NftablesNetlinkOutcome::InspectionFailed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socket_constants_defined() {
        assert_eq!(AF_NETLINK, 16);
        assert_eq!(NETLINK_NETFILTER, 12);
        assert_eq!(NFNL_SUBSYS_NFTABLES, 13);
        assert_eq!(RECV_BUF_SIZE, 65536);
        assert_eq!(POLL_TIMEOUT_MS, 1000);
    }
}

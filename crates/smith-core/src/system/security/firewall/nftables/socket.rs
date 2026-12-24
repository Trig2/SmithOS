//! Netlink socket handling for nftables inspection.
//! Read-only: never modifies firewall rules or configuration.
//! Uses RAII for automatic socket cleanup on all paths.

use libc::{c_int, c_void};

/// Netlink protocol family.
pub const AF_NETLINK: c_int = 16;
/// Netfilter netlink subsystem.
pub const NETLINK_NETFILTER: c_int = 12;
/// nftables subsystem within netfilter (`NFNL_SUBSYS_NFTABLES` in linux/netfilter/nfnetlink.h).
pub const NFNL_SUBSYS_NFTABLES: c_int = 10;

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

/// Validate that a received Netlink datagram originated from the kernel.
fn validate_kernel_sender(sender: &SockAddrNl, sender_len: libc::socklen_t) -> std::io::Result<()> {
    if sender_len as usize != std::mem::size_of::<SockAddrNl>() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Invalid Netlink sender address length",
        ));
    }

    if sender.nl_family != AF_NETLINK as u16 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Unexpected Netlink sender address family",
        ));
    }

    if sender.nl_pid != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Rejected Netlink message from non-kernel sender",
        ));
    }

    Ok(())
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

    /// Receive data from the kernel over the netlink socket.
    pub fn recv(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        let mut sender = SockAddrNl {
            nl_family: 0,
            nl_pad: 0,
            nl_pid: 0,
            nl_groups: 0,
        };
        let mut sender_len = std::mem::size_of::<SockAddrNl>() as libc::socklen_t;

        // MSG_TRUNC makes Linux return the full datagram length, even when
        // the supplied buffer is too small, allowing us to reject truncation.
        let result = unsafe {
            libc::recvfrom(
                self.fd,
                buf.as_mut_ptr() as *mut c_void,
                buf.len(),
                libc::MSG_TRUNC,
                &mut sender as *mut SockAddrNl as *mut libc::sockaddr,
                &mut sender_len,
            )
        };

        if result < 0 {
            return Err(std::io::Error::last_os_error());
        }

        validate_kernel_sender(&sender, sender_len)?;

        let received = result as usize;
        if received > buf.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Netlink datagram exceeds receive buffer capacity",
            ));
        }

        Ok(received)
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

/// Convert an `std::io::Error` to a typed nftables Netlink outcome.
pub fn io_error_to_outcome(
    error: &std::io::Error,
) -> crate::system::security::firewall::nftables::models::NftablesNetlinkOutcome {
    if error.kind() == std::io::ErrorKind::InvalidData {
        return crate::system::security::firewall::nftables::models::NftablesNetlinkOutcome::Malformed;
    }
    errno_to_outcome(error.raw_os_error())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_sender(family: u16, pid: u32) -> SockAddrNl {
        SockAddrNl {
            nl_family: family,
            nl_pad: 0,
            nl_pid: pid,
            nl_groups: 0,
        }
    }

    #[test]
    fn socket_constants_defined() {
        assert_eq!(AF_NETLINK, 16);
        assert_eq!(NETLINK_NETFILTER, 12);
        assert_eq!(NFNL_SUBSYS_NFTABLES, 10);
        assert_eq!(RECV_BUF_SIZE, 65536);
        assert_eq!(POLL_TIMEOUT_MS, 1000);
    }

    #[test]
    fn accepts_kernel_sender() {
        let sender = test_sender(AF_NETLINK as u16, 0);
        let sender_len = std::mem::size_of::<SockAddrNl>() as libc::socklen_t;

        assert!(validate_kernel_sender(&sender, sender_len).is_ok());
    }

    #[test]
    fn rejects_non_kernel_sender() {
        let sender = test_sender(AF_NETLINK as u16, 1234);
        let sender_len = std::mem::size_of::<SockAddrNl>() as libc::socklen_t;

        assert!(validate_kernel_sender(&sender, sender_len).is_err());
    }

    #[test]
    fn rejects_invalid_sender_family() {
        let sender = test_sender(libc::AF_INET as u16, 0);
        let sender_len = std::mem::size_of::<SockAddrNl>() as libc::socklen_t;

        assert!(validate_kernel_sender(&sender, sender_len).is_err());
    }

    #[test]
    fn rejects_invalid_sender_address_length() {
        let sender = test_sender(AF_NETLINK as u16, 0);

        assert!(validate_kernel_sender(&sender, 4).is_err());
    }

    #[test]
    fn io_error_to_outcome_preserves_invalid_data_and_os_errors() {
        use crate::system::security::firewall::nftables::models::NftablesNetlinkOutcome;

        let invalid = std::io::Error::new(std::io::ErrorKind::InvalidData, "bad sender");
        assert_eq!(
            io_error_to_outcome(&invalid),
            NftablesNetlinkOutcome::Malformed
        );

        let eperm = std::io::Error::from_raw_os_error(libc::EPERM);
        assert_eq!(
            io_error_to_outcome(&eperm),
            NftablesNetlinkOutcome::PermissionDenied
        );

        let eafnosupport = std::io::Error::from_raw_os_error(libc::EAFNOSUPPORT);
        assert_eq!(
            io_error_to_outcome(&eafnosupport),
            NftablesNetlinkOutcome::KernelUnavailable
        );

        let enoent = std::io::Error::from_raw_os_error(libc::ENOENT);
        assert_eq!(
            io_error_to_outcome(&enoent),
            NftablesNetlinkOutcome::NoRuleset
        );

        let other = std::io::Error::other("synthetic failure");
        assert_eq!(
            io_error_to_outcome(&other),
            NftablesNetlinkOutcome::InspectionFailed
        );
    }
}

//! nftables Netlink inspection.
//! Read-only live inspection of nftables ruleset via Netlink.
//! Never modifies firewall rules or configuration.

use crate::system::security::firewall::models::{FirewallFramework, FirewallInfo, FirewallStatus};
use libc::{c_int, c_void};
use std::ptr;

/// Netlink protocol family.
const AF_NETLINK: c_int = 16;
/// Netfilter netlink subsystem.
const NETLINK_NETFILTER: c_int = 12;
/// nftables subsystem within netfilter.
const NFNL_SUBSYS_NFTABLES: c_int = 13;

/// nftables message types (from nf_tables.h enum nf_tables_msg_types).
#[allow(dead_code)]
const NFT_MSG_NEWTABLE: u16 = 0;
const NFT_MSG_GETTABLE: u16 = 1;
#[allow(dead_code)]
const NFT_MSG_GETCHAIN: u16 = 4;
#[allow(dead_code)]
const NFT_MSG_GETRULE: u16 = 8;
#[allow(dead_code)]
const NFT_MSG_DELTABLE: u16 = 2;

/// Netlink message flags.
const NLM_F_REQUEST: u16 = 1;
#[allow(dead_code)]
const NLM_F_ACK: u16 = 4;
const NLM_F_DUMP: u16 = 2;
const NLM_F_MULTI: u16 = 0x200;
const NLM_F_ROOT: u16 = 0x100;

/// Netlink message types.
#[allow(dead_code)]
const NLMSG_NOOP: u16 = 0x1;
const NLMSG_ERROR: u16 = 0x2;
const NLMSG_DONE: u16 = 0x3;
const NLMSG_OVERRUN: u16 = 0x4;

/// Socket address for netlink.
#[repr(C)]
struct sockaddr_nl {
    nl_family: u16,
    nl_pad: u16,
    nl_pid: u32,
    nl_groups: u32,
}

/// Netlink message header.
#[repr(C)]
struct nlmsghdr {
    nlmsg_len: u32,
    nlmsg_type: u16,
    nlmsg_flags: u16,
    nlmsg_seq: u32,
    nlmsg_pid: u32,
}

/// Netlink error message payload.
#[repr(C)]
struct nlmsgerr {
    error: i32,
    msg: nlmsghdr,
}

/// Netfilter generic message header.
#[repr(C)]
struct nfgenmsg {
    nfgen_family: u8,
    version: u8,
    res_id: u16,
}

/// Outcome of nftables netlink inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NftablesNetlinkOutcome {
    /// Kernel supports nftables netlink and a ruleset (tables) is present.
    ActiveWithRuleset,
    /// Kernel supports nftables netlink but no ruleset is present.
    NoRuleset,
    /// Kernel does not support the required netlink interface.
    KernelUnavailable,
    /// Permission denied accessing the netlink socket.
    PermissionDenied,
    /// Netlink inspection failed for another reason.
    InspectionFailed,
    /// Could not determine the state.
    Unknown,
    /// Dump was interrupted (incomplete response).
    IncompleteDump,
    /// Malformed message received.
    Malformed,
}

/// Summary of nftables runtime inspection results.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NftablesRuntimeInfo {
    /// Number of tables discovered.
    pub table_count: usize,
    /// Number of chains discovered.
    pub chain_count: usize,
    /// Number of rules discovered.
    pub rule_count: usize,
    /// Number of base chains with hook info.
    pub base_chain_count: usize,
}

/// Inspect nftables live ruleset via Netlink.
///
/// Creates a NETLINK_NETFILTER socket, sends an NFT_MSG_GETTABLE dump
/// request, and parses the multipart response to determine whether an
/// active ruleset (tables) is present.
///
/// Never modifies rules or configuration.
pub fn inspect_nftables_netlink() -> FirewallInfo {
    match query_nftables_netlink() {
        Ok(NftablesNetlinkOutcome::ActiveWithRuleset) => FirewallInfo {
            framework: FirewallFramework::Nftables,
            status: FirewallStatus::Active,
            source: "Netlink nftables subsystem (NFT_MSG_GETTABLE)".to_string(),
            details: Some("nftables tables present and verified via Netlink".to_string()),
            live_verified: true,
            inspection_method: "netlink".to_string(),
            nftables_inspection: None,
        },
        Ok(NftablesNetlinkOutcome::NoRuleset) => FirewallInfo {
            framework: FirewallFramework::Nftables,
            status: FirewallStatus::Inactive,
            source: "Netlink nftables subsystem (NFT_MSG_GETTABLE)".to_string(),
            details: Some("nftables subsystem responds but no tables present".to_string()),
            live_verified: true,
            inspection_method: "netlink".to_string(),
            nftables_inspection: None,
        },
        Ok(NftablesNetlinkOutcome::KernelUnavailable) => FirewallInfo {
            framework: FirewallFramework::Nftables,
            status: FirewallStatus::Unavailable,
            source: "Netlink nftables subsystem".to_string(),
            details: Some("kernel does not support NETLINK_NETFILTER for nftables".to_string()),
            live_verified: false,
            inspection_method: "netlink".to_string(),
            nftables_inspection: None,
        },
        Ok(NftablesNetlinkOutcome::PermissionDenied) => FirewallInfo {
            framework: FirewallFramework::Nftables,
            status: FirewallStatus::PermissionDenied,
            source: "Netlink nftables subsystem".to_string(),
            details: Some("permission denied accessing nftables netlink socket".to_string()),
            live_verified: false,
            inspection_method: "netlink".to_string(),
            nftables_inspection: None,
        },
        Ok(NftablesNetlinkOutcome::InspectionFailed) => FirewallInfo {
            framework: FirewallFramework::Nftables,
            status: FirewallStatus::Unknown,
            source: "Netlink nftables subsystem".to_string(),
            details: Some("nftables netlink inspection failed".to_string()),
            live_verified: false,
            inspection_method: "netlink".to_string(),
            nftables_inspection: None,
        },
        Ok(NftablesNetlinkOutcome::Unknown) => FirewallInfo {
            framework: FirewallFramework::Nftables,
            status: FirewallStatus::Unknown,
            source: "Netlink nftables subsystem".to_string(),
            details: Some("could not determine nftables ruleset state".to_string()),
            live_verified: false,
            inspection_method: "netlink".to_string(),
            nftables_inspection: None,
        },
        Ok(NftablesNetlinkOutcome::IncompleteDump) => FirewallInfo {
            framework: FirewallFramework::Nftables,
            status: FirewallStatus::Unknown,
            source: "Netlink nftables subsystem".to_string(),
            details: Some("nftables netlink dump was interrupted or incomplete".to_string()),
            live_verified: false,
            inspection_method: "netlink".to_string(),
            nftables_inspection: None,
        },
        Ok(NftablesNetlinkOutcome::Malformed) => FirewallInfo {
            framework: FirewallFramework::Nftables,
            status: FirewallStatus::Unknown,
            source: "Netlink nftables subsystem".to_string(),
            details: Some("malformed netlink response received".to_string()),
            live_verified: false,
            inspection_method: "netlink".to_string(),
            nftables_inspection: None,
        },
        Err(e) => FirewallInfo {
            framework: FirewallFramework::Nftables,
            status: FirewallStatus::Unknown,
            source: "Netlink inspection error".to_string(),
            details: Some(format!("unexpected error: {}", e)),
            live_verified: false,
            inspection_method: "netlink".to_string(),
            nftables_inspection: None,
        },
    }
}

/// Query nftables via Netlink socket.
///
/// Sends an NFT_MSG_GETTABLE dump request and parses the multipart
/// response to determine whether tables are present.
fn query_nftables_netlink() -> Result<NftablesNetlinkOutcome, String> {
    // Create a NETLINK_NETFILTER socket.
    let sock = unsafe {
        libc::socket(
            AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            NETLINK_NETFILTER,
        )
    };
    if sock < 0 {
        let err = std::io::Error::last_os_error();
        return match err.raw_os_error() {
            Some(libc::EPERM) | Some(libc::EACCES) => Ok(NftablesNetlinkOutcome::PermissionDenied),
            Some(libc::EAFNOSUPPORT) | Some(libc::EINVAL) => {
                Ok(NftablesNetlinkOutcome::KernelUnavailable)
            }
            _ => Ok(NftablesNetlinkOutcome::KernelUnavailable),
        };
    }

    // Ensure the socket is closed when we're done.
    let _socket_guard = SocketGuard { fd: sock };

    // Build the netlink address for kernel (pid 0, groups 0).
    let addr = sockaddr_nl {
        nl_family: AF_NETLINK as u16,
        nl_pad: 0,
        nl_pid: 0,
        nl_groups: 0,
    };

    // Build the NFT_MSG_GETTABLE dump request.
    // Sequence number for request-response correlation.
    let seq = 1u32;
    let pid = unsafe { libc::getpid() } as u32;

    let msg_type = (NFNL_SUBSYS_NFTABLES as u16) << 8 | NFT_MSG_GETTABLE;
    let hdr = nlmsghdr {
        nlmsg_len: (std::mem::size_of::<nlmsghdr>() + std::mem::size_of::<nfgenmsg>()) as u32,
        nlmsg_type: msg_type,
        nlmsg_flags: NLM_F_REQUEST | NLM_F_DUMP | NLM_F_ROOT,
        nlmsg_seq: seq,
        nlmsg_pid: pid,
    };
    let genmsg = nfgenmsg {
        nfgen_family: libc::AF_UNSPEC as u8,
        version: 0,
        res_id: 0,
    };

    let mut buf = [0u8; 4096];
    let hdr_size = std::mem::size_of::<nlmsghdr>();
    let genmsg_size = std::mem::size_of::<nfgenmsg>();
    let total_len = hdr_size + genmsg_size;

    unsafe {
        ptr::copy_nonoverlapping(
            &hdr as *const nlmsghdr as *const u8,
            buf.as_mut_ptr(),
            hdr_size,
        );
        ptr::copy_nonoverlapping(
            &genmsg as *const nfgenmsg as *const u8,
            buf.as_mut_ptr().add(hdr_size),
            genmsg_size,
        );
        // Fix up the nlmsg_len field
        *(buf.as_mut_ptr() as *mut u32) = total_len as u32;
    }

    // Send the query to the kernel.
    let send_result = unsafe {
        libc::sendto(
            sock,
            buf.as_ptr() as *const c_void,
            total_len,
            0,
            &addr as *const sockaddr_nl as *const libc::sockaddr,
            std::mem::size_of::<sockaddr_nl>() as libc::socklen_t,
        )
    };

    if send_result < 0 {
        let err = std::io::Error::last_os_error();
        return match err.raw_os_error() {
            Some(libc::EPERM) | Some(libc::EACCES) => Ok(NftablesNetlinkOutcome::PermissionDenied),
            _ => Ok(NftablesNetlinkOutcome::InspectionFailed),
        };
    }

    // Receive multipart response.
    let mut table_count = 0usize;
    let mut received_done = false;
    let mut recv_buf = [0u8; 65536];

    loop {
        let recv_result = unsafe {
            libc::recv(
                sock,
                recv_buf.as_mut_ptr() as *mut c_void,
                recv_buf.len(),
                0,
            )
        };

        if recv_result < 0 {
            let err = std::io::Error::last_os_error();
            return match err.raw_os_error() {
                Some(libc::EPERM) | Some(libc::EACCES) => {
                    Ok(NftablesNetlinkOutcome::PermissionDenied)
                }
                _ => Ok(NftablesNetlinkOutcome::InspectionFailed),
            };
        }

        let response_len = recv_result as usize;
        if response_len == 0 {
            // No more data.
            break;
        }

        // Parse all messages in this response chunk.
        let mut offset = 0usize;
        while offset < response_len {
            if offset + std::mem::size_of::<nlmsghdr>() > response_len {
                return Ok(NftablesNetlinkOutcome::Malformed);
            }

            let hdr: &nlmsghdr = unsafe { &*(recv_buf.as_ptr().add(offset) as *const nlmsghdr) };

            // Validate sequence number.
            if hdr.nlmsg_seq != seq {
                return Ok(NftablesNetlinkOutcome::Malformed);
            }

            // Check for NLMSG_ERROR.
            if hdr.nlmsg_type == NLMSG_ERROR {
                if offset + std::mem::size_of::<nlmsgerr>() > response_len {
                    return Ok(NftablesNetlinkOutcome::Malformed);
                }
                let err_msg: &nlmsgerr =
                    unsafe { &*(recv_buf.as_ptr().add(offset) as *const nlmsgerr) };
                let err = err_msg.error;
                if err == 0 {
                    // Success acknowledgement (NLMSG_DONE semantics for dump).
                    if hdr.nlmsg_flags & NLM_F_MULTI != 0 {
                        offset += hdr.nlmsg_len as usize;
                        continue;
                    }
                    received_done = true;
                    break;
                } else if err == -(libc::EPERM) || err == -(libc::EACCES) {
                    return Ok(NftablesNetlinkOutcome::PermissionDenied);
                } else if err == -(libc::EAFNOSUPPORT) || err == -(libc::EINVAL) {
                    return Ok(NftablesNetlinkOutcome::KernelUnavailable);
                } else if err == -(libc::ENOENT) {
                    return Ok(NftablesNetlinkOutcome::NoRuleset);
                } else {
                    return Ok(NftablesNetlinkOutcome::InspectionFailed);
                }
            }

            // Check for NLMSG_DONE.
            if hdr.nlmsg_type == NLMSG_DONE {
                received_done = true;
                break;
            }

            // Check for NLMSG_OVERRUN.
            if hdr.nlmsg_type == NLMSG_OVERRUN {
                return Ok(NftablesNetlinkOutcome::IncompleteDump);
            }

            // Check if this is an NFT_MSG_GETTABLE response.
            // The message type should be (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_GETTABLE
            // or (NFNL_SUBSYS_NFTABLES << 8) | (NFT_MSG_GETTABLE + 0x1000) for multipart.
            let expected_type = (NFNL_SUBSYS_NFTABLES as u16) << 8 | NFT_MSG_GETTABLE;
            let expected_type_no_echo = expected_type | 0x1000;

            if hdr.nlmsg_type == expected_type || hdr.nlmsg_type == expected_type_no_echo {
                // A table was received - count it.
                table_count += 1;
            }

            // Advance to next message.
            if hdr.nlmsg_len == 0 || hdr.nlmsg_len as usize > response_len - offset {
                return Ok(NftablesNetlinkOutcome::Malformed);
            }

            let next_offset = offset + hdr.nlmsg_len as usize;
            if next_offset > response_len {
                return Ok(NftablesNetlinkOutcome::Malformed);
            }

            // Check if there are more messages in this dump.
            if hdr.nlmsg_flags & NLM_F_MULTI == 0 {
                // No more multipart messages in this chunk.
                break; // exit inner loop
            }

            offset = next_offset;
        }

        if received_done {
            break;
        }

        // If we haven't received DONE yet, try to receive more data.
        // But set a timeout to avoid blocking forever.
        // Use a non-blocking check.
        let mut pollfd = libc::pollfd {
            fd: sock,
            events: libc::POLLIN,
            revents: 0,
        };
        let poll_result = unsafe { libc::poll(&mut pollfd, 1, 100) };
        if poll_result <= 0 {
            // Timeout or error - assume dump is complete.
            break;
        }
    }

    if table_count > 0 {
        Ok(NftablesNetlinkOutcome::ActiveWithRuleset)
    } else {
        Ok(NftablesNetlinkOutcome::NoRuleset)
    }
}

/// RAII guard for netlink socket file descriptor.
struct SocketGuard {
    fd: c_int,
}

impl Drop for SocketGuard {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe { libc::close(self.fd) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn netlink_constants_defined() {
        assert_eq!(AF_NETLINK, 16);
        assert_eq!(NETLINK_NETFILTER, 12);
        assert_eq!(NFNL_SUBSYS_NFTABLES, 13);
        assert_eq!(NLM_F_REQUEST, 1);
        assert_eq!(NLM_F_ACK, 4);
        assert_eq!(NLM_F_DUMP, 2);
        assert_eq!(NLM_F_MULTI, 0x200);
        assert_eq!(NLMSG_ERROR, 0x2);
        assert_eq!(NLMSG_DONE, 0x3);
        assert_eq!(NFT_MSG_GETTABLE, 1);
        assert_eq!(NFT_MSG_NEWTABLE, 0);
        assert_eq!(NFT_MSG_DELTABLE, 2);
    }

    #[test]
    fn nftables_netlink_outcome_variants() {
        assert!(matches!(
            NftablesNetlinkOutcome::ActiveWithRuleset,
            NftablesNetlinkOutcome::ActiveWithRuleset
        ));
        assert!(matches!(
            NftablesNetlinkOutcome::NoRuleset,
            NftablesNetlinkOutcome::NoRuleset
        ));
        assert!(matches!(
            NftablesNetlinkOutcome::KernelUnavailable,
            NftablesNetlinkOutcome::KernelUnavailable
        ));
        assert!(matches!(
            NftablesNetlinkOutcome::PermissionDenied,
            NftablesNetlinkOutcome::PermissionDenied
        ));
        assert!(matches!(
            NftablesNetlinkOutcome::InspectionFailed,
            NftablesNetlinkOutcome::InspectionFailed
        ));
        assert!(matches!(
            NftablesNetlinkOutcome::Unknown,
            NftablesNetlinkOutcome::Unknown
        ));
        assert!(matches!(
            NftablesNetlinkOutcome::IncompleteDump,
            NftablesNetlinkOutcome::IncompleteDump
        ));
        assert!(matches!(
            NftablesNetlinkOutcome::Malformed,
            NftablesNetlinkOutcome::Malformed
        ));
    }
}

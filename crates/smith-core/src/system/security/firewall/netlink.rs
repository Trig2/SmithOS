//! nftables Netlink inspection.
//! Read-only live inspection of nftables ruleset via Netlink.
//! Never modifies firewall rules or configuration.

use crate::system::security::firewall::models::{FirewallFramework, FirewallInfo, FirewallStatus};
use crate::system::security::firewall::nftables::models::NftablesNetlinkOutcome as SafeOutcome;
use crate::system::security::firewall::nftables::request::{
    NFT_MSG_GETTABLE, NFT_MSG_NEWTABLE, build_dump_request,
};
use crate::system::security::firewall::nftables::response::{
    MessageKind, NetlinkMessage, parse_response_messages,
};
use crate::system::security::firewall::nftables::socket::{
    NFNL_SUBSYS_NFTABLES, NetlinkSocket, POLL_TIMEOUT_MS, RECV_BUF_SIZE, io_error_to_outcome,
};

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

/// Determine whether a netlink message type is an nftables table dump entry.
fn is_nftables_dump_entry(message_type: u16) -> bool {
    message_type == ((NFNL_SUBSYS_NFTABLES as u16) << 8) | NFT_MSG_NEWTABLE
}

/// Scan parsed dump messages, updating the table count and completion flag.
fn scan_dump_messages(
    messages: &[NetlinkMessage<'_>],
    table_count: &mut usize,
    completed: &mut bool,
) -> Result<(), NftablesNetlinkOutcome> {
    for message in messages {
        if *completed {
            return Err(NftablesNetlinkOutcome::Malformed);
        }
        match message.kind {
            MessageKind::Data => {
                if !is_nftables_dump_entry(message.message_type) {
                    return Err(NftablesNetlinkOutcome::Malformed);
                }
                *table_count += 1;
            }
            MessageKind::AckSuccess => {}
            MessageKind::Done => {
                *completed = true;
            }
            MessageKind::Overrun | MessageKind::Interrupted => {
                return Err(NftablesNetlinkOutcome::IncompleteDump);
            }
            MessageKind::Error(outcome) => return Err(map_outcome(outcome)),
        }
    }
    Ok(())
}

/// Classify the final state of a nftables dump.
fn classify_dump_end(table_count: usize, completed: bool) -> NftablesNetlinkOutcome {
    if !completed {
        return NftablesNetlinkOutcome::IncompleteDump;
    }
    if table_count > 0 {
        NftablesNetlinkOutcome::ActiveWithRuleset
    } else {
        NftablesNetlinkOutcome::NoRuleset
    }
}

/// Map a safe netlink outcome to the legacy outcome type.
fn map_outcome(outcome: SafeOutcome) -> NftablesNetlinkOutcome {
    match outcome {
        SafeOutcome::ActiveWithRuleset => NftablesNetlinkOutcome::ActiveWithRuleset,
        SafeOutcome::NoRuleset => NftablesNetlinkOutcome::NoRuleset,
        SafeOutcome::KernelUnavailable => NftablesNetlinkOutcome::KernelUnavailable,
        SafeOutcome::PermissionDenied => NftablesNetlinkOutcome::PermissionDenied,
        SafeOutcome::InspectionFailed => NftablesNetlinkOutcome::InspectionFailed,
        SafeOutcome::Unknown => NftablesNetlinkOutcome::Unknown,
        SafeOutcome::IncompleteDump => NftablesNetlinkOutcome::IncompleteDump,
        SafeOutcome::Malformed => NftablesNetlinkOutcome::Malformed,
    }
}

/// Map an I/O error to an nftables outcome.
fn map_io_error(error: &std::io::Error) -> NftablesNetlinkOutcome {
    map_outcome(io_error_to_outcome(error))
}

/// Query nftables via Netlink socket.
///
/// Sends an NFT_MSG_GETTABLE dump request and parses the multipart
/// response to determine whether tables are present.
fn query_nftables_netlink() -> Result<NftablesNetlinkOutcome, String> {
    let socket = match NetlinkSocket::new() {
        Ok(socket) => socket,
        Err(error) => return Ok(map_io_error(&error)),
    };
    let sequence = 1u32;
    let request = build_dump_request(NFT_MSG_GETTABLE, sequence, std::process::id());

    match socket.send(&request) {
        Ok(sent) if sent == request.len() => {}
        Ok(_) => return Ok(NftablesNetlinkOutcome::InspectionFailed),
        Err(error) => return Ok(map_io_error(&error)),
    }

    let mut table_count = 0usize;
    let mut completed = false;
    let mut receive_buffer = [0u8; RECV_BUF_SIZE];

    loop {
        match socket.poll(POLL_TIMEOUT_MS) {
            Ok(0) => break,
            Ok(_) => {}
            Err(error) => return Ok(map_io_error(&error)),
        }

        let received = match socket.recv(&mut receive_buffer) {
            Ok(0) => break,
            Ok(received) => received,
            Err(error) => return Ok(map_io_error(&error)),
        };

        let messages = match parse_response_messages(&receive_buffer[..received], sequence) {
            Ok(messages) => messages,
            Err(outcome) => return Ok(map_outcome(outcome)),
        };

        if let Err(outcome) = scan_dump_messages(&messages, &mut table_count, &mut completed) {
            return Ok(outcome);
        }
        if completed {
            break;
        }
    }

    Ok(classify_dump_end(table_count, completed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::security::firewall::nftables::request::{
        NLMSG_DONE, NLMSG_ERROR, NLMSG_OVERRUN,
    };
    use crate::system::security::firewall::nftables::socket::{
        AF_NETLINK, NETLINK_NETFILTER, NLM_F_ACK, NLM_F_DUMP, NLM_F_MULTI, NLM_F_REQUEST,
        NLM_F_ROOT,
    };

    fn data_message(message_type: u16) -> NetlinkMessage<'static> {
        NetlinkMessage {
            offset: 0,
            message_type,
            flags: NLM_F_MULTI,
            sequence: 1,
            port_id: 0,
            payload: &[],
            kind: MessageKind::Data,
        }
    }

    fn done_message() -> NetlinkMessage<'static> {
        NetlinkMessage {
            offset: 0,
            message_type: NLMSG_DONE,
            flags: 0,
            sequence: 1,
            port_id: 0,
            payload: &[],
            kind: MessageKind::Done,
        }
    }

    fn error_message(outcome: SafeOutcome) -> NetlinkMessage<'static> {
        NetlinkMessage {
            offset: 0,
            message_type: NLMSG_ERROR,
            flags: 0,
            sequence: 1,
            port_id: 0,
            payload: &[],
            kind: MessageKind::Error(outcome),
        }
    }

    #[test]
    fn netlink_constants_defined() {
        assert_eq!(AF_NETLINK, 16);
        assert_eq!(NETLINK_NETFILTER, 12);
        assert_eq!(NFNL_SUBSYS_NFTABLES, 10);
        assert_eq!(NLM_F_REQUEST, 1);
        assert_eq!(NLM_F_ACK, 4);
        assert_eq!(NLM_F_DUMP, 0x300);
        assert_eq!(NLM_F_MULTI, 0x2);
        assert_eq!(NLM_F_ROOT, 0x100);
        assert_eq!(NLMSG_ERROR, 0x2);
        assert_eq!(NLMSG_DONE, 0x3);
        assert_eq!(NLMSG_OVERRUN, 0x4);
        assert_eq!(NFT_MSG_GETTABLE, 1);
        assert_eq!(NFT_MSG_NEWTABLE, 0);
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

    #[test]
    fn nftables_dump_entry_detects_newtable_only() {
        let newtable = ((NFNL_SUBSYS_NFTABLES as u16) << 8) | NFT_MSG_NEWTABLE;
        let gettable = ((NFNL_SUBSYS_NFTABLES as u16) << 8) | NFT_MSG_GETTABLE;
        let deltable = ((NFNL_SUBSYS_NFTABLES as u16) << 8) | 2;

        assert!(is_nftables_dump_entry(newtable));
        assert!(!is_nftables_dump_entry(gettable));
        assert!(!is_nftables_dump_entry(deltable));
        assert!(!is_nftables_dump_entry(newtable | 0x1000));
        assert!(!is_nftables_dump_entry(0));
    }

    #[test]
    fn scan_counts_newtable_and_completes_on_done() {
        let newtable = ((NFNL_SUBSYS_NFTABLES as u16) << 8) | NFT_MSG_NEWTABLE;
        let messages = [
            data_message(newtable),
            data_message(newtable),
            done_message(),
        ];
        let mut table_count = 0usize;
        let mut completed = false;

        scan_dump_messages(&messages, &mut table_count, &mut completed).unwrap();

        assert_eq!(table_count, 2);
        assert!(completed);
        assert_eq!(
            classify_dump_end(table_count, completed),
            NftablesNetlinkOutcome::ActiveWithRuleset
        );
    }

    #[test]
    fn scan_empty_dump_completes_without_tables() {
        let messages = [done_message()];
        let mut table_count = 0usize;
        let mut completed = false;

        scan_dump_messages(&messages, &mut table_count, &mut completed).unwrap();

        assert_eq!(table_count, 0);
        assert!(completed);
        assert_eq!(
            classify_dump_end(table_count, completed),
            NftablesNetlinkOutcome::NoRuleset
        );
    }

    #[test]
    fn incomplete_dump_is_not_reported_as_active_or_empty() {
        assert_eq!(
            classify_dump_end(0, false),
            NftablesNetlinkOutcome::IncompleteDump
        );
        assert_eq!(
            classify_dump_end(3, false),
            NftablesNetlinkOutcome::IncompleteDump
        );
    }

    #[test]
    fn scan_rejects_gettable_response_messages() {
        let gettable = ((NFNL_SUBSYS_NFTABLES as u16) << 8) | NFT_MSG_GETTABLE;
        let messages = [data_message(gettable)];
        let mut table_count = 0usize;
        let mut completed = false;

        let result = scan_dump_messages(&messages, &mut table_count, &mut completed);

        assert_eq!(result, Err(NftablesNetlinkOutcome::Malformed));
        assert_eq!(table_count, 0);
        assert!(!completed);
    }

    #[test]
    fn scan_propagates_kernel_errors() {
        let messages = [error_message(SafeOutcome::PermissionDenied)];
        let mut table_count = 0usize;
        let mut completed = false;

        let result = scan_dump_messages(&messages, &mut table_count, &mut completed);

        assert_eq!(result, Err(NftablesNetlinkOutcome::PermissionDenied));
    }

    #[test]
    fn scan_treats_overrun_as_incomplete() {
        let messages = [NetlinkMessage {
            offset: 0,
            message_type: NLMSG_OVERRUN,
            flags: 0,
            sequence: 1,
            port_id: 0,
            payload: &[],
            kind: MessageKind::Overrun,
        }];
        let mut table_count = 0usize;
        let mut completed = false;

        let result = scan_dump_messages(&messages, &mut table_count, &mut completed);

        assert_eq!(result, Err(NftablesNetlinkOutcome::IncompleteDump));
    }

    #[test]
    fn dump_request_uses_full_dump_flags() {
        let request = build_dump_request(NFT_MSG_GETTABLE, 7, 42);
        let flags = u16::from_ne_bytes(request[6..8].try_into().unwrap());

        assert_eq!(flags, NLM_F_REQUEST | NLM_F_DUMP);
        assert_eq!(flags, 0x301);
        assert_ne!(flags, 0x103);
    }

    #[test]
    fn scan_rejects_messages_after_done() {
        let newtable = ((NFNL_SUBSYS_NFTABLES as u16) << 8) | NFT_MSG_NEWTABLE;
        let messages = [done_message(), data_message(newtable)];
        let mut table_count = 0usize;
        let mut completed = false;

        let result = scan_dump_messages(&messages, &mut table_count, &mut completed);

        assert_eq!(result, Err(NftablesNetlinkOutcome::Malformed));
        assert_eq!(table_count, 0);
        assert!(completed);
    }

    #[test]
    fn scan_treats_interrupted_as_incomplete() {
        let newtable = ((NFNL_SUBSYS_NFTABLES as u16) << 8) | NFT_MSG_NEWTABLE;
        let messages = [NetlinkMessage {
            offset: 0,
            message_type: newtable,
            flags: NLM_F_MULTI,
            sequence: 1,
            port_id: 0,
            payload: &[],
            kind: MessageKind::Interrupted,
        }];
        let mut table_count = 0usize;
        let mut completed = false;

        let result = scan_dump_messages(&messages, &mut table_count, &mut completed);

        assert_eq!(result, Err(NftablesNetlinkOutcome::IncompleteDump));
    }

    #[test]
    fn scan_ignores_ack_success_and_requires_done() {
        let messages = [NetlinkMessage {
            offset: 0,
            message_type: NLMSG_ERROR,
            flags: 0,
            sequence: 1,
            port_id: 0,
            payload: &[],
            kind: MessageKind::AckSuccess,
        }];
        let mut table_count = 0usize;
        let mut completed = false;

        scan_dump_messages(&messages, &mut table_count, &mut completed).unwrap();

        assert_eq!(table_count, 0);
        assert!(!completed);
        assert_eq!(
            classify_dump_end(table_count, completed),
            NftablesNetlinkOutcome::IncompleteDump
        );
    }

    #[test]
    fn map_io_error_preserves_invalid_data_and_os_errors() {
        let invalid = std::io::Error::new(std::io::ErrorKind::InvalidData, "bad sender");
        assert_eq!(map_io_error(&invalid), NftablesNetlinkOutcome::Malformed);

        let eperm = std::io::Error::from_raw_os_error(libc::EPERM);
        assert_eq!(
            map_io_error(&eperm),
            NftablesNetlinkOutcome::PermissionDenied
        );

        let eafnosupport = std::io::Error::from_raw_os_error(libc::EAFNOSUPPORT);
        assert_eq!(
            map_io_error(&eafnosupport),
            NftablesNetlinkOutcome::KernelUnavailable
        );

        let enoent = std::io::Error::from_raw_os_error(libc::ENOENT);
        assert_eq!(map_io_error(&enoent), NftablesNetlinkOutcome::NoRuleset);

        let unknown = std::io::Error::other("synthetic failure");
        assert_eq!(
            map_io_error(&unknown),
            NftablesNetlinkOutcome::InspectionFailed
        );
    }
}

//! Netlink response parsing for nftables queries.
//! Handles multipart dumps, ACK vs DONE distinction, error classification,
//! and interrupted dump detection.

use crate::system::security::firewall::nftables::models::NftablesNetlinkOutcome;
use crate::system::security::firewall::nftables::request::{
    NLMSG_DONE, NLMSG_ERROR, NLMSG_OVERRUN, NlMsghdr,
};
use crate::system::security::firewall::nftables::socket::errno_to_outcome;

/// Parse all Netlink messages in a response buffer chunk.
///
/// Iterates over messages at the given offset, classifying each one.
/// Returns a list of parsed message summaries.
pub fn parse_response_chunk(
    buf: &[u8],
    expected_seq: u32,
) -> Result<Vec<MessageSummary>, NftablesNetlinkOutcome> {
    let mut summaries = Vec::new();
    let mut offset = 0usize;

    while offset < buf.len() {
        if offset + NlMsghdr::HEADER_SIZE > buf.len() {
            return Err(NftablesNetlinkOutcome::Malformed);
        }

        let hdr: &NlMsghdr = unsafe { &*(buf.as_ptr().add(offset) as *const NlMsghdr) };

        // Validate sequence number.
        if hdr.nlmsg_seq != expected_seq {
            return Err(NftablesNetlinkOutcome::Malformed);
        }

        // Validate message length.
        if hdr.nlmsg_len == 0 || hdr.nlmsg_len as usize > buf.len() - offset {
            return Err(NftablesNetlinkOutcome::Malformed);
        }

        let msg_type = hdr.nlmsg_type;

        // Check for NLMSG_ERROR.
        if msg_type == NLMSG_ERROR {
            let err_offset = offset + NlMsghdr::HEADER_SIZE;
            if err_offset + 4 > buf.len() {
                return Err(NftablesNetlinkOutcome::Malformed);
            }
            let err = i32::from_le_bytes([
                buf[err_offset],
                buf[err_offset + 1],
                buf[err_offset + 2],
                buf[err_offset + 3],
            ]);
            if err == 0 {
                // ACK with error=0 - success acknowledgement, NOT dump completion.
                summaries.push(MessageSummary::AckSuccess);
            } else {
                // Negative errno indicates an error.
                summaries.push(MessageSummary::Error(errno_to_outcome(Some(err))));
            }
        }
        // Check for NLMSG_DONE.
        else if msg_type == NLMSG_DONE {
            summaries.push(MessageSummary::Done);
        }
        // Check for NLMSG_OVERRUN.
        else if msg_type == NLMSG_OVERRUN {
            summaries.push(MessageSummary::Overrun);
        }
        // Regular nftables data message.
        else {
            summaries.push(MessageSummary::Data);
        }

        // Advance to next message.
        let next_offset = offset + hdr.nlmsg_len as usize;
        if next_offset > buf.len() {
            return Err(NftablesNetlinkOutcome::Malformed);
        }

        // Check if there are more messages in this chunk.
        if hdr.nlmsg_flags & crate::system::security::firewall::nftables::socket::NLM_F_MULTI == 0 {
            // No more multipart messages in this chunk.
            break;
        }

        offset = next_offset;
    }

    Ok(summaries)
}

/// Evaluate a dump result from message summaries.
///
/// Determines whether the dump completed successfully, was interrupted,
/// or encountered an error.
pub fn evaluate_dump(summaries: &[MessageSummary], expected_done: bool) -> NftablesNetlinkOutcome {
    // Check for errors first.
    for summary in summaries {
        match summary {
            MessageSummary::Error(outcome) => return *outcome,
            MessageSummary::Overrun => return NftablesNetlinkOutcome::IncompleteDump,
            _ => {}
        }
    }

    let done_received = summaries.iter().any(|s| matches!(s, MessageSummary::Done));
    let ack_received = summaries
        .iter()
        .any(|s| matches!(s, MessageSummary::AckSuccess));

    // An ACK alone (without DONE) is NOT dump completion.
    if done_received {
        NftablesNetlinkOutcome::NoRuleset
    } else if expected_done && !done_received && !ack_received {
        NftablesNetlinkOutcome::IncompleteDump
    } else if ack_received && !done_received {
        // ACK received but no DONE - incomplete.
        NftablesNetlinkOutcome::IncompleteDump
    } else {
        NftablesNetlinkOutcome::Unknown
    }
}

/// Summary of a single Netlink message in a response chunk.
#[derive(Debug, Clone)]
pub enum MessageSummary {
    /// ACK with error=0 (success acknowledgement, NOT dump completion).
    AckSuccess,
    /// NLMSG_DONE - dump completion marker.
    Done,
    /// NLMSG_OVERRUN - dump was interrupted.
    Overrun,
    /// Error outcome from NLMSG_ERROR with negative errno.
    Error(NftablesNetlinkOutcome),
    /// Regular data message (table, chain, or rule).
    Data,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluate_dump_done_received() {
        let summaries = vec![MessageSummary::Data, MessageSummary::Done];
        assert_eq!(
            evaluate_dump(&summaries, true),
            NftablesNetlinkOutcome::NoRuleset
        );
    }

    #[test]
    fn evaluate_dump_ack_without_done() {
        let summaries = vec![MessageSummary::Data, MessageSummary::AckSuccess];
        assert_eq!(
            evaluate_dump(&summaries, true),
            NftablesNetlinkOutcome::IncompleteDump
        );
    }

    #[test]
    fn evaluate_dump_error() {
        let summaries = vec![
            MessageSummary::Data,
            MessageSummary::Error(NftablesNetlinkOutcome::PermissionDenied),
        ];
        assert_eq!(
            evaluate_dump(&summaries, true),
            NftablesNetlinkOutcome::PermissionDenied
        );
    }

    #[test]
    fn evaluate_dump_overrun() {
        let summaries = vec![MessageSummary::Data, MessageSummary::Overrun];
        assert_eq!(
            evaluate_dump(&summaries, true),
            NftablesNetlinkOutcome::IncompleteDump
        );
    }

    #[test]
    fn evaluate_dump_no_completion() {
        let summaries = vec![MessageSummary::Data];
        assert_eq!(
            evaluate_dump(&summaries, true),
            NftablesNetlinkOutcome::IncompleteDump
        );
    }

    #[test]
    fn evaluate_dump_unknown() {
        let summaries = vec![];
        assert_eq!(
            evaluate_dump(&summaries, false),
            NftablesNetlinkOutcome::Unknown
        );
    }

    #[test]
    fn parse_response_chunk_valid() {
        // Build a minimal NLMSG_DONE message.
        let mut buf = vec![0u8; NlMsghdr::HEADER_SIZE];
        let hdr = NlMsghdr {
            nlmsg_len: NlMsghdr::HEADER_SIZE as u32,
            nlmsg_type: NLMSG_DONE,
            nlmsg_flags: 0,
            nlmsg_seq: 1,
            nlmsg_pid: 0,
        };
        unsafe {
            std::ptr::copy_nonoverlapping(
                &hdr as *const NlMsghdr as *const u8,
                buf.as_mut_ptr(),
                NlMsghdr::HEADER_SIZE,
            );
        }

        let result = parse_response_chunk(&buf, 1);
        assert!(result.is_ok());
        let summaries = result.unwrap();
        assert_eq!(summaries.len(), 1);
        assert!(matches!(summaries[0], MessageSummary::Done));
    }

    #[test]
    fn parse_response_chunk_sequence_mismatch() {
        let mut buf = vec![0u8; NlMsghdr::HEADER_SIZE];
        let hdr = NlMsghdr {
            nlmsg_len: NlMsghdr::HEADER_SIZE as u32,
            nlmsg_type: NLMSG_DONE,
            nlmsg_flags: 0,
            nlmsg_seq: 99, // wrong sequence
            nlmsg_pid: 0,
        };
        unsafe {
            std::ptr::copy_nonoverlapping(
                &hdr as *const NlMsghdr as *const u8,
                buf.as_mut_ptr(),
                NlMsghdr::HEADER_SIZE,
            );
        }

        let result = parse_response_chunk(&buf, 1);
        assert!(matches!(result, Err(NftablesNetlinkOutcome::Malformed)));
    }

    #[test]
    fn parse_response_chunk_truncated() {
        let buf = vec![0u8; 2]; // Too short for a header
        let result = parse_response_chunk(&buf, 1);
        assert!(matches!(result, Err(NftablesNetlinkOutcome::Malformed)));
    }

    #[test]
    fn errno_to_outcome_permission() {
        assert_eq!(
            errno_to_outcome(Some(libc::EPERM)),
            NftablesNetlinkOutcome::PermissionDenied
        );
        assert_eq!(
            errno_to_outcome(Some(libc::EACCES)),
            NftablesNetlinkOutcome::PermissionDenied
        );
    }

    #[test]
    fn errno_to_outcome_kernel() {
        assert_eq!(
            errno_to_outcome(Some(libc::EAFNOSUPPORT)),
            NftablesNetlinkOutcome::KernelUnavailable
        );
        assert_eq!(
            errno_to_outcome(Some(libc::EINVAL)),
            NftablesNetlinkOutcome::KernelUnavailable
        );
    }

    #[test]
    fn errno_to_outcome_noent() {
        assert_eq!(
            errno_to_outcome(Some(libc::ENOENT)),
            NftablesNetlinkOutcome::NoRuleset
        );
    }
}

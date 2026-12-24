//! Netlink response parsing for nftables queries.
//! Preserves message boundaries and classifies multipart dump outcomes.

use crate::system::security::firewall::nftables::attributes::parse_attrs_checked;
use crate::system::security::firewall::nftables::models::NftablesNetlinkOutcome;
use crate::system::security::firewall::nftables::request::{
    NLMSG_DONE, NLMSG_ERROR, NLMSG_OVERRUN, NlMsghdr,
};
use crate::system::security::firewall::nftables::socket::errno_to_outcome;

/// Netlink header flags.
const NLM_F_MULTI: u16 = 0x02;
const NLM_F_DUMP_INTR: u16 = 0x10;
const NLM_F_CAPPED: u16 = 0x100;
const NLM_F_ACK_TLVS: u16 = 0x200;
const NLMSG_ALIGNTO: usize = 4;
const NLMSG_HDRLEN: usize = NlMsghdr::HEADER_SIZE;
const NLMSGERR_HDRLEN: usize = 4 + NLMSG_HDRLEN;

fn aligned_len(length: usize) -> Result<usize, NftablesNetlinkOutcome> {
    length
        .checked_add(NLMSG_ALIGNTO - 1)
        .map(|value| value & !(NLMSG_ALIGNTO - 1))
        .ok_or(NftablesNetlinkOutcome::Malformed)
}

/// Validate the structure of an extended ACK attribute sequence.
fn validate_extended_ack(attrs: &[u8]) -> Result<(), NftablesNetlinkOutcome> {
    if attrs.is_empty() || parse_attrs_checked(attrs).is_err() {
        return Err(NftablesNetlinkOutcome::Malformed);
    }
    Ok(())
}

/// Classification of an individual Netlink message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageKind {
    Data,
    AckSuccess,
    Done,
    Overrun,
    Error(NftablesNetlinkOutcome),
    Interrupted,
}

/// One validated message within a received Netlink datagram.
///
/// `payload` starts immediately after the nlmsghdr. For nftables data
/// messages it therefore begins with `nfgenmsg`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetlinkMessage<'a> {
    pub offset: usize,
    pub message_type: u16,
    pub flags: u16,
    pub sequence: u32,
    pub port_id: u32,
    pub payload: &'a [u8],
    pub kind: MessageKind,
}

/// Parse every Netlink message in a datagram without losing message offsets.
pub fn parse_response_messages(
    buf: &[u8],
    expected_seq: u32,
) -> Result<Vec<NetlinkMessage<'_>>, NftablesNetlinkOutcome> {
    let mut messages: Vec<NetlinkMessage<'_>> = Vec::new();
    let mut offset = 0usize;

    while offset < buf.len() {
        let remaining = buf.len() - offset;
        // NLMSG_DONE terminates this dump. No further message in the same
        // datagram may be interpreted as part of the completed response.
        if messages
            .last()
            .is_some_and(|message| message.kind == MessageKind::Done)
        {
            return Err(NftablesNetlinkOutcome::Malformed);
        }
        if remaining < NlMsghdr::HEADER_SIZE {
            return Err(NftablesNetlinkOutcome::Malformed);
        }

        // Netlink headers are native-endian UAPI fields. Decode from bytes
        // rather than creating potentially unaligned references.
        let header = &buf[offset..offset + NlMsghdr::HEADER_SIZE];
        let length = u32::from_ne_bytes(header[0..4].try_into().expect("four-byte field")) as usize;
        let message_type = u16::from_ne_bytes(header[4..6].try_into().expect("two-byte field"));
        let flags = u16::from_ne_bytes(header[6..8].try_into().expect("two-byte field"));
        let sequence = u32::from_ne_bytes(header[8..12].try_into().expect("four-byte field"));
        let port_id = u32::from_ne_bytes(header[12..16].try_into().expect("four-byte field"));

        if length < NlMsghdr::HEADER_SIZE || length > remaining || sequence != expected_seq {
            return Err(NftablesNetlinkOutcome::Malformed);
        }

        let payload = &buf[offset + NlMsghdr::HEADER_SIZE..offset + length];
        let kind = if flags & NLM_F_DUMP_INTR != 0 {
            MessageKind::Interrupted
        } else {
            match message_type {
                NLMSG_ERROR => {
                    // struct nlmsgerr contains the status and original request
                    // header. An uncapped error also echoes the request payload;
                    // extended ACK attributes, when present, follow that echo.
                    if payload.len() < NLMSGERR_HDRLEN {
                        return Err(NftablesNetlinkOutcome::Malformed);
                    }

                    let error = i32::from_ne_bytes(
                        payload[0..4].try_into().expect("four-byte error field"),
                    );
                    let original_header = &payload[4..NLMSGERR_HDRLEN];
                    let original_length = u32::from_ne_bytes(
                        original_header[0..4]
                            .try_into()
                            .expect("four-byte original message length"),
                    ) as usize;
                    if original_length < NLMSG_HDRLEN {
                        return Err(NftablesNetlinkOutcome::Malformed);
                    }

                    let echoed_payload_len = if flags & NLM_F_CAPPED != 0 {
                        0
                    } else {
                        aligned_len(original_length - NLMSG_HDRLEN)?
                    };
                    let attrs_offset = NLMSGERR_HDRLEN
                        .checked_add(echoed_payload_len)
                        .ok_or(NftablesNetlinkOutcome::Malformed)?;
                    if attrs_offset > payload.len() {
                        return Err(NftablesNetlinkOutcome::Malformed);
                    }

                    if flags & NLM_F_ACK_TLVS != 0 {
                        validate_extended_ack(&payload[attrs_offset..])?;
                    } else if attrs_offset != payload.len() {
                        return Err(NftablesNetlinkOutcome::Malformed);
                    }

                    if error == 0 {
                        MessageKind::AckSuccess
                    } else if error < 0 {
                        let errno = error
                            .checked_abs()
                            .ok_or(NftablesNetlinkOutcome::Malformed)?;
                        MessageKind::Error(errno_to_outcome(Some(errno)))
                    } else {
                        return Err(NftablesNetlinkOutcome::Malformed);
                    }
                }
                NLMSG_DONE => {
                    // Dump completion carries an optional status integer and,
                    // when NLM_F_ACK_TLVS is set, a validated attribute stream.
                    let error = match payload.len() {
                        0 if flags & NLM_F_ACK_TLVS == 0 => 0,
                        0..=3 => return Err(NftablesNetlinkOutcome::Malformed),
                        _ => i32::from_ne_bytes(
                            payload[0..4].try_into().expect("four-byte done status"),
                        ),
                    };

                    if flags & NLM_F_ACK_TLVS != 0 {
                        validate_extended_ack(&payload[4..])?;
                    } else if !payload.is_empty() && payload.len() != 4 {
                        return Err(NftablesNetlinkOutcome::Malformed);
                    }

                    if error < 0 {
                        let errno = error
                            .checked_abs()
                            .ok_or(NftablesNetlinkOutcome::Malformed)?;
                        MessageKind::Error(errno_to_outcome(Some(errno)))
                    } else if error == 0 {
                        MessageKind::Done
                    } else {
                        return Err(NftablesNetlinkOutcome::Malformed);
                    }
                }
                NLMSG_OVERRUN => MessageKind::Overrun,
                _ => MessageKind::Data,
            }
        };

        messages.push(NetlinkMessage {
            offset,
            message_type,
            flags,
            sequence,
            port_id,
            payload,
            kind,
        });

        let aligned_length = length
            .checked_add(NLMSG_ALIGNTO - 1)
            .map(|value| value & !(NLMSG_ALIGNTO - 1))
            .ok_or(NftablesNetlinkOutcome::Malformed)?;
        if aligned_length > remaining {
            // The final message may omit trailing alignment padding.
            if length != remaining {
                return Err(NftablesNetlinkOutcome::Malformed);
            }
            offset = buf.len();
        } else {
            offset += aligned_length;
        }

        if flags & NLM_F_MULTI == 0 && offset < buf.len() {
            // A non-multipart message cannot be followed by unrelated bytes
            // in the same datagram; rejecting it avoids silently skipping data.
            return Err(NftablesNetlinkOutcome::Malformed);
        }
    }

    Ok(messages)
}

/// Compatibility summary API. New collectors should use
/// `parse_response_messages` to retain each message's own payload.
pub fn parse_response_chunk(
    buf: &[u8],
    expected_seq: u32,
) -> Result<Vec<MessageSummary>, NftablesNetlinkOutcome> {
    parse_response_messages(buf, expected_seq).map(|messages| {
        messages
            .into_iter()
            .map(|message| match message.kind {
                MessageKind::Data => MessageSummary::Data,
                MessageKind::AckSuccess => MessageSummary::AckSuccess,
                MessageKind::Done => MessageSummary::Done,
                MessageKind::Overrun => MessageSummary::Overrun,
                MessageKind::Error(outcome) => MessageSummary::Error(outcome),
                MessageKind::Interrupted => MessageSummary::Interrupted,
            })
            .collect()
    })
}

/// Evaluate a dump result. Only a valid NLMSG_DONE completes a dump.
pub fn evaluate_dump(summaries: &[MessageSummary], _expected_done: bool) -> NftablesNetlinkOutcome {
    for summary in summaries {
        match summary {
            MessageSummary::Error(outcome) => return *outcome,
            MessageSummary::Overrun | MessageSummary::Interrupted => {
                return NftablesNetlinkOutcome::IncompleteDump;
            }
            _ => {}
        }
    }

    if summaries
        .iter()
        .any(|summary| matches!(summary, MessageSummary::Done))
    {
        if summaries
            .iter()
            .any(|summary| matches!(summary, MessageSummary::Data))
        {
            NftablesNetlinkOutcome::ActiveWithRuleset
        } else {
            NftablesNetlinkOutcome::NoRuleset
        }
    } else {
        NftablesNetlinkOutcome::IncompleteDump
    }
}

/// Legacy summary of a Netlink message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageSummary {
    AckSuccess,
    Done,
    Overrun,
    Error(NftablesNetlinkOutcome),
    Data,
    Interrupted,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(message_type: u16, flags: u16, sequence: u32, payload: &[u8]) -> Vec<u8> {
        let length = NlMsghdr::HEADER_SIZE + payload.len();
        let mut bytes = Vec::with_capacity((length + 3) & !3);
        bytes.extend_from_slice(&(length as u32).to_ne_bytes());
        bytes.extend_from_slice(&message_type.to_ne_bytes());
        bytes.extend_from_slice(&flags.to_ne_bytes());
        bytes.extend_from_slice(&sequence.to_ne_bytes());
        bytes.extend_from_slice(&0u32.to_ne_bytes());
        bytes.extend_from_slice(payload);
        while bytes.len() % 4 != 0 {
            bytes.push(0);
        }
        bytes
    }

    fn nlmsgerr_payload(error: i32) -> Vec<u8> {
        let mut payload = error.to_ne_bytes().to_vec();
        // The embedded original request nlmsghdr is mandatory in nlmsgerr.
        payload.extend_from_slice(&20u32.to_ne_bytes());
        payload.extend_from_slice(&0u16.to_ne_bytes());
        payload.extend_from_slice(&0u16.to_ne_bytes());
        payload.extend_from_slice(&7u32.to_ne_bytes());
        payload.extend_from_slice(&0u32.to_ne_bytes());
        // Original request payload (nfgenmsg).
        payload.extend_from_slice(&[0, 0, 0, 0]);
        payload
    }

    fn ext_ack_attr() -> Vec<u8> {
        // nlattr: length 6, type NLMSGERR_ATTR_MSG (1), "x\\0", padding.
        vec![6, 0, 1, 0, b'x', 0, 0, 0]
    }

    #[test]
    fn accepts_done_with_declared_extended_ack_attributes() {
        let mut payload = 0i32.to_ne_bytes().to_vec();
        payload.extend(ext_ack_attr());
        let datagram = message(NLMSG_DONE, NLM_F_ACK_TLVS, 7, &payload);
        let parsed = parse_response_messages(&datagram, 7).unwrap();
        assert_eq!(parsed[0].kind, MessageKind::Done);
    }

    #[test]
    fn rejects_done_extended_ack_without_flag() {
        let mut payload = 0i32.to_ne_bytes().to_vec();
        payload.extend(ext_ack_attr());
        let datagram = message(NLMSG_DONE, 0, 7, &payload);
        assert_eq!(
            parse_response_messages(&datagram, 7),
            Err(NftablesNetlinkOutcome::Malformed)
        );
    }

    #[test]
    fn rejects_malformed_done_extended_ack_attributes() {
        let mut payload = 0i32.to_ne_bytes().to_vec();
        payload.extend_from_slice(&[2, 0, 1, 0]);
        let datagram = message(NLMSG_DONE, NLM_F_ACK_TLVS, 7, &payload);
        assert_eq!(
            parse_response_messages(&datagram, 7),
            Err(NftablesNetlinkOutcome::Malformed)
        );
    }

    #[test]
    fn accepts_capped_error_with_extended_ack_attributes() {
        let mut payload = nlmsgerr_payload(0);
        payload.truncate(NLMSGERR_HDRLEN);
        payload.extend(ext_ack_attr());
        let datagram = message(NLMSG_ERROR, NLM_F_CAPPED | NLM_F_ACK_TLVS, 7, &payload);
        let parsed = parse_response_messages(&datagram, 7).unwrap();
        assert_eq!(parsed[0].kind, MessageKind::AckSuccess);
    }

    #[test]
    fn accepts_uncapped_error_with_echoed_request_and_extended_ack() {
        let mut payload = nlmsgerr_payload(-libc::EACCES);
        payload.extend(ext_ack_attr());
        let datagram = message(NLMSG_ERROR, NLM_F_ACK_TLVS, 7, &payload);
        let parsed = parse_response_messages(&datagram, 7).unwrap();
        assert_eq!(
            parsed[0].kind,
            MessageKind::Error(NftablesNetlinkOutcome::PermissionDenied)
        );
    }

    #[test]
    fn rejects_error_extended_ack_without_flag() {
        let mut payload = nlmsgerr_payload(0);
        payload.extend(ext_ack_attr());
        let datagram = message(NLMSG_ERROR, 0, 7, &payload);
        assert_eq!(
            parse_response_messages(&datagram, 7),
            Err(NftablesNetlinkOutcome::Malformed)
        );
    }

    #[test]
    fn rejects_error_extended_ack_with_truncated_attributes() {
        let mut payload = nlmsgerr_payload(0);
        payload.extend_from_slice(&[2, 0, 1, 0]);
        let datagram = message(NLMSG_ERROR, NLM_F_ACK_TLVS, 7, &payload);
        assert_eq!(
            parse_response_messages(&datagram, 7),
            Err(NftablesNetlinkOutcome::Malformed)
        );
    }

    #[test]
    fn rejects_truncated_done_status() {
        let datagram = message(NLMSG_DONE, 0, 7, &[0]);
        assert_eq!(
            parse_response_messages(&datagram, 7),
            Err(NftablesNetlinkOutcome::Malformed)
        );
    }

    #[test]
    fn rejects_nlmsg_error_without_embedded_header() {
        let datagram = message(NLMSG_ERROR, 0, 7, &0i32.to_ne_bytes());
        assert_eq!(
            parse_response_messages(&datagram, 7),
            Err(NftablesNetlinkOutcome::Malformed)
        );
    }

    #[test]
    fn rejects_messages_after_done() {
        let mut datagram = message(NLMSG_DONE, 0, 7, &[]);
        datagram.extend(message(0x1001, NLM_F_MULTI, 7, &[]));
        assert_eq!(
            parse_response_messages(&datagram, 7),
            Err(NftablesNetlinkOutcome::Malformed)
        );
    }

    #[test]
    fn preserves_boundaries_and_payloads_for_multiple_messages() {
        let mut datagram = message(0x1001, NLM_F_MULTI, 7, &[1, 2, 3, 4]);
        datagram.extend(message(NLMSG_DONE, 0, 7, &[]));
        let parsed = parse_response_messages(&datagram, 7).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].offset, 0);
        assert_eq!(parsed[0].payload, &[1, 2, 3, 4]);
        assert_eq!(parsed[1].offset, 20);
        assert_eq!(parsed[1].kind, MessageKind::Done);
    }

    #[test]
    fn ack_is_not_dump_completion() {
        let datagram = message(NLMSG_ERROR, 0, 7, &nlmsgerr_payload(0));
        let parsed = parse_response_messages(&datagram, 7).unwrap();
        assert_eq!(parsed[0].kind, MessageKind::AckSuccess);
        assert_eq!(
            evaluate_dump(&[MessageSummary::AckSuccess], true),
            NftablesNetlinkOutcome::IncompleteDump
        );
    }

    #[test]
    fn negative_error_errno_is_normalized() {
        let datagram = message(NLMSG_ERROR, 0, 7, &nlmsgerr_payload(-libc::EACCES));
        let parsed = parse_response_messages(&datagram, 7).unwrap();
        assert_eq!(
            parsed[0].kind,
            MessageKind::Error(NftablesNetlinkOutcome::PermissionDenied)
        );
    }

    #[test]
    fn interrupted_dump_is_not_success() {
        let datagram = message(0x1001, NLM_F_MULTI | NLM_F_DUMP_INTR, 7, &[]);
        let parsed = parse_response_messages(&datagram, 7).unwrap();
        assert_eq!(parsed[0].kind, MessageKind::Interrupted);
    }

    #[test]
    fn rejects_sequence_mismatch() {
        let datagram = message(NLMSG_DONE, 0, 8, &[]);
        assert_eq!(
            parse_response_messages(&datagram, 7),
            Err(NftablesNetlinkOutcome::Malformed)
        );
    }

    #[test]
    fn rejects_truncated_header() {
        assert_eq!(
            parse_response_messages(&[0, 1], 7),
            Err(NftablesNetlinkOutcome::Malformed)
        );
    }

    #[test]
    fn rejects_invalid_message_length() {
        let mut datagram = message(NLMSG_DONE, 0, 7, &[]);
        datagram[0..4].copy_from_slice(&1u32.to_ne_bytes());
        assert_eq!(
            parse_response_messages(&datagram, 7),
            Err(NftablesNetlinkOutcome::Malformed)
        );
    }
}

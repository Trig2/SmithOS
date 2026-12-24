//! Shared, read-only multipart nftables dump transport.

use crate::system::security::firewall::nftables::attributes::parse_attrs_checked;
use crate::system::security::firewall::nftables::models::{NfFamily, NftablesNetlinkOutcome};
use crate::system::security::firewall::nftables::request::build_dump_request;
use crate::system::security::firewall::nftables::response::{MessageKind, parse_response_messages};
use crate::system::security::firewall::nftables::socket::{
    NetlinkSocket, POLL_TIMEOUT_MS, RECV_BUF_SIZE, io_error_to_outcome,
};
use std::fmt;

/// Typed failure returned by a multipart nftables Netlink dump.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NftablesDumpError {
    pub outcome: NftablesNetlinkOutcome,
    pub detail: String,
}

impl NftablesDumpError {
    pub fn new(outcome: NftablesNetlinkOutcome, detail: impl Into<String>) -> Self {
        Self {
            outcome,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for NftablesDumpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.outcome, self.detail)
    }
}

impl std::error::Error for NftablesDumpError {}

/// One nftables object returned by a validated kernel dump message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NftablesDumpEntry {
    pub family: NfFamily,
    pub attributes: Vec<(u16, Vec<u8>)>,
}

/// Collect a complete nftables multipart dump.
///
/// The function returns success only after a valid NLMSG_DONE. A timeout,
/// overrun, interrupted dump, malformed message, or kernel error is surfaced
/// as a typed [`NftablesDumpError`]; partial entries are never returned as a
/// successful result.
pub fn collect_dump(
    request_type: u16,
    response_type: u16,
    sequence: u32,
) -> Result<Vec<NftablesDumpEntry>, NftablesDumpError> {
    let socket = NetlinkSocket::new().map_err(|error| {
        NftablesDumpError::new(
            io_error_to_outcome(&error),
            format!("socket creation failed: {error}"),
        )
    })?;
    let request = build_dump_request(request_type, sequence, std::process::id());
    let sent = socket.send(&request).map_err(|error| {
        NftablesDumpError::new(io_error_to_outcome(&error), format!("send failed: {error}"))
    })?;
    if sent != request.len() {
        return Err(NftablesDumpError::new(
            NftablesNetlinkOutcome::InspectionFailed,
            "short Netlink request send",
        ));
    }

    let mut entries = Vec::new();
    let mut receive_buffer = vec![0u8; RECV_BUF_SIZE];

    loop {
        match socket.poll(POLL_TIMEOUT_MS) {
            Ok(0) => {
                return Err(NftablesDumpError::new(
                    NftablesNetlinkOutcome::IncompleteDump,
                    "Netlink dump timed out before NLMSG_DONE",
                ));
            }
            Ok(_) => {}
            Err(error) => {
                return Err(NftablesDumpError::new(
                    io_error_to_outcome(&error),
                    format!("Netlink poll failed: {error}"),
                ));
            }
        }

        let received = socket.recv(&mut receive_buffer).map_err(|error| {
            NftablesDumpError::new(
                io_error_to_outcome(&error),
                format!("Netlink receive failed: {error}"),
            )
        })?;
        if received == 0 {
            return Err(NftablesDumpError::new(
                NftablesNetlinkOutcome::IncompleteDump,
                "Netlink socket closed before NLMSG_DONE",
            ));
        }

        let messages = parse_response_messages(&receive_buffer[..received], sequence)
            .map_err(|outcome| NftablesDumpError::new(outcome, "malformed Netlink response"))?;

        let message_count = messages.len();
        for (index, message) in messages.into_iter().enumerate() {
            if message.kind == MessageKind::Done && index + 1 != message_count {
                return Err(NftablesDumpError::new(
                    NftablesNetlinkOutcome::Malformed,
                    "Netlink messages followed NLMSG_DONE in the same datagram",
                ));
            }
            match message.kind {
                MessageKind::Data => {
                    if message.message_type != response_type {
                        return Err(NftablesDumpError::new(
                            NftablesNetlinkOutcome::Malformed,
                            format!(
                                "unexpected nftables response type: expected {response_type}, got {}",
                                message.message_type
                            ),
                        ));
                    }
                    if message.payload.len() < 4 {
                        return Err(NftablesDumpError::new(
                            NftablesNetlinkOutcome::Malformed,
                            "nftables data message is missing nfgenmsg",
                        ));
                    }

                    let family = NfFamily::from(message.payload[0]);
                    let attributes = parse_attrs_checked(&message.payload[4..])
                        .map_err(|error| {
                            NftablesDumpError::new(
                                NftablesNetlinkOutcome::Malformed,
                                format!("malformed nftables attributes: {error:?}"),
                            )
                        })?
                        .into_iter()
                        .map(|(kind, payload)| (kind, payload.to_vec()))
                        .collect();
                    entries.push(NftablesDumpEntry { family, attributes });
                }
                MessageKind::AckSuccess => {
                    // A successful ACK is not the multipart dump terminator.
                }
                MessageKind::Done => return Ok(entries),
                MessageKind::Overrun | MessageKind::Interrupted => {
                    return Err(NftablesDumpError::new(
                        NftablesNetlinkOutcome::IncompleteDump,
                        "nftables multipart dump was interrupted",
                    ));
                }
                MessageKind::Error(outcome) => {
                    return Err(NftablesDumpError::new(
                        outcome,
                        "nftables Netlink error response",
                    ));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dump_error_preserves_outcome_and_display() {
        let error = NftablesDumpError::new(
            NftablesNetlinkOutcome::IncompleteDump,
            "timed out before NLMSG_DONE",
        );
        assert_eq!(error.outcome, NftablesNetlinkOutcome::IncompleteDump);
        assert!(error.to_string().contains("IncompleteDump"));
        assert!(error.to_string().contains("timed out before NLMSG_DONE"));
    }
}

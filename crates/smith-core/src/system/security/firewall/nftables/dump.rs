//! Shared, read-only multipart nftables dump transport.

use crate::system::security::firewall::nftables::attributes::parse_attrs_checked;
use crate::system::security::firewall::nftables::models::{NfFamily};
use crate::system::security::firewall::nftables::request::build_dump_request;
use crate::system::security::firewall::nftables::response::{
    MessageKind, parse_response_messages,
};
use crate::system::security::firewall::nftables::socket::{
    NetlinkSocket, POLL_TIMEOUT_MS, RECV_BUF_SIZE,
};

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
/// as an error; partial entries are never returned as a successful result.
pub fn collect_dump(
    request_type: u16,
    response_type: u16,
    sequence: u32,
) -> Result<Vec<NftablesDumpEntry>, String> {
    let socket = NetlinkSocket::new().map_err(|error| format!("socket creation failed: {error}"))?;
    let request = build_dump_request(request_type, sequence, std::process::id());
    let sent = socket
        .send(&request)
        .map_err(|error| format!("send failed: {error}"))?;
    if sent != request.len() {
        return Err("short Netlink request send".to_string());
    }

    let mut entries = Vec::new();
    let mut receive_buffer = [0u8; RECV_BUF_SIZE];

    loop {
        match socket.poll(POLL_TIMEOUT_MS) {
            Ok(0) => return Err("Netlink dump timed out before NLMSG_DONE".to_string()),
            Ok(_) => {}
            Err(error) => return Err(format!("Netlink poll failed: {error}")),
        }

        let received = socket
            .recv(&mut receive_buffer)
            .map_err(|error| format!("Netlink receive failed: {error}"))?;
        if received == 0 {
            return Err("Netlink socket closed before NLMSG_DONE".to_string());
        }

        let messages = parse_response_messages(&receive_buffer[..received], sequence)
            .map_err(|outcome| format!("malformed Netlink response: {outcome:?}"))?;

        let message_count = messages.len();
        for (index, message) in messages.into_iter().enumerate() {
            if message.kind == MessageKind::Done && index + 1 != message_count {
                return Err("Netlink messages followed NLMSG_DONE in the same datagram".to_string());
            }
            match message.kind {
                MessageKind::Data => {
                    if message.message_type != response_type {
                        return Err(format!(
                            "unexpected nftables response type: expected {response_type}, got {}",
                            message.message_type
                        ));
                    }
                    if message.payload.len() < 4 {
                        return Err("nftables data message is missing nfgenmsg".to_string());
                    }

                    let family = NfFamily::from(message.payload[0]);
                    let attributes = parse_attrs_checked(&message.payload[4..])
                        .map_err(|error| format!("malformed nftables attributes: {error:?}"))?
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
                    return Err("nftables multipart dump was interrupted".to_string());
                }
                MessageKind::Error(outcome) => {
                    return Err(format!("nftables Netlink error: {outcome:?}"));
                }
            }
        }
    }
}

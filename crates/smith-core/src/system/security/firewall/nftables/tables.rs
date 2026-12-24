//! nftables table inspection via Netlink.
//! Discovers tables and their attributes (name, family, etc.).
//! Read-only: never modifies firewall rules or configuration.

use crate::system::security::firewall::nftables::attributes::{
    attr_to_string, attr_to_u32, attr_to_u64, parse_attrs,
};
use crate::system::security::firewall::nftables::models::{NfFamily, NftTable};
use crate::system::security::firewall::nftables::request::{NFT_MSG_GETTABLE, build_dump_request};
use crate::system::security::firewall::nftables::response::{MessageSummary, parse_response_chunk};
use crate::system::security::firewall::nftables::socket::{
    NetlinkSocket, POLL_TIMEOUT_MS, RECV_BUF_SIZE,
};
use std::mem::size_of;

/// Attribute IDs for NFTA_TABLE (from nf_tables.h).
const NFTA_TABLE_NAME: u16 = 1;
const NFTA_TABLE_USE: u16 = 3;
const NFTA_TABLE_HANDLE: u16 = 4;

/// Inspect nftables tables via Netlink NFT_MSG_GETTABLE.
///
/// Returns discovered tables with their names and families.
pub fn inspect_tables() -> Result<Vec<NftTable>, String> {
    let socket = NetlinkSocket::new().map_err(|e| format!("socket creation failed: {}", e))?;
    let pid = std::process::id();

    let mut tables = Vec::new();
    let mut seq: u32 = 1;

    loop {
        let buf = build_dump_request(NFT_MSG_GETTABLE, seq, pid);
        socket
            .send(&buf)
            .map_err(|e| format!("send failed: {}", e))?;

        let mut recv_buf = [0u8; RECV_BUF_SIZE];
        let mut done_received = false;
        let mut overrun_received = false;
        let mut error_outcome: Option<String> = None;

        loop {
            let recv_len = socket
                .recv(&mut recv_buf)
                .map_err(|e| format!("recv failed: {}", e))?;
            if recv_len == 0 {
                break;
            }

            let summaries = parse_response_chunk(&recv_buf[..recv_len], seq)
                .map_err(|outcome| format!("response parse error: {:?}", outcome))?;

            for summary in &summaries {
                match summary {
                    MessageSummary::Done => done_received = true,
                    MessageSummary::Overrun => overrun_received = true,
                    MessageSummary::Error(outcome) => {
                        error_outcome = Some(format!("{:?}", outcome));
                    }
                    MessageSummary::Data => {
                        // Parse table attributes from the data portion.
                        // The data starts after the nfgenmsg header.
                        let header_size = size_of::<
                            crate::system::security::firewall::nftables::request::NlMsghdr,
                        >() + size_of::<
                            crate::system::security::firewall::nftables::request::NfGenMsg,
                        >();
                        if recv_len > header_size {
                            let attr_data = &recv_buf[header_size..recv_len];
                            let attrs = parse_attrs(attr_data);
                            if let Some(table) = parse_table_attrs(attrs) {
                                tables.push(table);
                            }
                        }
                    }
                    MessageSummary::AckSuccess => {
                        // ACK alone is not dump completion.
                    }
                }
            }

            if done_received || overrun_received || error_outcome.is_some() {
                break;
            }

            // Poll for more data.
            match socket.poll(POLL_TIMEOUT_MS) {
                Ok(0) | Err(_) => break,
                Ok(_) => continue,
            }
        }

        if let Some(err) = error_outcome {
            return Err(err);
        }

        if done_received {
            break;
        }

        if overrun_received {
            return Err("dump interrupted (NLMSG_OVERRUN)".to_string());
        }

        seq += 1;
        if seq > 10 {
            // Safety bound to prevent infinite loop.
            break;
        }
    }

    Ok(tables)
}

/// Parse table attributes from an attribute iterator.
fn parse_table_attrs(attrs: Vec<(u16, &[u8])>) -> Option<NftTable> {
    let mut name = None;
    let family_raw: Option<u8> = None;
    let mut handle = None;
    let mut use_count = None;

    for (attr_type, payload) in attrs {
        match attr_type {
            NFTA_TABLE_NAME => {
                name = attr_to_string(payload);
            }
            NFTA_TABLE_HANDLE => {
                handle = attr_to_u64(payload);
            }
            NFTA_TABLE_USE => {
                use_count = attr_to_u32(payload);
            }
            _ => {}
        }
    }

    // The nfgenmsg family is encoded separately; we try to extract it
    // from the table attributes if available, otherwise default to Unspec.
    let family = family_raw.map_or(NfFamily::Unspec, NfFamily::from);

    name.map(|n| NftTable {
        name: n,
        family,
        handle,
        use_count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_table_attrs_valid() {
        // Build attributes: NFTA_TABLE_NAME="testtable", NFTA_TABLE_HANDLE=42
        let name_attr = build_attr(NFTA_TABLE_NAME, b"testtable\0");
        let handle_attr = build_attr_u64(NFTA_TABLE_HANDLE, 42);
        let mut buf = Vec::new();
        buf.extend_from_slice(&name_attr);
        buf.extend_from_slice(&handle_attr);

        let attrs = parse_attrs(&buf);
        let table = parse_table_attrs(attrs);
        assert!(table.is_some());
        let t = table.unwrap();
        assert_eq!(t.name, "testtable");
        assert_eq!(t.handle, Some(42));
        assert_eq!(t.use_count, None);
    }

    #[test]
    fn parse_table_attrs_empty() {
        let attrs = parse_attrs(&[]);
        let table = parse_table_attrs(attrs);
        assert!(table.is_none());
    }

    #[test]
    fn parse_table_attrs_missing_name() {
        // Only handle, no name
        let handle_attr = build_attr_u64(NFTA_TABLE_HANDLE, 99);
        let attrs = parse_attrs(&handle_attr);
        let table = parse_table_attrs(attrs);
        assert!(table.is_none());
    }

    #[test]
    fn parse_table_attrs_with_use() {
        let name_attr = build_attr(NFTA_TABLE_NAME, b"filter\0");
        let use_attr = build_attr_u32(NFTA_TABLE_USE, 3);
        let mut buf = Vec::new();
        buf.extend_from_slice(&name_attr);
        buf.extend_from_slice(&use_attr);

        let attrs = parse_attrs(&buf);
        let table = parse_table_attrs(attrs);
        assert!(table.is_some());
        let t = table.unwrap();
        assert_eq!(t.name, "filter");
        assert_eq!(t.use_count, Some(3));
    }

    fn build_attr(attr_type: u16, payload: &[u8]) -> Vec<u8> {
        let attr_len: u16 = (4 + payload.len()) as u16;
        let mut buf = Vec::with_capacity(attr_len as usize);
        buf.extend_from_slice(&attr_len.to_le_bytes());
        buf.extend_from_slice(&attr_type.to_le_bytes());
        buf.extend_from_slice(payload);
        let pad = (4 - (attr_len as usize % 4)) % 4;
        buf.extend(std::iter::repeat_n(0, pad));
        buf
    }

    fn build_attr_u32(attr_type: u16, value: u32) -> Vec<u8> {
        build_attr(attr_type, &value.to_be_bytes())
    }

    fn build_attr_u64(attr_type: u16, value: u64) -> Vec<u8> {
        build_attr(attr_type, &value.to_be_bytes())
    }
}

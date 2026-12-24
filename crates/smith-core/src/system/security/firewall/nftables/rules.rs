//! nftables rule inspection via Netlink.
//! Discovers rules and their attributes (table, chain, handle).
//! Read-only: never modifies firewall rules or configuration.
//! Does not attempt to decode rule expressions semantically.

use crate::system::security::firewall::nftables::attributes::{
    attr_to_string, attr_to_u64, parse_attrs,
};
use crate::system::security::firewall::nftables::models::{NfFamily, NftRule};
use crate::system::security::firewall::nftables::request::{NFT_MSG_GETRULE, build_dump_request};
use crate::system::security::firewall::nftables::response::{MessageSummary, parse_response_chunk};
use crate::system::security::firewall::nftables::socket::{
    NetlinkSocket, POLL_TIMEOUT_MS, RECV_BUF_SIZE,
};
use std::mem::size_of;

/// Attribute IDs for NFTA_RULE (from nf_tables.h).
const NFTA_RULE_TABLE: u16 = 1;
const NFTA_RULE_CHAIN: u16 = 2;
const NFTA_RULE_HANDLE: u16 = 3;
const NFTA_RULE_EXPRESSIONS: u16 = 4;

/// Inspect nftables rules via Netlink NFT_MSG_GETRULE.
///
/// Returns discovered rules with their handles and table/chain names.
/// Does not attempt to decode rule expressions semantically.
pub fn inspect_rules() -> Result<Vec<NftRule>, String> {
    let socket = NetlinkSocket::new().map_err(|e| format!("socket creation failed: {}", e))?;
    let pid = std::process::id();

    let mut rules = Vec::new();
    let mut seq: u32 = 1;

    loop {
        let buf = build_dump_request(NFT_MSG_GETRULE, seq, pid);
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
                        // Parse rule attributes from the data portion.
                        let header_size = size_of::<
                            crate::system::security::firewall::nftables::request::NlMsghdr,
                        >() + size_of::<
                            crate::system::security::firewall::nftables::request::NfGenMsg,
                        >();
                        if recv_len > header_size {
                            let attr_data = &recv_buf[header_size..recv_len];
                            let attrs = parse_attrs(attr_data);
                            if let Some(rule) = parse_rule_attrs(attrs) {
                                rules.push(rule);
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
            break;
        }
    }

    Ok(rules)
}

/// Parse rule attributes from an attribute iterator.
fn parse_rule_attrs(attrs: Vec<(u16, &[u8])>) -> Option<NftRule> {
    let mut table = None;
    let mut chain = None;
    let mut handle = None;

    for (attr_type, payload) in attrs {
        match attr_type {
            NFTA_RULE_TABLE => {
                table = attr_to_string(payload);
            }
            NFTA_RULE_CHAIN => {
                chain = attr_to_string(payload);
            }
            NFTA_RULE_HANDLE => {
                handle = attr_to_u64(payload);
            }
            NFTA_RULE_EXPRESSIONS => {
                // Expressions are present but we do not decode them
                // semantically - we only note their presence.
                let _ = payload;
            }
            _ => {}
        }
    }

    // Both table and chain are required.
    let table = table?;
    let chain = chain?;

    let family = NfFamily::Unspec; // Family not directly available in rule attributes

    Some(NftRule {
        table,
        chain,
        family,
        handle,
        position: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_rule_attrs_valid() {
        let table_attr = build_attr(NFTA_RULE_TABLE, b"filter\0");
        let chain_attr = build_attr(NFTA_RULE_CHAIN, b"input\0");
        let handle_attr = build_attr_u64(NFTA_RULE_HANDLE, 7);
        let mut buf = Vec::new();
        buf.extend_from_slice(&table_attr);
        buf.extend_from_slice(&chain_attr);
        buf.extend_from_slice(&handle_attr);

        let attrs = parse_attrs(&buf);
        let rule = parse_rule_attrs(attrs);
        assert!(rule.is_some());
        let r = rule.unwrap();
        assert_eq!(r.table, "filter");
        assert_eq!(r.chain, "input");
        assert_eq!(r.handle, Some(7));
    }

    #[test]
    fn parse_rule_attrs_missing_table() {
        let chain_attr = build_attr(NFTA_RULE_CHAIN, b"input\0");
        let attrs = parse_attrs(&chain_attr);
        let rule = parse_rule_attrs(attrs);
        assert!(rule.is_none());
    }

    #[test]
    fn parse_rule_attrs_missing_chain() {
        let table_attr = build_attr(NFTA_RULE_TABLE, b"filter\0");
        let attrs = parse_attrs(&table_attr);
        let rule = parse_rule_attrs(attrs);
        assert!(rule.is_none());
    }

    #[test]
    fn parse_rule_attrs_empty() {
        let attrs = parse_attrs(&[]);
        let rule = parse_rule_attrs(attrs);
        assert!(rule.is_none());
    }

    #[test]
    fn parse_rule_attrs_with_expressions() {
        let table_attr = build_attr(NFTA_RULE_TABLE, b"nat\0");
        let chain_attr = build_attr(NFTA_RULE_CHAIN, b"postrouting\0");
        let handle_attr = build_attr_u64(NFTA_RULE_HANDLE, 1);
        // Expressions attribute present but not decoded
        let expr_attr = build_attr(NFTA_RULE_EXPRESSIONS, &[0x01, 0x02, 0x03]);
        let mut buf = Vec::new();
        buf.extend_from_slice(&table_attr);
        buf.extend_from_slice(&chain_attr);
        buf.extend_from_slice(&handle_attr);
        buf.extend_from_slice(&expr_attr);

        let attrs = parse_attrs(&buf);
        let rule = parse_rule_attrs(attrs);
        assert!(rule.is_some());
        let r = rule.unwrap();
        assert_eq!(r.table, "nat");
        assert_eq!(r.chain, "postrouting");
        assert_eq!(r.handle, Some(1));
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

    fn build_attr_u64(attr_type: u16, value: u64) -> Vec<u8> {
        build_attr(attr_type, &value.to_be_bytes())
    }
}

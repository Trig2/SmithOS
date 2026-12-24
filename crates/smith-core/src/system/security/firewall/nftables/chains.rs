//! nftables chain inspection via Netlink.
//! Discovers chains and their attributes (name, type, hook, priority, policy, device).
//! Read-only: never modifies firewall rules or configuration.

use crate::system::security::firewall::nftables::attributes::{
    attr_to_string, attr_to_u32, attr_to_u64, parse_attrs,
};
use crate::system::security::firewall::nftables::models::{
    ChainPolicy, HookNumber, NfFamily, NftChain,
};
use crate::system::security::firewall::nftables::request::{NFT_MSG_GETCHAIN, build_dump_request};
use crate::system::security::firewall::nftables::response::{MessageSummary, parse_response_chunk};
use crate::system::security::firewall::nftables::socket::{
    NetlinkSocket, POLL_TIMEOUT_MS, RECV_BUF_SIZE,
};
use std::mem::size_of;

/// Attribute IDs for NFTA_CHAIN (from nf_tables.h).
const NFTA_CHAIN_TABLE: u16 = 1;
const NFTA_CHAIN_HANDLE: u16 = 2;
const NFTA_CHAIN_NAME: u16 = 3;
const NFTA_CHAIN_HOOK: u16 = 4;
const NFTA_CHAIN_POLICY: u16 = 5;
const NFTA_CHAIN_USE: u16 = 6;
const NFTA_CHAIN_TYPE: u16 = 7;

/// Attribute IDs for NFTA_HOOK (nested inside NFTA_CHAIN_HOOK).
const NFTA_HOOK_HOOKNUM: u16 = 1;
const NFTA_HOOK_PRIORITY: u16 = 2;
const NFTA_HOOK_DEV: u16 = 3;

/// Inspect nftables chains via Netlink NFT_MSG_GETCHAIN.
///
/// Returns discovered chains with their attributes including
/// base-chain hook information and policies.
pub fn inspect_chains() -> Result<Vec<NftChain>, String> {
    let socket = NetlinkSocket::new().map_err(|e| format!("socket creation failed: {}", e))?;
    let pid = std::process::id();

    let mut chains = Vec::new();
    let mut seq: u32 = 1;

    loop {
        let buf = build_dump_request(NFT_MSG_GETCHAIN, seq, pid);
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
                        // Parse chain attributes from the data portion.
                        let header_size = size_of::<
                            crate::system::security::firewall::nftables::request::NlMsghdr,
                        >() + size_of::<
                            crate::system::security::firewall::nftables::request::NfGenMsg,
                        >();
                        if recv_len > header_size {
                            let attr_data = &recv_buf[header_size..recv_len];
                            let attrs = parse_attrs(attr_data);
                            if let Some(chain) = parse_chain_attrs(attrs) {
                                chains.push(chain);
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

    Ok(chains)
}

/// Parse chain attributes from an attribute iterator.
fn parse_chain_attrs(attrs: Vec<(u16, &[u8])>) -> Option<NftChain> {
    let mut name = None;
    let mut table = None;
    let mut handle = None;
    let mut chain_type = None;
    let mut policy_raw = None;
    let mut use_count = None;
    let mut hook_num_raw = None;
    let mut hook_priority_raw = None;
    let mut device = None;
    let family_raw: Option<u8> = None;

    for (attr_type, payload) in attrs {
        match attr_type {
            NFTA_CHAIN_NAME => {
                name = attr_to_string(payload);
            }
            NFTA_CHAIN_TABLE => {
                table = attr_to_string(payload);
            }
            NFTA_CHAIN_HANDLE => {
                handle = attr_to_u64(payload);
            }
            NFTA_CHAIN_TYPE => {
                chain_type = attr_to_string(payload);
            }
            NFTA_CHAIN_POLICY => {
                policy_raw = attr_to_u32(payload);
            }
            NFTA_CHAIN_USE => {
                use_count = attr_to_u32(payload);
            }
            NFTA_CHAIN_HOOK => {
                // Nested attributes inside the hook attribute.
                let hook_attrs = parse_attrs(payload);
                for (hook_attr_type, hook_payload) in hook_attrs {
                    match hook_attr_type {
                        NFTA_HOOK_HOOKNUM => {
                            hook_num_raw = attr_to_u32(hook_payload);
                        }
                        NFTA_HOOK_PRIORITY => {
                            hook_priority_raw = attr_to_i32_from_u32(hook_payload);
                        }
                        NFTA_HOOK_DEV => {
                            device = attr_to_string(hook_payload);
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    // Both name and table are required.
    let name = name?;
    let table = table?;

    let family = family_raw.map_or(NfFamily::Unspec, NfFamily::from);
    let policy = policy_raw.map(ChainPolicy::from);
    let hook = hook_num_raw.map(HookNumber::from);

    let is_base_chain = hook_num_raw.is_some();

    Some(NftChain {
        name,
        table,
        family,
        handle,
        chain_type,
        hook,
        priority: hook_priority_raw,
        policy,
        device,
        use_count,
        is_base_chain,
    })
}

/// Extract an i32 from a u32 attribute payload.
fn attr_to_i32_from_u32(payload: &[u8]) -> Option<i32> {
    attr_to_u32(payload).map(|v| v as i32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_chain_attrs_valid_regular_chain() {
        // Regular chain: has name and table but no hook attributes.
        let name_attr = build_attr(NFTA_CHAIN_NAME, b"mychain\0");
        let table_attr = build_attr(NFTA_CHAIN_TABLE, b"mytable\0");
        let mut buf = Vec::new();
        buf.extend_from_slice(&name_attr);
        buf.extend_from_slice(&table_attr);

        let attrs = parse_attrs(&buf);
        let chain = parse_chain_attrs(attrs);
        assert!(chain.is_some());
        let c = chain.unwrap();
        assert_eq!(c.name, "mychain");
        assert_eq!(c.table, "mytable");
        assert!(!c.is_base_chain);
        assert_eq!(c.hook, None);
        assert_eq!(c.policy, None);
        assert_eq!(c.device, None);
    }

    #[test]
    fn parse_chain_attrs_base_chain_with_hook() {
        // Base chain with hook attributes: NFTA_CHAIN_HOOK contains
        // NFTA_HOOK_HOOKNUM=1 (input), NFTA_HOOK_PRIORITY=0, NFTA_HOOK_DEV="eth0"
        let hook_inner = build_hook_attrs();
        let hook_attr = build_attr_nested(NFTA_CHAIN_HOOK, &hook_inner);
        let name_attr = build_attr(NFTA_CHAIN_NAME, b"input_chain\0");
        let table_attr = build_attr(NFTA_CHAIN_TABLE, b"filter\0");
        let policy_attr = build_attr_u32(NFTA_CHAIN_POLICY, 1); // DROP
        let type_attr = build_attr(NFTA_CHAIN_TYPE, b"filter\0");

        let mut buf = Vec::new();
        buf.extend_from_slice(&name_attr);
        buf.extend_from_slice(&table_attr);
        buf.extend_from_slice(&type_attr);
        buf.extend_from_slice(&hook_attr);
        buf.extend_from_slice(&policy_attr);

        let attrs = parse_attrs(&buf);
        let chain = parse_chain_attrs(attrs);
        assert!(chain.is_some());
        let c = chain.unwrap();
        assert_eq!(c.name, "input_chain");
        assert_eq!(c.table, "filter");
        assert!(c.is_base_chain);
        assert_eq!(c.hook, Some(HookNumber::Input));
        assert_eq!(c.priority, Some(0));
        assert_eq!(c.policy, Some(ChainPolicy::Drop));
        assert_eq!(c.device, Some("eth0".to_string()));
    }

    #[test]
    fn parse_chain_attrs_missing_name() {
        let table_attr = build_attr(NFTA_CHAIN_TABLE, b"mytable\0");
        let attrs = parse_attrs(&table_attr);
        let chain = parse_chain_attrs(attrs);
        assert!(chain.is_none());
    }

    #[test]
    fn parse_chain_attrs_missing_table() {
        let name_attr = build_attr(NFTA_CHAIN_NAME, b"mychain\0");
        let attrs = parse_attrs(&name_attr);
        let chain = parse_chain_attrs(attrs);
        assert!(chain.is_none());
    }

    #[test]
    fn parse_chain_attrs_empty() {
        let attrs = parse_attrs(&[]);
        let chain = parse_chain_attrs(attrs);
        assert!(chain.is_none());
    }

    #[test]
    fn parse_chain_attrs_chain_type_filter() {
        let name_attr = build_attr(NFTA_CHAIN_NAME, b"forward\0");
        let table_attr = build_attr(NFTA_CHAIN_TABLE, b"filter\0");
        let type_attr = build_attr(NFTA_CHAIN_TYPE, b"filter\0");
        let mut buf = Vec::new();
        buf.extend_from_slice(&name_attr);
        buf.extend_from_slice(&table_attr);
        buf.extend_from_slice(&type_attr);

        let attrs = parse_attrs(&buf);
        let chain = parse_chain_attrs(attrs);
        assert!(chain.is_some());
        let c = chain.unwrap();
        assert_eq!(c.chain_type, Some("filter".to_string()));
        assert!(!c.is_base_chain);
    }

    #[test]
    fn parse_chain_attrs_chain_type_nat() {
        let name_attr = build_attr(NFTA_CHAIN_NAME, b"postrouting\0");
        let table_attr = build_attr(NFTA_CHAIN_TABLE, b"nat\0");
        let type_attr = build_attr(NFTA_CHAIN_TYPE, b"nat\0");
        let mut buf = Vec::new();
        buf.extend_from_slice(&name_attr);
        buf.extend_from_slice(&table_attr);
        buf.extend_from_slice(&type_attr);

        let attrs = parse_attrs(&buf);
        let chain = parse_chain_attrs(attrs);
        assert!(chain.is_some());
        let c = chain.unwrap();
        assert_eq!(c.chain_type, Some("nat".to_string()));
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

    fn build_attr_nested(attr_type: u16, payload: &[u8]) -> Vec<u8> {
        let attr_len: u16 = (4 + payload.len()) as u16;
        let mut buf = Vec::with_capacity(attr_len as usize);
        buf.extend_from_slice(&attr_len.to_le_bytes());
        buf.extend_from_slice(&attr_type.to_le_bytes());
        buf.extend_from_slice(payload);
        let pad = (4 - (attr_len as usize % 4)) % 4;
        buf.extend(std::iter::repeat_n(0, pad));
        buf
    }

    fn build_hook_attrs() -> Vec<u8> {
        let mut buf = Vec::new();
        // NFTA_HOOK_HOOKNUM = 1 (input hook)
        buf.extend_from_slice(&build_attr_u32(NFTA_HOOK_HOOKNUM, 1));
        // NFTA_HOOK_PRIORITY = 0
        buf.extend_from_slice(&build_attr_u32(NFTA_HOOK_PRIORITY, 0));
        // NFTA_HOOK_DEV = "eth0"
        buf.extend_from_slice(&build_attr(NFTA_HOOK_DEV, b"eth0\0"));
        buf
    }
}

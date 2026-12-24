//! nftables chain inspection via a validated read-only Netlink dump.

use crate::system::security::firewall::nftables::attributes::{
    attr_to_i32_be, attr_to_string, attr_to_u32_be, attr_to_u64_be, parse_attrs_checked,
};
use crate::system::security::firewall::nftables::dump::{NftablesDumpError, collect_dump};
use crate::system::security::firewall::nftables::models::{
    ChainPolicy, HookNumber, NfFamily, NftChain, NftablesNetlinkOutcome,
};
use crate::system::security::firewall::nftables::request::{NFT_MSG_GETCHAIN, NFT_MSG_NEWCHAIN};
use crate::system::security::firewall::nftables::socket::NFNL_SUBSYS_NFTABLES;

const NFTA_CHAIN_TABLE: u16 = 1;
const NFTA_CHAIN_HANDLE: u16 = 2;
const NFTA_CHAIN_NAME: u16 = 3;
const NFTA_CHAIN_HOOK: u16 = 4;
const NFTA_CHAIN_POLICY: u16 = 5;
const NFTA_CHAIN_USE: u16 = 6;
const NFTA_CHAIN_TYPE: u16 = 7;

const NFTA_HOOK_HOOKNUM: u16 = 1;
const NFTA_HOOK_PRIORITY: u16 = 2;
const NFTA_HOOK_DEV: u16 = 3;

/// Inspect all nftables chains. Success requires a complete NLMSG_DONE.
pub fn inspect_chains() -> Result<Vec<NftChain>, NftablesDumpError> {
    collect_dump(
        NFT_MSG_GETCHAIN,
        ((NFNL_SUBSYS_NFTABLES as u16) << 8) | NFT_MSG_NEWCHAIN,
        2,
    )?
    .into_iter()
    .map(|entry| {
        parse_chain_attrs(entry.family, entry.attributes).ok_or_else(|| {
            NftablesDumpError::new(
                NftablesNetlinkOutcome::Malformed,
                "nftables chain response is missing required attributes",
            )
        })
    })
    .collect()
}

fn parse_chain_attrs(family: NfFamily, attrs: Vec<(u16, Vec<u8>)>) -> Option<NftChain> {
    let mut name = None;
    let mut table = None;
    let mut handle = None;
    let mut chain_type = None;
    let mut policy_raw = None;
    let mut use_count = None;
    let mut hook_num_raw = None;
    let mut hook_priority_raw = None;
    let mut device = None;

    for (kind, payload) in attrs {
        match kind {
            NFTA_CHAIN_NAME => name = attr_to_string(&payload),
            NFTA_CHAIN_TABLE => table = attr_to_string(&payload),
            NFTA_CHAIN_HANDLE => handle = attr_to_u64_be(&payload),
            NFTA_CHAIN_TYPE => chain_type = attr_to_string(&payload),
            NFTA_CHAIN_POLICY => policy_raw = attr_to_u32_be(&payload),
            NFTA_CHAIN_USE => use_count = attr_to_u32_be(&payload),
            NFTA_CHAIN_HOOK => {
                let hook_attrs = parse_attrs_checked(&payload).ok()?;
                for (hook_kind, hook_payload) in hook_attrs {
                    match hook_kind {
                        NFTA_HOOK_HOOKNUM => hook_num_raw = attr_to_u32_be(hook_payload),
                        NFTA_HOOK_PRIORITY => hook_priority_raw = attr_to_i32_be(hook_payload),
                        NFTA_HOOK_DEV => device = attr_to_string(hook_payload),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    Some(NftChain {
        name: name?,
        table: table?,
        family,
        handle,
        chain_type,
        hook: hook_num_raw.map(|hook| HookNumber::from_family_and_hook(family, hook)),
        priority: hook_priority_raw,
        policy: policy_raw.map(ChainPolicy::from),
        device,
        use_count,
        is_base_chain: hook_num_raw.is_some(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attr(kind: u16, payload: &[u8]) -> Vec<u8> {
        let length = 4 + payload.len();
        let aligned = (length + 3) & !3;
        let mut bytes = Vec::with_capacity(aligned);
        bytes.extend_from_slice(&(length as u16).to_ne_bytes());
        bytes.extend_from_slice(&kind.to_ne_bytes());
        bytes.extend_from_slice(payload);
        bytes.resize(aligned, 0);
        bytes
    }

    #[test]
    fn parses_regular_chain_with_family() {
        let attrs = vec![
            (NFTA_CHAIN_NAME, b"mychain\0".to_vec()),
            (NFTA_CHAIN_TABLE, b"mytable\0".to_vec()),
        ];
        let chain = parse_chain_attrs(NfFamily::Ipv6, attrs).unwrap();
        assert_eq!(chain.name, "mychain");
        assert_eq!(chain.table, "mytable");
        assert_eq!(chain.family, NfFamily::Ipv6);
        assert!(!chain.is_base_chain);
    }

    #[test]
    fn parses_base_chain_hook_attributes() {
        let mut hook = attr(NFTA_HOOK_HOOKNUM, &1u32.to_be_bytes());
        hook.extend(attr(NFTA_HOOK_PRIORITY, &(-5i32).to_be_bytes()));
        hook.extend(attr(NFTA_HOOK_DEV, b"eth0\0"));
        let attrs = vec![
            (NFTA_CHAIN_NAME, b"input\0".to_vec()),
            (NFTA_CHAIN_TABLE, b"filter\0".to_vec()),
            (NFTA_CHAIN_TYPE, b"filter\0".to_vec()),
            (NFTA_CHAIN_HOOK, hook),
            (NFTA_CHAIN_POLICY, 0u32.to_be_bytes().to_vec()),
        ];
        let chain = parse_chain_attrs(NfFamily::Inet, attrs).unwrap();
        assert!(chain.is_base_chain);
        assert_eq!(chain.hook, Some(HookNumber::Input));
        assert_eq!(chain.priority, Some(-5));
        assert_eq!(chain.device.as_deref(), Some("eth0"));
        assert_eq!(chain.policy, Some(ChainPolicy::Drop));
    }

    #[test]
    fn parses_accept_policy_and_netdev_egress_hook() {
        let mut hook = attr(NFTA_HOOK_HOOKNUM, &1u32.to_be_bytes());
        hook.extend(attr(NFTA_HOOK_DEV, b"eth0\0"));
        let attrs = vec![
            (NFTA_CHAIN_NAME, b"egress\0".to_vec()),
            (NFTA_CHAIN_TABLE, b"filter\0".to_vec()),
            (NFTA_CHAIN_HOOK, hook),
            (NFTA_CHAIN_POLICY, 1u32.to_be_bytes().to_vec()),
        ];
        let chain = parse_chain_attrs(NfFamily::Netdev, attrs).unwrap();
        assert!(chain.is_base_chain);
        assert_eq!(chain.hook, Some(HookNumber::Egress));
        assert_eq!(chain.policy, Some(ChainPolicy::Accept));
    }

    #[test]
    fn rejects_malformed_nested_hook_attributes() {
        let attrs = vec![
            (NFTA_CHAIN_NAME, b"input\0".to_vec()),
            (NFTA_CHAIN_TABLE, b"filter\0".to_vec()),
            (NFTA_CHAIN_HOOK, vec![1, 0, 2]),
        ];
        assert!(parse_chain_attrs(NfFamily::Inet, attrs).is_none());
    }

    #[test]
    fn rejects_missing_required_attributes() {
        assert!(parse_chain_attrs(NfFamily::Inet, vec![]).is_none());
        assert!(
            parse_chain_attrs(NfFamily::Inet, vec![(NFTA_CHAIN_NAME, b"chain\0".to_vec())])
                .is_none()
        );
    }
}

//! nftables rule inspection via a validated read-only Netlink dump.
//! Rule expressions are retained as an observation only, not interpreted.

use crate::system::security::firewall::nftables::attributes::{attr_to_string, attr_to_u64_be};
use crate::system::security::firewall::nftables::dump::{NftablesDumpError, collect_dump};
use crate::system::security::firewall::nftables::models::{
    NfFamily, NftRule, NftablesNetlinkOutcome,
};
use crate::system::security::firewall::nftables::request::{NFT_MSG_GETRULE, NFT_MSG_NEWRULE};
use crate::system::security::firewall::nftables::socket::NFNL_SUBSYS_NFTABLES;

const NFTA_RULE_TABLE: u16 = 1;
const NFTA_RULE_CHAIN: u16 = 2;
const NFTA_RULE_HANDLE: u16 = 3;
const NFTA_RULE_EXPRESSIONS: u16 = 4;
const NFTA_RULE_POSITION: u16 = 6;

/// Inspect all nftables rules. Success requires a complete NLMSG_DONE.
pub fn inspect_rules() -> Result<Vec<NftRule>, NftablesDumpError> {
    collect_dump(
        NFT_MSG_GETRULE,
        ((NFNL_SUBSYS_NFTABLES as u16) << 8) | NFT_MSG_NEWRULE,
        3,
    )?
    .into_iter()
    .map(|entry| {
        parse_rule_attrs(entry.family, entry.attributes).ok_or_else(|| {
            NftablesDumpError::new(
                NftablesNetlinkOutcome::Malformed,
                "nftables rule response is missing required attributes",
            )
        })
    })
    .collect()
}

fn parse_rule_attrs(family: NfFamily, attrs: Vec<(u16, Vec<u8>)>) -> Option<NftRule> {
    let mut table = None;
    let mut chain = None;
    let mut handle = None;
    let mut position = None;

    for (kind, payload) in attrs {
        match kind {
            NFTA_RULE_TABLE => table = attr_to_string(&payload),
            NFTA_RULE_CHAIN => chain = attr_to_string(&payload),
            NFTA_RULE_HANDLE => handle = attr_to_u64_be(&payload),
            NFTA_RULE_POSITION => position = attr_to_u64_be(&payload),
            NFTA_RULE_EXPRESSIONS => {
                // Presence is intentionally not treated as proof of enforcement.
                // Expression decoding is outside this read-only discovery layer.
            }
            _ => {}
        }
    }

    Some(NftRule {
        table: table?,
        chain: chain?,
        family,
        handle,
        position,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rule_and_preserves_family_and_position() {
        let attrs = vec![
            (NFTA_RULE_TABLE, b"filter\0".to_vec()),
            (NFTA_RULE_CHAIN, b"input\0".to_vec()),
            (NFTA_RULE_HANDLE, 7u64.to_be_bytes().to_vec()),
            (NFTA_RULE_POSITION, 4u64.to_be_bytes().to_vec()),
            (NFTA_RULE_EXPRESSIONS, vec![1, 2, 3]),
        ];
        let rule = parse_rule_attrs(NfFamily::Inet, attrs).unwrap();
        assert_eq!(rule.table, "filter");
        assert_eq!(rule.chain, "input");
        assert_eq!(rule.family, NfFamily::Inet);
        assert_eq!(rule.handle, Some(7));
        assert_eq!(rule.position, Some(4));
    }

    #[test]
    fn rejects_rule_without_table_or_chain() {
        assert!(parse_rule_attrs(NfFamily::Ipv4, vec![]).is_none());
        assert!(
            parse_rule_attrs(
                NfFamily::Ipv4,
                vec![(NFTA_RULE_TABLE, b"filter\0".to_vec())]
            )
            .is_none()
        );
    }
}

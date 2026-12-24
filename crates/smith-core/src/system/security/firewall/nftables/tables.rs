//! nftables table inspection via a validated read-only Netlink dump.

use crate::system::security::firewall::nftables::attributes::{
    attr_to_string, attr_to_u32_be, attr_to_u64_be,
};
use crate::system::security::firewall::nftables::dump::{NftablesDumpError, collect_dump};
use crate::system::security::firewall::nftables::models::{
    NfFamily, NftTable, NftablesNetlinkOutcome,
};
use crate::system::security::firewall::nftables::request::{NFT_MSG_GETTABLE, NFT_MSG_NEWTABLE};
use crate::system::security::firewall::nftables::socket::NFNL_SUBSYS_NFTABLES;

const NFTA_TABLE_NAME: u16 = 1;
const NFTA_TABLE_USE: u16 = 3;
const NFTA_TABLE_HANDLE: u16 = 4;

/// Inspect all nftables tables. Success requires a complete NLMSG_DONE.
pub fn inspect_tables() -> Result<Vec<NftTable>, NftablesDumpError> {
    collect_dump(
        NFT_MSG_GETTABLE,
        ((NFNL_SUBSYS_NFTABLES as u16) << 8) | NFT_MSG_NEWTABLE,
        1,
    )?
    .into_iter()
    .map(|entry| {
        parse_table_attrs(entry.family, entry.attributes).ok_or_else(|| {
            NftablesDumpError::new(
                NftablesNetlinkOutcome::Malformed,
                "nftables table response is missing a valid name",
            )
        })
    })
    .collect()
}

fn parse_table_attrs(family: NfFamily, attrs: Vec<(u16, Vec<u8>)>) -> Option<NftTable> {
    let mut name = None;
    let mut handle = None;
    let mut use_count = None;

    for (kind, payload) in attrs {
        match kind {
            NFTA_TABLE_NAME => name = attr_to_string(&payload),
            NFTA_TABLE_HANDLE => handle = attr_to_u64_be(&payload),
            NFTA_TABLE_USE => use_count = attr_to_u32_be(&payload),
            _ => {}
        }
    }

    Some(NftTable {
        name: name?,
        family,
        handle,
        use_count,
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
    fn parses_table_and_preserves_family() {
        let attrs = vec![
            (NFTA_TABLE_NAME, b"filter\0".to_vec()),
            (NFTA_TABLE_HANDLE, 42u64.to_be_bytes().to_vec()),
            (NFTA_TABLE_USE, 3u32.to_be_bytes().to_vec()),
        ];
        let table = parse_table_attrs(NfFamily::Inet, attrs).unwrap();
        assert_eq!(table.name, "filter");
        assert_eq!(table.family, NfFamily::Inet);
        assert_eq!(table.handle, Some(42));
        assert_eq!(table.use_count, Some(3));
    }

    #[test]
    fn rejects_table_without_name() {
        assert!(parse_table_attrs(NfFamily::Ipv4, vec![]).is_none());
    }

    #[test]
    fn fixture_attributes_are_aligned() {
        let bytes = attr(NFTA_TABLE_NAME, b"filter\0");
        assert_eq!(bytes.len() % 4, 0);
    }
}

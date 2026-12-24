//! Netlink request construction for nftables queries.
//! Builds nlmsghdr + nfgenmsg for GETTABLE, GETCHAIN, and GETRULE operations.

use crate::system::security::firewall::nftables::socket::{
    NFNL_SUBSYS_NFTABLES, NLM_F_DUMP, NLM_F_REQUEST,
};
use std::mem::size_of;

/// Netlink message types.
pub const NLMSG_ERROR: u16 = 0x2;
pub const NLMSG_DONE: u16 = 0x3;
pub const NLMSG_OVERRUN: u16 = 0x4;

/// nftables message types (from nf_tables.h enum nf_tables_msg_types).
pub const NFT_MSG_GETTABLE: u16 = 1;
pub const NFT_MSG_GETCHAIN: u16 = 4;
pub const NFT_MSG_GETRULE: u16 = 8;
pub const NFT_MSG_NEWTABLE: u16 = 0;
pub const NFT_MSG_NEWCHAIN: u16 = 3;
pub const NFT_MSG_NEWRULE: u16 = 7;

/// Netlink message header (struct nlmsghdr).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct NlMsghdr {
    pub(crate) nlmsg_len: u32,
    pub(crate) nlmsg_type: u16,
    pub(crate) nlmsg_flags: u16,
    pub(crate) nlmsg_seq: u32,
    pub(crate) nlmsg_pid: u32,
}

impl NlMsghdr {
    pub(crate) const HEADER_SIZE: usize = size_of::<NlMsghdr>();
}

/// Netfilter generic message header (struct nfgenmsg).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct NfGenMsg {
    pub(crate) nfgen_family: u8,
    pub(crate) version: u8,
    pub(crate) res_id: u16,
}

impl NfGenMsg {
    pub const HEADER_SIZE: usize = size_of::<Self>();
}

/// Netlink error message payload (struct nlmsgerr).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct NlMsgerr {
    pub(crate) error: i32,
    pub(crate) msg: NlMsghdr,
}

/// Build a Netlink request buffer for an nftables dump operation.
///
/// Returns the byte buffer ready to send via sendto().
pub fn build_dump_request(msg_type: u16, seq: u32, pid: u32) -> Vec<u8> {
    let nlmsg_type = (NFNL_SUBSYS_NFTABLES as u16) << 8 | msg_type;
    let total_len = NlMsghdr::HEADER_SIZE + NfGenMsg::HEADER_SIZE;

    let mut buf = Vec::with_capacity(total_len);
    buf.extend_from_slice(&(total_len as u32).to_ne_bytes());
    buf.extend_from_slice(&nlmsg_type.to_ne_bytes());
    buf.extend_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    buf.extend_from_slice(&seq.to_ne_bytes());
    buf.extend_from_slice(&pid.to_ne_bytes());

    // nfgenmsg: AF_UNSPEC, NFNETLINK_V0, network-order resource ID zero.
    buf.extend_from_slice(&[0, 0, 0, 0]);
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_gettable_request() {
        let buf = build_dump_request(NFT_MSG_GETTABLE, 1, 1234);
        assert!(!buf.is_empty());
        assert!(buf.len() >= NlMsghdr::HEADER_SIZE + NfGenMsg::HEADER_SIZE);

        assert_eq!(
            u32::from_ne_bytes(buf[0..4].try_into().unwrap()) as usize,
            buf.len()
        );
        assert_eq!(
            u16::from_ne_bytes(buf[4..6].try_into().unwrap()),
            (NFNL_SUBSYS_NFTABLES as u16) << 8 | NFT_MSG_GETTABLE
        );
        let flags = u16::from_ne_bytes(buf[6..8].try_into().unwrap());
        assert_eq!(u32::from_ne_bytes(buf[8..12].try_into().unwrap()), 1);
        assert_eq!(u32::from_ne_bytes(buf[12..16].try_into().unwrap()), 1234);
        assert!(flags & NLM_F_REQUEST != 0);
        assert_eq!(flags & NLM_F_DUMP, NLM_F_DUMP);
    }

    #[test]
    fn build_getchain_request() {
        let buf = build_dump_request(NFT_MSG_GETCHAIN, 2, 5678);
        assert_eq!(
            u16::from_ne_bytes(buf[4..6].try_into().unwrap()),
            (NFNL_SUBSYS_NFTABLES as u16) << 8 | NFT_MSG_GETCHAIN
        );
        assert_eq!(u32::from_ne_bytes(buf[8..12].try_into().unwrap()), 2);
        assert_eq!(u32::from_ne_bytes(buf[12..16].try_into().unwrap()), 5678);
    }

    #[test]
    fn build_getrule_request() {
        let buf = build_dump_request(NFT_MSG_GETRULE, 3, 9012);
        assert_eq!(
            u16::from_ne_bytes(buf[4..6].try_into().unwrap()),
            (NFNL_SUBSYS_NFTABLES as u16) << 8 | NFT_MSG_GETRULE
        );
        assert_eq!(u32::from_ne_bytes(buf[8..12].try_into().unwrap()), 3);
        assert_eq!(u32::from_ne_bytes(buf[12..16].try_into().unwrap()), 9012);
    }

    #[test]
    fn nlmsgerr_size() {
        assert!(std::mem::size_of::<NlMsgerr>() >= NlMsghdr::HEADER_SIZE + 4);
    }
}

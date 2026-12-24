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
    let hdr = NlMsghdr {
        nlmsg_len: (size_of::<NlMsghdr>() + size_of::<NfGenMsg>()) as u32,
        nlmsg_type,
        nlmsg_flags: NLM_F_REQUEST | NLM_F_DUMP,
        nlmsg_seq: seq,
        nlmsg_pid: pid,
    };
    let genmsg = NfGenMsg {
        nfgen_family: 0, // AF_UNSPEC
        version: 0,
        res_id: 0,
    };

    let hdr_size = size_of::<NlMsghdr>();
    let genmsg_size = size_of::<NfGenMsg>();
    let total_len = hdr_size + genmsg_size;

    let mut buf = vec![0u8; total_len];
    unsafe {
        let hdr_ptr = &hdr as *const NlMsghdr as *const u8;
        let genmsg_ptr = &genmsg as *const NfGenMsg as *const u8;
        std::ptr::copy_nonoverlapping(hdr_ptr, buf.as_mut_ptr(), hdr_size);
        std::ptr::copy_nonoverlapping(genmsg_ptr, buf.as_mut_ptr().add(hdr_size), genmsg_size);
        // Fix up the nlmsg_len field
        *(buf.as_mut_ptr() as *mut u32) = total_len as u32;
    }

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

        // Parse back the header
        let hdr: &NlMsghdr = unsafe { &*(buf.as_ptr() as *const NlMsghdr) };
        assert_eq!(
            hdr.nlmsg_type,
            (NFNL_SUBSYS_NFTABLES as u16) << 8 | NFT_MSG_GETTABLE
        );
        assert_eq!(hdr.nlmsg_seq, 1);
        assert_eq!(hdr.nlmsg_pid, 1234);
        assert!(hdr.nlmsg_flags & NLM_F_REQUEST != 0);
        assert_eq!(hdr.nlmsg_flags & NLM_F_DUMP, NLM_F_DUMP);
    }

    #[test]
    fn build_getchain_request() {
        let buf = build_dump_request(NFT_MSG_GETCHAIN, 2, 5678);
        let hdr: &NlMsghdr = unsafe { &*(buf.as_ptr() as *const NlMsghdr) };
        assert_eq!(
            hdr.nlmsg_type,
            (NFNL_SUBSYS_NFTABLES as u16) << 8 | NFT_MSG_GETCHAIN
        );
        assert_eq!(hdr.nlmsg_seq, 2);
        assert_eq!(hdr.nlmsg_pid, 5678);
    }

    #[test]
    fn build_getrule_request() {
        let buf = build_dump_request(NFT_MSG_GETRULE, 3, 9012);
        let hdr: &NlMsghdr = unsafe { &*(buf.as_ptr() as *const NlMsghdr) };
        assert_eq!(
            hdr.nlmsg_type,
            (NFNL_SUBSYS_NFTABLES as u16) << 8 | NFT_MSG_GETRULE
        );
        assert_eq!(hdr.nlmsg_seq, 3);
        assert_eq!(hdr.nlmsg_pid, 9012);
    }

    #[test]
    fn nlmsgerr_size() {
        assert!(std::mem::size_of::<NlMsgerr>() >= NlMsghdr::HEADER_SIZE + 4);
    }
}

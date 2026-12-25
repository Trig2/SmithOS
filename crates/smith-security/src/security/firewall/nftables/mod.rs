//! nftables Netlink inspection.
//! Read-only live inspection of nftables ruleset via Netlink.
//! Never modifies firewall rules or configuration.

pub mod attributes;
pub mod chains;
pub mod dump;
pub mod models;
pub mod request;
pub mod response;
pub mod rules;
pub mod socket;
pub mod tables;

pub use attributes::{attr_to_string, attr_to_u32, attr_to_u64, parse_attrs};
pub use chains::inspect_chains;
pub use dump::{NftablesDumpEntry, NftablesDumpError, collect_dump};
pub use models::{
    ChainPolicy, HookNumber, NfFamily, NftChain, NftRule, NftTable, NftablesInspection,
    NftablesStatus,
};
pub use request::{NFT_MSG_GETCHAIN, NFT_MSG_GETRULE, NFT_MSG_GETTABLE, build_dump_request};
pub use response::{
    MessageKind, MessageSummary, NetlinkMessage, evaluate_dump, parse_response_chunk,
    parse_response_messages,
};
pub use rules::inspect_rules;
pub use socket::{NetlinkSocket, errno_to_outcome};
pub use tables::inspect_tables;

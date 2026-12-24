//! nftables models.
//! Typed observations from nftables Netlink inspection.
//! Never claims effective firewall enforcement.

use serde::{Deserialize, Serialize};

/// Netfilter address family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NfFamily {
    Unspec,
    Inet,
    Ipv4,
    Arp,
    Netdev,
    Ipv6,
    Decnet,
    Bridge,
    Unknown(u8),
}

impl From<u8> for NfFamily {
    fn from(v: u8) -> Self {
        match v {
            0 => NfFamily::Unspec,
            1 => NfFamily::Inet,
            2 => NfFamily::Ipv4,
            3 => NfFamily::Arp,
            5 => NfFamily::Netdev,
            10 => NfFamily::Ipv6,
            12 => NfFamily::Decnet,
            7 => NfFamily::Bridge,
            other => NfFamily::Unknown(other),
        }
    }
}

/// Hook number for base chains.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HookNumber {
    Prerouting,
    Input,
    Forward,
    Output,
    Postrouting,
    Ingress,
    Egress,
    Unknown(u32),
}

impl From<u32> for HookNumber {
    fn from(v: u32) -> Self {
        match v {
            0 => HookNumber::Prerouting,
            1 => HookNumber::Input,
            2 => HookNumber::Forward,
            3 => HookNumber::Output,
            4 => HookNumber::Postrouting,
            5 => HookNumber::Ingress,
            6 => HookNumber::Egress,
            other => HookNumber::Unknown(other),
        }
    }
}

/// Chain policy for base chains.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChainPolicy {
    Accept,
    Drop,
    Unknown(u32),
}

impl From<u32> for ChainPolicy {
    fn from(v: u32) -> Self {
        match v {
            0 => ChainPolicy::Accept,
            1 => ChainPolicy::Drop,
            other => ChainPolicy::Unknown(other),
        }
    }
}

/// Discovered nftables table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NftTable {
    pub name: String,
    pub family: NfFamily,
    pub handle: Option<u64>,
    pub use_count: Option<u32>,
}

/// Discovered nftables chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NftChain {
    pub name: String,
    pub table: String,
    pub family: NfFamily,
    pub handle: Option<u64>,
    pub chain_type: Option<String>,
    pub hook: Option<HookNumber>,
    pub priority: Option<i32>,
    pub policy: Option<ChainPolicy>,
    pub device: Option<String>,
    pub use_count: Option<u32>,
    pub is_base_chain: bool,
}

/// Discovered nftables rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NftRule {
    pub table: String,
    pub chain: String,
    pub family: NfFamily,
    pub handle: Option<u64>,
    pub position: Option<u64>,
}

/// nftables inspection result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NftablesInspection {
    pub tables: Vec<NftTable>,
    pub chains: Vec<NftChain>,
    pub rules: Vec<NftRule>,
    pub base_chain_count: usize,
    pub status: NftablesStatus,
}

impl NftablesInspection {
    pub fn empty() -> Self {
        Self {
            tables: Vec::new(),
            chains: Vec::new(),
            rules: Vec::new(),
            base_chain_count: 0,
            status: NftablesStatus::NoTables,
        }
    }
}

/// nftables inspection status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NftablesStatus {
    /// Tables discovered, no chains.
    TablesOnly,
    /// Chains discovered, no rules.
    ChainsWithoutRules,
    /// Rules discovered.
    RulesDiscovered,
    /// Base chains with hook info discovered.
    BaseChainsDiscovered,
    /// No tables found.
    NoTables,
    /// Permission denied.
    PermissionDenied,
    /// Kernel/interface unavailable.
    KernelUnavailable,
    /// Incomplete dump.
    IncompleteDump,
    /// Malformed response.
    Malformed,
    /// Unknown.
    Unknown,
}

/// Netlink inspection outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NftablesNetlinkOutcome {
    ActiveWithRuleset,
    NoRuleset,
    KernelUnavailable,
    PermissionDenied,
    InspectionFailed,
    Unknown,
    IncompleteDump,
    Malformed,
}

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

impl HookNumber {
    /// Decode a netfilter hook number using the hook namespace for `family`.
    ///
    /// Hook numbers overlap across Linux netfilter families (e.g.
    /// `NF_NETDEV_EGRESS == 1`, whereas `NF_INET_LOCAL_IN == 1`, and
    /// `NF_BR_BROUTING == 5` rather than ingress). Unknown families and
    /// unrecognized values are preserved as [`HookNumber::Unknown`].
    pub fn from_family_and_hook(family: NfFamily, hook: u32) -> Self {
        match (family, hook) {
            (NfFamily::Inet | NfFamily::Ipv4 | NfFamily::Ipv6, 0) => HookNumber::Prerouting,
            (NfFamily::Inet | NfFamily::Ipv4 | NfFamily::Ipv6, 1) => HookNumber::Input,
            (NfFamily::Inet | NfFamily::Ipv4 | NfFamily::Ipv6, 2) => HookNumber::Forward,
            (NfFamily::Inet | NfFamily::Ipv4 | NfFamily::Ipv6, 3) => HookNumber::Output,
            (NfFamily::Inet | NfFamily::Ipv4 | NfFamily::Ipv6, 4) => HookNumber::Postrouting,
            (NfFamily::Inet, 5) => HookNumber::Ingress,
            (NfFamily::Netdev, 0) => HookNumber::Ingress,
            (NfFamily::Netdev, 1) => HookNumber::Egress,
            (NfFamily::Arp, 0) => HookNumber::Input,
            (NfFamily::Arp, 1) => HookNumber::Output,
            (NfFamily::Arp, 2) => HookNumber::Forward,
            (NfFamily::Bridge, 0) => HookNumber::Prerouting,
            (NfFamily::Bridge, 1) => HookNumber::Input,
            (NfFamily::Bridge, 2) => HookNumber::Forward,
            (NfFamily::Bridge, 3) => HookNumber::Output,
            (NfFamily::Bridge, 4) => HookNumber::Postrouting,
            (_, other) => HookNumber::Unknown(other),
        }
    }
}

/// Decodes a hook number assuming `enum nf_inet_hooks` (`NFPROTO_INET`).
///
/// Callers that know the table/chain [`NfFamily`] should prefer
/// [`HookNumber::from_family_and_hook`].
impl From<u32> for HookNumber {
    fn from(v: u32) -> Self {
        Self::from_family_and_hook(NfFamily::Inet, v)
    }
}

/// Chain policy for base chains.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChainPolicy {
    Accept,
    Drop,
    Unknown(u32),
}

/// Decodes a netfilter verdict (`NF_DROP = 0`, `NF_ACCEPT = 1` in linux/netfilter.h).
impl From<u32> for ChainPolicy {
    fn from(v: u32) -> Self {
        match v {
            0 => ChainPolicy::Drop,
            1 => ChainPolicy::Accept,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_policy_matches_linux_netfilter_verdicts() {
        assert_eq!(ChainPolicy::from(0), ChainPolicy::Drop);
        assert_eq!(ChainPolicy::from(1), ChainPolicy::Accept);
        assert_eq!(ChainPolicy::from(2), ChainPolicy::Unknown(2));
    }

    #[test]
    fn hook_number_is_family_aware() {
        assert_eq!(
            HookNumber::from_family_and_hook(NfFamily::Inet, 5),
            HookNumber::Ingress
        );
        assert_eq!(
            HookNumber::from_family_and_hook(NfFamily::Ipv4, 5),
            HookNumber::Unknown(5)
        );
        assert_eq!(
            HookNumber::from_family_and_hook(NfFamily::Ipv6, 6),
            HookNumber::Unknown(6)
        );
        assert_eq!(HookNumber::from(6), HookNumber::Unknown(6));

        assert_eq!(
            HookNumber::from_family_and_hook(NfFamily::Netdev, 0),
            HookNumber::Ingress
        );
        assert_eq!(
            HookNumber::from_family_and_hook(NfFamily::Netdev, 1),
            HookNumber::Egress
        );
        assert_eq!(
            HookNumber::from_family_and_hook(NfFamily::Arp, 0),
            HookNumber::Input
        );
        assert_eq!(
            HookNumber::from_family_and_hook(NfFamily::Arp, 1),
            HookNumber::Output
        );
        assert_eq!(
            HookNumber::from_family_and_hook(NfFamily::Arp, 2),
            HookNumber::Forward
        );
        assert_eq!(
            HookNumber::from_family_and_hook(NfFamily::Bridge, 5),
            HookNumber::Unknown(5)
        );
        assert_eq!(
            HookNumber::from_family_and_hook(NfFamily::Unspec, 0),
            HookNumber::Unknown(0)
        );
    }
}

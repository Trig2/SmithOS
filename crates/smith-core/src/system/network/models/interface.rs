//! Network interface models.
//! Read-only snapippets of network interface state.

use serde::{Deserialize, Serialize};

/// Type of network interface where determinable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum InterfaceType {
    #[default]
    Unknown,
    Ethernet,
    Wireless,
    Loopback,
    Bridge,
    Tunnel,
    Other,
}

impl InterfaceType {
    /// Map a Linux `ARPHRD_*` interface type value to an [`InterfaceType`].
    pub fn from_arp_hrd(hrd: u16) -> Self {
        match hrd {
            1 => InterfaceType::Ethernet,   // ARPHRD_ETHER
            778 => InterfaceType::Loopback, // ARPHRD_LOOPBACK
            801 => InterfaceType::Wireless, // ARPHRD_IEEE80211_RADIOTAP
            656 => InterfaceType::Bridge,   // ARPHRD_ETHER (bridge commonly ethernet type)
            65534 => InterfaceType::Tunnel, // ARPHRD_TUNNEL
            other if other > 0 => InterfaceType::Other,
            _ => InterfaceType::Unknown,
        }
    }
}

/// Operational state of an interface as reported by the kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum InterfaceOperState {
    #[default]
    Unknown,
    NotPresent,
    Down,
    LowerLayerDown,
    Testing,
    Dormant,
    Up,
}

impl InterfaceOperState {
    /// Parse the kernel `operstate` string.
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Self {
        match s.trim() {
            "unknown" => InterfaceOperState::Unknown,
            "notpresent" => InterfaceOperState::NotPresent,
            "down" => InterfaceOperState::Down,
            "lowerLayerDown" | "lower_layer_down" => InterfaceOperState::LowerLayerDown,
            "testing" => InterfaceOperState::Testing,
            "dormant" => InterfaceOperState::Dormant,
            "up" => InterfaceOperState::Up,
            _ => InterfaceOperState::Unknown,
        }
    }

    /// Whether the interface is operationally up.
    pub fn is_up(self) -> bool {
        self == InterfaceOperState::Up
    }
}

/// Administrative state of an interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum AdminState {
    #[default]
    Unknown,
    Enabled,
    Disabled,
}

/// Interface flags bitmask (Linux `IFF_*` flags).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct InterfaceFlags(pub u32);

impl InterfaceFlags {
    pub const IFF_UP: u32 = 0x1;
    pub const IFF_BROADCAST: u32 = 0x2;
    pub const IFF_DEBUG: u32 = 0x4;
    pub const IFF_LOOPBACK: u32 = 0x8;
    pub const IFF_POINTOPOINT: u32 = 0x10;
    pub const IFF_RUNNING: u32 = 0x40;
    pub const IFF_NOARP: u32 = 0x80;
    pub const IFF_PROMISC: u32 = 0x100;
    pub const IFF_MULTICAST: u32 = 0x1000;

    /// Whether the interface is administratively up (IFF_UP).
    pub fn is_up(self) -> bool {
        self.0 & Self::IFF_UP != 0
    }

    /// Whether the interface is running (IFF_RUNNING).
    pub fn is_running(self) -> bool {
        self.0 & Self::IFF_RUNNING != 0
    }

    /// Whether the interface is a loopback interface (IFF_LOOPBACK).
    pub fn is_loopback(self) -> bool {
        self.0 & Self::IFF_LOOPBACK != 0
    }
}

/// SMITH-level availability classification for an interface.
// Distinguishes between an interface merely existing in the kernel and an
// interface that is actually usable for communication. An administratively
// enabled interface is NOT treated as proof of internet connectivity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum InterfaceAvailability {
    /// Interface exists in `/sys/class/net` but state is indeterminate.
    Present,
    /// Interface is operationally up.
    Operational,
    /// Interface is operational and has at least one assigned address.
    Connected,
    /// Interface is administratively enabled (IFF_UP).
    Enabled,
    /// Interface is present but not usable (down, not present, etc.).
    #[default]
    Unavailable,
}

impl InterfaceAvailability {
    /// Classify an interface from its raw state.
    pub fn classify(
        oper_state: InterfaceOperState,
        _admin_state: AdminState,
        flags: InterfaceFlags,
        has_address: bool,
    ) -> Self {
        if oper_state == InterfaceOperState::NotPresent {
            return InterfaceAvailability::Unavailable;
        }
        if oper_state != InterfaceOperState::Up {
            return InterfaceAvailability::Unavailable;
        }
        if !flags.is_up() {
            return InterfaceAvailability::Present;
        }
        if has_address {
            InterfaceAvailability::Connected
        } else {
            InterfaceAvailability::Operational
        }
    }

    /// Whether the interface is administratively enabled.
    pub fn is_enabled(self) -> bool {
        matches!(self, InterfaceAvailability::Enabled)
            || matches!(self, InterfaceAvailability::Operational)
            || matches!(self, InterfaceAvailability::Connected)
    }
}

/// Read-only snapshot of a single network interface.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkInterface {
    /// Kernel interface index (ifindex).
    pub index: u32,
    /// Interface name (e.g. `eth0`, `wlan0`, `lo`).
    pub name: String,
    /// Interface type where determinable.
    pub interface_type: InterfaceType,
    /// MAC address where available.
    pub mac_address: Option<String>,
    /// Operational state.
    pub oper_state: InterfaceOperState,
    /// Administrative state.
    pub admin_state: AdminState,
    /// SMITH availability classification.
    pub availability: InterfaceAvailability,
    /// Interface flags bitmask.
    pub flags: InterfaceFlags,
    /// MTU in bytes.
    pub mtu: Option<u32>,
    /// Link speed in Mbps where available.
    pub speed_mbps: Option<u64>,
    /// Assigned IPv4 and IPv6 addresses.
    pub addresses: Vec<crate::system::network::models::address::NetworkAddress>,
}

impl NetworkInterface {
    /// Whether the interface has at least one assigned address.
    pub fn has_address(&self) -> bool {
        !self.addresses.is_empty()
    }

    /// Whether the interface is considered up for traffic.
    pub fn is_usable(&self) -> bool {
        matches!(
            self.availability,
            InterfaceAvailability::Operational | InterfaceAvailability::Connected
        )
    }

    /// IPv4 addresses only.
    pub fn ipv4_addresses(&self) -> Vec<&crate::system::network::models::address::NetworkAddress> {
        self.addresses.iter().filter(|a| a.is_ipv4()).collect()
    }

    /// IPv6 addresses only.
    pub fn ipv6_addresses(&self) -> Vec<&crate::system::network::models::address::NetworkAddress> {
        self.addresses.iter().filter(|a| a.is_ipv6()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interface_type_from_arp_hrd() {
        assert_eq!(InterfaceType::from_arp_hrd(1), InterfaceType::Ethernet);
        assert_eq!(InterfaceType::from_arp_hrd(778), InterfaceType::Loopback);
        assert_eq!(InterfaceType::from_arp_hrd(0), InterfaceType::Unknown);
    }

    #[test]
    fn oper_state_from_str() {
        assert_eq!(InterfaceOperState::from_str("up"), InterfaceOperState::Up);
        assert_eq!(
            InterfaceOperState::from_str("down"),
            InterfaceOperState::Down
        );
        assert_eq!(
            InterfaceOperState::from_str("lowerLayerDown"),
            InterfaceOperState::LowerLayerDown
        );
        assert_eq!(
            InterfaceOperState::from_str("garbage"),
            InterfaceOperState::Unknown
        );
    }

    #[test]
    fn interface_flags_up_and_running() {
        let flags = InterfaceFlags(InterfaceFlags::IFF_UP | InterfaceFlags::IFF_RUNNING);
        assert!(flags.is_up());
        assert!(flags.is_running());
        assert!(!flags.is_loopback());
    }

    #[test]
    fn availability_classify_connected() {
        let avail = InterfaceAvailability::classify(
            InterfaceOperState::Up,
            AdminState::Enabled,
            InterfaceFlags(InterfaceFlags::IFF_UP),
            true,
        );
        assert_eq!(avail, InterfaceAvailability::Connected);
    }

    #[test]
    fn availability_classify_not_present() {
        let avail = InterfaceAvailability::classify(
            InterfaceOperState::NotPresent,
            AdminState::Enabled,
            InterfaceFlags(InterfaceFlags::IFF_UP),
            true,
        );
        assert_eq!(avail, InterfaceAvailability::Unavailable);
    }

    #[test]
    fn availability_enabled_not_connected() {
        // Enabled but no address -> Operational, not Connected.
        let avail = InterfaceAvailability::classify(
            InterfaceOperState::Up,
            AdminState::Enabled,
            InterfaceFlags(InterfaceFlags::IFF_UP),
            false,
        );
        assert_eq!(avail, InterfaceAvailability::Operational);
    }

    #[test]
    fn availability_is_enabled() {
        assert!(InterfaceAvailability::Connected.is_enabled());
        assert!(!InterfaceAvailability::Unavailable.is_enabled());
    }

    #[test]
    fn network_interface_ipv4_only() {
        let addr = |prefix: &str| parse_cidr(prefix);
        let iface = NetworkInterface {
            index: 2,
            name: "eth0".into(),
            interface_type: InterfaceType::Ethernet,
            mac_address: Some("aa:bb:cc:dd:ee:ff".into()),
            oper_state: InterfaceOperState::Up,
            admin_state: AdminState::Enabled,
            availability: InterfaceAvailability::Connected,
            flags: InterfaceFlags(InterfaceFlags::IFF_UP | InterfaceFlags::IFF_RUNNING),
            mtu: Some(1500),
            speed_mbps: Some(1000),
            addresses: vec![addr("192.168.1.5/24"), addr("fe80::1/64")],
        };
        assert_eq!(iface.ipv4_addresses().len(), 1);
        assert_eq!(iface.ipv6_addresses().len(), 1);
        assert!(iface.has_address());
        assert!(iface.is_usable());
    }

    fn parse_cidr(prefix: &str) -> crate::system::network::models::address::NetworkAddress {
        crate::system::network::models::address::parse_cidr(prefix).unwrap()
    }
}

//! Network address discovery from `libc::getifaddrs`.
//! Read-only collection of IPv4/IPv6 addresses, prefix lengths, and scopes
//! assigned to each interface.

use crate::system::network::models::{AddrFamily, NetworkAddress, NetworkInterface};
use std::net::{Ipv4Addr, Ipv6Addr};

/// Attach discovered addresses to interfaces.
///
/// `interfaces` must already be populated with interface metadata. Addresses
/// are matched by interface name and appended to each interface's
/// `addresses` field.
pub fn attach_addresses(interfaces: &mut [NetworkInterface]) {
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut ifap) } != 0 {
        return;
    }
    let mut cur = ifap;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        let iface_name = unsafe {
            std::ffi::CStr::from_ptr(ifa.ifa_name)
                .to_string_lossy()
                .to_string()
        };
        let addr_ptr = ifa.ifa_addr;
        if addr_ptr.is_null() {
            cur = ifa.ifa_next;
            continue;
        }
        let addr = unsafe { &*addr_ptr };
        match addr.sa_family as i32 {
            libc::AF_INET => {
                let sin = unsafe { &*(addr_ptr as *const libc::sockaddr_in) };
                let ip = Ipv4Addr::from(sin.sin_addr.s_addr.to_be_bytes());
                let prefix = if !ifa.ifa_netmask.is_null() {
                    let nm = unsafe { &*(ifa.ifa_netmask as *const libc::sockaddr_in) };
                    prefix_len_ipv4(nm.sin_addr.s_addr)
                } else {
                    None
                };
                let scope = if ip.is_loopback() {
                    Some("host".to_string())
                } else if ip.is_private() {
                    Some("private".to_string())
                } else {
                    Some("public".to_string())
                };
                let address = NetworkAddress {
                    family: AddrFamily::IPv4,
                    address: ip.to_string(),
                    prefix_len: prefix,
                    scope,
                };
                attach_to_interface(interfaces, &iface_name, address);
            }
            libc::AF_INET6 => {
                let sin6 = unsafe { &*(addr_ptr as *const libc::sockaddr_in6) };
                let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                let scope_id = sin6.sin6_scope_id;
                let prefix = if !ifa.ifa_netmask.is_null() {
                    let nm = unsafe { &*(ifa.ifa_netmask as *const libc::sockaddr_in6) };
                    prefix_len_ipv6(nm.sin6_addr.s6_addr)
                } else {
                    None
                };
                let scope = if scope_id != 0 {
                    Some(format!("link/{}", scope_id))
                } else if ip.is_loopback() {
                    Some("host".to_string())
                } else {
                    None
                };
                let address = NetworkAddress {
                    family: AddrFamily::IPv6,
                    address: ip.to_string(),
                    prefix_len: prefix,
                    scope,
                };
                attach_to_interface(interfaces, &iface_name, address);
            }
            _ => {}
        }
        cur = ifa.ifa_next;
    }
    unsafe { libc::freeifaddrs(ifap) };
}

/// Find the interface by name and push the address onto it.
fn attach_to_interface(interfaces: &mut [NetworkInterface], name: &str, address: NetworkAddress) {
    for iface in interfaces.iter_mut() {
        if iface.name == name {
            iface.addresses.push(address);
            return;
        }
    }
}

fn prefix_len_ipv4(mask: u32) -> Option<u8> {
    if mask == 0 {
        return Some(0);
    }
    Some(mask.leading_ones() as u8)
}

fn prefix_len_ipv6(mask: [u8; 16]) -> Option<u8> {
    let mut bits = 0u8;
    for &byte in &mask {
        bits = bits.saturating_add(byte.leading_ones() as u8);
        if byte != 0xFF {
            break;
        }
    }
    Some(bits)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attach_addresses_handles_missing() {
        let mut ifaces: Vec<NetworkInterface> = Vec::new();
        attach_addresses(&mut ifaces);
        assert!(ifaces.is_empty());
    }

    #[test]
    fn prefix_len_ipv4_full_mask() {
        assert_eq!(prefix_len_ipv4(0xFFFFFFFF), Some(32));
    }

    #[test]
    fn prefix_len_ipv4_half_mask() {
        assert_eq!(prefix_len_ipv4(0xFFFFFF00), Some(24));
    }

    #[test]
    fn prefix_len_ipv4_zero_mask() {
        assert_eq!(prefix_len_ipv4(0), Some(0));
    }

    #[test]
    fn prefix_len_ipv6_full_mask() {
        assert_eq!(prefix_len_ipv6([0xFF; 16]), Some(128));
    }

    #[test]
    fn prefix_len_ipv6_half_mask() {
        assert_eq!(
            prefix_len_ipv6([
                0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
            ]),
            Some(32)
        );
    }
}

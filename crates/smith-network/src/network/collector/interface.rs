//! Network interface discovery from `/sys/class/net`.
//! Read-only collection of interface metadata: name, index, type, MAC,
//! operational state, administrative state, flags, MTU, and speed.
//! Address discovery is handled in `address.rs`.

use smith_core::errors::SmithResult;
use smith_core::types::network::{
    AdminState, InterfaceAvailability, InterfaceFlags, InterfaceOperState, InterfaceType,
    NetworkInterface,
};
use std::path::Path;

/// Discover all network interfaces from `/sys/class/net`.
pub fn discover_interfaces() -> SmithResult<Vec<NetworkInterface>> {
    let net_dir = Path::new("/sys/class/net");
    let entries = match std::fs::read_dir(net_dir) {
        Ok(e) => e,
        Err(_) => return Ok(Vec::new()),
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let name = match entry.file_name().to_str() {
            Some(n) => n.to_string(),
            None => continue,
        };
        if let Some(iface) = read_interface(&name) {
            out.push(iface);
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

/// Read a single interface's metadata from `/sys/class/net/<name>`.
pub fn read_interface(name: &str) -> Option<NetworkInterface> {
    let base = Path::new("/sys/class/net").join(name);
    let index = read_sysfs_u32(&base, "ifindex")
        .unwrap_or_else(|| unsafe { libc::if_nametoindex(name.as_ptr() as *const i8) });
    let mac = read_sysfs_str(&base, "address");
    let oper_state = read_sysfs_str(&base, "operstate")
        .map(|s| InterfaceOperState::from_str(&s))
        .unwrap_or_default();
    let mtu = read_sysfs_u32(&base, "mtu");
    let speed_mbps = read_sysfs_u64(&base, "speed");
    let hrd = read_sysfs_u16(&base, "type");
    let interface_type = InterfaceType::from_arp_hrd(hrd);
    let flags = read_interface_flags(name).unwrap_or_default();
    let admin_state = if flags.is_up() {
        AdminState::Enabled
    } else {
        AdminState::Disabled
    };
    let availability = InterfaceAvailability::classify(
        oper_state,
        admin_state,
        flags,
        false, // addresses are populated separately by the address collector
    );
    Some(NetworkInterface {
        index,
        name: name.to_string(),
        interface_type,
        mac_address: mac.filter(|m| !m.is_empty() && m != "00:00:00:00:00:00"),
        oper_state,
        admin_state,
        availability,
        flags,
        mtu,
        speed_mbps,
        addresses: Vec::new(), // populated by address collection
    })
}

fn read_sysfs_u32(base: &Path, file: &str) -> Option<u32> {
    let contents = std::fs::read_to_string(base.join(file)).ok()?;
    contents.trim().parse::<u32>().ok()
}

fn read_sysfs_u64(base: &Path, file: &str) -> Option<u64> {
    let contents = std::fs::read_to_string(base.join(file)).ok()?;
    contents.trim().parse::<u64>().ok()
}

fn read_sysfs_u16(base: &Path, file: &str) -> u16 {
    let contents = match std::fs::read_to_string(base.join(file)) {
        Ok(c) => c,
        Err(_) => return 0,
    };
    contents.trim().parse::<u16>().unwrap_or(0)
}

fn read_sysfs_str(base: &Path, file: &str) -> Option<String> {
    std::fs::read_to_string(base.join(file)).ok()
}

#[allow(clippy::collapsible_if)]
fn read_interface_flags(name: &str) -> SmithResult<InterfaceFlags> {
    // Prefer /sys/class/net/<name>/flags (hex).
    if let Ok(contents) = std::fs::read_to_string(format!("/sys/class/net/{}/flags", name)) {
        if let Ok(val) = u32::from_str_radix(contents.trim(), 16) {
            return Ok(InterfaceFlags(val));
        }
    }
    // Fall back to ioctl SIOCGIFFLAGS via libc.
    unsafe {
        let sock = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0);
        if sock < 0 {
            return Ok(InterfaceFlags(0));
        }
        let mut ifr: libc::ifreq = std::mem::zeroed();
        let cname = match std::ffi::CString::new(name) {
            Ok(c) => c,
            Err(_) => {
                libc::close(sock);
                return Ok(InterfaceFlags(0));
            }
        };
        let name_bytes = cname.as_bytes_with_nul();
        let len = name_bytes.len().min(libc::IFNAMSIZ);
        for (i, &b) in name_bytes[..len].iter().enumerate() {
            ifr.ifr_name[i] = b as i8;
        }
        if libc::ioctl(sock, libc::SIOCGIFFLAGS, &mut ifr) == 0 {
            libc::close(sock);
            return Ok(InterfaceFlags(ifr.ifr_ifru.ifru_flags as u32));
        }
        libc::close(sock);
        Ok(InterfaceFlags(0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discover_interfaces_handles_missing() {
        // Must not panic if /sys/class/net is absent.
        let _ = discover_interfaces();
    }

    #[test]
    fn read_interface_defaults_on_error() {
        // Non-existent interface should produce defaults, not panic.
        let iface = read_interface("definitely_not_an_interface_xyz");
        assert!(iface.is_none() || iface.unwrap().index == 0);
    }

    #[test]
    fn read_interface_flags_default_on_error() {
        let flags = read_interface_flags("definitely_not_an_interface_xyz");
        assert!(flags.is_ok());
    }
}

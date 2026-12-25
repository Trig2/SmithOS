//! Device discovery.
//! Reads /sys in a read-only fashion to enumerate block, network, and
//! graphics devices.

use crate::system::info::{
    AudioDevice, BlockDevice, BluetoothDevice, GraphicsDevice, HardwareDevice, NetworkInterface,
    PrinterDevice, UsbDevice,
};

fn read_sysfs(path: &str) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
}

fn read_sysfs_u64(path: &str) -> Option<u64> {
    read_sysfs(path).and_then(|s| s.trim().parse::<u64>().ok())
}

/// Discover block devices from /sys/block.
fn discover_block() -> Vec<HardwareDevice> {
    let mut out = Vec::new();
    let entries = match std::fs::read_dir("/sys/block") {
        Ok(e) => e,
        Err(_) => return out,
    };
    for entry in entries.flatten() {
        let name = match entry.file_name().to_str() {
            Some(n) => n.to_string(),
            None => continue,
        };
        // Skip pseudo / virtual devices that are not real block devices.
        if name.starts_with("loop")
            || name.starts_with("ram")
            || name.starts_with("fd")
            || name.starts_with("sr")
        {
            continue;
        }
        let base = format!("/sys/block/{}", name);
        let size_sectors = read_sysfs_u64(&format!("{}/size", base));
        let size_bytes = size_sectors.map(|s| s * 512);
        let model = read_sysfs(&format!("{}/device/model", base));
        let removable = read_sysfs(&format!("{}/removable", base))
            .as_deref()
            .map(|s| s == "1");
        let read_only = read_sysfs(&format!("{}/ro", base))
            .as_deref()
            .map(|s| s == "1");
        out.push(HardwareDevice::Block(BlockDevice {
            name,
            size_bytes,
            model,
            removable,
            read_only,
        }));
    }
    out
}

/// Discover network interfaces from /sys/class/net.
fn discover_network() -> Vec<HardwareDevice> {
    let mut out = Vec::new();
    let entries = match std::fs::read_dir("/sys/class/net") {
        Ok(e) => e,
        Err(_) => return out,
    };
    for entry in entries.flatten() {
        let name = match entry.file_name().to_str() {
            Some(n) => n.to_string(),
            None => continue,
        };
        let base = format!("/sys/class/net/{}", name);
        let mac_address = read_sysfs(&format!("{}/address", base));
        let oper_state = read_sysfs(&format!("{}/operstate", base));
        let speed_mbps = read_sysfs_u64(&format!("{}/speed", base));
        let mtu = read_sysfs(&format!("{}/mtu", base)).and_then(|s| s.parse::<u32>().ok());
        out.push(HardwareDevice::Network(NetworkInterface {
            name,
            mac_address,
            ipv4_addresses: Vec::new(),
            ipv6_addresses: Vec::new(),
            oper_state,
            speed_mbps,
            mtu,
        }));
    }
    out
}

/// Discover graphics devices from /sys/class/drm.
fn discover_graphics() -> Vec<HardwareDevice> {
    let mut out = Vec::new();
    let entries = match std::fs::read_dir("/sys/class/drm") {
        Ok(e) => e,
        Err(_) => return out,
    };
    for entry in entries.flatten() {
        let name = match entry.file_name().to_str() {
            Some(n) => n.to_string(),
            None => continue,
        };
        if !name.starts_with("card") {
            continue;
        }
        let base = format!("/sys/class/drm/{}", name);
        let device_dir = format!("{}/device", base);
        let vendor = read_sysfs(&format!("{}/vendor", device_dir));
        let device_id = read_sysfs(&format!("{}/device", device_dir));
        let pci_id = vendor
            .as_ref()
            .zip(device_id.as_ref())
            .map(|(v, d)| format!("{}:{}", v, d));
        // Read the driver symlink target name.
        let driver = std::fs::read_link(format!("{}/device/driver", base))
            .ok()
            .and_then(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .map(|s| s.to_string())
            });
        let name_field = read_sysfs(&format!("{}/device/modalias", base));
        out.push(HardwareDevice::Graphics(GraphicsDevice {
            name: name_field,
            vendor,
            pci_id,
            driver,
        }));
    }
    out
}

/// Discover USB devices from /sys/bus/usb/devices.
fn discover_usb() -> Vec<HardwareDevice> {
    let mut out = Vec::new();
    let entries = match std::fs::read_dir("/sys/bus/usb/devices") {
        Ok(e) => e,
        Err(_) => return out,
    };
    for entry in entries.flatten() {
        let name = match entry.file_name().to_str() {
            Some(n) => n.to_string(),
            None => continue,
        };
        // Skip interface-level entries (contain ':').
        if name.contains(':') {
            continue;
        }
        let base = format!("/sys/bus/usb/devices/{}", name);
        let vendor_id = read_sysfs(&format!("{}/idVendor", base));
        let product_id = read_sysfs(&format!("{}/idProduct", base));
        let manufacturer = read_sysfs(&format!("{}/manufacturer", base));
        let product = read_sysfs(&format!("{}/product", base));
        let serial = read_sysfs(&format!("{}/serial", base));
        let parts: Vec<&str> = name.split('-').collect();
        let bus = parts.first().map(|s| s.to_string()).unwrap_or_default();
        let device = parts.get(1).map(|s| s.to_string()).unwrap_or_default();
        out.push(HardwareDevice::Usb(UsbDevice {
            bus,
            device,
            vendor_id,
            product_id,
            manufacturer,
            product,
            serial,
        }));
    }
    out
}

/// Discover audio devices from /sys/class/sound.
fn discover_audio() -> Vec<HardwareDevice> {
    let mut out = Vec::new();
    let entries = match std::fs::read_dir("/sys/class/sound") {
        Ok(e) => e,
        Err(_) => return out,
    };
    for entry in entries.flatten() {
        let name = match entry.file_name().to_str() {
            Some(n) => n.to_string(),
            None => continue,
        };
        if !name.starts_with("card") {
            continue;
        }
        let base = format!("/sys/class/sound/{}", name);
        let driver = std::fs::read_link(format!("{}/device/driver", base))
            .ok()
            .and_then(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .map(|s| s.to_string())
            });
        let card_name = read_sysfs(&format!("{}/name", base));
        out.push(HardwareDevice::Audio(AudioDevice {
            name: card_name.unwrap_or_else(|| name.clone()),
            card: Some(name),
            driver,
        }));
    }
    out
}

/// Discover Bluetooth devices from /sys/class/bluetooth.
fn discover_bluetooth() -> Vec<HardwareDevice> {
    let mut out = Vec::new();
    let entries = match std::fs::read_dir("/sys/class/bluetooth") {
        Ok(e) => e,
        Err(_) => return out,
    };
    for entry in entries.flatten() {
        let name = match entry.file_name().to_str() {
            Some(n) => n.to_string(),
            None => continue,
        };
        let base = format!("/sys/class/bluetooth/{}", name);
        let address = read_sysfs(&format!("{}/address", base));
        let connected = read_sysfs(&format!("{}/connected", base))
            .as_deref()
            .map(|s| s == "1")
            .unwrap_or(false);
        let paired = read_sysfs(&format!("{}/paired", base))
            .as_deref()
            .map(|s| s == "1")
            .unwrap_or(false);
        out.push(HardwareDevice::Bluetooth(BluetoothDevice {
            name,
            address,
            connected,
            paired,
        }));
    }
    out
}

/// Discover printer devices from CUPS or /dev.
fn discover_printers() -> Vec<HardwareDevice> {
    let mut out = Vec::new();
    // Check /dev for lp devices.
    let entries = match std::fs::read_dir("/dev") {
        Ok(e) => e,
        Err(_) => return out,
    };
    for entry in entries.flatten() {
        let name = match entry.file_name().to_str() {
            Some(n) => n.to_string(),
            None => continue,
        };
        if !name.starts_with("lp") {
            continue;
        }
        out.push(HardwareDevice::Printer(PrinterDevice {
            name,
            status: None,
            uri: None,
        }));
    }
    out
}

/// Discover all devices.
pub fn discover_devices() -> Vec<HardwareDevice> {
    let mut devices = discover_block();
    devices.extend(discover_network());
    devices.extend(discover_graphics());
    devices.extend(discover_usb());
    devices.extend(discover_audio());
    devices.extend(discover_bluetooth());
    devices.extend(discover_printers());
    devices
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discover_devices_handles_missing_sys() {
        // /sys may not be mounted; must not panic.
        let _ = discover_devices();
    }

    #[test]
    fn read_sysfs_missing_returns_none() {
        assert_eq!(read_sysfs("/proc/does/not/exist"), None);
    }
}

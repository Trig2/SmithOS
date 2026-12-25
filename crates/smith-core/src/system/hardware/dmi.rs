//! DMI / system board information discovery.
//! Read-only discovery from /sys/class/dmi/id.

use crate::system::info::DmiInfo;

fn read_dmi_file(name: &str) -> Option<String> {
    std::fs::read_to_string(format!("/sys/class/dmi/id/{}", name))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Discover DMI / system board information.
/// Returns defaults when /sys/class/dmi/id is unavailable.
pub fn discover_dmi() -> DmiInfo {
    DmiInfo {
        sys_vendor: read_dmi_file("sys_vendor"),
        product_name: read_dmi_file("product_name"),
        product_version: read_dmi_file("product_version"),
        board_vendor: read_dmi_file("board_vendor"),
        board_name: read_dmi_file("board_name"),
        board_version: read_dmi_file("board_version"),
        bios_vendor: read_dmi_file("bios_vendor"),
        bios_version: read_dmi_file("bios_version"),
        bios_release_date: read_dmi_file("bios_release_date"),
        chassis_type: read_dmi_file("chassis_type"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discover_dmi_handles_missing() {
        // /sys/class/dmi/id may not exist; must not panic.
        let _ = discover_dmi();
    }

    #[test]
    fn dmi_info_default_is_empty() {
        let dmi = DmiInfo::default();
        assert!(dmi.sys_vendor.is_none());
        assert!(dmi.board_name.is_none());
    }
}

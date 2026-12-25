//! Battery information discovery.
//! Read-only discovery from /sys/class/power_supply.

use crate::system::info::BatteryInfo;

fn read_supply_file(base: &str, name: &str) -> Option<String> {
    std::fs::read_to_string(format!("{}/{}", base, name))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn read_supply_u64(base: &str, name: &str) -> Option<u64> {
    read_supply_file(base, name).and_then(|s| s.trim().parse::<u64>().ok())
}

/// Discover battery information from /sys/class/power_supply.
/// Returns empty vec when no batteries are present.
pub fn discover_batteries() -> Vec<BatteryInfo> {
    let entries = match std::fs::read_dir("/sys/class/power_supply") {
        Ok(e) => e,
        Err(_) => return Vec::new(),
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let name = match entry.file_name().to_str() {
            Some(n) => n.to_string(),
            None => continue,
        };
        let base = format!("/sys/class/power_supply/{}", name);
        let present = read_supply_file(&base, "present")
            .as_deref()
            .map(|s| s == "1")
            .unwrap_or(true);
        let energy_now = read_supply_u64(&base, "energy_now").map(|v| v as f64 / 1_000_000.0);
        let energy_full = read_supply_u64(&base, "energy_full").map(|v| v as f64 / 1_000_000.0);
        let energy_full_design =
            read_supply_u64(&base, "energy_full_design").map(|v| v as f64 / 1_000_000.0);
        let power_now = read_supply_u64(&base, "power_now").map(|v| v as f64 / 1_000_000.0);
        let voltage_now = read_supply_u64(&base, "voltage_now").map(|v| v as f64 / 1_000_000.0);
        let cycle_count = read_supply_u64(&base, "cycle_count").map(|v| v as u32);
        out.push(BatteryInfo {
            name,
            status: read_supply_file(&base, "status"),
            energy_now_wh: energy_now,
            energy_full_wh: energy_full,
            energy_full_design_wh: energy_full_design,
            power_now_w: power_now,
            voltage_now_v: voltage_now,
            cycle_count,
            present,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discover_batteries_handles_missing() {
        // /sys/class/power_supply may not exist; must not panic.
        let _ = discover_batteries();
    }

    #[test]
    fn battery_info_default_is_not_present() {
        let bat = BatteryInfo::default();
        assert!(!bat.present);
        assert!(bat.status.is_none());
    }
}

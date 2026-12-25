//! Hardware monitoring (temperature sensor) discovery.
//! Read-only discovery from /sys/class/hwmon.

use crate::system::info::TemperatureReading;

fn read_hwmon_file(base: &str, name: &str) -> Option<String> {
    std::fs::read_to_string(format!("{}/{}", base, name))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn read_hwmon_temp(base: &str, name: &str) -> Option<f64> {
    // hwmon temperatures are in millidegrees Celsius.
    read_hwmon_file(base, name)
        .and_then(|s| s.trim().parse::<f64>().ok())
        .map(|v| v / 1000.0)
}

/// Discover temperature readings from /sys/class/hwmon.
/// Returns empty vec when no hwmon devices are present.
pub fn discover_temperatures() -> Vec<TemperatureReading> {
    let entries = match std::fs::read_dir("/sys/class/hwmon") {
        Ok(e) => e,
        Err(_) => return Vec::new(),
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let name = match entry.file_name().to_str() {
            Some(n) => n.to_string(),
            None => continue,
        };
        let base = format!("/sys/class/hwmon/{}", name);
        let temp_files: Vec<String> = match std::fs::read_dir(&base) {
            Ok(rd) => rd
                .flatten()
                .filter_map(|e| {
                    let fname = e.file_name().to_str()?.to_string();
                    if fname.starts_with("temp") && fname.ends_with("_input") {
                        Some(fname)
                    } else {
                        None
                    }
                })
                .collect(),
            Err(_) => continue,
        };
        for temp_file in temp_files {
            let sensor_name = temp_file.replace("_input", "_label");
            let sensor = read_hwmon_file(&base, &sensor_name)
                .unwrap_or_else(|| format!("{}/{}", name, temp_file));
            let temp_celsius = match read_hwmon_temp(&base, &temp_file) {
                Some(v) => v,
                None => continue,
            };
            let temp_max = read_hwmon_temp(&base, &temp_file.replace("_input", "_max"));
            let temp_crit = read_hwmon_temp(&base, &temp_file.replace("_input", "_crit"));
            out.push(TemperatureReading {
                sensor,
                temp_celsius,
                temp_max_celsius: temp_max,
                temp_crit_celsius: temp_crit,
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discover_temperatures_handles_missing() {
        // /sys/class/hwmon may not exist; must not panic.
        let _ = discover_temperatures();
    }
}

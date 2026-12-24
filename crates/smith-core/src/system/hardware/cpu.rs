//! CPU hardware discovery.
//! Reads /proc/cpuinfo in a read-only fashion.

use crate::system::info::CpuInfo;

/// Parse /proc/cpuinfo into a CpuInfo.
/// Returns None when /proc/cpuinfo is unavailable or unparseable.
pub fn parse_cpu() -> Option<CpuInfo> {
    let contents = std::fs::read_to_string("/proc/cpuinfo").ok()?;
    let mut vendor_id: Option<String> = None;
    let mut brand: Option<String> = None;
    let mut logical_cores: usize = 0;
    let mut physical_pairs: std::collections::HashSet<(String, String)> =
        std::collections::HashSet::new();
    let mut frequency_mhz: Option<f64> = None;
    let mut capabilities: Option<Vec<String>> = None;

    for block in contents.split("\n\n") {
        let mut block_vendor: Option<String> = None;
        let mut block_brand: Option<String> = None;
        let mut block_freq: Option<f64> = None;
        let mut block_flags: Option<Vec<String>> = None;
        let mut block_physical: Option<String> = None;
        let mut block_core: Option<String> = None;

        for line in block.lines() {
            if let Some((key, value)) = line.split_once(':') {
                let key = key.trim();
                let value = value.trim();
                match key {
                    "vendor_id" => block_vendor = Some(value.to_string()),
                    "model name" => block_brand = Some(value.to_string()),
                    "cpu MHz" => {
                        block_freq = value.parse::<f64>().ok();
                    }
                    "flags" => {
                        block_flags =
                            Some(value.split_whitespace().map(|s| s.to_string()).collect());
                    }
                    "physical id" => block_physical = Some(value.to_string()),
                    "core id" => block_core = Some(value.to_string()),
                    _ => {}
                }
            }
        }

        if block_vendor.is_some() || block_brand.is_some() {
            logical_cores += 1;
        }
        if vendor_id.is_none() {
            vendor_id = block_vendor;
        }
        if brand.is_none() {
            brand = block_brand;
        }
        if frequency_mhz.is_none() {
            frequency_mhz = block_freq;
        }
        if capabilities.is_none() {
            capabilities = block_flags;
        }
        if let (Some(p), Some(c)) = (block_physical, block_core) {
            physical_pairs.insert((p, c));
        }
    }

    let physical_cores = if physical_pairs.is_empty() {
        None
    } else {
        Some(physical_pairs.len())
    };

    let architecture = Some(std::env::consts::ARCH.to_string());

    let logical = if logical_cores > 0 {
        Some(logical_cores)
    } else {
        None
    };

    Some(CpuInfo {
        vendor_id,
        brand,
        architecture,
        logical_cores: logical,
        physical_cores,
        frequency_mhz,
        capabilities,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_cpu_handles_missing() {
        // /proc/cpuinfo may not exist in some environments; must not panic.
        let _ = parse_cpu();
    }

    #[test]
    fn parse_cpu_shape_on_host() {
        // On this host /proc/cpuinfo exists; verify shape if present.
        if let Some(c) = parse_cpu() {
            assert!(c.architecture.is_some());
            if let Some(n) = c.logical_cores {
                assert!(n > 0);
            }
        }
    }
}

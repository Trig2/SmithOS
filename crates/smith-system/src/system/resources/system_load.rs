//! System load monitor.
//! Reads /proc/loadavg in a read-only fashion.

use smith_core::errors::SmithResult;
use smith_core::types::resources::LoadMeasurement;

fn logical_core_count() -> Option<usize> {
    let contents = std::fs::read_to_string("/proc/cpuinfo").ok()?;
    let mut count = 0;
    for line in contents.lines() {
        if let Some((k, _)) = line.split_once(':')
            && k.trim() == "processor"
        {
            count += 1;
        }
    }
    if count > 0 { Some(count) } else { None }
}

/// Sample system load.
pub fn sample_load() -> SmithResult<LoadMeasurement> {
    let contents = std::fs::read_to_string("/proc/loadavg")
        .map_err(|e| smith_core::errors::SmithError::monitoring(format!("read loadavg: {}", e)))?;
    let mut parts = contents.split_whitespace();
    let load1: f64 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0.0);
    let load5: f64 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0.0);
    let load15: f64 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0.0);
    let load_per_core = logical_core_count().map(|c| if c == 0 { 0.0 } else { load1 / c as f64 });
    Ok(LoadMeasurement::new(load1, load5, load15, load_per_core))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_load_handles_missing() {
        // /proc/loadavg normally exists; must not panic if absent.
        let _ = sample_load();
    }
}

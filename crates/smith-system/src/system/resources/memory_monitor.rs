//! Memory and swap monitor.
//! Reads /proc/meminfo in a read-only fashion.

use smith_core::errors::SmithResult;
use smith_core::types::resources::{MemoryMeasurement, SwapMeasurement};

fn read_meminfo_kb(key: &str) -> Option<u64> {
    let contents = std::fs::read_to_string("/proc/meminfo").ok()?;
    for line in contents.lines() {
        if let Some((k, v)) = line.split_once(':')
            && k.trim() == key
        {
            let kb: u64 = v
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            return Some(kb * 1024);
        }
    }
    None
}

/// Sample memory usage.
pub fn sample_memory() -> SmithResult<MemoryMeasurement> {
    let total = read_meminfo_kb("MemTotal");
    let available = read_meminfo_kb("MemAvailable");
    let used = total.zip(available).map(|(t, a)| t.saturating_sub(a));
    Ok(MemoryMeasurement::new(total, available, used))
}

/// Sample swap usage.
pub fn sample_swap() -> SmithResult<SwapMeasurement> {
    let total = read_meminfo_kb("SwapTotal");
    let free = read_meminfo_kb("SwapFree");
    let used = total.zip(free).map(|(t, f)| t.saturating_sub(f));
    Ok(SwapMeasurement::new(total, used))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_handles_missing_meminfo() {
        // Must not panic if /proc/meminfo is absent.
        let _ = sample_memory();
        let _ = sample_swap();
    }
}

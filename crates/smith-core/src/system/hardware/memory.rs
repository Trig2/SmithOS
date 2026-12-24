//! Memory hardware discovery.
//! Reads /proc/meminfo in a read-only fashion.

use crate::system::info::MemoryInfo;

fn read_kb(contents: &str, key: &str) -> Option<u64> {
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

/// Parse /proc/meminfo into a MemoryInfo (RAM + swap).
/// Returns None when /proc/meminfo is unavailable.
pub fn parse_memory() -> Option<MemoryInfo> {
    let contents = std::fs::read_to_string("/proc/meminfo").ok()?;
    let total = read_kb(&contents, "MemTotal");
    let available = read_kb(&contents, "MemAvailable");
    let used = total.zip(available).map(|(t, a)| t.saturating_sub(a));
    let swap_total = read_kb(&contents, "SwapTotal");
    let swap_free = read_kb(&contents, "SwapFree");
    let swap_used = swap_total.zip(swap_free).map(|(t, f)| t.saturating_sub(f));

    Some(MemoryInfo {
        total_bytes: total,
        available_bytes: available,
        used_bytes: used,
        swap_total_bytes: swap_total,
        swap_used_bytes: swap_used,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_memory_handles_missing() {
        let _ = parse_memory();
    }

    #[test]
    fn parse_memory_sample() {
        let contents = "MemTotal:        8123456 kB\nMemFree:         1000000 kB\nMemAvailable:    4000000 kB\nSwapTotal:       2048000 kB\nSwapFree:        1500000 kB\n";
        let total = read_kb(contents, "MemTotal");
        assert_eq!(total, Some(8123456 * 1024));
        let available = read_kb(contents, "MemAvailable");
        assert_eq!(available, Some(4000000 * 1024));
        let used = total.zip(available).map(|(t, a)| t.saturating_sub(a));
        assert_eq!(used, Some((8123456 - 4000000) * 1024));
        let swap_total = read_kb(contents, "SwapTotal");
        assert_eq!(swap_total, Some(2048000 * 1024));
        let swap_free = read_kb(contents, "SwapFree");
        let swap_used = swap_total.zip(swap_free).map(|(t, f)| t.saturating_sub(f));
        assert_eq!(swap_used, Some((2048000 - 1500000) * 1024));
    }
}

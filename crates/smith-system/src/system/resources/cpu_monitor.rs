//! CPU usage monitor.
//! Computes CPU usage from two samples of /proc/stat.

use smith_core::errors::SmithResult;

/// Cumulative CPU times from the aggregate "cpu" line in /proc/stat.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
struct CpuTimes {
    total: u64,
    idle: u64,
}

/// Samples CPU usage over time.
#[derive(Debug, Default)]
pub struct CpuMonitor {
    previous: std::sync::Mutex<Option<CpuTimes>>,
}

impl CpuMonitor {
    pub fn new() -> Self {
        Self::default()
    }

    fn read_times() -> Option<CpuTimes> {
        let contents = std::fs::read_to_string("/proc/stat").ok()?;
        let first = contents.lines().next()?;
        let mut parts = first.split_whitespace();
        parts.next()?; // "cpu"
        let mut total: u64 = 0;
        let mut values = Vec::new();
        for p in parts {
            if let Ok(v) = p.parse::<u64>() {
                values.push(v);
            }
        }
        if values.len() < 5 {
            return None;
        }
        for &v in &values {
            total = total.saturating_add(v);
        }
        // values: user, nice, system, idle, iowait, ...
        let idle = values.get(3).copied().unwrap_or(0) + values.get(4).copied().unwrap_or(0);
        Some(CpuTimes { total, idle })
    }

    fn compute_usage(prev: CpuTimes, cur: CpuTimes) -> f64 {
        let total_delta = cur.total.saturating_sub(prev.total);
        let idle_delta = cur.idle.saturating_sub(prev.idle);
        if total_delta == 0 {
            return 0.0;
        }
        let usage = 1.0 - (idle_delta as f64 / total_delta as f64);
        (usage * 100.0).clamp(0.0, 100.0)
    }

    /// Sample CPU usage. The first call returns 0.0 (baseline).
    pub fn sample(&self) -> SmithResult<f64> {
        let cur = Self::read_times();
        let usage = match (self.previous.lock().unwrap().take(), cur) {
            (Some(prev), Some(cur)) => Self::compute_usage(prev, cur),
            _ => 0.0,
        };
        if let Some(cur) = cur {
            *self.previous.lock().unwrap() = Some(cur);
        }
        Ok(usage)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_monitor_handles_missing_stat() {
        let m = CpuMonitor::new();
        // /proc/stat normally exists; this must not panic either way.
        let _ = m.sample();
    }

    #[test]
    fn compute_usage_clamped() {
        assert_eq!(CpuTimes::default(), CpuTimes { total: 0, idle: 0 });
        // Usage identical totals -> 0.0
        assert_eq!(
            CpuMonitor::compute_usage(
                CpuTimes {
                    total: 100,
                    idle: 40
                },
                CpuTimes {
                    total: 200,
                    idle: 140
                }
            ),
            0.0
        );
        // All delta busy -> 100.0
        assert_eq!(
            CpuMonitor::compute_usage(
                CpuTimes {
                    total: 100,
                    idle: 40
                },
                CpuTimes {
                    total: 200,
                    idle: 40
                }
            ),
            100.0
        );
    }
}

//! Process collector.
//! Read-only discovery and monitoring of processes via /proc.

use crate::system::interfaces::process::{ProcessDiscovery, ProcessMonitor, ProcessMonitorConfig};
use async_trait::async_trait;
use smith_core::errors::SmithResult;
use smith_core::types::process::{ProcessInfo, ProcessSnapshot, ProcessState};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

/// Cumulative CPU times for a process from /proc/<pid>/stat (utime + stime).
#[derive(Debug, Clone, Copy)]
struct CpuSample {
    utime: u64,
    stime: u64,
    captured_at: Instant,
}

impl CpuSample {
    fn now(utime: u64, stime: u64) -> Self {
        Self {
            utime,
            stime,
            captured_at: Instant::now(),
        }
    }
}

/// Read-only process collector.
#[derive(Debug, Default)]
pub struct ProcessCollector {
    config: ProcessMonitorConfig,
    previous_cpu: Mutex<HashMap<u32, CpuSample>>,
}

impl ProcessCollector {
    pub fn new(config: ProcessMonitorConfig) -> Self {
        Self {
            config,
            previous_cpu: Mutex::new(HashMap::new()),
        }
    }

    pub fn default_config() -> Self {
        Self::new(ProcessMonitorConfig::default())
    }

    /// Read PIDs from /proc.
    fn read_pids() -> Vec<u32> {
        let entries = match std::fs::read_dir("/proc") {
            Ok(e) => e,
            Err(_) => return Vec::new(),
        };
        let mut pids = Vec::new();
        for entry in entries.flatten() {
            let file_name = entry.file_name();
            let name = match file_name.to_str() {
                Some(n) => n,
                None => continue,
            };
            if let Ok(pid) = name.parse::<u32>() {
                pids.push(pid);
            }
        }
        pids
    }

    /// Read a single line from /proc/<pid>/stat.
    fn read_stat(pid: u32) -> Option<String> {
        let path = format!("/proc/{}/stat", pid);
        std::fs::read_to_string(&path).ok()
    }

    /// Parse /proc/<pid>/stat into process info.
    /// Returns None if the process disappeared or the file is unreadable.
    fn parse_stat(pid: u32, contents: &str) -> Option<ProcessInfo> {
        // /proc/<pid>/stat format: the command name is in parentheses and may
        // contain spaces, so parse from the end for known fields.
        let mut parts = contents.split_whitespace();
        let pid_val: u32 = parts.next().and_then(|s| s.parse().ok())?;
        // Skip '(' ... ')' command name
        let mut rest = String::new();
        let mut found_close = false;
        for part in contents.split_whitespace().skip(1) {
            if part.ends_with(')') {
                found_close = true;
                break;
            }
            rest.push_str(part);
            rest.push(' ');
        }
        if !found_close {
            return None;
        }

        let state_char = parts.next()?.chars().next()?;
        let ppid: u32 = parts.next().and_then(|s| s.parse().ok())?;
        // Skip pgrp, session, tty_nr, tpgid (4 fields)
        for _ in 0..4 {
            parts.next()?;
        }
        // flags, minflt, cminflt, majflt, cmajflt, utime, stime, cutime, cstime
        let _flags: u64 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        let _minflt: u64 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        let _cminflt: u64 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        let _majflt: u64 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        let _cmajflt: u64 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        let _utime: u64 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        let _stime: u64 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        // skip cutime, cstime, priority, nice, num_threads, ...
        let _cutime: u64 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        let _cstime: u64 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        let _priority: i64 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        let _nice: i64 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        let num_threads: usize = parts.next().and_then(|s| s.parse().ok()).unwrap_or(1);
        // skip itrealvalue, starttime (we want starttime which is field 22, 1-indexed)
        // After num_threads we have: itrealvalue, starttime
        let _itrealvalue: u64 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        let starttime: u64 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        // ... vsize, rss (memory)
        let _vsize: u64 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        let rss: u64 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);

        let page_size = 4096u64;
        let memory_bytes = rss.saturating_mul(page_size);

        let name = if rest.is_empty() {
            format!("(pid {})", pid)
        } else {
            rest.trim().to_string()
        };

        let mut info = ProcessInfo::new(pid_val, ppid, name, ProcessState::from_char(state_char));
        info.thread_count = Some(num_threads);
        info.memory_bytes = Some(memory_bytes);
        info.start_time_secs = Some(starttime);
        Some(info)
    }

    /// Read /proc/<pid>/status for UID and executable.
    fn read_status(pid: u32, info: &mut ProcessInfo) {
        let path = format!("/proc/{}/status", pid);
        if let Ok(contents) = std::fs::read_to_string(&path) {
            for line in contents.lines() {
                if let Some((k, v)) = line.split_once(':') {
                    let v = v.trim();
                    match k {
                        "Uid" => {
                            let uid: u32 = v
                                .split_whitespace()
                                .next()
                                .and_then(|s| s.parse().ok())
                                .unwrap_or(0);
                            info.uid = Some(uid);
                        }
                        "Name" => {
                            // Prefer stat name already; only override if empty
                            if info.name.is_empty() {
                                info.name = v.to_string();
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        // Executable path
        if let Ok(link) = std::fs::read_link(format!("/proc/{}/exe", pid))
            && let Some(s) = link.to_str()
        {
            info.executable = Some(s.to_string());
        }
    }

    fn compute_cpu_usage(prev: CpuSample, cur: CpuSample) -> f64 {
        let time_delta = cur
            .captured_at
            .duration_since(prev.captured_at)
            .as_secs_f64();
        if time_delta <= 0.0 {
            return 0.0;
        }
        let prev_total = prev.utime.saturating_add(prev.stime);
        let cur_total = cur.utime.saturating_add(cur.stime);
        let total_delta = cur_total.saturating_sub(prev_total);
        if total_delta == 0 {
            return 0.0;
        }
        // /proc stat times are in clock ticks (typically 100/sec).
        let ticks_per_sec = 100.0;
        let usage = ((total_delta as f64 / ticks_per_sec) / time_delta) * 100.0;
        usage.clamp(0.0, 100.0)
    }
}

#[async_trait]
impl ProcessDiscovery for ProcessCollector {
    async fn list_pids(&self) -> SmithResult<Vec<u32>> {
        Ok(Self::read_pids())
    }

    async fn process_info(&self, pid: u32) -> SmithResult<Option<ProcessInfo>> {
        let contents = match Self::read_stat(pid) {
            Some(c) => c,
            None => return Ok(None),
        };
        let mut info = match Self::parse_stat(pid, &contents) {
            Some(i) => i,
            None => return Ok(None),
        };
        Self::read_status(pid, &mut info);
        Ok(Some(info))
    }

    async fn snapshot(&self) -> SmithResult<ProcessSnapshot> {
        let pids = Self::read_pids();
        let mut processes = Vec::new();
        for pid in pids {
            if let Some(info) = self.process_info(pid).await.unwrap_or(None) {
                processes.push(info);
            }
        }
        processes.sort_by_key(|p| p.pid);
        Ok(ProcessSnapshot::new(processes))
    }
}

#[async_trait]
impl ProcessMonitor for ProcessCollector {
    async fn cpu_usage(&self, pid: u32) -> SmithResult<Option<f64>> {
        let contents = match Self::read_stat(pid) {
            Some(c) => c,
            None => return Ok(None),
        };
        // Parse utime/stime (fields 14 and 15) from /proc/<pid>/stat.
        let mut parts = contents.split_whitespace();
        let _ = parts.next(); // pid
        // Skip command name in parentheses.
        let mut found_close = false;
        for part in contents.split_whitespace().skip(1) {
            if part.ends_with(')') {
                found_close = true;
                break;
            }
        }
        if !found_close {
            return Ok(None);
        }
        let _ = parts.next(); // state
        let _ = parts.next(); // ppid
        for _ in 0..4 {
            parts.next(); // pgrp, session, tty_nr, tpgid
        }
        let _ = parts.next(); // flags
        let _ = parts.next(); // minflt
        let _ = parts.next(); // cminflt
        let _ = parts.next(); // majflt
        let _ = parts.next(); // cmajflt
        let utime: u64 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        let stime: u64 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);

        let cur_sample = CpuSample::now(utime, stime);

        let mut prev_map = self.previous_cpu.lock().unwrap();
        let usage = prev_map
            .remove(&pid)
            .map(|prev| Self::compute_cpu_usage(prev, cur_sample));
        prev_map.insert(pid, cur_sample);
        Ok(usage)
    }

    async fn memory_usage(&self, pid: u32) -> SmithResult<Option<u64>> {
        let info = self.process_info(pid).await?;
        Ok(info.map(|i| i.memory_bytes.unwrap_or(0)))
    }

    fn config(&self) -> &ProcessMonitorConfig {
        &self.config
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn process_state_from_char() {
        assert_eq!(ProcessState::from_char('R'), ProcessState::Running);
        assert_eq!(ProcessState::from_char('Z'), ProcessState::Zombie);
        assert!(matches!(
            ProcessState::from_char('?'),
            ProcessState::Unknown(_)
        ));
    }

    #[test]
    fn compute_cpu_usage_clamps() {
        let now = Instant::now();
        let prev = CpuSample {
            utime: 0,
            stime: 0,
            captured_at: now,
        };
        let cur = CpuSample {
            utime: 100,
            stime: 0,
            captured_at: now + Duration::from_secs(1),
        };
        let usage = ProcessCollector::compute_cpu_usage(prev, cur);
        assert!((0.0..=100.0).contains(&usage));
    }

    #[test]
    fn read_pids_handles_missing_proc() {
        // Must not panic if /proc is absent.
        let _ = ProcessCollector::read_pids();
    }

    #[test]
    fn parse_stat_disappearing_process() {
        // /proc/999999 likely does not exist; must not panic.
        let _ = ProcessCollector::parse_stat(999999, "");
    }
}

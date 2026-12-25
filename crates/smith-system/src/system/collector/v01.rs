//! v0.1 system snapshot collector.
//! Reads /proc and std where available; gracefully degrades.

use crate::system::info::{CpuInfo, HostnameInfo, MemoryInfo, OsInfo, SystemSnapshot, UptimeInfo};
use crate::system::interfaces::SystemAwareness;
use async_trait::async_trait;
use smith_core::errors::SmithResult;
use std::fs;

/// Default read-only system collector (v0.1 snapshot).
#[derive(Debug, Clone, Default)]
pub struct SystemCollector;

impl SystemCollector {
    pub fn new() -> Self {
        Self
    }

    fn read_line(path: &str) -> Option<String> {
        fs::read_to_string(path)
            .ok()
            .and_then(|s| s.lines().next().map(|l| l.to_string()))
    }

    fn read_file(path: &str) -> Option<String> {
        fs::read_to_string(path).ok()
    }

    fn parse_hostname() -> Option<HostnameInfo> {
        Self::read_line("/proc/sys/kernel/hostname").map(|h| HostnameInfo {
            hostname: h.trim().to_string(),
        })
    }

    fn parse_os() -> Option<OsInfo> {
        let contents = Self::read_file("/etc/os-release")?;
        let mut os_type = None;
        let mut os_release = None;
        let mut os_version = None;
        for line in contents.lines() {
            if let Some((k, v)) = line.split_once('=') {
                let v = v.trim_matches('"');
                match k {
                    "ID" => os_type = Some(v.to_string()),
                    "VERSION_ID" => os_release = Some(v.to_string()),
                    "PRETTY_NAME" => os_version = Some(v.to_string()),
                    _ => {}
                }
            }
        }
        let architecture = std::env::consts::ARCH.to_string();
        Some(OsInfo {
            os_type: os_type.unwrap_or_else(|| std::env::consts::OS.to_string()),
            os_release: os_release.unwrap_or_default(),
            os_version,
            architecture,
        })
    }

    fn parse_cpu() -> Option<CpuInfo> {
        let contents = Self::read_file("/proc/cpuinfo")?;
        let mut vendor_id = None;
        let mut brand = None;
        let mut logical_cores: usize = 0;
        for line in contents.lines() {
            if let Some((k, v)) = line.split_once(':') {
                let v = v.trim();
                match k {
                    "vendor_id" => vendor_id = Some(v.to_string()),
                    "model name" => brand = Some(v.to_string()),
                    "processor" => logical_cores += 1,
                    _ => {}
                }
            }
        }
        let logical = if logical_cores > 0 {
            Some(logical_cores)
        } else {
            None
        };
        Some(CpuInfo {
            vendor_id,
            brand,
            architecture: Some(std::env::consts::ARCH.to_string()),
            logical_cores: logical,
            physical_cores: None,
            frequency_mhz: None,
            capabilities: None,
        })
    }

    fn parse_memory() -> Option<MemoryInfo> {
        let contents = Self::read_file("/proc/meminfo")?;
        let mut total: Option<u64> = None;
        let mut available: Option<u64> = None;
        for line in contents.lines() {
            if let Some((k, v)) = line.split_once(':') {
                let v = v.trim();
                let kb: u64 = v
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                match k.trim() {
                    "MemTotal" => total = Some(kb * 1024),
                    "MemAvailable" => available = Some(kb * 1024),
                    _ => {}
                }
            }
        }
        let used = total.zip(available).map(|(t, a)| t.saturating_sub(a));
        Some(MemoryInfo {
            total_bytes: total,
            available_bytes: available,
            used_bytes: used,
            swap_total_bytes: None,
            swap_used_bytes: None,
        })
    }

    fn parse_uptime() -> Option<UptimeInfo> {
        let contents = Self::read_file("/proc/uptime")?;
        let secs: u64 = contents
            .split_whitespace()
            .next()
            .and_then(|s| s.parse::<f64>().ok())
            .map(|f| f as u64)?;
        Some(UptimeInfo { uptime_secs: secs })
    }
}

#[async_trait]
impl SystemAwareness for SystemCollector {
    async fn collect_snapshot(&self) -> SmithResult<SystemSnapshot> {
        Ok(SystemSnapshot {
            hostname: Self::parse_hostname(),
            os: Self::parse_os(),
            cpu: Self::parse_cpu(),
            memory: Self::parse_memory(),
            uptime: Self::parse_uptime(),
        })
    }

    async fn hostname(&self) -> SmithResult<Option<String>> {
        Ok(Self::parse_hostname().map(|h| h.hostname))
    }

    async fn os_info(&self) -> SmithResult<Option<OsInfo>> {
        Ok(Self::parse_os())
    }

    async fn cpu_info(&self) -> SmithResult<Option<CpuInfo>> {
        Ok(Self::parse_cpu())
    }

    async fn memory_info(&self) -> SmithResult<Option<MemoryInfo>> {
        Ok(Self::parse_memory())
    }

    async fn uptime(&self) -> SmithResult<Option<u64>> {
        Ok(Self::parse_uptime().map(|u| u.uptime_secs))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collector_constructs() {
        let _c = SystemCollector;
        let _c = SystemCollector;
    }

    #[test]
    fn parse_memory_handles_missing() {
        // /proc/meminfo may not exist; just ensure no panic
        let _ = SystemCollector::parse_memory();
    }
}

//! Filesystem collector.
//! Read-only discovery and monitoring of mounted filesystems via
//! /proc/self/mountinfo and statfs.

use crate::errors::SmithResult;
use crate::system::filesystem::models::FilesystemInfo;
use crate::system::interfaces::filesystem::{
    FilesystemDiscovery, FilesystemMonitor, FilesystemMonitorConfig,
};
use async_trait::async_trait;
use std::ffi::CString;

/// Read-only filesystem collector.
#[derive(Debug, Default)]
pub struct FilesystemCollector {
    config: FilesystemMonitorConfig,
}

impl FilesystemCollector {
    pub fn new(config: FilesystemMonitorConfig) -> Self {
        Self { config }
    }

    pub fn default_config() -> Self {
        Self::new(FilesystemMonitorConfig::default())
    }

    /// Parse /proc/self/mountinfo into candidate mount entries.
    /// Each entry: mount_id, parent_id, dev:maj:min, root, mount_point, options,
    /// optional fields, separator, filesystem_type, device_source.
    fn parse_mountinfo() -> Vec<(String, String, String)> {
        // (mount_point, filesystem_type, device_source)
        let contents = match std::fs::read_to_string("/proc/self/mountinfo") {
            Ok(c) => c,
            Err(_) => return Vec::new(),
        };
        let mut out = Vec::new();
        for line in contents.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 11 {
                continue;
            }
            // fields[0] mount_id, [1] parent_id, [2] dev:maj:min, [3] root,
            // [4] mount_point, [5] options, [6..] optional fields then "-" separator
            // then filesystem_type, device_source
            let mount_point = fields[4].to_string();
            // Find the "-" separator between optional fields and the type/source.
            let dash_idx = fields.iter().position(|f| *f == "-").unwrap_or(6);
            if dash_idx + 2 >= fields.len() {
                continue;
            }
            let filesystem_type = fields[dash_idx + 1].to_string();
            let device_source = fields[dash_idx + 2].to_string();
            out.push((mount_point, filesystem_type, device_source));
        }
        out
    }

    /// Get capacity for a path via statfs.
    fn statfs_capacity(path: &str) -> (Option<u64>, Option<u64>, Option<u64>) {
        let cpath = match CString::new(path) {
            Ok(c) => c,
            Err(_) => return (None, None, None),
        };
        let mut buf: libc::statfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statfs(cpath.as_ptr(), &mut buf) } != 0 {
            return (None, None, None);
        }
        let bsize = buf.f_bsize as u64;
        let blocks = buf.f_blocks as u64;
        let bfree = buf.f_bfree as u64;
        let bavail = buf.f_bavail as u64;
        (
            Some(blocks.saturating_mul(bsize)),
            Some(bavail.saturating_mul(bsize)),
            Some(blocks.saturating_sub(bfree).saturating_mul(bsize)),
        )
    }

    /// Read-only status from mount options / /proc/self/mountinfo options field.
    #[allow(dead_code)]
    fn read_only_from_options(options: &str) -> bool {
        options.contains("ro")
    }
}

#[async_trait]
impl FilesystemDiscovery for FilesystemCollector {
    async fn list_mounts(&self) -> SmithResult<Vec<String>> {
        Ok(Self::parse_mountinfo()
            .into_iter()
            .map(|(mp, _, _)| mp)
            .collect())
    }

    async fn filesystem_info(&self, mount_point: &str) -> SmithResult<Option<FilesystemInfo>> {
        let entries = Self::parse_mountinfo();
        let entry = entries.iter().find(|(mp, _, _)| mp == mount_point);
        let (filesystem_type, device) = match entry {
            Some((_, fstype, dev)) => (fstype.clone(), dev.clone()),
            None => return Ok(None),
        };
        let (total, available, used) = Self::statfs_capacity(mount_point);
        let usage_percent = total.zip(used).map(|(t, u)| {
            if t == 0 {
                0.0
            } else {
                (u as f64 / t as f64) * 100.0
            }
        });
        Ok(Some(FilesystemInfo {
            mount_point: mount_point.to_string(),
            filesystem_type,
            device,
            total_bytes: total,
            available_bytes: available,
            used_bytes: used,
            usage_percent,
            read_only: None,
        }))
    }

    async fn snapshot(&self) -> SmithResult<crate::system::filesystem::models::FilesystemSnapshot> {
        let entries = Self::parse_mountinfo();
        let mut filesystems = Vec::new();
        for (mount_point, filesystem_type, device) in entries {
            let (total, available, used) = Self::statfs_capacity(&mount_point);
            let usage_percent = total.zip(used).map(|(t, u)| {
                if t == 0 {
                    0.0
                } else {
                    (u as f64 / t as f64) * 100.0
                }
            });
            filesystems.push(FilesystemInfo {
                mount_point,
                filesystem_type,
                device,
                total_bytes: total,
                available_bytes: available,
                used_bytes: used,
                usage_percent,
                read_only: None,
            });
        }
        filesystems.sort_by(|a, b| a.mount_point.cmp(&b.mount_point));
        Ok(crate::system::filesystem::models::FilesystemSnapshot::new(
            filesystems,
        ))
    }
}

#[async_trait]
impl FilesystemMonitor for FilesystemCollector {
    async fn check_capacity(&self, mount_point: &str) -> SmithResult<Option<FilesystemInfo>> {
        self.filesystem_info(mount_point).await
    }

    fn config(&self) -> &FilesystemMonitorConfig {
        &self.config
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statfs_capacity_nonexistent() {
        let (t, a, u) = FilesystemCollector::statfs_capacity("/proc/does/not/exist");
        assert_eq!((t, a, u), (None, None, None));
    }

    #[test]
    fn parse_mountinfo_handles_missing() {
        let _ = FilesystemCollector::parse_mountinfo();
    }

    #[test]
    fn usage_percent_zero_total() {
        let total = Some(0u64);
        let used = Some(0u64);
        let pct = total.zip(used).map(|(t, u)| {
            if t == 0 {
                0.0
            } else {
                (u as f64 / t as f64) * 100.0
            }
        });
        assert_eq!(pct, Some(0.0));
    }
}

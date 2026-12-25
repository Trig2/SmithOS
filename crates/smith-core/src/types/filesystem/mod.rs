//! Filesystem information models.
//! All read-only snapshots of filesystem state.

use serde::{Deserialize, Serialize};

/// Read-only information about a mounted filesystem.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilesystemInfo {
    pub mount_point: String,
    pub filesystem_type: String,
    pub device: String,
    pub total_bytes: Option<u64>,
    pub used_bytes: Option<u64>,
    pub available_bytes: Option<u64>,
    pub usage_percent: Option<f64>,
    pub read_only: Option<bool>,
}

impl FilesystemInfo {
    pub fn new(
        mount_point: impl Into<String>,
        filesystem_type: impl Into<String>,
        device: impl Into<String>,
    ) -> Self {
        Self {
            mount_point: mount_point.into(),
            filesystem_type: filesystem_type.into(),
            device: device.into(),
            total_bytes: None,
            used_bytes: None,
            available_bytes: None,
            usage_percent: None,
            read_only: None,
        }
    }

    pub fn with_capacity(mut self, total_bytes: u64, available_bytes: u64) -> Self {
        self.total_bytes = Some(total_bytes);
        self.available_bytes = Some(available_bytes);
        self.used_bytes = Some(total_bytes.saturating_sub(available_bytes));
        self.usage_percent = if total_bytes == 0 {
            Some(0.0)
        } else {
            let used = total_bytes.saturating_sub(available_bytes);
            Some((used as f64 / total_bytes as f64) * 100.0)
        };
        self
    }
}

/// Snapshot of filesystems at a point in time.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilesystemSnapshot {
    pub timestamp: chrono::DateTime<chrono::Utc>,
    pub filesystems: Vec<FilesystemInfo>,
}

impl FilesystemSnapshot {
    pub fn new(filesystems: Vec<FilesystemInfo>) -> Self {
        Self {
            timestamp: chrono::Utc::now(),
            filesystems,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filesystem_info_capacity_calculation() {
        let f =
            FilesystemInfo::new("/", "ext4", "/dev/sda1").with_capacity(100_000_000, 40_000_000);
        assert_eq!(f.total_bytes, Some(100_000_000));
        assert_eq!(f.used_bytes, Some(60_000_000));
        assert_eq!(f.available_bytes, Some(40_000_000));
        assert_eq!(f.usage_percent, Some(60.0));
    }

    #[test]
    fn filesystem_info_zero_total() {
        let f = FilesystemInfo::new("/", "ext4", "/dev/sda1").with_capacity(0, 0);
        assert_eq!(f.usage_percent, Some(0.0));
    }

    #[test]
    fn filesystem_info_default_fields() {
        let f = FilesystemInfo::new("/tmp", "tmpfs", "tmpfs");
        assert_eq!(f.mount_point, "/tmp");
        assert_eq!(f.filesystem_type, "tmpfs");
        assert_eq!(f.device, "tmpfs");
        assert!(f.total_bytes.is_none());
        assert!(f.usage_percent.is_none());
    }
}

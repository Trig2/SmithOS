//! Resource measurement models.
//! All read-only snapshots of system resource usage.

use serde::{Deserialize, Serialize};

/// A timestamped CPU usage measurement.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CpuMeasurement {
    pub timestamp: chrono::DateTime<chrono::Utc>,
    pub usage_percent: f64,
}

/// A timestamped memory usage measurement.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryMeasurement {
    pub timestamp: chrono::DateTime<chrono::Utc>,
    pub total_bytes: Option<u64>,
    pub available_bytes: Option<u64>,
    pub used_bytes: Option<u64>,
    pub used_percent: Option<f64>,
}

/// A timestamped swap usage measurement.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SwapMeasurement {
    pub timestamp: chrono::DateTime<chrono::Utc>,
    pub total_bytes: Option<u64>,
    pub used_bytes: Option<u64>,
    pub used_percent: Option<f64>,
}

/// A timestamped disk usage measurement for a single mount point.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskMeasurement {
    pub timestamp: chrono::DateTime<chrono::Utc>,
    pub mount_point: String,
    pub total_bytes: Option<u64>,
    pub available_bytes: Option<u64>,
    pub used_bytes: Option<u64>,
    pub used_percent: Option<f64>,
}

/// A timestamped system load measurement.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoadMeasurement {
    pub timestamp: chrono::DateTime<chrono::Utc>,
    pub load1: f64,
    pub load5: f64,
    pub load15: f64,
    pub load_per_core: Option<f64>,
}

impl CpuMeasurement {
    pub fn new(usage_percent: f64) -> Self {
        Self {
            timestamp: chrono::Utc::now(),
            usage_percent,
        }
    }
}

impl MemoryMeasurement {
    pub fn new(
        total_bytes: Option<u64>,
        available_bytes: Option<u64>,
        used_bytes: Option<u64>,
    ) -> Self {
        let used_percent = match total_bytes {
            Some(0) => Some(0.0),
            Some(t) => used_bytes.map(|u| (u as f64 / t as f64) * 100.0),
            None => None,
        };
        Self {
            timestamp: chrono::Utc::now(),
            total_bytes,
            available_bytes,
            used_bytes,
            used_percent,
        }
    }
}

impl SwapMeasurement {
    pub fn new(total_bytes: Option<u64>, used_bytes: Option<u64>) -> Self {
        let used_percent = total_bytes.zip(used_bytes).map(|(t, u)| {
            if t == 0 {
                0.0
            } else {
                (u as f64 / t as f64) * 100.0
            }
        });
        Self {
            timestamp: chrono::Utc::now(),
            total_bytes,
            used_bytes,
            used_percent,
        }
    }
}

impl DiskMeasurement {
    pub fn new(
        mount_point: impl Into<String>,
        total_bytes: Option<u64>,
        available_bytes: Option<u64>,
        used_bytes: Option<u64>,
    ) -> Self {
        let used_percent = total_bytes.zip(used_bytes).map(|(t, u)| {
            if t == 0 {
                0.0
            } else {
                (u as f64 / t as f64) * 100.0
            }
        });
        Self {
            timestamp: chrono::Utc::now(),
            mount_point: mount_point.into(),
            total_bytes,
            available_bytes,
            used_bytes,
            used_percent,
        }
    }
}

impl LoadMeasurement {
    pub fn new(load1: f64, load5: f64, load15: f64, load_per_core: Option<f64>) -> Self {
        Self {
            timestamp: chrono::Utc::now(),
            load1,
            load5,
            load15,
            load_per_core,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_used_percent() {
        let m = MemoryMeasurement::new(Some(1000), Some(600), Some(400));
        assert_eq!(m.used_percent, Some(40.0));
    }

    #[test]
    fn memory_used_percent_zero_total() {
        let m = MemoryMeasurement::new(Some(0), None, None);
        assert_eq!(m.used_percent, Some(0.0));
    }

    #[test]
    fn swap_used_percent() {
        let s = SwapMeasurement::new(Some(2000), Some(500));
        assert_eq!(s.used_percent, Some(25.0));
    }

    #[test]
    fn disk_used_percent() {
        let d = DiskMeasurement::new("/", Some(10000), Some(4000), Some(6000));
        assert_eq!(d.used_percent, Some(60.0));
    }
}

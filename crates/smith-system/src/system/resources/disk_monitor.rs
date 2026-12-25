//! Disk monitor.
//! Uses statfs for mount-point capacity information.

use smith_core::errors::SmithResult;
use smith_core::types::resources::DiskMeasurement;
use std::ffi::CString;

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

/// Sample disk usage for a mount point.
pub fn sample_disk(mount_point: &str) -> SmithResult<DiskMeasurement> {
    let (total, available, used) = statfs_capacity(mount_point);
    Ok(DiskMeasurement::new(mount_point, total, available, used))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_disk_missing_path() {
        let m = sample_disk("/proc/does/not/exist").unwrap();
        assert_eq!(m.total_bytes, None);
        assert_eq!(m.available_bytes, None);
        assert_eq!(m.used_bytes, None);
    }

    #[test]
    fn statfs_capacity_nonexistent() {
        let (t, a, u) = statfs_capacity("/proc/does/not/exist");
        assert_eq!((t, a, u), (None, None, None));
    }
}

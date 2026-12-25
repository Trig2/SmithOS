//! Storage hardware discovery.
//! Reads /proc/mounts and uses statfs for capacity information.

use crate::system::info::StorageInfo;
use std::ffi::CString;
use std::fs;

/// Parse /proc/mounts into StorageInfo entries with capacity from statfs.
/// Returns an empty vec when /proc/mounts is unavailable.
pub fn parse_storage() -> Vec<StorageInfo> {
    let contents = match fs::read_to_string("/proc/mounts") {
        Ok(c) => c,
        Err(_) => return Vec::new(),
    };
    let mut out = Vec::new();
    for line in contents.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 3 {
            continue;
        }
        let device = parts[0].to_string();
        let mount_point = parts[1].to_string();
        let filesystem_type = parts[2].to_string();
        let (total, available, used) = statfs_capacity(&mount_point);
        out.push(StorageInfo {
            device,
            mount_point,
            filesystem_type,
            total_bytes: total,
            available_bytes: available,
            used_bytes: used,
        });
    }
    out
}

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
    let total = Some(blocks.saturating_mul(bsize));
    let available = Some(bavail.saturating_mul(bsize));
    let used = Some(blocks.saturating_sub(bfree).saturating_mul(bsize));
    (total, available, used)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_storage_handles_missing() {
        // /proc/mounts may not exist; must not panic.
        let _ = parse_storage();
    }

    #[test]
    fn statfs_capacity_negative_path() {
        // A non-existent path yields no capacity.
        let (t, a, u) = statfs_capacity("/proc/does/not/exist/mount");
        assert_eq!((t, a, u), (None, None, None));
    }
}

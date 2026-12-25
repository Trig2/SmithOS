//! Secure Boot and disk encryption (LUKS) awareness.
//! Read-only discovery from EFI variables and /proc.

use crate::system::info::{DiskEncryptionInfo, SecureBootInfo};

/// Discover Secure Boot status from EFI variables.
/// Returns defaults when EFI variables are unavailable.
pub fn discover_secure_boot() -> SecureBootInfo {
    let mut info = SecureBootInfo::default();

    // Check if Secure Boot is enabled via efivars or /sys.
    if let Ok(contents) = std::fs::read_to_string(
        "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c",
    ) && !contents.is_empty()
    {
        // The last byte indicates the state (1 = enabled).
        if let Some(last) = contents.as_bytes().last() {
            info.secure_boot_enabled = Some(*last == 1);
        }
    }

    // Check platform mode.
    info.platform_mode = std::fs::read_to_string(
        "/sys/firmware/efi/efivars/PlatformMode-8be4df61-93ca-11d2-aa0d-00e098032b8c",
    )
    .ok()
    .map(|s| s.trim().to_string());

    // Check setup mode.
    info.setup_mode = std::fs::read_to_string(
        "/sys/firmware/efi/efivars/SetupMode-8be4df61-93ca-11d2-aa0d-00e098032b8c",
    )
    .ok()
    .map(|s| s.trim().to_string());

    info
}

/// Discover disk encryption (LUKS) status from /proc/crypttab or lsblk.
/// Returns empty vec when no encrypted devices are found.
pub fn discover_disk_encryption() -> Vec<DiskEncryptionInfo> {
    let mut out = Vec::new();

    // Try /proc/crypttab first.
    if let Ok(contents) = std::fs::read_to_string("/proc/crypttab") {
        for line in contents.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 2 {
                continue;
            }
            let device = parts[1].to_string();
            out.push(DiskEncryptionInfo {
                device,
                encrypted: true,
                encryption_type: Some("luks".to_string()),
            });
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discover_secure_boot_handles_missing() {
        // EFI variables may not exist; must not panic.
        let _ = discover_secure_boot();
    }

    #[test]
    fn discover_disk_encryption_handles_missing() {
        // /proc/crypttab may not exist; must not panic.
        let _ = discover_disk_encryption();
    }
}

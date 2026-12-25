//! Kernel security subsystem awareness (AppArmor, SELinux, YAMA).
//! Read-only discovery from /sys/kernel/security.

use crate::system::info::KernelSecurityInfo;

fn read_sys_file(path: &str) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn read_sys_u32(path: &str) -> Option<u32> {
    read_sys_file(path).and_then(|s| s.trim().parse::<u32>().ok())
}

/// Discover kernel security subsystem status.
/// Returns defaults when /sys/kernel/security is unavailable.
pub fn discover_kernel_security() -> KernelSecurityInfo {
    let mut info = KernelSecurityInfo::default();

    // AppArmor
    if std::path::Path::new("/sys/kernel/security/apparmor").exists() {
        info.apparmor_enabled = Some(true);
        // Count profiles
        if let Ok(entries) = std::fs::read_dir("/sys/kernel/security/apparmor/profiles") {
            info.apparmor_profiles = Some(entries.count() as u64);
        }
    } else {
        info.apparmor_enabled = Some(false);
    }

    // SELinux
    if let Some(mode) = read_sys_file("/sys/fs/selinux/enforce") {
        info.selinux_enabled = Some(true);
        info.selinux_mode = Some(if mode == "1" {
            "enforcing".into()
        } else {
            "permissive".into()
        });
    } else if std::path::Path::new("/sys/fs/selinux").exists() {
        info.selinux_enabled = Some(true);
        info.selinux_mode = Some("disabled".into());
    } else {
        info.selinux_enabled = Some(false);
    }

    // YAMA ptrace scope
    info.yama_ptrace_scope = read_sys_u32("/proc/sys/kernel/yama/ptrace_scope");

    info
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discover_kernel_security_handles_missing() {
        // /sys/kernel/security may not exist; must not panic.
        let _ = discover_kernel_security();
    }

    #[test]
    fn kernel_security_default_is_none() {
        let info = KernelSecurityInfo::default();
        assert!(info.apparmor_enabled.is_none());
        assert!(info.selinux_enabled.is_none());
    }
}

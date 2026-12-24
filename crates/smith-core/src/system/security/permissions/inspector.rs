//! Filesystem permission inspector.
//! Read-only permission inspection for explicit paths using native
//! filesystem metadata. Does not recursively scan the filesystem.

use crate::errors::SmithResult;
use crate::system::security::models::access::{FileType, PermissionInfo};
use std::fs::Metadata;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::Path;

/// Classify a `Metadata` entry into a `FileType`.
fn classify_file_type(metadata: &Metadata) -> FileType {
    let ft = metadata.file_type();
    if ft.is_symlink() {
        FileType::SymbolicLink
    } else if ft.is_dir() {
        FileType::Directory
    } else if ft.is_file() {
        FileType::Regular
    } else if ft.is_char_device() {
        FileType::CharacterDevice
    } else if ft.is_block_device() {
        FileType::BlockDevice
    } else if ft.is_fifo() {
        FileType::Fifo
    } else if ft.is_socket() {
        FileType::Socket
    } else {
        FileType::Unknown
    }
}

/// Inspect permissions for a single path.
///
/// Uses `symlink_metadata` so symbolic links are reported as links rather
/// than being followed. Distinguishes "does not exist" from "exists but
/// inaccessible" via error kind.
fn inspect_single_path(path: &Path) -> PermissionInfo {
    let path_str = path.to_string_lossy().to_string();

    let metadata = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) => {
            return PermissionInfo {
                path: path_str,
                file_type: FileType::Unknown,
                uid: None,
                gid: None,
                mode: 0,
                setuid: false,
                setgid: false,
                sticky: false,
                accessible: false,
                exists: e.kind() != std::io::ErrorKind::NotFound,
            };
        }
    };

    let mode = metadata.permissions().mode();
    PermissionInfo {
        path: path_str,
        file_type: classify_file_type(&metadata),
        uid: Some(metadata.uid()),
        gid: Some(metadata.gid()),
        mode,
        setuid: mode & libc::S_ISUID != 0,
        setgid: mode & libc::S_ISGID != 0,
        sticky: mode & libc::S_ISVTX != 0,
        accessible: true,
        exists: true,
    }
}

/// Inspect filesystem permissions for the given paths.
///
/// Each path is inspected independently. Results are returned in the same
/// order as the input paths. Missing or inaccessible paths are reported
/// with `accessible: false` / `exists: false` rather than erroring.
pub fn inspect_permissions(paths: &[&Path]) -> SmithResult<Vec<PermissionInfo>> {
    Ok(paths.iter().map(|p| inspect_single_path(p)).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inspect_single_path_nonexistent() {
        let info = inspect_single_path(std::path::Path::new("/no/such/path/xyz"));
        assert!(!info.exists);
        assert!(!info.accessible);
        assert_eq!(info.file_type, FileType::Unknown);
    }

    #[test]
    fn classify_file_type_directory() {
        use std::fs::metadata;
        let m = metadata("/tmp").unwrap();
        assert_eq!(classify_file_type(&m), FileType::Directory);
    }

    #[test]
    fn classify_file_type_regular() {
        use std::fs::metadata;
        let m = metadata("/etc/hostname").unwrap_or_else(|_| metadata("/").unwrap());
        if m.is_file() {
            assert_eq!(classify_file_type(&m), FileType::Regular);
        } else {
            // Fallback if /etc/hostname is not a regular file in this env.
            assert_eq!(classify_file_type(&m), FileType::Directory);
        }
    }

    #[test]
    fn inspect_permissions_empty_input() {
        let result = inspect_permissions(&[]).unwrap();
        assert!(result.is_empty());
    }

    #[test]
    fn inspect_permissions_mixed() {
        let result = inspect_permissions(&[
            std::path::Path::new("/tmp"),
            std::path::Path::new("/no/such/path/xyz"),
        ])
        .unwrap();
        assert_eq!(result.len(), 2);
        assert!(result[0].exists);
        assert!(!result[1].exists);
    }

    #[test]
    fn mode_bits_helpers() {
        use crate::system::security::models::access::PermissionInfo;
        let p = PermissionInfo {
            path: "/test".into(),
            file_type: FileType::Regular,
            uid: Some(0),
            gid: Some(0),
            mode: 0o4755,
            setuid: true,
            setgid: false,
            sticky: false,
            accessible: true,
            exists: true,
        };
        assert!(p.owner_read());
        assert!(p.owner_write());
        assert!(p.owner_execute());
        assert_eq!(p.permission_bits(), 0o755);
    }
}

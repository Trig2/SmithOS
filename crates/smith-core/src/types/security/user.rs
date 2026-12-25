//! User identity models.
//! Read-only local user account information from `/etc/passwd`.
//! Never reads `/etc/shadow` or password hashes.

use serde::{Deserialize, Serialize};

/// Read-only local user account information.
///
/// Populated exclusively from `/etc/passwd`. The `password_hash` field is
/// intentionally absent: SMITH never reads `/etc/shadow` or collects
/// credential material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    /// Login name.
    pub username: String,
    /// Numeric user ID.
    pub uid: u32,
    /// Primary group ID.
    pub gid: u32,
    /// Home directory path.
    pub home_directory: String,
    /// Login shell path.
    pub shell: String,
    /// GECOS / comment field.
    pub gecos: String,
    /// Whether this is a system account (below `system_uid_max`).
    pub is_system: bool,
    /// Whether this is the root account (uid 0).
    pub is_root: bool,
}

impl User {
    /// Construct a new `User` with default system/root classification.
    pub fn new(
        username: impl Into<String>,
        uid: u32,
        gid: u32,
        home_directory: impl Into<String>,
        shell: impl Into<String>,
        gecos: impl Into<String>,
    ) -> Self {
        Self {
            username: username.into(),
            uid,
            gid,
            home_directory: home_directory.into(),
            shell: shell.into(),
            gecos: gecos.into(),
            is_system: false,
            is_root: uid == 0,
        }
    }

    /// Classify this user as system or regular based on a UID boundary.
    pub fn with_system_classification(mut self, system_uid_max: u32) -> Self {
        self.is_system = self.uid <= system_uid_max;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_new_defaults() {
        let u = User::new("alice", 1000, 1000, "/home/alice", "/bin/bash", "Alice");
        assert_eq!(u.username, "alice");
        assert_eq!(u.uid, 1000);
        assert_eq!(u.gid, 1000);
        assert_eq!(u.home_directory, "/home/alice");
        assert_eq!(u.shell, "/bin/bash");
        assert!(!u.is_system);
        assert!(!u.is_root);
    }

    #[test]
    fn user_root_identified() {
        let u = User::new("root", 0, 0, "/root", "/bin/bash", "root");
        assert!(u.is_root);
    }

    #[test]
    fn user_system_classification() {
        let regular = User::new("alice", 1000, 1000, "/home/alice", "/bin/bash", "Alice");
        assert!(!regular.with_system_classification(999).is_system);

        let system = User::new("daemon", 1, 1, "/usr/sbin", "/usr/sbin/nologin", "daemon");
        assert!(system.with_system_classification(999).is_system);

        let boundary = User::new(
            "operator",
            1000,
            1000,
            "/home/operator",
            "/bin/bash",
            "operator",
        );
        assert!(boundary.with_system_classification(1000).is_system);
        let boundary2 = User::new(
            "operator",
            1000,
            1000,
            "/home/operator",
            "/bin/bash",
            "operator",
        );
        assert!(!boundary2.with_system_classification(999).is_system);
    }
}

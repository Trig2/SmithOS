//! Local user discovery from `/etc/passwd`.
//! Read-only parsing of password file entries. Never reads `/etc/shadow`.

use smith_core::errors::SmithResult;
use smith_core::types::security::user::User;

/// Parse a single `/etc/passwd` line into a `User`.
///
/// Returns `None` for malformed lines (wrong field count).
fn parse_passwd_line(line: &str, system_uid_max: u32) -> Option<User> {
    let fields: Vec<&str> = line.split(':').collect();
    if fields.len() != 7 {
        return None;
    }
    let username = fields[0];
    let uid: u32 = fields[2].parse().ok()?;
    let gid: u32 = fields[3].parse().ok()?;
    let home_directory = fields[5];
    let shell = fields[6];

    Some(
        User::new(username, uid, gid, home_directory, shell, fields[4])
            .with_system_classification(system_uid_max),
    )
}

/// Discover all local user accounts from `/etc/passwd`.
///
/// Returns `Ok(vec![])` if the file is missing or unreadable (degraded
/// mode). Malformed lines are skipped.
pub fn discover_users(system_uid_max: u32) -> SmithResult<Vec<User>> {
    let contents = match std::fs::read_to_string("/etc/passwd") {
        Ok(c) => c,
        Err(_) => return Ok(Vec::new()),
    };

    let mut users = Vec::new();
    for line in contents.lines() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(user) = parse_passwd_line(line, system_uid_max) {
            users.push(user);
        }
    }
    Ok(users)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_passwd_line_valid() {
        let u = parse_passwd_line("root:x:0:0:root:/root:/bin/bash", 999).unwrap();
        assert_eq!(u.username, "root");
        assert_eq!(u.uid, 0);
        assert_eq!(u.gid, 0);
        assert!(u.is_root);
        assert_eq!(u.home_directory, "/root");
        assert_eq!(u.shell, "/bin/bash");
    }

    #[test]
    fn parse_passwd_line_regular() {
        let u =
            parse_passwd_line("alice:x:1000:1000:Alice Smith:/home/alice:/bin/bash", 999).unwrap();
        assert_eq!(u.username, "alice");
        assert_eq!(u.uid, 1000);
        assert!(!u.is_root);
        assert!(!u.is_system);
    }

    #[test]
    fn parse_passwd_line_system() {
        let u = parse_passwd_line("daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin", 999).unwrap();
        assert!(u.is_system);
        assert!(!u.is_root);
    }

    #[test]
    fn parse_passwd_line_malformed() {
        // Too few fields.
        assert!(parse_passwd_line("root:x:0", 999).is_none());
        // Bad UID.
        assert!(parse_passwd_line("root:x:abc:0:root:/root:/bin/bash", 999).is_none());
        // Bad GID.
        assert!(parse_passwd_line("root:x:0:abc:root:/root:/bin/bash", 999).is_none());
        // Empty line.
        assert!(parse_passwd_line("", 999).is_none());
    }

    #[test]
    fn discover_users_uses_system_uid_boundary() {
        // We can't read the real /etc/passwd in a portable test, so we
        // verify the parsing logic directly through parse_passwd_line.
        let system = parse_passwd_line("sync:x:4:65534:sync:/bin:/bin/sync", 999).unwrap();
        assert!(system.is_system);
        let regular =
            parse_passwd_line("alice:x:1000:1000:Alice:/home/alice:/bin/bash", 999).unwrap();
        assert!(!regular.is_system);
    }
}

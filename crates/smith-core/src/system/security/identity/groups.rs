//! Local group discovery from `/etc/group`.
//! Read-only parsing of group file entries.

use crate::errors::SmithResult;
use crate::system::security::models::group::Group;

/// Parse a single `/etc/group` line into a `Group`.
///
/// Returns `None` for malformed lines.
fn parse_group_line(line: &str) -> Option<Group> {
    let fields: Vec<&str> = line.split(':').collect();
    if fields.len() != 4 {
        return None;
    }
    let name = fields[0];
    let gid: u32 = fields[2].parse().ok()?;
    let members_field = fields[3];

    let members: Vec<String> = if members_field.is_empty() {
        Vec::new()
    } else {
        members_field
            .split(',')
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .collect()
    };

    Some(Group::new(name, gid, members))
}

/// Discover all local groups from `/etc/group`.
///
/// Returns `Ok(vec![])` if the file is missing or unreadable.
/// Malformed lines are skipped.
pub fn discover_groups() -> SmithResult<Vec<Group>> {
    let contents = match std::fs::read_to_string("/etc/group") {
        Ok(c) => c,
        Err(_) => return Ok(Vec::new()),
    };

    let mut groups = Vec::new();
    for line in contents.lines() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(group) = parse_group_line(line) {
            groups.push(group);
        }
    }
    Ok(groups)
}

/// Associate users with their primary and supplementary groups.
///
/// For each user, finds the group matching their primary GID and any
/// supplementary groups where the user is listed as a member. Groups with
/// no matching GID are reported with an empty member list (degraded mode).
pub fn associate_users_groups(
    users: &[crate::system::security::models::user::User],
    groups: &[Group],
) -> Vec<(crate::system::security::models::user::User, Vec<Group>)> {
    users
        .iter()
        .map(|user| {
            let primary = groups.iter().find(|g| g.gid == user.gid).cloned();
            let supplementary: Vec<Group> = groups
                .iter()
                .filter(|g| g.gid != user.gid && g.has_member(&user.username))
                .cloned()
                .collect();
            let mut all = Vec::new();
            if let Some(p) = primary {
                all.push(p);
            }
            all.extend(supplementary);
            (user.clone(), all)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_group_line_valid() {
        let g = parse_group_line("sudo:x:27:alice,bob").unwrap();
        assert_eq!(g.name, "sudo");
        assert_eq!(g.gid, 27);
        assert_eq!(g.members, vec!["alice", "bob"]);
    }

    #[test]
    fn parse_group_line_empty_members() {
        let g = parse_group_line("nogroup:x:65534:").unwrap();
        assert!(g.members.is_empty());
    }

    #[test]
    fn parse_group_line_malformed() {
        assert!(parse_group_line("root:x:0").is_none());
        assert!(parse_group_line("root:x:abc:").is_none());
    }

    #[test]
    fn associate_users_groups_primary_and_supplementary() {
        use crate::system::security::models::user::User;
        let users = vec![User::new(
            "alice",
            1000,
            1000,
            "/home/alice",
            "/bin/bash",
            "Alice",
        )];
        let groups = vec![
            Group::new("alice", 1000, Vec::new()),
            Group::new("sudo", 27, vec!["alice".into(), "bob".into()]),
            Group::new("staff", 50, vec!["bob".into()]),
        ];
        let result = associate_users_groups(&users, &groups);
        assert_eq!(result.len(), 1);
        let (user, user_groups) = &result[0];
        assert_eq!(user.username, "alice");
        // Primary + supplementary.
        assert_eq!(user_groups.len(), 2);
        assert!(user_groups.iter().any(|g| g.name == "alice"));
        assert!(user_groups.iter().any(|g| g.name == "sudo"));
        assert!(!user_groups.iter().any(|g| g.name == "staff"));
    }

    #[test]
    fn associate_users_groups_no_matching_group() {
        use crate::system::security::models::user::User;
        let users = vec![User::new(
            "ghost",
            9999,
            9999,
            "/home/ghost",
            "/bin/bash",
            "Ghost",
        )];
        let groups = vec![Group::new("users", 100, Vec::new())];
        let result = associate_users_groups(&users, &groups);
        let (_, user_groups) = &result[0];
        assert!(user_groups.is_empty());
    }
}

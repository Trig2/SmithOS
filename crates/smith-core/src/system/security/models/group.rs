//! Group identity models.
//! Read-only local group information from `/etc/group`.

use serde::{Deserialize, Serialize};

/// Read-only local group information.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Group {
    /// Group name.
    pub name: String,
    /// Numeric group ID.
    pub gid: u32,
    /// Supplementary member usernames (users who list this group in `/etc/group`).
    pub members: Vec<String>,
}

impl Group {
    /// Construct a new `Group`.
    pub fn new(name: impl Into<String>, gid: u32, members: Vec<String>) -> Self {
        Self {
            name: name.into(),
            gid,
            members,
        }
    }

    /// Whether `username` is a member of this group.
    pub fn has_member(&self, username: &str) -> bool {
        self.members.iter().any(|m| m == username)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_new() {
        let g = Group::new("sudo", 27, vec!["alice".into(), "bob".into()]);
        assert_eq!(g.name, "sudo");
        assert_eq!(g.gid, 27);
        assert_eq!(g.members.len(), 2);
        assert!(g.has_member("alice"));
        assert!(!g.has_member("carol"));
    }

    #[test]
    fn group_empty_members() {
        let g = Group::new("nogroup", 65534, Vec::new());
        assert!(g.members.is_empty());
        assert!(!g.has_member("nobody"));
    }
}

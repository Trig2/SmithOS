//! Identity awareness: local users, groups, and login sessions.
//! All read-only: `/etc/passwd`, `/etc/group`, logind session files.
//! Never reads `/etc/shadow` or credential material.

pub mod groups;
pub mod sessions;
pub mod users;

pub use groups::{associate_users_groups, discover_groups};
pub use sessions::discover_sessions;
pub use users::discover_users;

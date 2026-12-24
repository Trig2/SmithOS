//! Security data models.
//! All read-only snapshots of identity, privilege, and permission state.

pub mod access;
pub mod group;
pub mod session;
pub mod user;

pub use access::{
    AccessSnapshot, CapabilityInspectionResult, CapabilityInspectionStatus, CapabilitySet,
    FileType, InspectionOutcome, NegatedCommand, PermissionInfo, SecurityHealth, SudoAccess,
    SudoersInspectionResult, SudoersSourceStatus, UnavailableProcess, UnavailableProcessReason,
};
pub use group::Group;
pub use session::{
    Session, SessionDiscoveryOutcome, SessionDiscoveryResult, SessionState, SessionType,
};
pub use user::User;

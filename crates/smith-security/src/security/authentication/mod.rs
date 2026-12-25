//! Authentication awareness.
//! Read-only discovery of authentication-related activity from log files
//! and the systemd journal.
//! Never collects passwords, hashes, tokens, or private keys.

pub mod collector;
pub mod models;
pub mod parser;
pub mod providers;

pub use collector::discover_authentication;
pub use models::{AuthDiscoveryOutcome, AuthDiscoveryResult, AuthEvent, AuthEventType};
pub use providers::{AuthProvider, ProviderDiscoveryResult};

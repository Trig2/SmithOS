//! Listening service awareness.
//! Read-only discovery of listening network sockets.
//! An exposed listening socket is an observation, not automatically a vulnerability.
//! Does not connect to discovered ports.

pub mod collector;
pub mod models;

pub use collector::discover_listening_services;
pub use models::{
    BindingClassification, ListeningService, ListeningServiceDiscoveryOutcome,
    ListeningServiceDiscoveryResult, classify_binding,
};

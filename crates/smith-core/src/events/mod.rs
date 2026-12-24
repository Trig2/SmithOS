//! Event engine - typed event architecture.
//!
//! Submodules:
//! - `definitions` - event definitions (Event trait + concrete events)
//! - `transport` - event publishing / subscription / bus
//! - `handlers` - event handler trait

pub mod definitions;
pub mod handlers;
pub mod transport;

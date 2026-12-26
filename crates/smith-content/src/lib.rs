//! SMITH Content Intelligence domain and provider abstractions.
//!
//! This crate defines storage- and transport-independent content models.
//! Concrete discovery, persistence, and recommendation implementations belong
//! in adapters and services built on top of these contracts.

pub mod config;
pub mod domain;
pub mod errors;
pub mod ports;
pub mod processing;
pub mod providers;
pub mod services;
pub mod storage;

pub use errors::ContentError;
pub use providers::FeedSourceProvider;
pub use storage::SqliteDatabase;

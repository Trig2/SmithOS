//! SMITH Foundation — core runtime and subsystem abstractions.
//!
//! This crate provides the foundational architecture of SMITH, the integrated
//! operating-system intelligence of SMITH OS. It is intentionally modular and
//! provider-agnostic so that subsequent subsystems can be developed
//! independently.
//!
//! # Modules
//!
//! - `config` — TOML-based configuration loading and settings.
//! - `errors` — Error types for every domain.
//! - `logging` — Logging, tracing, and application diagnostics / health.

pub mod config;
pub mod errors;
pub mod logging;
pub mod types;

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
//! - `events` — Typed event engine (definitions, transport, handlers).
//! - `system` — Read-only system awareness interfaces.
//! - `intelligence` — Provider-agnostic AI/reasoning interfaces.
//! - `memory` — CRUD memory store interfaces and local persistence.
//! - `planning` — Task and plan structures.
//! - `execution` — Typed action model.
//! - `permission` — Permission management and authorization decisions.
//! - `runtime` — Runtime lifecycle, subsystem management, graceful shutdown.

pub mod config;
pub mod errors;
pub mod events;
pub mod execution;
pub mod intelligence;
pub mod logging;
pub mod memory;
pub mod permission;
pub mod planning;
pub mod runtime;
pub mod system;

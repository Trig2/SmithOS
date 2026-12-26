//! Outbound ports implemented by discovery and persistence adapters.

pub mod content_repository;
pub mod interaction_repository;
pub mod profile_repository;
pub mod source_provider;

pub use content_repository::ContentRepository;
pub use interaction_repository::InteractionRepository;
pub use profile_repository::ProfileRepository;
pub use source_provider::ContentSourceProvider;

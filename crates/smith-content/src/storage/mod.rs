//! Concrete persistence adapters.
pub mod sqlite;

pub use sqlite::{SqliteContentRepository, SqliteDatabase, SqliteInteractionRepository, SqliteProfileRepository, SqliteSourceRepository};

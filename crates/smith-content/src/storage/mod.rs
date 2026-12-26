//! Concrete persistence adapters.
pub mod sqlite;

pub use sqlite::{SqliteContentRepository, SqliteDatabase, SqliteInteractionRepository, SqliteInterestSignalRepository, SqliteProfileRepository, SqliteSourceRepository};

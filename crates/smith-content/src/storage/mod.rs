//! Concrete persistence adapters.
pub mod sqlite;

pub use sqlite::{SqliteDatabase, SqliteSourceRepository};

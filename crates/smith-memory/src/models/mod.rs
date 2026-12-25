//! Memory store interfaces.

pub mod category;
pub use category::{MemoryCategory, MemoryMetadata, MemoryRecord};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use smith_core::errors::SmithResult;
use std::collections::HashMap;

/// A storable memory entry value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MemoryValue {
    String(String),
    Integer(i64),
    Boolean(bool),
    Map(HashMap<String, MemoryValue>),
    List(Vec<MemoryValue>),
    Bytes(Vec<u8>),
}

/// A memory entry with metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryEntry {
    pub key: String,
    pub value: MemoryValue,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

impl MemoryEntry {
    pub fn new(key: impl Into<String>, value: MemoryValue) -> Self {
        let now = chrono::Utc::now();
        Self {
            key: key.into(),
            value,
            created_at: now,
            updated_at: now,
        }
    }
}

/// CRUD memory store interface.
#[async_trait]
pub trait MemoryStore: Send + Sync {
    /// Store a value under a key (create or overwrite).
    async fn set(&self, key: impl Into<String> + Send, value: MemoryValue) -> SmithResult<()>;
    /// Retrieve a value by key.
    async fn get(&self, key: &str) -> SmithResult<Option<MemoryEntry>>;
    /// Update an existing value (error if missing).
    async fn update(&self, key: &str, value: MemoryValue) -> SmithResult<()>;
    /// Delete a value by key.
    async fn delete(&self, key: &str) -> SmithResult<()>;
    /// Check if a key exists.
    async fn contains(&self, key: &str) -> SmithResult<bool>;
    /// List all keys.
    async fn keys(&self) -> SmithResult<Vec<String>>;
}

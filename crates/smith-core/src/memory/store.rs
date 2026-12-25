//! In-memory store implementation with optional file persistence.

use crate::errors::SmithResult;
use crate::memory::interfaces::{MemoryEntry, MemoryStore, MemoryValue};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, RwLock};

/// In-memory store.
#[derive(Debug, Clone, Default)]
pub struct InMemoryStore {
    inner: Arc<RwLock<HashMap<String, MemoryEntry>>>,
}

impl InMemoryStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl MemoryStore for InMemoryStore {
    async fn set(&self, key: impl Into<String> + Send, value: MemoryValue) -> SmithResult<()> {
        let key = key.into();
        let entry = MemoryEntry::new(key.clone(), value);
        self.inner.write().unwrap().insert(key, entry);
        Ok(())
    }

    async fn get(&self, key: &str) -> SmithResult<Option<MemoryEntry>> {
        Ok(self.inner.read().unwrap().get(key).cloned())
    }

    async fn update(&self, key: &str, value: MemoryValue) -> SmithResult<()> {
        let mut map = self.inner.write().unwrap();
        if map.contains_key(key) {
            let now = chrono::Utc::now();
            let entry = MemoryEntry {
                key: key.to_string(),
                value,
                created_at: map.get(key).map(|e| e.created_at).unwrap_or(now),
                updated_at: now,
            };
            map.insert(key.to_string(), entry);
            Ok(())
        } else {
            Err(crate::errors::SmithError::memory(format!(
                "key not found: {}",
                key
            )))
        }
    }

    async fn delete(&self, key: &str) -> SmithResult<()> {
        self.inner.write().unwrap().remove(key);
        Ok(())
    }

    async fn contains(&self, key: &str) -> SmithResult<bool> {
        Ok(self.inner.read().unwrap().contains_key(key))
    }

    async fn keys(&self) -> SmithResult<Vec<String>> {
        Ok(self.inner.read().unwrap().keys().cloned().collect())
    }
}

/// Serializable snapshot for file persistence.
#[derive(Debug, Serialize, Deserialize)]
struct PersistenceSnapshot {
    entries: Vec<MemoryEntry>,
}

/// File-backed store that persists to disk on each mutation.
#[derive(Debug, Clone)]
pub struct FileBackedStore {
    inner: InMemoryStore,
    path: std::path::PathBuf,
    auto_save: bool,
}

impl FileBackedStore {
    pub fn new(path: impl AsRef<Path>) -> SmithResult<Self> {
        let path = path.as_ref().to_path_buf();
        let inner = if path.exists() {
            let data = std::fs::read_to_string(&path)
                .map_err(|e| crate::errors::SmithError::memory(format!("read store: {}", e)))?;
            let snap: PersistenceSnapshot = serde_json::from_str(&data)
                .map_err(|e| crate::errors::SmithError::memory(format!("parse store: {}", e)))?;
            let map = snap
                .entries
                .into_iter()
                .map(|e| (e.key.clone(), e))
                .collect();
            InMemoryStore {
                inner: Arc::new(RwLock::new(map)),
            }
        } else {
            InMemoryStore::new()
        };
        Ok(Self {
            inner,
            path,
            auto_save: true,
        })
    }

    fn save(&self) -> SmithResult<()> {
        let entries: Vec<MemoryEntry> =
            self.inner.inner.read().unwrap().values().cloned().collect();
        let snap = PersistenceSnapshot { entries };
        let data = serde_json::to_string_pretty(&snap)
            .map_err(|e| crate::errors::SmithError::memory(format!("serialize store: {}", e)))?;
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| crate::errors::SmithError::memory(format!("create dir: {}", e)))?;
        }
        std::fs::write(&self.path, data)
            .map_err(|e| crate::errors::SmithError::memory(format!("write store: {}", e)))?;
        Ok(())
    }

    pub fn disable_auto_save(&mut self) {
        self.auto_save = false;
    }
}

#[async_trait]
impl MemoryStore for FileBackedStore {
    async fn set(&self, key: impl Into<String> + Send, value: MemoryValue) -> SmithResult<()> {
        self.inner.set(key, value).await?;
        if self.auto_save {
            self.save()?;
        }
        Ok(())
    }

    async fn get(&self, key: &str) -> SmithResult<Option<MemoryEntry>> {
        self.inner.get(key).await
    }

    async fn update(&self, key: &str, value: MemoryValue) -> SmithResult<()> {
        self.inner.update(key, value).await?;
        if self.auto_save {
            self.save()?;
        }
        Ok(())
    }

    async fn delete(&self, key: &str) -> SmithResult<()> {
        self.inner.delete(key).await?;
        if self.auto_save {
            self.save()?;
        }
        Ok(())
    }

    async fn contains(&self, key: &str) -> SmithResult<bool> {
        self.inner.contains(key).await
    }

    async fn keys(&self) -> SmithResult<Vec<String>> {
        self.inner.keys().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::interfaces::MemoryValue;

    #[tokio::test]
    async fn in_memory_crud() {
        let store = InMemoryStore::new();
        store
            .set("foo", MemoryValue::String("bar".into()))
            .await
            .unwrap();
        assert!(store.contains("foo").await.unwrap());
        let entry = store.get("foo").await.unwrap().unwrap();
        assert_eq!(entry.value, MemoryValue::String("bar".into()));
        store
            .update("foo", MemoryValue::String("baz".into()))
            .await
            .unwrap();
        assert_eq!(
            store.get("foo").await.unwrap().unwrap().value,
            MemoryValue::String("baz".into())
        );
        store.delete("foo").await.unwrap();
        assert!(!store.contains("foo").await.unwrap());
    }

    #[tokio::test]
    async fn update_missing_errors() {
        let store = InMemoryStore::new();
        let err = store.update("nope", MemoryValue::String("x".into())).await;
        assert!(err.is_err());
    }

    #[tokio::test]
    async fn file_backed_persists() {
        let path =
            std::env::temp_dir().join(format!("smith_mem_test_{}.json", uuid::Uuid::new_v4()));
        {
            let store = FileBackedStore::new(&path).unwrap();
            store.set("k", MemoryValue::Integer(42)).await.unwrap();
        }
        let store2 = FileBackedStore::new(&path).unwrap();
        assert!(store2.contains("k").await.unwrap());
        let entry = store2.get("k").await.unwrap().unwrap();
        match entry.value {
            MemoryValue::Integer(42) => {}
            other => panic!("unexpected value: {:?}", other),
        }
        let _ = std::fs::remove_file(&path);
    }
}

/// SQLite-backed memory store with search and expiration support.
#[derive(Debug, Clone)]
pub struct SqliteStore {
    conn: Arc<std::sync::Mutex<rusqlite::Connection>>,
}

impl SqliteStore {
    pub fn new(path: impl AsRef<std::path::Path>) -> SmithResult<Self> {
        let conn = rusqlite::Connection::open(path.as_ref())
            .map_err(|e| crate::errors::SmithError::memory(format!("open sqlite: {}", e)))?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS memory (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                expires_at TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_memory_key ON memory(key);",
        )
        .map_err(|e| crate::errors::SmithError::memory(format!("init schema: {}", e)))?;
        Ok(Self {
            conn: Arc::new(std::sync::Mutex::new(conn)),
        })
    }

    pub fn in_memory() -> SmithResult<Self> {
        let conn = rusqlite::Connection::open_in_memory().map_err(|e| {
            crate::errors::SmithError::memory(format!("open in-memory sqlite: {}", e))
        })?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS memory (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                expires_at TEXT
            );",
        )
        .map_err(|e| crate::errors::SmithError::memory(format!("init schema: {}", e)))?;
        Ok(Self {
            conn: Arc::new(std::sync::Mutex::new(conn)),
        })
    }

    /// Search keys matching a pattern (SQL LIKE).
    pub fn search(&self, pattern: &str) -> SmithResult<Vec<String>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT key FROM memory WHERE key LIKE ?1")
            .map_err(|e| crate::errors::SmithError::memory(format!("prepare search: {}", e)))?;
        let rows = stmt
            .query_map(rusqlite::params![pattern], |row| row.get::<_, String>(0))
            .map_err(|e| crate::errors::SmithError::memory(format!("search: {}", e)))?;
        let mut keys = Vec::new();
        for row in rows {
            keys.push(row.map_err(|e| crate::errors::SmithError::memory(format!("row: {}", e)))?);
        }
        Ok(keys)
    }

    /// Delete expired entries.
    pub fn purge_expired(&self) -> SmithResult<usize> {
        let conn = self.conn.lock().unwrap();
        let now = chrono::Utc::now().to_rfc3339();
        let count = conn
            .execute(
                "DELETE FROM memory WHERE expires_at IS NOT NULL AND expires_at < ?1",
                rusqlite::params![now],
            )
            .map_err(|e| crate::errors::SmithError::memory(format!("purge: {}", e)))?;
        Ok(count)
    }
}

#[async_trait]
impl MemoryStore for SqliteStore {
    async fn set(&self, key: impl Into<String> + Send, value: MemoryValue) -> SmithResult<()> {
        let key = key.into();
        let value_json = serde_json::to_string(&value)
            .map_err(|e| crate::errors::SmithError::memory(format!("serialize: {}", e)))?;
        let now = chrono::Utc::now().to_rfc3339();
        let conn = self.conn.clone();
        tokio::task::spawn_blocking(move || {
            let conn = conn.lock().unwrap();
            conn.execute(
                "INSERT OR REPLACE INTO memory (key, value, created_at, updated_at, expires_at) VALUES (?1, ?2, ?3, ?4, NULL)",
                rusqlite::params![key, value_json, now, now],
            )
            .map_err(|e| crate::errors::SmithError::memory(format!("insert: {}", e)))?;
            Ok(())
        })
        .await
        .map_err(|e| crate::errors::SmithError::memory(format!("join: {}", e)))?
    }

    async fn get(&self, key: &str) -> SmithResult<Option<MemoryEntry>> {
        let key = key.to_string();
        let conn = self.conn.clone();
        tokio::task::spawn_blocking(move || {
            let conn = conn.lock().unwrap();
            let mut stmt = conn
                .prepare("SELECT key, value, created_at, updated_at FROM memory WHERE key = ?1")
                .map_err(|e| crate::errors::SmithError::memory(format!("prepare: {}", e)))?;
            let mut rows = stmt
                .query(rusqlite::params![key])
                .map_err(|e| crate::errors::SmithError::memory(format!("query: {}", e)))?;
            if let Some(row) = rows
                .next()
                .map_err(|e| crate::errors::SmithError::memory(format!("next: {}", e)))?
            {
                let key: String = row
                    .get(0)
                    .map_err(|e| crate::errors::SmithError::memory(format!("get key: {}", e)))?;
                let value_str: String = row
                    .get(1)
                    .map_err(|e| crate::errors::SmithError::memory(format!("get value: {}", e)))?;
                let created_str: String = row.get(2).map_err(|e| {
                    crate::errors::SmithError::memory(format!("get created: {}", e))
                })?;
                let updated_str: String = row.get(3).map_err(|e| {
                    crate::errors::SmithError::memory(format!("get updated: {}", e))
                })?;
                let value: MemoryValue = serde_json::from_str(&value_str).map_err(|e| {
                    crate::errors::SmithError::memory(format!("deserialize: {}", e))
                })?;
                let created_at = chrono::DateTime::parse_from_rfc3339(&created_str)
                    .map_err(|e| {
                        crate::errors::SmithError::memory(format!("parse created: {}", e))
                    })?
                    .with_timezone(&chrono::Utc);
                let updated_at = chrono::DateTime::parse_from_rfc3339(&updated_str)
                    .map_err(|e| {
                        crate::errors::SmithError::memory(format!("parse updated: {}", e))
                    })?
                    .with_timezone(&chrono::Utc);
                Ok(Some(MemoryEntry {
                    key,
                    value,
                    created_at,
                    updated_at,
                }))
            } else {
                Ok(None)
            }
        })
        .await
        .map_err(|e| crate::errors::SmithError::memory(format!("join: {}", e)))?
    }

    async fn update(&self, key: &str, value: MemoryValue) -> SmithResult<()> {
        let key = key.to_string();
        let value_json = serde_json::to_string(&value)
            .map_err(|e| crate::errors::SmithError::memory(format!("serialize: {}", e)))?;
        let now = chrono::Utc::now().to_rfc3339();
        let conn = self.conn.clone();
        tokio::task::spawn_blocking(move || {
            let conn = conn.lock().unwrap();
            let count = conn
                .execute(
                    "UPDATE memory SET value = ?1, updated_at = ?2 WHERE key = ?3",
                    rusqlite::params![value_json, now, key],
                )
                .map_err(|e| crate::errors::SmithError::memory(format!("update: {}", e)))?;
            if count == 0 {
                return Err(crate::errors::SmithError::memory(format!(
                    "key not found: {}",
                    key
                )));
            }
            Ok(())
        })
        .await
        .map_err(|e| crate::errors::SmithError::memory(format!("join: {}", e)))?
    }

    async fn delete(&self, key: &str) -> SmithResult<()> {
        let key = key.to_string();
        let conn = self.conn.clone();
        tokio::task::spawn_blocking(move || {
            let conn = conn.lock().unwrap();
            conn.execute("DELETE FROM memory WHERE key = ?1", rusqlite::params![key])
                .map_err(|e| crate::errors::SmithError::memory(format!("delete: {}", e)))?;
            Ok(())
        })
        .await
        .map_err(|e| crate::errors::SmithError::memory(format!("join: {}", e)))?
    }

    async fn contains(&self, key: &str) -> SmithResult<bool> {
        let key = key.to_string();
        let conn = self.conn.clone();
        tokio::task::spawn_blocking(move || {
            let conn = conn.lock().unwrap();
            let count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM memory WHERE key = ?1",
                    rusqlite::params![key],
                    |row| row.get(0),
                )
                .map_err(|e| crate::errors::SmithError::memory(format!("count: {}", e)))?;
            Ok(count > 0)
        })
        .await
        .map_err(|e| crate::errors::SmithError::memory(format!("join: {}", e)))?
    }

    async fn keys(&self) -> SmithResult<Vec<String>> {
        let conn = self.conn.clone();
        tokio::task::spawn_blocking(move || {
            let conn = conn.lock().unwrap();
            let mut stmt = conn
                .prepare("SELECT key FROM memory")
                .map_err(|e| crate::errors::SmithError::memory(format!("prepare: {}", e)))?;
            let rows = stmt
                .query_map([], |row| row.get::<_, String>(0))
                .map_err(|e| crate::errors::SmithError::memory(format!("query: {}", e)))?;
            let mut keys = Vec::new();
            for row in rows {
                keys.push(
                    row.map_err(|e| crate::errors::SmithError::memory(format!("row: {}", e)))?,
                );
            }
            Ok(keys)
        })
        .await
        .map_err(|e| crate::errors::SmithError::memory(format!("join: {}", e)))?
    }
}

#[cfg(test)]
mod sqlite_tests {
    use super::*;
    use crate::memory::interfaces::MemoryValue;

    #[tokio::test]
    async fn sqlite_crud() {
        let store = SqliteStore::in_memory().unwrap();
        store
            .set("foo", MemoryValue::String("bar".into()))
            .await
            .unwrap();
        assert!(store.contains("foo").await.unwrap());
        let entry = store.get("foo").await.unwrap().unwrap();
        assert_eq!(entry.value, MemoryValue::String("bar".into()));
        store
            .update("foo", MemoryValue::String("baz".into()))
            .await
            .unwrap();
        assert_eq!(
            store.get("foo").await.unwrap().unwrap().value,
            MemoryValue::String("baz".into())
        );
        store.delete("foo").await.unwrap();
        assert!(!store.contains("foo").await.unwrap());
    }

    #[tokio::test]
    async fn sqlite_search() {
        let store = SqliteStore::in_memory().unwrap();
        store
            .set("user:alice", MemoryValue::String("a".into()))
            .await
            .unwrap();
        store
            .set("user:bob", MemoryValue::String("b".into()))
            .await
            .unwrap();
        store
            .set("system:cpu", MemoryValue::String("c".into()))
            .await
            .unwrap();
        let results = store.search("user:%").unwrap();
        assert_eq!(results.len(), 2);
    }

    #[tokio::test]
    async fn sqlite_purge_expired() {
        let store = SqliteStore::in_memory().unwrap();
        store
            .set("key", MemoryValue::String("val".into()))
            .await
            .unwrap();
        // No expired entries by default
        let purged = store.purge_expired().unwrap();
        assert_eq!(purged, 0);
    }
}

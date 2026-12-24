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

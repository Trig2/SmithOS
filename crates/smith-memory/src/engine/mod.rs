//! MemoryEngine — high-level memory operations organized by category.
//!
//! Phase 5 (Memory Engine): persistent, structured, controlled memory that
//! works offline.
//!
//! Memory categories (roadmap Phase 5):
//! - 5.1 User: preferences, frequently used applications, preferred workflows,
//!   user-approved facts
//! - 5.2 System: hardware characteristics, installed software, system
//!   configuration, known problems, previous troubleshooting results
//! - 5.3 Task: active tasks, completed tasks, task history, execution state,
//!   recovery information
//! - 5.4 Project: project context, development environments, relevant files,
//!   previous work, project-specific instructions
//! - 5.5 Operational: events, decisions, task outcomes, automation history,
//!   system changes

use crate::models::{MemoryCategory, MemoryRecord, MemoryStore, MemoryValue};
use crate::storage::SqliteStore;
use smith_core::errors::SmithResult;

/// High-level memory engine coordinating per-category storage.
///
/// All operations are scoped to a memory category and carry structured
/// metadata (tags, source, sensitivity, expiration, permissions).
pub struct MemoryEngine {
    store: SqliteStore,
}

impl MemoryEngine {
    /// Create a new engine backed by the given record store.
    pub fn new(store: SqliteStore) -> Self {
        Self { store }
    }

    /// Store a value under a key in the given category.
    pub async fn set(
        &self,
        key: impl Into<String>,
        value: MemoryValue,
        category: MemoryCategory,
    ) -> SmithResult<()> {
        let record = MemoryRecord::new(key, value, category);
        self.store.set_record(&record)
    }

    /// Store a full memory record with explicit metadata.
    pub async fn set_with_metadata(&self, record: MemoryRecord) -> SmithResult<()> {
        self.store.set_record(&record)
    }

    /// Retrieve a memory record by key (None if missing or expired).
    pub async fn get(&self, key: &str) -> SmithResult<Option<MemoryRecord>> {
        self.store.get_record(key)
    }

    /// Retrieve every non-expired record in a category, newest first.
    pub async fn get_category(&self, category: MemoryCategory) -> SmithResult<Vec<MemoryRecord>> {
        let keys = self.store.list_by_category(category)?;
        let mut out = Vec::new();
        for key in keys {
            if let Some(record) = self.store.get_record(&key)? {
                out.push(record);
            }
        }
        Ok(out)
    }

    /// Search records by optional category, tags, and key pattern.
    pub async fn search(
        &self,
        category: Option<MemoryCategory>,
        tags: &[String],
        pattern: Option<&str>,
    ) -> SmithResult<Vec<MemoryRecord>> {
        self.store.search_records(category, tags, pattern)
    }

    /// Delete a record by key.
    pub async fn delete(&self, key: &str) -> SmithResult<()> {
        self.store.delete(key).await
    }

    /// Delete expired entries, returning the number removed.
    pub async fn purge_expired(&self) -> SmithResult<usize> {
        self.store.purge_expired()
    }

    /// Export every non-expired record across all categories.
    pub async fn export_all(&self) -> SmithResult<Vec<MemoryRecord>> {
        let mut all = Vec::new();
        for category in [
            MemoryCategory::User,
            MemoryCategory::System,
            MemoryCategory::Task,
            MemoryCategory::Project,
            MemoryCategory::Operational,
        ] {
            let mut records = self.get_category(category).await?;
            all.append(&mut records);
        }
        Ok(all)
    }

    /// Restore records from an exported batch (overwrites existing keys).
    pub async fn restore(&self, records: Vec<MemoryRecord>) -> SmithResult<()> {
        for record in records {
            self.store.set_record(&record)?;
        }
        Ok(())
    }

    /// Check whether a record is flagged as sensitive.
    pub fn is_sensitive(record: &MemoryRecord) -> bool {
        record.is_sensitive()
    }
}

impl MemoryEngine {
    /// Open an SQLite-backed engine at the given path.
    pub fn open_sqlite(path: impl AsRef<std::path::Path>) -> SmithResult<Self> {
        Ok(Self::new(SqliteStore::new(path)?))
    }

    /// Open an in-memory SQLite-backed engine (useful for tests/offline).
    pub fn open_in_memory() -> SmithResult<Self> {
        Ok(Self::new(SqliteStore::in_memory()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::category::categories::*;
    use crate::models::{MemoryCategory, MemoryMetadata, MemoryValue};
    use std::collections::HashSet;

    #[tokio::test]
    async fn set_get_user_preference() {
        let engine = MemoryEngine::open_in_memory().unwrap();
        let key = UserMemory::preference("theme");
        engine
            .set(
                key.clone(),
                MemoryValue::String("dark".into()),
                MemoryCategory::User,
            )
            .await
            .unwrap();
        let record = engine.get(&key).await.unwrap().unwrap();
        assert_eq!(record.metadata.category, MemoryCategory::User);
        assert_eq!(record.value, MemoryValue::String("dark".into()));
    }

    #[tokio::test]
    async fn category_scoped_retrieval() {
        let engine = MemoryEngine::open_in_memory().unwrap();
        engine
            .set(
                SystemMemory::hardware("cpu"),
                MemoryValue::String("x86_64".into()),
                MemoryCategory::System,
            )
            .await
            .unwrap();
        engine
            .set(
                TaskMemory::active("build"),
                MemoryValue::String("running".into()),
                MemoryCategory::Task,
            )
            .await
            .unwrap();

        let system = engine.get_category(MemoryCategory::System).await.unwrap();
        assert_eq!(system.len(), 1);
        assert_eq!(system[0].key, SystemMemory::hardware("cpu"));

        let task = engine.get_category(MemoryCategory::Task).await.unwrap();
        assert_eq!(task.len(), 1);
    }

    #[tokio::test]
    async fn search_by_category_and_tags() {
        let engine = MemoryEngine::open_in_memory().unwrap();
        let mut meta = MemoryMetadata::default();
        meta.category = MemoryCategory::User;
        meta.tags = HashSet::from(["ui".to_string(), "theme".to_string()]);
        let record = MemoryRecord::new(
            UserMemory::preference("theme"),
            MemoryValue::String("dark".into()),
            MemoryCategory::User,
        )
        .with_metadata(meta);
        engine.set_with_metadata(record).await.unwrap();

        let found = engine
            .search(Some(MemoryCategory::User), &["ui".to_string()], None)
            .await
            .unwrap();
        assert_eq!(found.len(), 1);

        let by_pattern = engine
            .search(None, &[], Some("user:preference"))
            .await
            .unwrap();
        assert_eq!(by_pattern.len(), 1);
    }

    #[tokio::test]
    async fn expiration_and_purge() {
        let engine = MemoryEngine::open_in_memory().unwrap();
        let past = chrono::Utc::now() - chrono::Duration::seconds(1);
        let record = MemoryRecord::new(
            "exp:key",
            MemoryValue::String("gone".into()),
            MemoryCategory::Operational,
        )
        .with_metadata(MemoryMetadata {
            expires_at: Some(past),
            ..Default::default()
        });
        engine.set_with_metadata(record).await.unwrap();
        assert!(engine.get("exp:key").await.unwrap().is_none());
        let purged = engine.purge_expired().await.unwrap();
        assert_eq!(purged, 1);
    }

    #[tokio::test]
    async fn export_and_restore() {
        let engine = MemoryEngine::open_in_memory().unwrap();
        engine
            .set(
                UserMemory::fact("known-issue"),
                MemoryValue::String("wifi-drop".into()),
                MemoryCategory::User,
            )
            .await
            .unwrap();
        let exported = engine.export_all().await.unwrap();
        assert!(!exported.is_empty());

        let engine2 = MemoryEngine::open_in_memory().unwrap();
        engine2.restore(exported.clone()).await.unwrap();
        let restored = engine2.export_all().await.unwrap();
        assert_eq!(restored.len(), exported.len());
    }

    #[tokio::test]
    async fn sensitive_flag() {
        let record = MemoryRecord::new(
            "secret",
            MemoryValue::String("token".into()),
            MemoryCategory::System,
        )
        .with_metadata(MemoryMetadata {
            sensitive: true,
            ..Default::default()
        });
        assert!(MemoryEngine::is_sensitive(&record));
    }
}

//! System awareness interface (v0.1 snapshot).
//! Kept focused on the original read-only snapshot capabilities.

use crate::system::info::SystemSnapshot;
use async_trait::async_trait;
use smith_core::errors::SmithResult;

/// Collects read-only system information (v0.1 snapshot).
#[async_trait]
pub trait SystemAwareness: Send + Sync {
    /// Collect the full system snapshot.
    async fn collect_snapshot(&self) -> SmithResult<SystemSnapshot>;
    /// Collect hostname only.
    async fn hostname(&self) -> SmithResult<Option<String>>;
    /// Collect OS info only.
    async fn os_info(&self) -> SmithResult<Option<crate::system::info::OsInfo>>;
    /// Collect CPU info only.
    async fn cpu_info(&self) -> SmithResult<Option<crate::system::info::CpuInfo>>;
    /// Collect memory info only.
    async fn memory_info(&self) -> SmithResult<Option<crate::system::info::MemoryInfo>>;
    /// Collect uptime only.
    async fn uptime(&self) -> SmithResult<Option<u64>>;
}

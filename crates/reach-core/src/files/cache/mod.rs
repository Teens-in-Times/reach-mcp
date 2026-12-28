//! Principal-isolated file snapshot, outline, OCC read-hash, and workspace search cache facade.
//!
//! Module responsibilities:
//! - `api.rs`: public `SnapshotCache` methods coordinating the encapsulated stores.
//! - `digest.rs`: compact stack-allocated `Sha256Bytes` / `DigestKey` encoding & prefix matching.
//! - `snapshot.rs`: `CachedSnapshot` SIMD UTF-8 line/encoding analysis and memory accounting.
//! - `lru.rs`: `FileStamp`, generic `BoundedLru`, and cross-platform path normalization helpers.
//! - `sharded.rs`: `ShardedSnapshotStore` (16 hash-sharded LRU buckets with independent mutexes).
//! - `latest.rs`: `LatestStore` (`RwLock` + atomic sequence per-owner OCC baseline map).
//! - `persist.rs`: `PersistCoordinator` (atomic dirty batching + lock-free temp+rename flush).
//! - `workspace/`: 64 MiB 16-shard Saturating-CLOCK workspace content/tree cache & dir watcher.

mod api;
mod digest;
mod latest;
mod lru;
mod persist;
mod sharded;
mod snapshot;
#[cfg(test)]
mod tests;
pub mod workspace;

use crate::outline::ParsedOutline;
use digest::DigestKey;
use latest::LatestStore;
use lru::BoundedLru;
pub use lru::FileStamp;
use persist::PersistCoordinator;
use sharded::ShardedSnapshotStore;
pub use snapshot::CachedSnapshot;
use std::{
    convert::Infallible,
    ops::{Deref, DerefMut},
    path::PathBuf,
    sync::{Arc, Mutex},
};
pub use workspace::WorkspaceCache;

type InnerOutlineLru = BoundedLru<
    (PathBuf, DigestKey, String),
    Arc<ParsedOutline>,
    { SnapshotCache::MAX_OUTLINES },
    { SnapshotCache::MAX_OUTLINE_BYTES },
>;

#[derive(Default)]
struct OutlineLru {
    inner: InnerOutlineLru,
    workspace: Option<Arc<WorkspaceCache>>,
}

impl Deref for OutlineLru {
    type Target = InnerOutlineLru;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl DerefMut for OutlineLru {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

/// Bounded, principal-scoped snapshot/outline/OCC cache owned by each `Hand` instance.
#[derive(Default)]
pub struct SnapshotCache {
    entries: ShardedSnapshotStore,
    latest: LatestStore,
    outlines: Mutex<OutlineLru>,
    persist: PersistCoordinator,
    #[cfg(test)]
    pub(super) inner: Mutex<()>,
}

impl SnapshotCache {
    /// Construct a new instance-scoped `WorkspaceCache` honoring `REACH_NO_WORKSPACE_CACHE`.
    pub fn new_workspace_cache() -> Arc<WorkspaceCache> {
        Arc::new(WorkspaceCache::new())
    }

    /// Bind this `Hand`'s `WorkspaceCache` instance so commit execution paths holding
    /// `&SnapshotCache` can synchronously trigger file/tree invalidation without global state.
    pub fn bind_workspace_cache(&self, ws: Arc<WorkspaceCache>) {
        crate::util::lock_reset_on_poison(&self.outlines).workspace = Some(ws);
    }

    /// Retrieve the `WorkspaceCache` bound to this `SnapshotCache` instance, if any.
    pub fn workspace_cache(&self) -> Option<Arc<WorkspaceCache>> {
        crate::util::lock_reset_on_poison(&self.outlines)
            .workspace
            .clone()
    }
}

impl TryFrom<Infallible> for SnapshotCache {
    type Error = WorkspaceCache;

    fn try_from(never: Infallible) -> Result<Self, Self::Error> {
        match never {}
    }
}

impl Drop for SnapshotCache {
    fn drop(&mut self) {
        self.flush_if_dirty();
    }
}

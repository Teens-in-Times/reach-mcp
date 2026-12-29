//! Principal-isolated file snapshot, outline, OCC read-hash, and workspace search cache facade.
//!
//! Module responsibilities:
//! - `api.rs`: public `SnapshotCache` methods coordinating the encapsulated stores.
//! - `digest.rs`: compact stack-allocated `Sha256Bytes` / `DigestKey` encoding & prefix matching.
//! - `snapshot.rs`: `CachedSnapshot` SIMD UTF-8 line/encoding analysis and memory accounting.
//! - `lru.rs`: `FileStamp`, generic `BoundedLru`, and cross-platform path normalization helpers.
//! - `sharded.rs`: `ShardedSnapshotStore` (16 hash-sharded LRU buckets with independent mutexes).
//! - `latest.rs`: `LatestStore` (`RwLock` + atomic sequence per-owner OCC baseline map).
//! - `persist.rs`: `PersistCoordinator` (coalesced background dirty flush + synchronous drain).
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
pub use lru::FileStamp;
use persist::PersistCoordinator;
use sharded::ShardedSnapshotStore;
pub use snapshot::CachedSnapshot;
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
};
pub use workspace::WorkspaceCache;

type OutlineKey = (PathBuf, DigestKey, String);

struct OutlineLru {
    map: hashlink::LruCache<OutlineKey, (Arc<ParsedOutline>, usize)>,
    total_bytes: usize,
    workspace: Option<Arc<WorkspaceCache>>,
}

impl Default for OutlineLru {
    fn default() -> Self {
        Self {
            map: hashlink::LruCache::new(SnapshotCache::MAX_OUTLINES),
            total_bytes: 0,
            workspace: None,
        }
    }
}

impl OutlineLru {
    #[cfg(test)]
    fn reset_entries(&mut self) {
        self.map.clear();
        self.total_bytes = 0;
    }

    fn get(&mut self, key: &OutlineKey) -> Option<Arc<ParsedOutline>> {
        self.map.get(key).map(|(o, _)| Arc::clone(o))
    }

    fn upsert(&mut self, key: OutlineKey, outline: Arc<ParsedOutline>, cost: usize) {
        if cost > SnapshotCache::MAX_OUTLINE_SINGLE_BYTES
            || cost > SnapshotCache::MAX_OUTLINE_BYTES
            || SnapshotCache::MAX_OUTLINES == 0
        {
            return;
        }
        if let Some((_, old_cost)) = self.map.remove(&key) {
            self.total_bytes = self.total_bytes.saturating_sub(old_cost);
        }
        while !self.map.is_empty()
            && (self.map.len() >= SnapshotCache::MAX_OUTLINES
                || self.total_bytes.saturating_add(cost) > SnapshotCache::MAX_OUTLINE_BYTES)
        {
            let Some((_, (_, evicted_cost))) = self.map.remove_lru() else {
                break;
            };
            self.total_bytes = self.total_bytes.saturating_sub(evicted_cost);
        }
        self.total_bytes = self.total_bytes.saturating_add(cost);
        self.map.insert(key, (outline, cost));
    }
}

/// Bounded, principal-scoped snapshot/outline/OCC cache owned by each `Hand` instance.
#[derive(Default)]
pub struct SnapshotCache {
    entries: ShardedSnapshotStore,
    latest: Arc<LatestStore>,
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

impl Drop for SnapshotCache {
    fn drop(&mut self) {
        self.flush_if_dirty();
    }
}

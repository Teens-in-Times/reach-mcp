//! Principal-isolated file snapshot, outline, and OCC read-hash cache facade.
//!
//! Module responsibilities:
//! - `api.rs`: public `SnapshotCache` methods coordinating the encapsulated stores.
//! - `digest.rs`: compact stack-allocated `Sha256Bytes` / `DigestKey` encoding & prefix matching.
//! - `snapshot.rs`: `CachedSnapshot` SIMD UTF-8 line/encoding analysis and memory accounting.
//! - `lru.rs`: `FileStamp`, generic `BoundedLru`, and cross-platform path normalization helpers.
//! - `sharded.rs`: `ShardedSnapshotStore` (16 hash-sharded LRU buckets with independent mutexes).
//! - `latest.rs`: `LatestStore` (`RwLock` + atomic sequence per-owner OCC baseline map).
//! - `persist.rs`: `PersistCoordinator` (atomic dirty batching + lock-free temp+rename flush).

mod api;
mod digest;
mod latest;
mod lru;
mod persist;
mod sharded;
mod snapshot;
#[cfg(test)]
mod tests;

use crate::outline::ParsedOutline;
use digest::DigestKey;
use latest::LatestStore;
use lru::BoundedLru;
pub use lru::FileStamp;
use persist::PersistCoordinator;
use sharded::ShardedSnapshotStore;
pub use snapshot::CachedSnapshot;
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
};

type OutlineLru = BoundedLru<
    (PathBuf, DigestKey, String),
    Arc<ParsedOutline>,
    { SnapshotCache::MAX_OUTLINES },
    { SnapshotCache::MAX_OUTLINE_BYTES },
>;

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

impl Drop for SnapshotCache {
    fn drop(&mut self) {
        self.flush_if_dirty();
    }
}

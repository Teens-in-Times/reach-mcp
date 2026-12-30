//! Two-level sharded `StoreRegistry` with encapsulated LRU shard eviction and atomic counters.
//!
//! Callers hold the outer `StoreRegistry` mutex only briefly for shard lookup/insert/eviction,
//! then release it immediately before locking the per-credential `PrincipalBucket`.
use super::bucket::PrincipalBucket;
#[cfg(test)]
use super::bucket::StoreBucket;
use crate::{
    code_mode::types::MAX_STORE_BUCKETS_GLOBAL,
    util::{lock_or_recover, rwlock_read_or_recover, rwlock_write_or_recover},
};
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

struct ShardEntry {
    bucket: Arc<Mutex<PrincipalBucket>>,
    last_touched: Arc<AtomicU64>,
}

impl Default for ShardEntry {
    fn default() -> Self {
        Self {
            bucket: Arc::new(Mutex::new(PrincipalBucket::default())),
            last_touched: Arc::new(AtomicU64::new(0)),
        }
    }
}

#[derive(Default)]
pub struct StoreRegistry {
    /// Keyed by `principal.credential_id` so distinct credentials sharing the same `principal.id`
    /// never cross-contaminate `store()`/`load()`, while a single read-write credential shares
    /// `store()`/`load()` seamlessly between its `Explore` and `Exec` calls.
    shards: HashMap<String, ShardEntry>,
    global_seq: Arc<AtomicU64>,
    global_bytes: Arc<AtomicUsize>,
    #[cfg(test)]
    pub(in crate::code_mode) buckets: HashMap<String, StoreBucket>,
}

impl StoreRegistry {
    /// Current tracked live byte total (entries + spills) across all active shards.
    #[cfg(test)]
    pub(crate) fn global_bytes(&self) -> usize {
        self.global_bytes.load(Ordering::Relaxed)
    }

    /// Number of active per-credential shards.
    #[cfg(test)]
    pub(crate) fn shard_count(&self) -> usize {
        self.shards.len()
    }

    #[cfg(test)]
    pub(crate) fn contains_shard(&self, key: &str) -> bool {
        self.shards.contains_key(key)
    }

    #[cfg(test)]
    pub(crate) fn sum_live_bytes(&self) -> usize {
        self.shards
            .values()
            .map(|s| {
                let b = lock_or_recover(&s.bucket);
                b.total_bytes + b.spill_bytes
            })
            .sum()
    }

    fn next_seq(&self) -> u64 {
        self.global_seq.fetch_add(1, Ordering::Relaxed) + 1
    }

    fn evict_lru_shard(&mut self) -> Option<Arc<Mutex<PrincipalBucket>>> {
        let oldest_key = self
            .shards
            .iter()
            .min_by_key(|(_, entry)| entry.last_touched.load(Ordering::Relaxed))
            .map(|(k, _)| k.clone())?;
        #[cfg(test)]
        self.buckets.remove(&oldest_key);
        self.shards.remove(&oldest_key).map(|e| e.bucket)
    }

    fn acquire_or_create(&mut self, store_key: &str) -> AcquiredShard {
        let gseq = self.next_seq();
        let evicted = if !self.shards.contains_key(store_key)
            && self.shards.len() >= MAX_STORE_BUCKETS_GLOBAL
        {
            self.evict_lru_shard()
        } else {
            None
        };
        let entry = self.shards.entry(store_key.to_owned()).or_default();
        entry.last_touched.store(gseq, Ordering::Relaxed);
        AcquiredShard {
            bucket: Arc::clone(&entry.bucket),
            global_bytes: Arc::clone(&self.global_bytes),
            gseq,
            evicted,
        }
    }

    fn lookup_existing(&self, store_key: &str, touch: bool) -> Option<ExistingShard> {
        let entry = self.shards.get(store_key)?;
        let gseq = if touch {
            let seq = self.next_seq();
            entry.last_touched.store(seq, Ordering::Relaxed);
            seq
        } else {
            0
        };
        Some(ExistingShard {
            bucket: Arc::clone(&entry.bucket),
            global_bytes: Arc::clone(&self.global_bytes),
            last_touched: Arc::clone(&entry.last_touched),
            global_seq: Arc::clone(&self.global_seq),
            gseq,
        })
    }
}

struct AcquiredShard {
    bucket: Arc<Mutex<PrincipalBucket>>,
    global_bytes: Arc<AtomicUsize>,
    gseq: u64,
    evicted: Option<Arc<Mutex<PrincipalBucket>>>,
}

struct ExistingShard {
    bucket: Arc<Mutex<PrincipalBucket>>,
    global_bytes: Arc<AtomicUsize>,
    last_touched: Arc<AtomicU64>,
    global_seq: Arc<AtomicU64>,
    gseq: u64,
}

fn finalize_evicted(evicted: Option<Arc<Mutex<PrincipalBucket>>>, global_bytes: &AtomicUsize) {
    if let Some(ev) = evicted {
        let mut bucket = lock_or_recover(&ev);
        bucket.drain_on_evict(global_bytes);
    }
}

#[cfg(test)]
fn sync_test_mirror(stores: &Arc<RwLock<StoreRegistry>>, key: &str, snap: StoreBucket) {
    let mut reg = rwlock_write_or_recover(stores);
    if reg.shards.contains_key(key) {
        reg.buckets.insert(key.to_owned(), snap);
    }
}

/// Acquire or create a shard (taking only a shared read lock when the shard already exists,
/// upgrading to a brief write lock only on cold shard creation / LRU eviction), release the
/// outer lock immediately, and run `f` exclusively under the per-principal bucket lock.
pub(super) fn with_shard_mut_create<R>(
    stores: &Arc<RwLock<StoreRegistry>>,
    store_key: &str,
    f: impl FnOnce(&mut PrincipalBucket, u64, &AtomicUsize) -> R,
) -> R {
    let (result, _snap) = loop {
        let existing = rwlock_read_or_recover(stores).lookup_existing(store_key, true);
        if let Some(existing) = existing {
            let mut bucket = lock_or_recover(&existing.bucket);
            if !bucket.is_evicted() {
                let result = f(&mut bucket, existing.gseq, &existing.global_bytes);
                #[cfg(test)]
                let snap = bucket.to_test_bucket();
                #[cfg(not(test))]
                let snap = ();
                break (result, snap);
            }
        }
        let acquired = rwlock_write_or_recover(stores).acquire_or_create(store_key);
        finalize_evicted(acquired.evicted, &acquired.global_bytes);

        let mut bucket = lock_or_recover(&acquired.bucket);
        if bucket.is_evicted() {
            continue;
        }
        let result = f(&mut bucket, acquired.gseq, &acquired.global_bytes);
        #[cfg(test)]
        let snap = bucket.to_test_bucket();
        #[cfg(not(test))]
        let snap = ();
        break (result, snap);
    };
    #[cfg(test)]
    sync_test_mirror(stores, store_key, _snap);
    result
}

/// Look up an existing shard under a shared outer read lock without touching its LRU timestamp,
/// release the outer lock, and run `f` (returning `(result, mutated)`) under the bucket lock.
pub(super) fn with_shard_mut_existing<R>(
    stores: &Arc<RwLock<StoreRegistry>>,
    store_key: &str,
    f: impl FnOnce(&mut PrincipalBucket, &AtomicUsize) -> (R, bool),
) -> Option<R> {
    let existing = rwlock_read_or_recover(stores).lookup_existing(store_key, false)?;
    let (result, _mutated, _snap) = {
        let mut bucket = lock_or_recover(&existing.bucket);
        if bucket.is_evicted() {
            return None;
        }
        let (result, mutated) = f(&mut bucket, &existing.global_bytes);
        #[cfg(test)]
        let snap = mutated.then(|| bucket.to_test_bucket());
        #[cfg(not(test))]
        let snap = ();
        (result, mutated, snap)
    };
    #[cfg(test)]
    if let Some(snap) = _snap {
        sync_test_mirror(stores, store_key, snap);
    }
    Some(result)
}

/// Look up an existing shard under a shared outer read lock, bump its lock-free LRU timestamp,
/// release the outer lock, and run `f` under the per-principal bucket lock.
pub(super) fn with_shard_touch_existing<R>(
    stores: &Arc<RwLock<StoreRegistry>>,
    store_key: &str,
    f: impl FnOnce(&mut PrincipalBucket, u64, &AtomicUsize) -> R,
) -> Option<R> {
    let existing = rwlock_read_or_recover(stores).lookup_existing(store_key, true)?;
    let (result, _snap) = {
        let mut bucket = lock_or_recover(&existing.bucket);
        if bucket.is_evicted() {
            return None;
        }
        let result = f(&mut bucket, existing.gseq, &existing.global_bytes);
        #[cfg(test)]
        let snap = bucket.to_test_bucket();
        #[cfg(not(test))]
        let snap = ();
        (result, snap)
    };
    #[cfg(test)]
    sync_test_mirror(stores, store_key, _snap);
    Some(result)
}

/// Run a delete-only closure on an existing shard without creating/evicting a bucket,
/// touching `last_touched` only when `f` returns `true` (at least one entry removed).
pub(super) fn with_shard_delete_only(
    stores: &Arc<RwLock<StoreRegistry>>,
    store_key: &str,
    f: impl FnOnce(&mut PrincipalBucket, &AtomicUsize) -> bool,
) {
    let Some(existing) = rwlock_read_or_recover(stores).lookup_existing(store_key, false) else {
        return;
    };
    #[cfg(test)]
    let snap;
    {
        let mut bucket = lock_or_recover(&existing.bucket);
        if bucket.is_evicted() || !f(&mut bucket, &existing.global_bytes) {
            return;
        }
        let gseq = existing.global_seq.fetch_add(1, Ordering::Relaxed) + 1;
        existing.last_touched.store(gseq, Ordering::Relaxed);
        bucket.last_touched = gseq;
        #[cfg(test)]
        {
            snap = bucket.to_test_bucket();
        }
    }
    #[cfg(test)]
    sync_test_mirror(stores, store_key, snap);
}

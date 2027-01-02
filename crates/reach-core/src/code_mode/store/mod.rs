//! Per-credential deterministic LRU `store()` / `load()` registry + isolated `_out_N` spill ring.
//!
//! Module map:
//! - `registry.rs`: `StoreRegistry` two-level sharded map, lock-free `global_seq`/`global_bytes`,
//!   LRU shard eviction, and encapsulated single-lock shard accessors.
//! - `bucket.rs`: `PrincipalBucket` deterministic LRU entries, `_out_N` FIFO spill ring,
//!   TTL pruning, rollback, and JSON string prefix truncation.

mod bucket;
mod registry;

pub(crate) use bucket::{MAX_SPILL_BYTES, MAX_SPILL_SLOTS, SpillCommit};
use bucket::{SpillCacheMap, StoreRevMap, StoreValueMap};
pub use registry::StoreRegistry;

use crate::code_mode::{common, output::SpillDecodedCache};
use serde_json::value::RawValue;
use std::sync::{Arc, RwLock};

pub(super) fn is_spill_key(key: &str) -> bool {
    key.starts_with("_out_")
}

/// Spill raw output text into this credential's isolated `_out_N` FIFO ring (max 4 slots,
/// 1 MiB per slot, 10 min TTL). Returns `(key, raw_json, bytes)` for live same-cell injection.
pub(crate) fn spill_text_entry(
    stores: &Arc<RwLock<StoreRegistry>>,
    store_key: &str,
    text: &str,
) -> Option<(String, common::SharedRawJson, usize)> {
    spill_text_entry_reversible(stores, store_key, text).map(|c| (c.key, c.val, c.bytes))
}

pub(crate) fn spill_text_entry_reversible(
    stores: &Arc<RwLock<StoreRegistry>>,
    store_key: &str,
    text: &str,
) -> Option<SpillCommit> {
    let slice = bucket::truncate_json_string_prefix(text, MAX_SPILL_BYTES);
    let json_str = serde_json::to_string(slice).ok()?;
    let raw = Arc::new(RawValue::from_string(json_str).ok()?);
    let bytes = raw.get().len();
    Some(registry::with_shard_mut_create(
        stores,
        store_key,
        |b, gseq, gb| {
            b.last_touched = gseq;
            b.spill_reversible(raw, bytes, gb)
        },
    ))
}

pub(crate) fn rollback_spill_commit(
    stores: &Arc<RwLock<StoreRegistry>>,
    store_key: &str,
    commit: SpillCommit,
) {
    let _ = registry::with_shard_mut_existing(stores, store_key, |b, gb| {
        b.rollback_spill(commit, gb);
        ((), true)
    });
}

pub(crate) fn spill_text(
    stores: &Arc<RwLock<StoreRegistry>>,
    store_key: &str,
    text: &str,
) -> Option<String> {
    spill_text_entry(stores, store_key, text).map(|(k, _, _)| k)
}

pub(crate) fn get_spill(
    stores: &Arc<RwLock<StoreRegistry>>,
    store_key: &str,
    key: &str,
) -> Option<(common::SharedRawJson, usize)> {
    registry::with_shard_mut_existing(stores, store_key, |b, gb| b.get_spill(key, gb)).flatten()
}

#[allow(dead_code)]
pub(crate) fn get_spill_with_cache(
    stores: &Arc<RwLock<StoreRegistry>>,
    store_key: &str,
    key: &str,
) -> Option<(common::SharedRawJson, usize, Arc<SpillDecodedCache>)> {
    registry::with_shard_mut_existing(stores, store_key, |b, gb| b.get_spill_with_cache(key, gb))
        .flatten()
}

pub(super) fn snapshot_store_with_caches(
    stores: &Arc<RwLock<StoreRegistry>>,
    store_key: &str,
) -> (StoreValueMap, StoreRevMap, SpillCacheMap) {
    registry::with_shard_touch_existing(stores, store_key, |b, gseq, gb| {
        b.snapshot_with_caches(gseq, gb)
    })
    .unwrap_or_default()
}

#[cfg(test)]
pub(super) fn snapshot_store(
    stores: &Arc<RwLock<StoreRegistry>>,
    store_key: &str,
) -> StoreValueMap {
    snapshot_store_with_caches(stores, store_key).0
}

pub(super) fn merge_store(
    stores: &Arc<RwLock<StoreRegistry>>,
    key: &str,
    writes: Vec<common::StoredWrite>,
) {
    let (deletes, upserts) = bucket::partition_store_writes(writes);
    if deletes.is_empty() && upserts.is_empty() {
        return;
    }
    if upserts.is_empty() {
        registry::with_shard_delete_only(stores, key, |b, gb| b.apply_deletes_only(deletes, gb));
        return;
    }
    registry::with_shard_mut_create(stores, key, |b, gseq, gb| {
        b.apply_writes(deletes, upserts, gseq, gb);
    });
}

#[cfg(test)]
mod spill_tests {
    use super::*;

    #[test]
    fn spill_ring_is_fifo_and_isolated_from_manual_store() {
        let stores = Arc::new(RwLock::new(StoreRegistry::default()));
        let raw = Arc::new(RawValue::from_string("\"keep\"".into()).unwrap());
        merge_store(&stores, "cred-1", vec![("user_key".into(), Some((raw, 6)))]);

        let total = MAX_SPILL_SLOTS + 1;
        for i in 1..=total {
            let k = spill_text(&stores, "cred-1", &format!("payload-{i}")).unwrap();
            assert_eq!(k, format!("_out_{i}"));
        }
        let snap = snapshot_store(&stores, "cred-1");
        assert!(
            snap.contains_key("user_key"),
            "manual store must be isolated"
        );
        assert!(!snap.contains_key("_out_1"), "oldest spill must evict FIFO");
        for i in 2..=total {
            assert!(snap.contains_key(&format!("_out_{i}")));
        }
    }

    #[test]
    fn store_entry_revisions_stay_monotonic_across_principal_bucket_eviction() {
        use crate::code_mode::types::MAX_STORE_BUCKETS_GLOBAL;

        let stores = Arc::new(RwLock::new(StoreRegistry::default()));
        let mk_raw = |s: &str| {
            let raw = Arc::new(RawValue::from_string(s.to_owned()).expect("valid json"));
            let len = raw.get().len();
            (raw, len)
        };

        // 1. Seed a manual entry + a spill entry for "cred-aba" and capture their initial revs.
        merge_store(
            &stores,
            "cred-aba",
            vec![("k".into(), Some(mk_raw("\"v1\"")))],
        );
        let spill1_key = spill_text(&stores, "cred-aba", "spill-payload-1").expect("spill 1");
        let (_, revs1, _) = snapshot_store_with_caches(&stores, "cred-aba");
        let key_rev1 = *revs1.get("k").expect("k rev1");
        let spill_rev1 = *revs1.get(&spill1_key).expect("spill rev1");
        assert!(key_rev1 > 0 && spill_rev1 > 0);

        // 2. Evict "cred-aba"'s PrincipalBucket by saturating StoreRegistry with other principals.
        for i in 0..=(MAX_STORE_BUCKETS_GLOBAL + 2) {
            merge_store(
                &stores,
                &format!("other-cred-{i}"),
                vec![("x".into(), Some(mk_raw("1")))],
            );
        }
        assert!(
            !stores
                .read()
                .expect("read stores")
                .contains_shard("cred-aba"),
            "cred-aba shard must be evicted to exercise bucket recreation"
        );

        // 3. Re-create "cred-aba"'s bucket with the same key name and spill slot name (`_out_1`).
        merge_store(
            &stores,
            "cred-aba",
            vec![("k".into(), Some(mk_raw("\"v2\"")))],
        );
        let spill2_key = spill_text(&stores, "cred-aba", "spill-payload-2").expect("spill 2");
        assert_eq!(
            spill2_key, spill1_key,
            "recreated bucket reuses _out_1 slot name, so monotonic rev is essential against ABA"
        );
        let (_, revs2, _) = snapshot_store_with_caches(&stores, "cred-aba");
        let key_rev2 = *revs2.get("k").expect("k rev2");
        let spill_rev2 = *revs2.get(&spill2_key).expect("spill rev2");

        assert!(
            key_rev2 > key_rev1,
            "manual key revision must remain strictly monotonic after bucket eviction: {key_rev2} <= {key_rev1}"
        );
        assert!(
            spill_rev2 > spill_rev1,
            "spill revision must remain strictly monotonic after bucket eviction: {spill_rev2} <= {spill_rev1}"
        );
    }
}

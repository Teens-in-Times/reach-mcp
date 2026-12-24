//! Per-credential deterministic LRU `store()` / `load()` registry + isolated `_out_N` Spill-to-Store ring.
use crate::{
    code_mode::{common, types::MAX_STORE_BUCKETS_GLOBAL},
    util::lock_or_recover,
};
use serde_json::value::RawValue;
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

pub(super) fn is_spill_key(key: &str) -> bool {
    key.starts_with("_out_")
}

pub(crate) const MAX_SPILL_SLOTS: usize = 4;
pub(crate) const MAX_SPILL_BYTES: usize = 1024 * 1024;
pub(crate) const SPILL_TTL: Duration = Duration::from_secs(600);

pub(super) struct SpillEntry {
    pub(super) key: String,
    pub(super) value: common::SharedRawJson,
    pub(super) bytes: usize,
    pub(super) created_at: Instant,
}

/// Deterministic LRU bucket for `store()` / `load()` plus an isolated 4-slot `_out_N` spill ring.
#[derive(Default)]
pub(super) struct StoreBucket {
    pub(super) entries: HashMap<String, StoredEntry>,
    pub(super) total_bytes: usize,
    pub(super) seq: u64,
    pub(super) last_touched: u64,
    pub(super) spills: VecDeque<SpillEntry>,
    pub(super) spill_seq: u64,
}

impl StoreBucket {
    fn prune_expired_spills(&mut self) {
        self.spills.retain(|e| e.created_at.elapsed() <= SPILL_TTL);
    }
}

pub(super) struct StoredEntry {
    pub(super) value: common::SharedRawJson,
    pub(super) bytes: usize,
    pub(super) seq: u64,
}

#[derive(Default)]
pub struct StoreRegistry {
    /// Keyed by `principal.credential_id` so distinct credentials sharing the same `principal.id`
    /// never cross-contaminate `store()`/`load()`, while a single read-write credential shares
    /// `store()`/`load()` seamlessly between its `Explore` and `Exec` calls.
    pub(super) buckets: HashMap<String, StoreBucket>,
    pub(super) global_seq: u64,
}

/// Return the longest UTF-8 character-aligned prefix of `text` whose JSON string encoding
/// (including surrounding quotes and escapes) fits within `max_json_bytes`.
fn truncate_json_string_prefix(text: &str, max_json_bytes: usize) -> &str {
    if max_json_bytes < 2 {
        return "";
    }
    let mut used = 2usize; // opening and closing quotes
    let mut end = 0usize;
    for (idx, ch) in text.char_indices() {
        let ch_len = match ch {
            '"' | '\\' | '\n' | '\r' | '\t' | '\x08' | '\x0c' => 2,
            c if (c as u32) < 0x20 => 6,
            c => c.len_utf8(),
        };
        if used.saturating_add(ch_len) > max_json_bytes {
            break;
        }
        used += ch_len;
        end = idx + ch.len_utf8();
    }
    &text[..end]
}

/// Spill raw output text into this credential's isolated `_out_N` FIFO ring (max 4 slots,
/// 1 MiB per slot, 10 min TTL). Returns `(key, raw_json, bytes)` for live same-cell injection.
pub(crate) fn spill_text_entry(
    stores: &Arc<Mutex<StoreRegistry>>,
    store_key: &str,
    text: &str,
) -> Option<(String, common::SharedRawJson, usize)> {
    let slice = truncate_json_string_prefix(text, MAX_SPILL_BYTES);
    let json_str = serde_json::to_string(slice).ok()?;
    let raw = Arc::new(RawValue::from_string(json_str).ok()?);
    let bytes = raw.get().len();

    let mut reg = lock_or_recover(stores);
    reg.global_seq += 1;
    let gseq = reg.global_seq;
    if !reg.buckets.contains_key(store_key)
        && reg.buckets.len() >= MAX_STORE_BUCKETS_GLOBAL
        && let Some(oldest_bucket) = reg
            .buckets
            .iter()
            .min_by_key(|(_, b)| b.last_touched)
            .map(|(k, _)| k.clone())
    {
        reg.buckets.remove(&oldest_bucket);
    }
    let bucket = reg.buckets.entry(store_key.to_owned()).or_default();
    bucket.last_touched = gseq;
    bucket.prune_expired_spills();
    while bucket.spills.len() >= MAX_SPILL_SLOTS {
        bucket.spills.pop_front();
    }
    bucket.spill_seq += 1;
    let key = format!("_out_{}", bucket.spill_seq);
    bucket.spills.push_back(SpillEntry {
        key: key.clone(),
        value: Arc::clone(&raw),
        bytes,
        created_at: Instant::now(),
    });
    Some((key, raw, bytes))
}

pub(crate) struct SpillCommit {
    pub key: String,
    pub val: common::SharedRawJson,
    pub bytes: usize,
    evicted: Vec<SpillEntry>,
}

pub(crate) fn spill_text_entry_reversible(
    stores: &Arc<Mutex<StoreRegistry>>,
    store_key: &str,
    text: &str,
) -> Option<SpillCommit> {
    let slice = truncate_json_string_prefix(text, MAX_SPILL_BYTES);
    let json_str = serde_json::to_string(slice).ok()?;
    let raw = Arc::new(RawValue::from_string(json_str).ok()?);
    let bytes = raw.get().len();

    let mut reg = lock_or_recover(stores);
    reg.global_seq += 1;
    let gseq = reg.global_seq;
    if !reg.buckets.contains_key(store_key)
        && reg.buckets.len() >= MAX_STORE_BUCKETS_GLOBAL
        && let Some(oldest_bucket) = reg
            .buckets
            .iter()
            .min_by_key(|(_, b)| b.last_touched)
            .map(|(k, _)| k.clone())
    {
        reg.buckets.remove(&oldest_bucket);
    }
    let bucket = reg.buckets.entry(store_key.to_owned()).or_default();
    bucket.last_touched = gseq;
    bucket.prune_expired_spills();
    let mut evicted = Vec::new();
    while bucket.spills.len() >= MAX_SPILL_SLOTS {
        if let Some(old) = bucket.spills.pop_front() {
            evicted.push(old);
        }
    }
    bucket.spill_seq += 1;
    let key = format!("_out_{}", bucket.spill_seq);
    bucket.spills.push_back(SpillEntry {
        key: key.clone(),
        value: Arc::clone(&raw),
        bytes,
        created_at: Instant::now(),
    });
    Some(SpillCommit {
        key,
        val: raw,
        bytes,
        evicted,
    })
}

pub(crate) fn rollback_spill_commit(
    stores: &Arc<Mutex<StoreRegistry>>,
    store_key: &str,
    commit: SpillCommit,
) {
    let mut reg = lock_or_recover(stores);
    if let Some(bucket) = reg.buckets.get_mut(store_key) {
        let before = bucket.spills.len();
        bucket.spills.retain(|e| e.key != commit.key);
        let was_latest = bucket.spills.len() < before
            && commit
                .key
                .strip_prefix("_out_")
                .and_then(|n| n.parse::<u64>().ok())
                == Some(bucket.spill_seq);
        if was_latest {
            bucket.spill_seq = bucket.spill_seq.saturating_sub(1);
            for old in commit.evicted.into_iter().rev() {
                if bucket.spills.len() < MAX_SPILL_SLOTS {
                    bucket.spills.push_front(old);
                }
            }
        }
    }
}

pub(crate) fn spill_text(
    stores: &Arc<Mutex<StoreRegistry>>,
    store_key: &str,
    text: &str,
) -> Option<String> {
    spill_text_entry(stores, store_key, text).map(|(k, _, _)| k)
}

pub(crate) fn get_spill(
    stores: &Arc<Mutex<StoreRegistry>>,
    store_key: &str,
    key: &str,
) -> Option<(common::SharedRawJson, usize)> {
    let mut reg = lock_or_recover(stores);
    let bucket = reg.buckets.get_mut(store_key)?;
    bucket.prune_expired_spills();
    bucket
        .spills
        .iter()
        .find(|e| e.key == key)
        .map(|e| (Arc::clone(&e.value), e.bytes))
}

pub(super) fn snapshot_store(
    stores: &Arc<Mutex<StoreRegistry>>,
    store_key: &str,
) -> HashMap<String, (common::SharedRawJson, usize)> {
    let mut reg = lock_or_recover(stores);
    reg.global_seq += 1;
    let gseq = reg.global_seq;
    if let Some(bucket) = reg.buckets.get_mut(store_key) {
        bucket.last_touched = gseq;
        bucket.prune_expired_spills();
        let mut out: HashMap<String, (common::SharedRawJson, usize)> = bucket
            .entries
            .iter()
            .map(|(k, e)| (k.clone(), (Arc::clone(&e.value), e.bytes)))
            .collect();
        for sp in &bucket.spills {
            out.insert(sp.key.clone(), (Arc::clone(&sp.value), sp.bytes));
        }
        out
    } else {
        HashMap::new()
    }
}

pub(super) fn merge_store(
    stores: &Arc<Mutex<StoreRegistry>>,
    key: &str,
    writes: Vec<common::StoredWrite>,
) {
    let mut deletes: Vec<String> = Vec::new();
    let mut upserts: Vec<(String, common::SharedRawJson, usize)> = Vec::new();
    for (k, val_opt) in writes
        .into_iter()
        .take(common::MAX_STORE_KEYS_PER_PRINCIPAL * 2)
    {
        if k.len() > common::MAX_STORE_KEY_BYTES || k.starts_with("_out_") {
            // `_out_*` keys belong strictly to the isolated Spill-to-Store ring.
            continue;
        }
        match val_opt {
            None => deletes.push(k),
            Some((v, _reported_bytes)) => {
                // Use actual parent-observed raw JSON byte length so a compromised worker cannot bypass caps.
                let v_bytes = v.get().len();
                let entry_bytes = k.len().saturating_add(v_bytes);
                if v_bytes <= common::MAX_STORED_VALUE_BYTES
                    && entry_bytes <= common::MAX_STORE_BYTES_PER_PRINCIPAL
                {
                    upserts.push((k, v, v_bytes));
                }
            }
        }
    }
    if deletes.is_empty() && upserts.is_empty() {
        return;
    }

    let mut reg = lock_or_recover(stores);
    let bucket_exists = reg.buckets.contains_key(key);
    let has_effective_delete = bucket_exists
        && reg
            .buckets
            .get(key)
            .is_some_and(|b| deletes.iter().any(|k| b.entries.contains_key(k)));
    if upserts.is_empty() && !has_effective_delete {
        return;
    }

    reg.global_seq += 1;
    let gseq = reg.global_seq;

    if !bucket_exists
        && reg.buckets.len() >= MAX_STORE_BUCKETS_GLOBAL
        && let Some(oldest_bucket) = reg
            .buckets
            .iter()
            .min_by_key(|(_, b)| b.last_touched)
            .map(|(k, _)| k.clone())
    {
        reg.buckets.remove(&oldest_bucket);
    }

    let bucket = reg.buckets.entry(key.to_owned()).or_default();
    bucket.last_touched = gseq;

    for k in deletes {
        if let Some(prev) = bucket.entries.remove(&k) {
            bucket.total_bytes = bucket.total_bytes.saturating_sub(k.len() + prev.bytes);
        }
    }

    for (k, v, v_bytes) in upserts {
        let entry_bytes = k.len().saturating_add(v_bytes);
        bucket.seq += 1;
        let eseq = bucket.seq;
        if let Some(prev) = bucket.entries.remove(&k) {
            bucket.total_bytes = bucket.total_bytes.saturating_sub(k.len() + prev.bytes);
        }
        while bucket.entries.len() >= common::MAX_STORE_KEYS_PER_PRINCIPAL
            || (bucket.total_bytes.saturating_add(entry_bytes)
                > common::MAX_STORE_BYTES_PER_PRINCIPAL
                && !bucket.entries.is_empty())
        {
            if let Some(oldest_k) = bucket
                .entries
                .iter()
                .min_by_key(|(_, e)| e.seq)
                .map(|(ek, _)| ek.clone())
                && let Some(removed) = bucket.entries.remove(&oldest_k)
            {
                bucket.total_bytes = bucket
                    .total_bytes
                    .saturating_sub(oldest_k.len() + removed.bytes);
            } else {
                break;
            }
        }
        bucket.total_bytes += k.len() + v_bytes;
        bucket.entries.insert(
            k,
            StoredEntry {
                value: v,
                bytes: v_bytes,
                seq: eseq,
            },
        );
    }
}

#[cfg(test)]
mod spill_tests {
    use super::*;

    #[test]
    fn spill_ring_is_fifo_4_slots_and_isolated_from_manual_store() {
        let stores = Arc::new(Mutex::new(StoreRegistry::default()));
        // Fill manual store entry.
        let raw = Arc::new(RawValue::from_string("\"keep\"".into()).unwrap());
        merge_store(&stores, "cred-1", vec![("user_key".into(), Some((raw, 6)))]);

        // Spill 5 times -> ring retains only _out_2..=_out_5, never evicting user_key.
        for i in 1..=5 {
            let k = spill_text(&stores, "cred-1", &format!("payload-{i}")).unwrap();
            assert_eq!(k, format!("_out_{i}"));
        }
        let snap = snapshot_store(&stores, "cred-1");
        assert!(
            snap.contains_key("user_key"),
            "manual store must be isolated"
        );
        assert!(!snap.contains_key("_out_1"), "oldest spill must evict FIFO");
        for i in 2..=5 {
            assert!(snap.contains_key(&format!("_out_{i}")));
        }
    }

    #[test]
    fn truncate_json_string_prefix_matches_serde_json_exactly() {
        let samples = [
            "plain ascii text 0123456789",
            "中文测试边界与多字节字符😀🚀✨",
            "\"quotes\" and \\backslashes\\ and \n\r\t\x08\x0c",
            "\x00\x01\x07\x0b\x1b\x1f control chars \x7f DEL",
            "mix: 中文\"\\\n\x00😀end",
        ];
        for sample in samples {
            let full_json_len = serde_json::to_string(sample).unwrap().len();
            for max_json_bytes in 0..=(full_json_len + 2) {
                let prefix = truncate_json_string_prefix(sample, max_json_bytes);
                let actual_len = serde_json::to_string(prefix).unwrap().len();
                assert!(
                    actual_len <= max_json_bytes.max(2),
                    "sample={sample:?} max={max_json_bytes} prefix={prefix:?} actual_len={actual_len}"
                );
                if max_json_bytes >= 2 {
                    assert!(actual_len <= max_json_bytes);
                    // Must be maximal: adding the next char (if any) would exceed max_json_bytes.
                    if prefix.len() < sample.len() {
                        let next_ch = sample[prefix.len()..].chars().next().unwrap();
                        let extended = &sample[..prefix.len() + next_ch.len_utf8()];
                        let ext_len = serde_json::to_string(extended).unwrap().len();
                        assert!(
                            ext_len > max_json_bytes,
                            "prefix not maximal: sample={sample:?} max={max_json_bytes} ext_len={ext_len}"
                        );
                    }
                } else {
                    assert_eq!(prefix, "");
                }
            }
        }
    }
}

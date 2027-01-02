//! Per-credential deterministic LRU `store()` / `load()` bucket and isolated `_out_N` spill ring.
use crate::code_mode::{common, output::SpillDecodedCache};
use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

pub(in crate::code_mode) type StoreValueMap = HashMap<String, (common::SharedRawJson, usize)>;
pub(in crate::code_mode) type StoreRevMap = HashMap<String, u64>;
pub(in crate::code_mode) type SpillCacheMap = HashMap<String, Arc<SpillDecodedCache>>;

/// Process-wide strictly monotonic entry revision generator (NEVER resets on bucket eviction
/// or spill rollback, eliminating same-principal ABA stale reads on warm workers).
static NEXT_STORE_ENTRY_REV: AtomicU64 = AtomicU64::new(1);

#[inline]
fn alloc_store_rev() -> u64 {
    NEXT_STORE_ENTRY_REV.fetch_add(1, Ordering::Relaxed)
}

pub(crate) const MAX_SPILL_SLOTS: usize = 12;
pub(crate) const MAX_SPILL_BYTES: usize = 1024 * 1024;
pub(crate) const SPILL_TTL: Duration = Duration::from_secs(1800);

#[derive(Clone)]
pub(in crate::code_mode) struct SpillEntry {
    pub(in crate::code_mode) rev: u64,
    pub(in crate::code_mode) key: String,
    pub(super) value: common::SharedRawJson,
    pub(super) bytes: usize,
    pub(in crate::code_mode) created_at: Instant,
    pub(in crate::code_mode) cache: Arc<SpillDecodedCache>,
}

#[derive(Clone)]
pub(in crate::code_mode) struct StoredEntry {
    pub(in crate::code_mode) rev: u64,
    pub(super) value: common::SharedRawJson,
    pub(super) bytes: usize,
    pub(in crate::code_mode) seq: u64,
}

pub(crate) struct SpillCommit {
    pub key: String,
    pub val: common::SharedRawJson,
    pub bytes: usize,
    evicted: Vec<SpillEntry>,
}

/// Read-only snapshot mirror of a `PrincipalBucket` used only by existing unit tests.
#[cfg(test)]
#[derive(Default)]
#[allow(dead_code)]
pub(in crate::code_mode) struct StoreBucket {
    pub(in crate::code_mode) entries: HashMap<String, StoredEntry>,
    pub(in crate::code_mode) total_bytes: usize,
    pub(in crate::code_mode) seq: u64,
    pub(super) last_touched: u64,
    pub(in crate::code_mode) spills: VecDeque<SpillEntry>,
    pub(in crate::code_mode) spill_seq: u64,
}

/// Deterministic LRU bucket for `store()` / `load()` plus an isolated 12-slot `_out_N` spill ring.
#[derive(Default)]
pub(in crate::code_mode) struct PrincipalBucket {
    pub(in crate::code_mode) entries: HashMap<String, StoredEntry>,
    pub(in crate::code_mode) total_bytes: usize,
    pub(in crate::code_mode) spill_bytes: usize,
    pub(in crate::code_mode) seq: u64,

    pub(super) last_touched: u64,
    pub(in crate::code_mode) spills: VecDeque<SpillEntry>,
    pub(in crate::code_mode) spill_seq: u64,
    evicted: bool,
}

fn sub_atomic_saturating(counter: &AtomicUsize, delta: usize) {
    let mut cur = counter.load(Ordering::Relaxed);
    while let Err(next) = counter.compare_exchange_weak(
        cur,
        cur.saturating_sub(delta),
        Ordering::Relaxed,
        Ordering::Relaxed,
    ) {
        cur = next;
    }
}

/// Return the longest UTF-8 character-aligned prefix of `text` whose JSON string encoding
/// (including surrounding quotes and escapes) fits within `max_json_bytes`.
pub(super) fn truncate_json_string_prefix(text: &str, max_json_bytes: usize) -> &str {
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

/// Split raw worker writes into validated `(deletes, upserts)` while rejecting `_out_*` keys
/// and oversized keys/values using parent-observed raw JSON byte lengths.
pub(super) fn partition_store_writes(
    writes: Vec<common::StoredWrite>,
) -> (Vec<String>, Vec<(String, common::SharedRawJson, usize)>) {
    let mut deletes = Vec::new();
    let mut upserts = Vec::new();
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
    (deletes, upserts)
}

impl PrincipalBucket {
    fn add_global(&self, global_bytes: &AtomicUsize, delta: usize) {
        if !self.evicted && delta > 0 {
            global_bytes.fetch_add(delta, Ordering::Relaxed);
        }
    }

    fn sub_global(&self, global_bytes: &AtomicUsize, delta: usize) {
        if !self.evicted && delta > 0 {
            sub_atomic_saturating(global_bytes, delta);
        }
    }

    pub(super) fn is_evicted(&self) -> bool {
        self.evicted
    }

    pub(super) fn drain_on_evict(&mut self, global_bytes: &AtomicUsize) {
        if self.evicted {
            return;
        }
        self.evicted = true;
        let total = self.total_bytes.saturating_add(self.spill_bytes);
        if total > 0 {
            sub_atomic_saturating(global_bytes, total);
        }
        self.entries.clear();
        self.spills.clear();
        self.total_bytes = 0;
        self.spill_bytes = 0;
    }

    fn prune_expired_spills(&mut self, global_bytes: &AtomicUsize) -> bool {
        let before = self.spills.len();
        let mut removed_bytes = 0usize;
        self.spills.retain(|e| {
            let keep = e.created_at.elapsed() <= SPILL_TTL;
            if !keep {
                removed_bytes = removed_bytes.saturating_add(e.bytes);
            }
            keep
        });
        if removed_bytes > 0 {
            self.spill_bytes = self.spill_bytes.saturating_sub(removed_bytes);
            self.sub_global(global_bytes, removed_bytes);
        }
        self.spills.len() < before
    }

    pub(super) fn spill_reversible(
        &mut self,
        raw: common::SharedRawJson,
        bytes: usize,
        global_bytes: &AtomicUsize,
    ) -> SpillCommit {
        self.prune_expired_spills(global_bytes);
        let mut evicted = Vec::new();
        while self.spills.len() >= MAX_SPILL_SLOTS {
            if let Some(old) = self.spills.pop_front() {
                self.spill_bytes = self.spill_bytes.saturating_sub(old.bytes);
                self.sub_global(global_bytes, old.bytes);
                evicted.push(old);
            }
        }
        self.spill_seq += 1;
        let rev = alloc_store_rev();
        let key = format!("_out_{}", self.spill_seq);
        self.spill_bytes = self.spill_bytes.saturating_add(bytes);
        self.add_global(global_bytes, bytes);
        self.spills.push_back(SpillEntry {
            rev,
            key: key.clone(),
            value: Arc::clone(&raw),
            bytes,
            created_at: Instant::now(),
            cache: Arc::new(SpillDecodedCache::default()),
        });
        SpillCommit {
            key,
            val: raw,
            bytes,
            evicted,
        }
    }

    pub(super) fn rollback_spill(&mut self, commit: SpillCommit, global_bytes: &AtomicUsize) {
        let before = self.spills.len();
        let mut removed_bytes = 0usize;
        self.spills.retain(|e| {
            let keep = e.key != commit.key;
            if !keep {
                removed_bytes = removed_bytes.saturating_add(e.bytes);
            }
            keep
        });
        if removed_bytes > 0 {
            self.spill_bytes = self.spill_bytes.saturating_sub(removed_bytes);
            self.sub_global(global_bytes, removed_bytes);
        }
        fn parse_spill_seq(k: &str) -> Option<u64> {
            k.strip_prefix("_out_")?.parse::<u64>().ok()
        }
        let removed_committed = self.spills.len() < before;
        let was_latest = removed_committed && parse_spill_seq(&commit.key) == Some(self.spill_seq);
        if was_latest {
            self.spill_seq = self.spill_seq.saturating_sub(1);
        }
        if removed_committed {
            for old in commit.evicted.into_iter().rev() {
                // Only restore `old` if a slot is free, `old` has not expired, and restoring it
                // at the front preserves contiguous FIFO sequence order (never resurrecting an
                // older `_out_1` ahead of `_out_3` after `_out_2` was evicted by a newer spill).
                let contiguous_with_front = match self.spills.front() {
                    None => was_latest,
                    Some(front) => parse_spill_seq(&old.key)
                        .zip(parse_spill_seq(&front.key))
                        .is_some_and(|(o, f)| o.saturating_add(1) == f),
                };
                if self.spills.len() < MAX_SPILL_SLOTS
                    && old.created_at.elapsed() <= SPILL_TTL
                    && contiguous_with_front
                {
                    self.spill_bytes = self.spill_bytes.saturating_add(old.bytes);
                    self.add_global(global_bytes, old.bytes);
                    self.spills.push_front(old);
                }
            }
        }
    }

    pub(super) fn get_spill(
        &mut self,
        key: &str,
        global_bytes: &AtomicUsize,
    ) -> (Option<(common::SharedRawJson, usize)>, bool) {
        let pruned = self.prune_expired_spills(global_bytes);
        let hit = self
            .spills
            .iter()
            .find(|e| e.key == key)
            .map(|e| (Arc::clone(&e.value), e.bytes));
        (hit, pruned)
    }

    pub(super) fn get_spill_with_cache(
        &mut self,
        key: &str,
        global_bytes: &AtomicUsize,
    ) -> (
        Option<(common::SharedRawJson, usize, Arc<SpillDecodedCache>)>,
        bool,
    ) {
        let pruned = self.prune_expired_spills(global_bytes);
        let hit = self
            .spills
            .iter()
            .find(|e| e.key == key)
            .map(|e| (Arc::clone(&e.value), e.bytes, Arc::clone(&e.cache)));
        (hit, pruned)
    }

    pub(super) fn snapshot_with_caches(
        &mut self,
        gseq: u64,
        global_bytes: &AtomicUsize,
    ) -> (StoreValueMap, StoreRevMap, SpillCacheMap) {
        self.last_touched = gseq;
        let _ = self.prune_expired_spills(global_bytes);
        let cap = self.entries.len() + self.spills.len();
        let mut out: HashMap<String, (common::SharedRawJson, usize)> = HashMap::with_capacity(cap);
        let mut revs: HashMap<String, u64> = HashMap::with_capacity(cap);
        for (k, e) in &self.entries {
            out.insert(k.clone(), (Arc::clone(&e.value), e.bytes));
            revs.insert(k.clone(), e.rev);
        }
        let mut caches: HashMap<String, Arc<SpillDecodedCache>> =
            HashMap::with_capacity(self.spills.len());
        for sp in &self.spills {
            out.insert(sp.key.clone(), (Arc::clone(&sp.value), sp.bytes));
            revs.insert(sp.key.clone(), sp.rev);
            caches.insert(sp.key.clone(), Arc::clone(&sp.cache));
        }
        (out, revs, caches)
    }

    pub(super) fn apply_deletes_only(
        &mut self,
        deletes: Vec<String>,
        global_bytes: &AtomicUsize,
    ) -> bool {
        let mut removed_any = false;
        for k in deletes {
            if let Some(prev) = self.entries.remove(&k) {
                let delta = k.len() + prev.bytes;
                self.total_bytes = self.total_bytes.saturating_sub(delta);
                self.sub_global(global_bytes, delta);
                removed_any = true;
            }
        }
        removed_any
    }

    pub(super) fn apply_writes(
        &mut self,
        deletes: Vec<String>,
        upserts: Vec<(String, common::SharedRawJson, usize)>,
        gseq: u64,
        global_bytes: &AtomicUsize,
    ) {
        self.last_touched = gseq;
        let _ = self.apply_deletes_only(deletes, global_bytes);
        for (k, v, v_bytes) in upserts {
            let entry_bytes = k.len().saturating_add(v_bytes);
            self.seq += 1;
            let eseq = self.seq;
            if let Some(prev) = self.entries.remove(&k) {
                let delta = k.len() + prev.bytes;
                self.total_bytes = self.total_bytes.saturating_sub(delta);
                self.sub_global(global_bytes, delta);
            }
            while self.entries.len() >= common::MAX_STORE_KEYS_PER_PRINCIPAL
                || (self.total_bytes.saturating_add(entry_bytes)
                    > common::MAX_STORE_BYTES_PER_PRINCIPAL
                    && !self.entries.is_empty())
            {
                let Some(oldest_k) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, e)| e.seq)
                    .map(|(ek, _)| ek.clone())
                else {
                    break;
                };
                if let Some(removed) = self.entries.remove(&oldest_k) {
                    let delta = oldest_k.len() + removed.bytes;
                    self.total_bytes = self.total_bytes.saturating_sub(delta);
                    self.sub_global(global_bytes, delta);
                }
            }
            let erev = alloc_store_rev();
            self.total_bytes = self.total_bytes.saturating_add(entry_bytes);
            self.add_global(global_bytes, entry_bytes);
            self.entries.insert(
                k,
                StoredEntry {
                    rev: erev,
                    value: v,
                    bytes: v_bytes,
                    seq: eseq,
                },
            );
        }
    }

    #[cfg(test)]
    pub(super) fn to_test_bucket(&self) -> StoreBucket {
        StoreBucket {
            entries: self.entries.clone(),
            total_bytes: self.total_bytes,
            seq: self.seq,
            last_touched: self.last_touched,
            spills: self.spills.clone(),
            spill_seq: self.spill_seq,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
                assert!(actual_len <= max_json_bytes.max(2));
                if max_json_bytes >= 2 {
                    assert!(actual_len <= max_json_bytes);
                    if prefix.len() < sample.len() {
                        let next_ch = sample[prefix.len()..].chars().next().unwrap();
                        let extended = &sample[..prefix.len() + next_ch.len_utf8()];
                        let ext_len = serde_json::to_string(extended).unwrap().len();
                        assert!(ext_len > max_json_bytes);
                    }
                } else {
                    assert_eq!(prefix, "");
                }
            }
        }
    }

    #[test]
    fn bug13_contiguous_out_of_order_spill_rollback_and_drain_on_evict_cleanup() {
        let global = AtomicUsize::new(0);
        let mut bucket = PrincipalBucket::default();
        let mk_raw = |s: &str| {
            let rv = serde_json::value::RawValue::from_string(serde_json::to_string(s).unwrap())
                .unwrap();
            let len = rv.get().len();
            (Arc::new(rv), len)
        };

        // Start with (MAX_SPILL_SLOTS - 1) spills: [_out_1 .. _out_{N-1}]
        let pre = MAX_SPILL_SLOTS - 1;
        for i in 1..=pre {
            let (raw, len) = mk_raw(&format!("payload_{i}"));
            let _ = bucket.spill_reversible(raw, len, &global);
        }
        // Speculative commit_n (_out_{N}, evicts nothing) -> [_out_1 .. _out_{N}]
        let (raw_n, len_n) = mk_raw(&format!("payload_{MAX_SPILL_SLOTS}"));
        let commit_n = bucket.spill_reversible(raw_n, len_n, &global);
        // Speculative commit_n1 (_out_{N+1}, evicts _out_1) -> [_out_2 .. _out_{N+1}]
        let (raw_n1, len_n1) = mk_raw(&format!("payload_{}", MAX_SPILL_SLOTS + 1));
        let commit_n1 = bucket.spill_reversible(raw_n1, len_n1, &global);
        assert!(bucket.get_spill("_out_1", &global).0.is_none());

        // commit_n rolls back first -> [_out_2 .. _out_{N-1}, _out_{N+1}] (N-1 entries, _out_2 still at front)
        bucket.rollback_spill(commit_n, &global);
        // _out_{N+2} enters (N-1 < N slots, evicts nothing) -> [_out_2 .. _out_{N-1}, _out_{N+1}, _out_{N+2}]
        let (raw_n2, len_n2) = mk_raw(&format!("payload_{}", MAX_SPILL_SLOTS + 2));
        let _ = bucket.spill_reversible(raw_n2, len_n2, &global);
        assert_eq!(bucket.spill_seq, (MAX_SPILL_SLOTS + 2) as u64);

        // Now commit_n1 (_out_{N+1}) rolls back while spill_seq == N+2 (`was_latest == false`),
        // and _out_1 is contiguous with front _out_2 (1 + 1 == 2) -> _out_1 is restored cleanly!
        bucket.rollback_spill(commit_n1, &global);
        assert_eq!(bucket.spill_seq, (MAX_SPILL_SLOTS + 2) as u64);
        let keys: Vec<String> = bucket.spills.iter().map(|e| e.key.clone()).collect();
        let mut expected: Vec<String> = (1..=pre).map(|i| format!("_out_{i}")).collect();
        expected.push(format!("_out_{}", MAX_SPILL_SLOTS + 2));
        assert_eq!(keys, expected);
        assert_eq!(bucket.spill_bytes, global.load(Ordering::Relaxed));

        // Verify drain_on_evict clears retained entries & spills immediately.
        let (val_e, len_e) = mk_raw("stored_v");
        bucket.apply_writes(Vec::new(), vec![("k1".into(), val_e, len_e)], 1, &global);
        assert!(!bucket.entries.is_empty() && !bucket.spills.is_empty());
        bucket.drain_on_evict(&global);
        assert!(bucket.entries.is_empty());
        assert!(bucket.spills.is_empty());
        assert_eq!(global.load(Ordering::Relaxed), 0);
    }
}

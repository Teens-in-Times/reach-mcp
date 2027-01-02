// Adapted in part from QwinkleTee/fastsh (MIT License)
//! 16-shard cache-line-aligned Saturating-CLOCK content cache with 256 B binary negative sentinels.

use super::{
    BINARY_SENTINEL_COST_BYTES, CACHE_SHARD_COUNT, MAX_CACHE_CONTENT_BYTES, MAX_CLOCK_REF,
    MAX_SINGLE_CACHED_FILE_BYTES, key_matches_or_inside,
};
use crate::util::{rwlock_read_or_recover, rwlock_write_or_recover};
use std::{
    collections::{HashMap, VecDeque},
    io::Read,
    path::Path,
    sync::{
        Arc, OnceLock, RwLock,
        atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

const SHARD_MAX_BYTES: usize = MAX_CACHE_CONTENT_BYTES / CACHE_SHARD_COUNT;
const MAX_SHARD_ENTRIES: usize = 16_384;
const DISK_VERIFY_CHUNK: usize = 16 * 1024;
/// Recent-modification racy mtime window (50 ms) inside which unwatched hits verify bytes on disk.
const RACY_UNWATCHED_NS: u128 = 50_000_000;

/// Collision-free `(volume, 128-bit file_id)` identity across NTFS, ReFS (full 128-bit IDs), and POSIX `(dev, ino)`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct FileUniqueId {
    pub volume: u64,
    pub id: u128,
}

impl FileUniqueId {
    #[allow(dead_code)]
    pub const NONE: Self = Self { volume: 0, id: 0 };

    #[inline]
    pub const fn new(volume: u64, id: u128) -> Self {
        Self { volume, id }
    }

    #[inline]
    pub const fn is_none(self) -> bool {
        self.volume == 0 && self.id == 0
    }
}

/// Metadata freshness tuple `(size, mtime_ns, file_id)` extracted from an open handle or `lstat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileMetaStamp {
    pub size: u64,
    pub mtime_ns: u128,
    pub file_id: FileUniqueId,
}

/// Outcome of loading a candidate file for workspace search (`grep`).
#[derive(Debug)]
pub enum SearchReadResult {
    /// Cached or newly cached validated UTF-8 text (`<= 512 KiB`), zero-copy shared via `Arc<str>`.
    Text(Arc<str>),
    /// Binary file (NUL byte detected in probe, excluding UTF-16 BOM); skip without scanning.
    SkipBinary,
    /// Uncached text bytes (`> 512 KiB` up to `MAX_GREP_FILE_BYTES`, non-UTF-8, hard-linked, or cache disabled).
    Uncached(Vec<u8>),
    /// Unreadable, oversized, or non-regular file.
    SkipUnreadable,
}

/// Single file entry inside a `ContentLru` shard.
pub struct FileContentEntry {
    pub size: u64,
    pub mtime_ns: u128,
    pub file_id: FileUniqueId,
    pub watcher_id: u64,
    pub content_epoch: u64,
    pub gen_num: u64,
    pub is_binary: bool,
    pub ref_count: AtomicU8,
    pub text: Arc<str>,
    pub sha256: OnceLock<Arc<str>>,
    pub orig_path: Option<Arc<Path>>,
    pub cached_at_ns: u128,
}

impl FileContentEntry {
    #[inline]
    fn budget_cost(&self) -> usize {
        if self.is_binary {
            BINARY_SENTINEL_COST_BYTES
        } else {
            self.text.len()
        }
    }

    #[inline]
    fn body_bytes(&self) -> usize {
        if self.is_binary { 0 } else { self.text.len() }
    }
}

fn empty_text() -> Arc<str> {
    static EMPTY: OnceLock<Arc<str>> = OnceLock::new();
    Arc::clone(EMPTY.get_or_init(|| Arc::from("")))
}

#[inline]
pub(crate) fn now_unix_ns() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos())
}

/// FNV-1a 64-bit hash with SplitMix/Murmur avalanche finalizer across normalized path bytes.
#[inline]
pub fn fnv1a_mixed(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 31;
    h
}

#[inline]
pub fn shard_index(key: &str) -> usize {
    (fnv1a_mixed(key.as_bytes()) as usize) & (CACHE_SHARD_COUNT - 1)
}

/// Saturating-increment `entry.ref_count` up to `MAX_CLOCK_REF` (`3`) while holding only a read lock.
#[inline]
pub fn touch_entry(entry: &FileContentEntry) {
    let mut cur = entry.ref_count.load(Ordering::Relaxed);
    while cur < MAX_CLOCK_REF {
        match entry.ref_count.compare_exchange_weak(
            cur,
            cur + 1,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => break,
            Err(actual) => cur = actual,
        }
    }
}

/// Stream-compare `path` on disk against `expected` in 16 KiB chunks (confirming exact EOF)
/// strictly outside any shard lock to guard against same-tick same-size overwrites on unwatched paths.
pub fn disk_matches(path: &Path, expected: &[u8]) -> bool {
    let Ok(mut file) = crate::changes::open_regular_read(path, true) else {
        return false;
    };
    let mut buf = [0u8; DISK_VERIFY_CHUNK];
    let mut offset = 0usize;
    loop {
        match file.read(&mut buf) {
            Ok(0) => return offset == expected.len(),
            Ok(n) => {
                let Some(end) = offset.checked_add(n) else {
                    return false;
                };
                let Some(slice) = expected.get(offset..end) else {
                    return false;
                };
                if slice != &buf[..n] {
                    return false;
                }
                offset = end;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return false,
        }
    }
}

/// Clamp unwatched binary-sentinel revalidation reads to `MAX_GREP_FILE_BYTES` (`4 MiB`),
/// eliminating 32-bit `u64 -> usize` wraparound and multi-hundred-MiB rereads while staying
/// 100% aligned with Stage 2 late-NUL detection (e.g. NUL at `100 KiB`).
#[inline]
pub(crate) fn binary_revalidation_probe_cap(file_size: u64) -> usize {
    file_size.min(crate::files::search::MAX_GREP_FILE_BYTES) as usize
}

/// Stream-verify that an unwatched binary sentinel on disk is still deterministically binary
/// (NUL-containing non-UTF-16 data, UTF-32/UTF-16-BOM data containing aligned `0x0000`, or
/// non-UTF-8 data containing forbidden C0 control bytes), short-circuiting as early as possible.
pub fn disk_still_binary(path: &Path, probe_cap: usize) -> bool {
    if probe_cap == 0 {
        return false;
    }
    let Ok(mut file) = crate::changes::open_regular_read(path, true) else {
        return false;
    };
    let head_cap = probe_cap.min(8 * 1024);
    let mut head = Vec::with_capacity(head_cap);
    let mut tmp = [0u8; 8 * 1024];
    while head.len() < head_cap {
        let want = head_cap - head.len();
        match file.read(&mut tmp[..want]) {
            Ok(0) => break,
            Ok(n) => head.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return false,
        }
    }
    if head.is_empty() {
        return false;
    }
    let mut remaining = probe_cap.saturating_sub(head.len());
    let hit_eof = head.len() < head_cap || remaining == 0;

    if head.len() >= 2 && (head.starts_with(b"\xFF\xFE") || head.starts_with(b"\xFE\xFF")) {
        let body = &head[2..];
        let even = body.len() & !1;
        if body[..even]
            .as_chunks::<2>()
            .0
            .iter()
            .any(|p| p[0] == 0 && p[1] == 0)
        {
            return true;
        }
        let mut carry: Option<u8> = (even < body.len()).then(|| body[even]);
        let mut buf = [0u8; DISK_VERIFY_CHUNK];
        while remaining > 0 {
            let to_read = remaining.min(DISK_VERIFY_CHUNK);
            match file.read(&mut buf[..to_read]) {
                Ok(0) => break,
                Ok(n) => {
                    remaining = remaining.saturating_sub(n);
                    let mut slice = &buf[..n];
                    if let Some(prev) = carry.take() {
                        if prev == 0 && slice[0] == 0 {
                            return true;
                        }
                        slice = &slice[1..];
                    }
                    let ev = slice.len() & !1;
                    if slice[..ev]
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .any(|p| p[0] == 0 && p[1] == 0)
                    {
                        return true;
                    }
                    if ev < slice.len() {
                        carry = Some(slice[ev]);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return false,
            }
        }
        return false;
    }

    if memchr::memchr(0, &head).is_some() {
        return !crate::util::encoding::is_non_utf8_search_candidate(&head);
    }

    let mut has_ctrl = crate::util::encoding::has_forbidden_binary_control(&head);
    let mut utf8_carry = [0u8; 4];
    let mut utf8_carry_len = 0usize;
    let head_valid = if hit_eof {
        head.as_slice()
    } else {
        let valid = crate::util::trim_incomplete_utf8_tail(&head);
        let rem = &head[valid.len()..];
        utf8_carry_len = rem.len();
        utf8_carry[..utf8_carry_len].copy_from_slice(rem);
        valid
    };
    let mut seen_invalid_utf8 = std::str::from_utf8(head_valid).is_err();
    if seen_invalid_utf8 && has_ctrl {
        return true;
    }
    if hit_eof {
        return false;
    }

    let mut buf = [0u8; DISK_VERIFY_CHUNK + 4];
    while remaining > 0 {
        buf[..utf8_carry_len].copy_from_slice(&utf8_carry[..utf8_carry_len]);
        let to_read = remaining.min(DISK_VERIFY_CHUNK);
        match file.read(&mut buf[utf8_carry_len..utf8_carry_len + to_read]) {
            Ok(0) => {
                if utf8_carry_len > 0 {
                    seen_invalid_utf8 = true;
                }
                return seen_invalid_utf8 && has_ctrl;
            }
            Ok(n) => {
                remaining = remaining.saturating_sub(n);
                let fresh = &buf[utf8_carry_len..utf8_carry_len + n];
                if memchr::memchr(0, fresh).is_some() {
                    return true;
                }
                if !has_ctrl {
                    has_ctrl = crate::util::encoding::has_forbidden_binary_control(fresh);
                }
                if !seen_invalid_utf8 {
                    let window = &buf[..utf8_carry_len + n];
                    let valid = if remaining == 0 {
                        utf8_carry_len = 0;
                        window
                    } else {
                        let v = crate::util::trim_incomplete_utf8_tail(window);
                        let rem = &window[v.len()..];
                        utf8_carry_len = rem.len();
                        utf8_carry[..utf8_carry_len].copy_from_slice(rem);
                        v
                    };
                    if std::str::from_utf8(valid).is_err() {
                        seen_invalid_utf8 = true;
                    }
                } else {
                    utf8_carry_len = 0;
                }
                if seen_invalid_utf8 && has_ctrl {
                    return true;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return false,
        }
    }
    seen_invalid_utf8 && has_ctrl
}

pub(crate) struct ContentLru {
    map: HashMap<Arc<str>, FileContentEntry>,
    order: VecDeque<(Arc<str>, u64)>,
    total_budget_bytes: usize,
    total_body_bytes: usize,
    binary_count: usize,
    tracked_file_ids: usize,
    next_gen: u64,
    max_bytes: usize,
}

impl Default for ContentLru {
    fn default() -> Self {
        Self::with_max_bytes(SHARD_MAX_BYTES)
    }
}

pub(crate) struct UpsertSpec<'a> {
    pub key: &'a str,
    pub stamp: FileMetaStamp,
    pub watcher_id: u64,
    pub content_epoch: u64,
    pub is_binary: bool,
    pub text: Option<Arc<str>>,
    pub orig_path: Option<&'a Path>,
}

impl ContentLru {
    pub(crate) fn with_max_bytes(max_bytes: usize) -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            total_budget_bytes: 0,
            total_body_bytes: 0,
            binary_count: 0,
            tracked_file_ids: 0,
            next_gen: 1,
            max_bytes,
        }
    }

    #[inline]
    pub(crate) fn tracked_file_id_count(&self) -> usize {
        self.tracked_file_ids
    }

    fn alloc_gen(&mut self) -> u64 {
        let g = self.next_gen;
        self.next_gen = self.next_gen.wrapping_add(1);
        if self.next_gen == 0 {
            self.next_gen = 1;
        }
        g
    }

    fn compact_if_needed(&mut self) {
        if self.order.len() > self.map.len().saturating_mul(2).saturating_add(128) {
            let map = &self.map;
            self.order
                .retain(|(k, g)| map.get(k.as_ref()).is_some_and(|e| e.gen_num == *g));
        }
    }

    fn evict_until_fits(&mut self, incoming_cost: usize) {
        let max_spins = self
            .order
            .len()
            .saturating_mul(usize::from(MAX_CLOCK_REF) + 1)
            .saturating_add(4);
        let mut spins = 0usize;
        while (self.total_budget_bytes.saturating_add(incoming_cost) > self.max_bytes
            || self.map.len() >= MAX_SHARD_ENTRIES)
            && !self.map.is_empty()
            && spins < max_spins
        {
            spins += 1;
            let Some((evict_key, evict_gen)) = self.order.pop_front() else {
                break;
            };
            let action = match self.map.get(evict_key.as_ref()) {
                None => None,
                Some(entry) if entry.gen_num != evict_gen => None,
                Some(entry) => {
                    let rc = entry.ref_count.load(Ordering::Relaxed);
                    if rc > 0 {
                        entry.ref_count.store(rc - 1, Ordering::Relaxed);
                        Some(false) // Decay
                    } else {
                        Some(true) // Evict
                    }
                }
            };
            match action {
                None => {} // Stale queue node
                Some(false) => {
                    self.order.push_back((evict_key, evict_gen));
                }
                Some(true) => {
                    if let Some(removed) = self.map.remove(evict_key.as_ref()) {
                        self.sub_entry_accounting(&removed);
                    }
                }
            }
        }
        // Defensive fallback if `order` was temporarily out of sync: guarantee budget ceiling.
        while (self.total_budget_bytes.saturating_add(incoming_cost) > self.max_bytes
            || self.map.len() >= MAX_SHARD_ENTRIES)
            && !self.map.is_empty()
        {
            if let Some((evict_key, evict_gen)) = self.order.pop_front() {
                if self
                    .map
                    .get(evict_key.as_ref())
                    .is_some_and(|e| e.gen_num == evict_gen)
                    && let Some(removed) = self.map.remove(evict_key.as_ref())
                {
                    self.sub_entry_accounting(&removed);
                }
            } else if let Some(any_key) = self.map.keys().next().cloned() {
                if let Some(removed) = self.map.remove(any_key.as_ref()) {
                    self.sub_entry_accounting(&removed);
                }
            } else {
                break;
            }
        }
    }

    fn sub_entry_accounting(&mut self, entry: &FileContentEntry) {
        self.total_budget_bytes = self.total_budget_bytes.saturating_sub(entry.budget_cost());
        self.total_body_bytes = self.total_body_bytes.saturating_sub(entry.body_bytes());
        if entry.is_binary {
            self.binary_count = self.binary_count.saturating_sub(1);
        }
        if !entry.file_id.is_none() {
            self.tracked_file_ids = self.tracked_file_ids.saturating_sub(1);
        }
    }

    fn add_entry_accounting(&mut self, entry: &FileContentEntry) {
        self.total_budget_bytes = self.total_budget_bytes.saturating_add(entry.budget_cost());
        self.total_body_bytes = self.total_body_bytes.saturating_add(entry.body_bytes());
        if entry.is_binary {
            self.binary_count = self.binary_count.saturating_add(1);
        }
        if !entry.file_id.is_none() {
            self.tracked_file_ids = self.tracked_file_ids.saturating_add(1);
        }
    }

    pub(crate) fn upsert(&mut self, spec: UpsertSpec<'_>) {
        let payload = if spec.is_binary {
            empty_text()
        } else {
            match spec.text {
                Some(t) if t.len() <= MAX_SINGLE_CACHED_FILE_BYTES => t,
                _ => {
                    // Single file > 512 KiB: never cache body, and evict any stale prior version.
                    self.remove_key(spec.key);
                    return;
                }
            }
        };
        let incoming_cost = if spec.is_binary {
            BINARY_SENTINEL_COST_BYTES
        } else {
            payload.len()
        };
        if incoming_cost > self.max_bytes {
            self.remove_key(spec.key);
            return;
        }
        let now_ns = now_unix_ns();

        // Fast in-place update when the key already exists and fits within shard budget:
        // keep `gen_num` aligned with its existing `order` queue entry and bump `ref_count`.
        if let Some(existing) = self.map.get(spec.key) {
            let old_cost = existing.budget_cost();
            let projected = self
                .total_budget_bytes
                .saturating_sub(old_cost)
                .saturating_add(incoming_cost);
            if projected <= self.max_bytes
                && let Some(entry) = self.map.get_mut(spec.key)
            {
                let old_body = entry.body_bytes();
                let was_binary = entry.is_binary;
                let had_fid = !entry.file_id.is_none();
                let has_fid = !spec.stamp.file_id.is_none();
                entry.size = spec.stamp.size;
                entry.mtime_ns = spec.stamp.mtime_ns;
                entry.file_id = spec.stamp.file_id;
                entry.watcher_id = spec.watcher_id;
                entry.content_epoch = spec.content_epoch;
                entry.is_binary = spec.is_binary;
                entry.text = payload;
                entry.sha256 = OnceLock::new();
                if let Some(p) = spec.orig_path {
                    entry.orig_path = Some(Arc::from(p));
                }
                entry.cached_at_ns = now_ns;
                touch_entry(entry);
                let new_body = entry.body_bytes();
                self.total_budget_bytes = projected;
                self.total_body_bytes = self
                    .total_body_bytes
                    .saturating_sub(old_body)
                    .saturating_add(new_body);
                match (was_binary, spec.is_binary) {
                    (false, true) => self.binary_count = self.binary_count.saturating_add(1),
                    (true, false) => self.binary_count = self.binary_count.saturating_sub(1),
                    _ => {}
                }
                match (had_fid, has_fid) {
                    (false, true) => {
                        self.tracked_file_ids = self.tracked_file_ids.saturating_add(1);
                    }
                    (true, false) => {
                        self.tracked_file_ids = self.tracked_file_ids.saturating_sub(1);
                    }
                    _ => {}
                }
                return;
            }
        }

        self.remove_key(spec.key);
        self.evict_until_fits(incoming_cost);
        let gen_num = self.alloc_gen();
        let key_arc: Arc<str> = Arc::from(spec.key);
        let entry = FileContentEntry {
            size: spec.stamp.size,
            mtime_ns: spec.stamp.mtime_ns,
            file_id: spec.stamp.file_id,
            watcher_id: spec.watcher_id,
            content_epoch: spec.content_epoch,
            gen_num,
            is_binary: spec.is_binary,
            ref_count: AtomicU8::new(0),
            text: payload,
            sha256: OnceLock::new(),
            orig_path: spec.orig_path.map(Arc::from),
            cached_at_ns: now_ns,
        };
        self.add_entry_accounting(&entry);
        self.order.push_back((Arc::clone(&key_arc), gen_num));
        self.map.insert(key_arc, entry);
        self.compact_if_needed();
    }

    pub(crate) fn remove_key(&mut self, key: &str) -> bool {
        if let Some(removed) = self.map.remove(key) {
            self.sub_entry_accounting(&removed);
            self.compact_if_needed();
            true
        } else {
            false
        }
    }

    pub(crate) fn remove_prefix(&mut self, prefix: &str) -> usize {
        let mut removed_count = 0usize;
        let mut freed_budget = 0usize;
        let mut freed_body = 0usize;
        let mut freed_bin = 0usize;
        let mut freed_fid = 0usize;
        self.map.retain(|k, entry| {
            if key_matches_or_inside(k, prefix) {
                removed_count += 1;
                freed_budget = freed_budget.saturating_add(entry.budget_cost());
                freed_body = freed_body.saturating_add(entry.body_bytes());
                if entry.is_binary {
                    freed_bin += 1;
                }
                if !entry.file_id.is_none() {
                    freed_fid += 1;
                }
                false
            } else {
                true
            }
        });
        if removed_count > 0 {
            self.total_budget_bytes = self.total_budget_bytes.saturating_sub(freed_budget);
            self.total_body_bytes = self.total_body_bytes.saturating_sub(freed_body);
            self.binary_count = self.binary_count.saturating_sub(freed_bin);
            self.tracked_file_ids = self.tracked_file_ids.saturating_sub(freed_fid);
            self.compact_if_needed();
        }
        removed_count
    }

    pub(crate) fn remove_file_id(&mut self, file_id: FileUniqueId) -> usize {
        if file_id.is_none() || self.map.is_empty() {
            return 0;
        }
        let mut removed_count = 0usize;
        let mut freed_budget = 0usize;
        let mut freed_body = 0usize;
        let mut freed_bin = 0usize;
        let mut freed_fid = 0usize;
        self.map.retain(|_, entry| {
            if entry.file_id == file_id {
                removed_count += 1;
                freed_budget = freed_budget.saturating_add(entry.budget_cost());
                freed_body = freed_body.saturating_add(entry.body_bytes());
                if entry.is_binary {
                    freed_bin += 1;
                }
                if !entry.file_id.is_none() {
                    freed_fid += 1;
                }
                false
            } else {
                true
            }
        });
        if removed_count > 0 {
            self.total_budget_bytes = self.total_budget_bytes.saturating_sub(freed_budget);
            self.total_body_bytes = self.total_body_bytes.saturating_sub(freed_body);
            self.binary_count = self.binary_count.saturating_sub(freed_bin);
            self.tracked_file_ids = self.tracked_file_ids.saturating_sub(freed_fid);
            self.compact_if_needed();
        }
        removed_count
    }

    pub(crate) fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
        self.total_budget_bytes = 0;
        self.total_body_bytes = 0;
        self.binary_count = 0;
        self.tracked_file_ids = 0;
    }
}

/// 64-byte cache-line-aligned content shard isolating per-shard `RwLock` and hit/miss counters.
#[repr(align(64))]
pub(crate) struct ContentShard {
    lru: RwLock<ContentLru>,
    pub(crate) hits: AtomicU64,
    pub(crate) misses: AtomicU64,
    invalidation_seq: AtomicU64,
    tracked_file_ids: AtomicUsize,
}

impl Default for ContentShard {
    fn default() -> Self {
        Self::with_max_bytes(SHARD_MAX_BYTES)
    }
}

/// Snapshot cloned out under read lock when an unwatched entry requires lock-free disk verification.
enum UnwatchedCandidate {
    VerifiedHit(SearchReadResult),
    NeedsDiskCheck {
        is_binary: bool,
        text: Arc<str>,
        gen_num: u64,
    },
    Miss,
}

impl ContentShard {
    pub(crate) fn with_max_bytes(max_bytes: usize) -> Self {
        Self {
            lru: RwLock::new(ContentLru::with_max_bytes(max_bytes)),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            invalidation_seq: AtomicU64::new(0),
            tracked_file_ids: AtomicUsize::new(0),
        }
    }

    #[inline]
    pub(crate) fn observe_invalidation_seq(&self) -> u64 {
        self.invalidation_seq.load(Ordering::Acquire)
    }

    #[inline]
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) fn tracked_file_id_count(&self) -> usize {
        self.tracked_file_ids.load(Ordering::SeqCst)
    }

    #[inline]
    fn sync_tracked_count(&self, guard: &ContentLru) {
        self.tracked_file_ids
            .store(guard.tracked_file_id_count(), Ordering::SeqCst);
    }

    /// Zero-syscall lookup for a file covered by an active, barrier-verified `DirWatcher`.
    /// Never trusts entries with `watcher_id == 0`.
    pub(crate) fn get_watched(
        &self,
        key: &str,
        watcher_id: u64,
        content_epoch: u64,
    ) -> Option<SearchReadResult> {
        if watcher_id == 0 {
            return None;
        }
        let guard = rwlock_read_or_recover(&self.lru);
        let entry = guard.map.get(key)?;
        if entry.watcher_id == 0
            || entry.watcher_id != watcher_id
            || entry.content_epoch != content_epoch
        {
            return None;
        }
        touch_entry(entry);
        self.hits.fetch_add(1, Ordering::Relaxed);
        if entry.is_binary {
            Some(SearchReadResult::SkipBinary)
        } else {
            Some(SearchReadResult::Text(Arc::clone(&entry.text)))
        }
    }

    /// Lookup for unwatched or fallback-revalidated files: verifies `(size, mtime_ns, file_id)`
    /// under read lock, and performs streaming 16 KiB `disk_matches` outside the lock if the file's
    /// `mtime_ns` falls within the racy filesystem clock window.
    pub(crate) fn get_revalidated(
        &self,
        path: &Path,
        key: &str,
        stamp: FileMetaStamp,
    ) -> Option<SearchReadResult> {
        let now_ns = now_unix_ns();
        let candidate = {
            let guard = rwlock_read_or_recover(&self.lru);
            match guard.map.get(key) {
                Some(entry)
                    if entry.size == stamp.size
                        && entry.mtime_ns == stamp.mtime_ns
                        && entry.file_id == stamp.file_id =>
                {
                    let racy = now_ns.saturating_sub(stamp.mtime_ns) <= RACY_UNWATCHED_NS
                        || entry.cached_at_ns.abs_diff(stamp.mtime_ns) <= RACY_UNWATCHED_NS;
                    if !racy {
                        touch_entry(entry);
                        if entry.is_binary {
                            UnwatchedCandidate::VerifiedHit(SearchReadResult::SkipBinary)
                        } else {
                            UnwatchedCandidate::VerifiedHit(SearchReadResult::Text(Arc::clone(
                                &entry.text,
                            )))
                        }
                    } else {
                        UnwatchedCandidate::NeedsDiskCheck {
                            is_binary: entry.is_binary,
                            text: Arc::clone(&entry.text),
                            gen_num: entry.gen_num,
                        }
                    }
                }
                _ => UnwatchedCandidate::Miss,
            }
        };

        match candidate {
            UnwatchedCandidate::VerifiedHit(res) => {
                self.hits.fetch_add(1, Ordering::Relaxed);
                Some(res)
            }
            UnwatchedCandidate::NeedsDiskCheck {
                is_binary,
                text,
                gen_num,
            } => {
                let matches = if is_binary {
                    disk_still_binary(path, binary_revalidation_probe_cap(stamp.size))
                } else {
                    disk_matches(path, text.as_bytes())
                };
                if matches {
                    let guard = rwlock_read_or_recover(&self.lru);
                    if let Some(entry) = guard.map.get(key)
                        && entry.gen_num == gen_num
                    {
                        touch_entry(entry);
                    }
                    self.hits.fetch_add(1, Ordering::Relaxed);
                    if is_binary {
                        Some(SearchReadResult::SkipBinary)
                    } else {
                        Some(SearchReadResult::Text(text))
                    }
                } else {
                    self.invalidate_key(key);
                    None
                }
            }
            UnwatchedCandidate::Miss => None,
        }
    }

    /// Insert or update an entry only if no invalidation occurred on this shard since `pre_inv_seq`.
    pub(crate) fn upsert_guarded(&self, pre_inv_seq: u64, spec: UpsertSpec<'_>) -> bool {
        let mut guard = rwlock_write_or_recover(&self.lru);
        if self.invalidation_seq.load(Ordering::Acquire) != pre_inv_seq {
            return false;
        }
        guard.upsert(spec);
        self.sync_tracked_count(&guard);
        true
    }

    pub(crate) fn record_miss(&self) {
        self.misses.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn invalidate_key(&self, key: &str) {
        self.invalidation_seq.fetch_add(1, Ordering::AcqRel);
        let mut guard = rwlock_write_or_recover(&self.lru);
        if guard.remove_key(key) {
            self.sync_tracked_count(&guard);
        }
    }

    pub(crate) fn invalidate_prefix(&self, prefix: &str) {
        self.invalidation_seq.fetch_add(1, Ordering::AcqRel);
        let mut guard = rwlock_write_or_recover(&self.lru);
        if guard.remove_prefix(prefix) > 0 {
            self.sync_tracked_count(&guard);
        }
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) fn invalidate_file_id(&self, file_id: FileUniqueId) {
        if file_id.is_none() {
            return;
        }
        self.invalidation_seq.fetch_add(1, Ordering::AcqRel);
        if self.tracked_file_ids.load(Ordering::SeqCst) == 0 {
            return;
        }
        let has_match = rwlock_read_or_recover(&self.lru)
            .map
            .values()
            .any(|e| e.file_id == file_id);
        if !has_match {
            return;
        }
        let mut guard = rwlock_write_or_recover(&self.lru);
        if guard.remove_file_id(file_id) > 0 {
            self.sync_tracked_count(&guard);
        }
    }

    pub(crate) fn clear(&self) {
        self.invalidation_seq.fetch_add(1, Ordering::AcqRel);
        let mut guard = rwlock_write_or_recover(&self.lru);
        guard.clear();
        self.sync_tracked_count(&guard);
    }

    /// Zero-syscall peek of cached non-binary UTF-8 text by normalized key.
    pub(crate) fn peek_text_by_key(&self, key: &str) -> Option<Arc<str>> {
        let guard = rwlock_read_or_recover(&self.lru);
        let entry = guard.map.get(key)?;
        (!entry.is_binary).then(|| Arc::clone(&entry.text))
    }

    fn resolve_entry_sha256(
        &self,
        key: &str,
        text: Arc<str>,
        existing_sha: Option<Arc<str>>,
        orig_path: Option<Arc<Path>>,
        gen_num: u64,
    ) -> super::CachedTextWithSha {
        if let Some(sha) = existing_sha {
            return (text, sha, orig_path);
        }
        let computed: Arc<str> = Arc::from(crate::util::hash(text.as_bytes()));
        let guard = rwlock_read_or_recover(&self.lru);
        if let Some(entry) = guard.map.get(key)
            && !entry.is_binary
            && entry.gen_num == gen_num
        {
            let sha = Arc::clone(entry.sha256.get_or_init(|| Arc::clone(&computed)));
            return (text, sha, orig_path);
        }
        (text, computed, orig_path)
    }

    /// Watcher-epoch-validated zero-syscall peek of `(text, lazy_sha256, canonical_orig_path)`
    /// for post-`grep` enrichment (`T-2`). Enforces the exact `(watcher_id, content_epoch)`
    /// freshness invariant of `get_watched`.
    pub(crate) fn peek_text_and_sha256_watched_by_key(
        &self,
        key: &str,
        watcher_id: u64,
        content_epoch: u64,
    ) -> Option<super::CachedTextWithSha> {
        if watcher_id == 0 {
            return None;
        }
        let (text, existing_sha, orig_path, gen_num) = {
            let guard = rwlock_read_or_recover(&self.lru);
            let entry = guard.map.get(key)?;
            if entry.is_binary
                || entry.watcher_id == 0
                || entry.watcher_id != watcher_id
                || entry.content_epoch != content_epoch
            {
                return None;
            }
            (
                Arc::clone(&entry.text),
                entry.sha256.get().cloned(),
                entry.orig_path.clone(),
                entry.gen_num,
            )
        };
        Some(self.resolve_entry_sha256(key, text, existing_sha, orig_path, gen_num))
    }

    /// Metadata-revalidated peek of `(text, lazy_sha256, canonical_orig_path)` for unwatched
    /// post-`grep` enrichment (`T-2`). Enforces the exact `(size, mtime_ns, file_id)` and
    /// racy-clock verification of `get_revalidated`, never returning stale content or SHA-256.
    pub(crate) fn get_revalidated_text_and_sha256(
        &self,
        path: &Path,
        key: &str,
        stamp: FileMetaStamp,
    ) -> Option<super::CachedTextWithSha> {
        let now_ns = now_unix_ns();
        enum Candidate {
            Verified {
                text: Arc<str>,
                existing_sha: Option<Arc<str>>,
                orig_path: Option<Arc<Path>>,
                gen_num: u64,
            },
            NeedsDiskCheck {
                text: Arc<str>,
                existing_sha: Option<Arc<str>>,
                orig_path: Option<Arc<Path>>,
                gen_num: u64,
            },
            Miss,
        }
        let cand = {
            let guard = rwlock_read_or_recover(&self.lru);
            match guard.map.get(key) {
                Some(entry)
                    if !entry.is_binary
                        && entry.size == stamp.size
                        && entry.mtime_ns == stamp.mtime_ns
                        && entry.file_id == stamp.file_id =>
                {
                    let racy = now_ns.saturating_sub(stamp.mtime_ns) <= RACY_UNWATCHED_NS
                        || entry.cached_at_ns.abs_diff(stamp.mtime_ns) <= RACY_UNWATCHED_NS;
                    let text = Arc::clone(&entry.text);
                    let existing_sha = entry.sha256.get().cloned();
                    let orig_path = entry.orig_path.clone();
                    let gen_num = entry.gen_num;
                    if !racy {
                        Candidate::Verified {
                            text,
                            existing_sha,
                            orig_path,
                            gen_num,
                        }
                    } else {
                        Candidate::NeedsDiskCheck {
                            text,
                            existing_sha,
                            orig_path,
                            gen_num,
                        }
                    }
                }
                _ => Candidate::Miss,
            }
        };
        match cand {
            Candidate::Verified {
                text,
                existing_sha,
                orig_path,
                gen_num,
            } => Some(self.resolve_entry_sha256(key, text, existing_sha, orig_path, gen_num)),
            Candidate::NeedsDiskCheck {
                text,
                existing_sha,
                orig_path,
                gen_num,
            } => {
                if disk_matches(path, text.as_bytes()) {
                    Some(self.resolve_entry_sha256(key, text, existing_sha, orig_path, gen_num))
                } else {
                    self.invalidate_key(key);
                    None
                }
            }
            Candidate::Miss => None,
        }
    }

    /// Deadline-bounded iteration over matching non-binary UTF-8 entries in this shard.
    /// Pre-filters paths via `accept_path` under the brief read lock (avoiding `Arc` clones and
    /// oversized `Vec` allocations for unrelated extensions/roots) and invokes `visit` unlocked.
    pub(crate) fn for_each_text_until(
        &self,
        deadline: std::time::Instant,
        accept_path: &mut impl FnMut(&Path) -> bool,
        visit: &mut impl FnMut(Option<&Path>, &str, &Arc<str>) -> bool,
    ) -> bool {
        if std::time::Instant::now() >= deadline {
            return false;
        }
        type CachedTextSnapshot = (Option<Arc<Path>>, Arc<str>, Arc<str>);
        let batch: Vec<CachedTextSnapshot> = {
            let guard = rwlock_read_or_recover(&self.lru);
            let mut out = Vec::new();
            for (idx, (k, e)) in guard.map.iter().enumerate() {
                if (idx & 31) == 31 && std::time::Instant::now() >= deadline {
                    return false;
                }
                if !e.is_binary {
                    let candidate = e
                        .orig_path
                        .as_deref()
                        .unwrap_or_else(|| Path::new(k.as_ref()));
                    if accept_path(candidate) {
                        out.push((e.orig_path.clone(), Arc::clone(k), Arc::clone(&e.text)));
                    }
                }
            }
            out
        };
        for (idx, (orig, k, text)) in batch.iter().enumerate() {
            if (idx & 31) == 0 && std::time::Instant::now() >= deadline {
                return false;
            }
            if !visit(orig.as_deref(), k, text) {
                return false;
            }
        }
        true
    }

    pub(crate) fn shard_metrics(&self) -> (usize, usize, usize, usize, u64, u64) {
        let guard = rwlock_read_or_recover(&self.lru);
        (
            guard.total_body_bytes,
            guard.total_budget_bytes,
            guard.map.len(),
            guard.binary_count,
            self.hits.load(Ordering::Relaxed),
            self.misses.load(Ordering::Relaxed),
        )
    }

    #[cfg_attr(not(any(windows, test)), allow(dead_code))]
    pub(crate) fn contains_key(&self, key: &str) -> bool {
        rwlock_read_or_recover(&self.lru).map.contains_key(key)
    }

    #[cfg(test)]
    pub(crate) fn ref_count_of(&self, key: &str) -> Option<u8> {
        rwlock_read_or_recover(&self.lru)
            .map
            .get(key)
            .map(|e| e.ref_count.load(Ordering::Relaxed))
    }

    #[cfg(test)]
    fn queue_len(&self) -> usize {
        rwlock_read_or_recover(&self.lru).order.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn fid(id: u128) -> FileUniqueId {
        FileUniqueId::new(1, id)
    }

    fn arc_ascii(byte: u8, len: usize) -> Arc<str> {
        let s = String::from_utf8(vec![byte; len]).expect("ascii");
        Arc::from(s)
    }

    #[test]
    fn content_shard_is_64_byte_aligned() {
        assert_eq!(std::mem::align_of::<ContentShard>(), 64);
    }

    #[test]
    fn saturating_clock_resists_cold_scan_and_evicts_strictly_by_ref_count_order() {
        let shard = ContentShard::with_max_bytes(4096);
        let insert_item = |key: &str, touches: usize| {
            let seq = shard.observe_invalidation_seq();
            assert!(shard.upsert_guarded(
                seq,
                UpsertSpec {
                    key,
                    stamp: FileMetaStamp {
                        size: 1024,
                        mtime_ns: 100,
                        file_id: fid(1),
                    },
                    watcher_id: 7,
                    content_epoch: 1,
                    is_binary: false,
                    text: Some(arc_ascii(b'x', 1024)),
                    orig_path: None,
                }
            ));
            for _ in 0..touches {
                assert!(shard.get_watched(key, 7, 1).is_some());
            }
        };

        insert_item("/ws/rc0.rs", 0);
        insert_item("/ws/rc1.rs", 1);
        insert_item("/ws/rc2.rs", 2);
        insert_item("/ws/rc3.rs", 5);

        assert_eq!(shard.ref_count_of("/ws/rc0.rs"), Some(0));
        assert_eq!(shard.ref_count_of("/ws/rc1.rs"), Some(1));
        assert_eq!(shard.ref_count_of("/ws/rc2.rs"), Some(2));
        assert_eq!(shard.ref_count_of("/ws/rc3.rs"), Some(MAX_CLOCK_REF));

        insert_item("/ws/cold_a.rs", 0);
        assert!(!shard.contains_key("/ws/rc0.rs"));
        assert!(shard.contains_key("/ws/rc1.rs"));
        assert!(shard.contains_key("/ws/rc2.rs"));
        assert!(shard.contains_key("/ws/rc3.rs"));

        insert_item("/ws/cold_b.rs", 0);
        insert_item("/ws/cold_c.rs", 0);
        assert!(!shard.contains_key("/ws/rc1.rs"));
        assert!(shard.contains_key("/ws/rc2.rs"));
        assert!(shard.contains_key("/ws/rc3.rs"));

        for i in 0..20 {
            let k = format!("/ws/flood_{i}.rs");
            insert_item(&k, 0);
            if !shard.contains_key("/ws/rc2.rs") && shard.contains_key("/ws/rc3.rs") {
                break;
            }
        }
        assert!(!shard.contains_key("/ws/rc2.rs"));
        assert!(shard.contains_key("/ws/rc3.rs"));

        for i in 20..40 {
            let k = format!("/ws/flood_{i}.rs");
            insert_item(&k, 0);
        }
        assert!(!shard.contains_key("/ws/rc3.rs"));
    }

    #[test]
    fn inplace_text_binary_transitions_and_eviction_keep_zero_accounting_drift() {
        let shard = ContentShard::with_max_bytes(2048);
        let s0 = shard.observe_invalidation_seq();
        shard.upsert_guarded(
            s0,
            UpsertSpec {
                key: "/ws/morph.dat",
                stamp: FileMetaStamp {
                    size: 600,
                    mtime_ns: 10,
                    file_id: fid(1),
                },
                watcher_id: 3,
                content_epoch: 1,
                is_binary: false,
                text: Some(arc_ascii(b'a', 600)),
                orig_path: None,
            },
        );
        let (body, budget, entries, bins, _, _) = shard.shard_metrics();
        assert_eq!((body, budget, entries, bins), (600, 600, 1, 0));
        assert_eq!(shard.tracked_file_id_count(), 1);

        shard.upsert_guarded(
            s0,
            UpsertSpec {
                key: "/ws/morph.dat",
                stamp: FileMetaStamp {
                    size: 9000,
                    mtime_ns: 20,
                    file_id: fid(1),
                },
                watcher_id: 3,
                content_epoch: 1,
                is_binary: true,
                text: None,
                orig_path: None,
            },
        );
        let (body, budget, entries, bins, _, _) = shard.shard_metrics();
        assert_eq!(
            (body, budget, entries, bins),
            (0, BINARY_SENTINEL_COST_BYTES, 1, 1)
        );
        assert!(matches!(
            shard.get_watched("/ws/morph.dat", 3, 1),
            Some(SearchReadResult::SkipBinary)
        ));

        shard.upsert_guarded(
            s0,
            UpsertSpec {
                key: "/ws/morph.dat",
                stamp: FileMetaStamp {
                    size: 400,
                    mtime_ns: 30,
                    file_id: fid(1),
                },
                watcher_id: 3,
                content_epoch: 1,
                is_binary: false,
                text: Some(arc_ascii(b'z', 400)),
                orig_path: None,
            },
        );
        let (body, budget, entries, bins, _, _) = shard.shard_metrics();
        assert_eq!((body, budget, entries, bins), (400, 400, 1, 0));

        shard.upsert_guarded(
            s0,
            UpsertSpec {
                key: "/ws/bin2.bin",
                stamp: FileMetaStamp {
                    size: 100,
                    mtime_ns: 40,
                    file_id: fid(2),
                },
                watcher_id: 3,
                content_epoch: 1,
                is_binary: true,
                text: None,
                orig_path: None,
            },
        );
        assert_eq!(shard.tracked_file_id_count(), 2);
        shard.invalidate_prefix("/ws");
        let (body, budget, entries, bins, _, _) = shard.shard_metrics();
        assert_eq!((body, budget, entries, bins), (0, 0, 0, 0));
        assert_eq!(shard.tracked_file_id_count(), 0);
    }

    #[test]
    fn get_revalidated_rejects_single_field_stamp_changes_and_racy_disk_mismatch() {
        let dir = tempfile::tempdir().expect("tempdir");
        let f_txt = dir.path().join("racy.txt");
        let f_bin = dir.path().join("racy.bin");
        std::fs::write(&f_txt, b"hello_v1").expect("write txt");
        std::fs::write(&f_bin, b"bin\0v1").expect("write bin");

        let shard = ContentShard::default();
        let old_mtime = 1_700_000_000_000_000_000u128;
        let base_stamp = FileMetaStamp {
            size: 8,
            mtime_ns: old_mtime,
            file_id: fid(101),
        };
        let seq = shard.observe_invalidation_seq();
        shard.upsert_guarded(
            seq,
            UpsertSpec {
                key: "racy.txt",
                stamp: base_stamp,
                watcher_id: 0,
                content_epoch: 0,
                is_binary: false,
                text: Some(Arc::from("hello_v1")),
                orig_path: None,
            },
        );

        assert!(
            shard
                .get_revalidated(&f_txt, "racy.txt", base_stamp)
                .is_some()
        );

        assert!(
            shard
                .get_revalidated(
                    &f_txt,
                    "racy.txt",
                    FileMetaStamp {
                        size: 9,
                        ..base_stamp
                    }
                )
                .is_none()
        );
        assert!(
            shard
                .get_revalidated(
                    &f_txt,
                    "racy.txt",
                    FileMetaStamp {
                        mtime_ns: old_mtime + 1,
                        ..base_stamp
                    }
                )
                .is_none()
        );
        assert!(
            shard
                .get_revalidated(
                    &f_txt,
                    "racy.txt",
                    FileMetaStamp {
                        file_id: fid(102),
                        ..base_stamp
                    }
                )
                .is_none()
        );

        let racy_stamp = FileMetaStamp {
            size: 8,
            mtime_ns: now_unix_ns(),
            file_id: fid(202),
        };
        let s2 = shard.observe_invalidation_seq();
        shard.upsert_guarded(
            s2,
            UpsertSpec {
                key: "racy.txt",
                stamp: racy_stamp,
                watcher_id: 0,
                content_epoch: 0,
                is_binary: false,
                text: Some(Arc::from("hello_v1")),
                orig_path: None,
            },
        );
        assert!(
            shard
                .get_revalidated(&f_txt, "racy.txt", racy_stamp)
                .is_some()
        );
        std::fs::write(&f_txt, b"hello_v2").expect("overwrite same len");
        assert!(
            shard
                .get_revalidated(&f_txt, "racy.txt", racy_stamp)
                .is_none()
        );
        assert!(!shard.contains_key("racy.txt"));

        let bin_stamp = FileMetaStamp {
            size: 6,
            mtime_ns: now_unix_ns(),
            file_id: fid(303),
        };
        let s3 = shard.observe_invalidation_seq();
        shard.upsert_guarded(
            s3,
            UpsertSpec {
                key: "racy.bin",
                stamp: bin_stamp,
                watcher_id: 0,
                content_epoch: 0,
                is_binary: true,
                text: None,
                orig_path: None,
            },
        );
        assert!(matches!(
            shard.get_revalidated(&f_bin, "racy.bin", bin_stamp),
            Some(SearchReadResult::SkipBinary)
        ));
        std::fs::write(&f_bin, b"textv2").expect("overwrite binary with text");
        assert!(
            shard
                .get_revalidated(&f_bin, "racy.bin", bin_stamp)
                .is_none()
        );
        assert!(!shard.contains_key("racy.bin"));
    }

    #[test]
    fn compact_if_needed_bounds_order_queue_under_repeated_delete_reinsert_churn() {
        let shard = ContentShard::default();
        for i in 0..300 {
            let seq = shard.observe_invalidation_seq();
            shard.upsert_guarded(
                seq,
                UpsertSpec {
                    key: "/ws/churn.rs",
                    stamp: FileMetaStamp {
                        size: 4,
                        mtime_ns: i,
                        file_id: fid(1),
                    },
                    watcher_id: 1,
                    content_epoch: 1,
                    is_binary: false,
                    text: Some(Arc::from("data")),
                    orig_path: None,
                },
            );
            shard.invalidate_key("/ws/churn.rs");
        }
        assert!(
            shard.queue_len() <= 130,
            "compact_if_needed must prune stale generations from order queue, got {}",
            shard.queue_len()
        );
    }

    #[test]
    fn unwatched_entry_never_returns_from_get_watched() {
        let shard = ContentShard::default();
        let seq = shard.observe_invalidation_seq();
        shard.upsert_guarded(
            seq,
            UpsertSpec {
                key: "/ws/unwatched.rs",
                stamp: FileMetaStamp {
                    size: 4,
                    mtime_ns: 1,
                    file_id: fid(1),
                },
                watcher_id: 0,
                content_epoch: 0,
                is_binary: false,
                text: Some(Arc::from("test")),
                orig_path: None,
            },
        );
        assert!(shard.get_watched("/ws/unwatched.rs", 0, 0).is_none());
        assert!(shard.get_watched("/ws/unwatched.rs", 1, 0).is_none());
    }

    #[test]
    fn disk_still_binary_handles_utf32_bom_control_bytes_and_late_chunks() {
        let dir = tempfile::tempdir().expect("tempdir");

        let utf32 = dir.path().join("utf32.bin");
        std::fs::write(&utf32, b"\xFF\xFE\x00\x00A\x00\x00\x00").expect("utf32");
        assert!(disk_still_binary(&utf32, 64));

        let utf16 = dir.path().join("utf16.txt");
        std::fs::write(&utf16, b"\xFF\xFEA\x00B\x00").expect("utf16");
        assert!(!disk_still_binary(&utf16, 64));

        let ctrl_bin = dir.path().join("ctrl.bin");
        std::fs::write(&ctrl_bin, b"\x89BIN\r\n\x1A\n\x01\xFF").expect("ctrl");
        assert!(disk_still_binary(&ctrl_bin, 64));

        let utf8_bel = dir.path().join("bel.txt");
        std::fs::write(&utf8_bel, "valid utf8 with \x07 bell\n".as_bytes()).expect("bel");
        assert!(!disk_still_binary(&utf8_bel, 64));

        let late_ctrl = dir.path().join("late_ctrl.bin");
        let mut payload = vec![b'x'; 20 * 1024];
        payload[18 * 1024] = 0xFF;
        payload[18 * 1024 + 1] = 0x02;
        std::fs::write(&late_ctrl, &payload).expect("late_ctrl");
        assert!(disk_still_binary(&late_ctrl, payload.len()));
    }

    #[test]
    fn bug21_file_unique_id_refs_high64_isolation_and_4mib_binary_revalidation_cap() {
        let max_grep = crate::files::search::MAX_GREP_FILE_BYTES as usize;
        assert_eq!(max_grep, 4 * 1024 * 1024);
        assert_eq!(binary_revalidation_probe_cap(100 * 1024), 100 * 1024);
        assert_eq!(binary_revalidation_probe_cap(1u64 << 32), max_grep);
        assert_eq!(binary_revalidation_probe_cap(u64::MAX), max_grep);

        // Pair that collided under legacy `id ^ ((vol as u128) << 64)` XOR encoding:
        let id_a = FileUniqueId::new(0x1111_2222, (0x3333_4444u128 << 64) | 99);
        let id_b = FileUniqueId::new(0x2222_1111, (0x0000_7777u128 << 64) | 99);
        assert_ne!(id_a, id_b);
        let self_xor = FileUniqueId::new(0xABCD_EF01, 0xABCD_EF01u128 << 64);
        assert!(!self_xor.is_none());

        // Late-NUL binary sentinel at 100 KiB remains detected under 4 MiB revalidation cap,
        // while a > 4 MiB file stops reading strictly at 4 MiB.
        let dir = tempfile::tempdir().expect("tempdir");
        let late_nul = dir.path().join("late_100k.bin");
        let mut buf_100k = vec![b'a'; 120 * 1024];
        buf_100k[100 * 1024] = 0;
        std::fs::write(&late_nul, &buf_100k).expect("write late_100k");

        let shard = ContentShard::default();
        let stamp_100k = FileMetaStamp {
            size: buf_100k.len() as u64,
            mtime_ns: now_unix_ns(),
            file_id: id_a,
        };
        let seq = shard.observe_invalidation_seq();
        shard.upsert_guarded(
            seq,
            UpsertSpec {
                key: "late_100k.bin",
                stamp: stamp_100k,
                watcher_id: 0,
                content_epoch: 0,
                is_binary: true,
                text: None,
                orig_path: None,
            },
        );
        assert!(matches!(
            shard.get_revalidated(&late_nul, "late_100k.bin", stamp_100k),
            Some(SearchReadResult::SkipBinary)
        ));

        let over_4m = dir.path().join("over_4m.dat");
        let mut buf_5m = vec![b'a'; max_grep + 64 * 1024];
        buf_5m[max_grep + 1024] = 0;
        std::fs::write(&over_4m, &buf_5m).expect("write over_4m");
        assert!(
            !disk_still_binary(&over_4m, binary_revalidation_probe_cap(buf_5m.len() as u64)),
            "disk_still_binary must clamp reads at 4 MiB and never scan past MAX_GREP_FILE_BYTES"
        );
    }
}

//! Cross-reconnect persistent principal-scoped OCC read-hash cache (`<state_dir>/read-cache.json`).
//! Stores ONLY `(principal, canonical_path) -> (sha256, updated_unix)` — zero file contents.
use super::{LatestEntry, SnapshotCache, SnapshotState};
use crate::auth::create_owner_only_temp_file;
use crate::util::now_secs;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    path::{Path, PathBuf},
    time::Instant,
};

pub(super) const PERSIST_MAX_PER_OWNER: usize = 512;
pub(super) const PERSIST_TTL_SECS: u64 = 24 * 3600;
const PERSIST_DEBOUNCE_SECS: u64 = 2;
const PERSIST_DIRTY_BATCH: usize = 32;
const CACHE_VERSION: u32 = 1;

#[derive(Serialize, Deserialize, Default)]
pub(super) struct PersistedReadCache {
    version: u32,
    owners: BTreeMap<String, Vec<PersistedEntry>>,
}

#[derive(Serialize, Deserialize)]
struct PersistedEntry {
    path: String,
    sha256: String,
    updated_unix: u64,
}

pub(super) struct PersistState {
    pub(super) path: PathBuf,
    pub(super) dirty_count: usize,
    pub(super) last_flush: Instant,
}

impl SnapshotCache {
    /// Open a persistent `SnapshotCache` backed by `<state_dir>/read-cache.json`.
    /// Degrades gracefully if the file is missing or corrupt.
    pub fn open_persistent(path: PathBuf) -> Self {
        let mut state = SnapshotState::default();
        if let Ok(bytes) = fs::read(&path)
            && let Ok(parsed) = serde_json::from_slice::<PersistedReadCache>(&bytes)
            && parsed.version == CACHE_VERSION
        {
            let now = now_secs();
            let cutoff = now.saturating_sub(PERSIST_TTL_SECS);
            for (owner, mut entries) in parsed.owners.into_iter().take(Self::MAX_OWNERS) {
                entries.retain(|e| {
                    e.updated_unix >= cutoff
                        && !e.path.is_empty()
                        && e.sha256.len() == 64
                        && e.sha256.bytes().all(|b| b.is_ascii_hexdigit())
                });
                entries.sort_by_key(|e| e.updated_unix);
                if entries.len() > PERSIST_MAX_PER_OWNER {
                    let drop_n = entries.len() - PERSIST_MAX_PER_OWNER;
                    entries.drain(..drop_n);
                }
                if entries.is_empty() {
                    continue;
                }
                let mut owner_map = std::collections::HashMap::with_capacity(entries.len());
                let mut last_seq = 0u64;
                for entry in entries {
                    let seq = state.next_seq();
                    last_seq = seq;
                    owner_map.insert(
                        PathBuf::from(entry.path),
                        LatestEntry {
                            sha256: entry.sha256,
                            prev_sha256: None,
                            seq,
                            updated_unix: entry.updated_unix,
                        },
                    );
                }
                state.touch_owner_locked(&owner, last_seq);
                state.latest.insert(owner, owner_map);
            }
        }
        state.persist = Some(PersistState {
            path,
            dirty_count: 0,
            last_flush: Instant::now(),
        });
        Self {
            inner: std::sync::Mutex::new(state),
        }
    }

    /// Flush dirty read-hash entries to disk if any (atomic temp+rename).
    pub fn flush_if_dirty(&self) {
        let snapshot = {
            let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let Some(ref mut persist) = st.persist else {
                return;
            };
            if persist.dirty_count == 0 {
                return;
            }
            let path = persist.path.clone();
            persist.dirty_count = 0;
            persist.last_flush = Instant::now();
            (path, build_persisted_snapshot(&st))
        };
        let _ = write_cache_atomic(&snapshot.0, &snapshot.1);
    }
}

impl Drop for SnapshotCache {
    fn drop(&mut self) {
        self.flush_if_dirty();
    }
}

pub(super) fn maybe_take_flush_snapshot(
    st: &mut SnapshotState,
) -> Option<(PathBuf, PersistedReadCache)> {
    let persist = st.persist.as_mut()?;
    persist.dirty_count = persist.dirty_count.saturating_add(1);
    if persist.dirty_count >= PERSIST_DIRTY_BATCH
        || persist.last_flush.elapsed().as_secs() >= PERSIST_DEBOUNCE_SECS
    {
        let path = persist.path.clone();
        persist.dirty_count = 0;
        persist.last_flush = Instant::now();
        return Some((path, build_persisted_snapshot(st)));
    }
    None
}

pub(super) fn write_cache_atomic(path: &Path, data: &PersistedReadCache) -> std::io::Result<()> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent)?;
    let bytes = serde_json::to_vec(data)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let mut tmp =
        create_owner_only_temp_file(parent).map_err(|e| std::io::Error::other(e.to_string()))?;
    tmp.write_all(&bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

fn build_persisted_snapshot(st: &SnapshotState) -> PersistedReadCache {
    let cutoff = now_secs().saturating_sub(PERSIST_TTL_SECS);
    let mut owners = BTreeMap::new();
    for (owner, map) in &st.latest {
        let mut entries: Vec<(u64, PersistedEntry)> = map
            .iter()
            .filter(|(_, e)| e.updated_unix >= cutoff)
            .map(|(p, e)| {
                (
                    e.seq,
                    PersistedEntry {
                        path: p.to_string_lossy().into_owned(),
                        sha256: e.sha256.clone(),
                        updated_unix: e.updated_unix,
                    },
                )
            })
            .collect();
        if entries.is_empty() {
            continue;
        }
        entries.sort_by_key(|(seq, _)| *seq);
        if entries.len() > PERSIST_MAX_PER_OWNER {
            let drop_n = entries.len() - PERSIST_MAX_PER_OWNER;
            entries.drain(..drop_n);
        }
        owners.insert(owner.clone(), entries.into_iter().map(|(_, e)| e).collect());
    }
    PersistedReadCache {
        version: CACHE_VERSION,
        owners,
    }
}

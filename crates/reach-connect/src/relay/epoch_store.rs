//! Persistent local relay epoch hint store (`<REACH_HOME>/state/relay-epochs.json`).
//!
//! Eliminates the guaranteed `409 epoch conflict` double-handshake roundtrip whenever
//! `reach-connect` restarts against a long-running `reach-relay` server.

use crate::{
    fs_util::{read_regular_file_bounded, write_file_atomic},
    sync_util::lock_or_recover,
};
use anyhow::{Context, Result};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

const MAX_EPOCHS_FILE_BYTES: u64 = 64 * 1024;
const MAX_STORED_KEYS: usize = 256;

struct EpochState {
    map: BTreeMap<String, u64>,
    /// Keys staged in memory whose mutations have not yet been durably flushed to disk (key -> staged_seq).
    pending_keep: BTreeMap<String, u64>,
    seq: u64,
}

struct EpochStoreInner {
    path: PathBuf,
    state: Mutex<EpochState>,
    persist_seq: Mutex<u64>,
    async_persist_gate: tokio::sync::Mutex<()>,
    persisted_seq_hint: AtomicU64,
}

impl EpochStoreInner {
    fn stage_record(
        &self,
        control_sni: &str,
        node_id: &str,
        sni_label: &str,
        epoch: u64,
    ) -> Option<u64> {
        if epoch == 0 {
            return None;
        }
        let k = EpochStore::key(control_sni, node_id, sni_label);
        let legacy = EpochStore::legacy_key(control_sni, node_id, sni_label);
        let mut st = lock_or_recover(&self.state);
        let cur = st
            .map
            .get(&k)
            .copied()
            .unwrap_or(0)
            .max(st.map.get(&legacy).copied().unwrap_or(0));
        if epoch <= cur {
            if st.seq > self.persisted_seq_hint.load(Ordering::Acquire) {
                if st.map.contains_key(&k) {
                    let cur_seq = st.seq;
                    st.pending_keep.insert(k, cur_seq);
                }
                return Some(st.seq);
            }
            return None;
        }
        st.map.remove(&legacy);
        st.pending_keep.remove(&legacy);
        if !st.map.contains_key(&k) && st.map.len() >= MAX_STORED_KEYS {
            let EpochState {
                map, pending_keep, ..
            } = &mut *st;
            evict_lowest(map, Some(&k), pending_keep);
        }
        st.seq = st.seq.saturating_add(1);
        let next_seq = st.seq;
        st.map.insert(k.clone(), epoch);
        st.pending_keep.insert(k, next_seq);
        Some(next_seq)
    }

    fn stage_sync(
        &self,
        control_sni: &str,
        node_id: &str,
        sni_label: &str,
        server_epoch: u64,
    ) -> Option<u64> {
        let k = EpochStore::key(control_sni, node_id, sni_label);
        let legacy = EpochStore::legacy_key(control_sni, node_id, sni_label);
        let mut st = lock_or_recover(&self.state);
        if server_epoch == 0 {
            let removed_k = st.map.remove(&k).is_some();
            let removed_legacy = st.map.remove(&legacy).is_some();
            st.pending_keep.remove(&k);
            st.pending_keep.remove(&legacy);
            if !removed_k && !removed_legacy {
                return (st.seq > self.persisted_seq_hint.load(Ordering::Acquire))
                    .then_some(st.seq);
            }
            st.seq = st.seq.saturating_add(1);
            return Some(st.seq);
        }
        if st.map.get(&k) == Some(&server_epoch) && !st.map.contains_key(&legacy) {
            if st.seq > self.persisted_seq_hint.load(Ordering::Acquire) {
                let cur_seq = st.seq;
                st.pending_keep.insert(k, cur_seq);
                return Some(cur_seq);
            }
            return None;
        }
        st.map.remove(&legacy);
        st.pending_keep.remove(&legacy);
        if !st.map.contains_key(&k) && st.map.len() >= MAX_STORED_KEYS {
            let EpochState {
                map, pending_keep, ..
            } = &mut *st;
            evict_lowest(map, Some(&k), pending_keep);
        }
        st.seq = st.seq.saturating_add(1);
        let next_seq = st.seq;
        st.map.insert(k.clone(), server_epoch);
        st.pending_keep.insert(k, next_seq);
        Some(next_seq)
    }

    fn flush_to_seq(&self, target_seq: u64) -> Result<()> {
        let mut persisted = lock_or_recover(&self.persist_seq);
        if *persisted >= target_seq {
            return Ok(());
        }
        let (snap_seq, before_map, keep_map) = {
            let st = lock_or_recover(&self.state);
            (st.seq, st.map.clone(), st.pending_keep.clone())
        };
        let mut snap_map = before_map.clone();
        persist_map(&self.path, &mut snap_map, &keep_map)?;
        {
            let mut st = lock_or_recover(&self.state);
            if snap_map.len() < before_map.len() {
                for (k, v) in &before_map {
                    if !snap_map.contains_key(k) && st.map.get(k) == Some(v) {
                        st.map.remove(k);
                    }
                }
            }
            st.pending_keep.retain(|_, &mut s| s > snap_seq);
        }
        *persisted = (*persisted).max(snap_seq);
        self.persisted_seq_hint.store(*persisted, Ordering::Release);
        Ok(())
    }
}

/// Thread-safe, atomically-persisted map of length-prefixed `(control_sni, node_id, sni_label)` -> `last_accepted_epoch`.
///
/// Separates nanosecond in-memory state updates from serialized disk flushes (`persist_seq`) and
/// provides async `spawn_blocking` entrypoints so Tokio worker threads never block on disk fsync.
#[derive(Clone)]
pub struct EpochStore {
    inner: Arc<EpochStoreInner>,
}

impl EpochStore {
    pub fn open(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let map = load_map(&path).unwrap_or_default();
        Self {
            inner: Arc::new(EpochStoreInner {
                path,
                state: Mutex::new(EpochState {
                    map,
                    pending_keep: BTreeMap::new(),
                    seq: 0,
                }),
                persist_seq: Mutex::new(0),
                async_persist_gate: tokio::sync::Mutex::new(()),
                persisted_seq_hint: AtomicU64::new(0),
            }),
        }
    }

    /// Injective length-prefixed tuple encoding immune to `|` delimiter collisions.
    pub fn key(control_sni: &str, node_id: &str, sni_label: &str) -> String {
        format!(
            "{}:{control_sni}|{}:{node_id}|{sni_label}",
            control_sni.len(),
            node_id.len()
        )
    }

    fn legacy_key(control_sni: &str, node_id: &str, sni_label: &str) -> String {
        format!("{control_sni}|{node_id}|{sni_label}")
    }

    pub fn get(&self, control_sni: &str, node_id: &str, sni_label: &str) -> u64 {
        let k = Self::key(control_sni, node_id, sni_label);
        let st = lock_or_recover(&self.inner.state);
        st.map
            .get(&k)
            .or_else(|| {
                st.map
                    .get(&Self::legacy_key(control_sni, node_id, sni_label))
            })
            .copied()
            .unwrap_or(0)
    }

    /// Record `epoch` iff it strictly advances the stored value, then atomically persist to disk.
    pub fn record(
        &self,
        control_sni: &str,
        node_id: &str,
        sni_label: &str,
        epoch: u64,
    ) -> Result<()> {
        let Some(seq) = self
            .inner
            .stage_record(control_sni, node_id, sni_label, epoch)
        else {
            return Ok(());
        };
        self.inner.flush_to_seq(seq)
    }

    async fn flush_to_seq_async(&self, seq: u64) -> Result<()> {
        if self.inner.persisted_seq_hint.load(Ordering::Acquire) >= seq {
            return Ok(());
        }
        let _gate = self.inner.async_persist_gate.lock().await;
        if self.inner.persisted_seq_hint.load(Ordering::Acquire) >= seq {
            return Ok(());
        }
        let inner = Arc::clone(&self.inner);
        tokio::task::spawn_blocking(move || inner.flush_to_seq(seq))
            .await
            .context("epoch store blocking persistence task panicked")?
    }

    /// Async variant of [`Self::record`] offloading atomic disk persistence to `spawn_blocking`.
    pub async fn record_async(
        &self,
        control_sni: &str,
        node_id: &str,
        sni_label: &str,
        epoch: u64,
    ) -> Result<()> {
        let Some(seq) = self
            .inner
            .stage_record(control_sni, node_id, sni_label, epoch)
        else {
            return Ok(());
        };
        self.flush_to_seq_async(seq).await
    }

    /// Resynchronize the stored epoch hint to an authenticated `reach-relay` `409` `current_epoch`
    /// (including `0` after a `reach-relay` restart or node revoke + re-enrollment) so the host
    /// never deadlocks trying `saved_epoch + 1` against a fresh `current_epoch == 0` router.
    pub fn sync_server_epoch(
        &self,
        control_sni: &str,
        node_id: &str,
        sni_label: &str,
        server_epoch: u64,
    ) -> Result<()> {
        let Some(seq) = self
            .inner
            .stage_sync(control_sni, node_id, sni_label, server_epoch)
        else {
            return Ok(());
        };
        self.inner.flush_to_seq(seq)
    }

    /// Async variant of [`Self::sync_server_epoch`] offloading disk persistence to `spawn_blocking`.
    pub async fn sync_server_epoch_async(
        &self,
        control_sni: &str,
        node_id: &str,
        sni_label: &str,
        server_epoch: u64,
    ) -> Result<()> {
        let Some(seq) = self
            .inner
            .stage_sync(control_sni, node_id, sni_label, server_epoch)
        else {
            return Ok(());
        };
        self.flush_to_seq_async(seq).await
    }
}

fn persist_map(
    path: &Path,
    map: &mut BTreeMap<String, u64>,
    pending_keep: &BTreeMap<String, u64>,
) -> Result<()> {
    let mut bytes = serde_json::to_vec_pretty(&*map).context("failed to serialize relay epochs")?;
    while (bytes.len() as u64) > MAX_EPOCHS_FILE_BYTES && map.len() > 1 {
        if !evict_lowest(map, None, pending_keep) {
            break;
        }
        bytes = serde_json::to_vec_pretty(&*map).context("failed to serialize relay epochs")?;
    }
    write_file_atomic(path, &bytes, true)
}

fn evict_lowest(
    map: &mut BTreeMap<String, u64>,
    current_key: Option<&str>,
    pending_keep: &BTreeMap<String, u64>,
) -> bool {
    let evict_key = map
        .iter()
        .filter(|(ek, _)| {
            Some(ek.as_str()) != current_key && !pending_keep.contains_key(ek.as_str())
        })
        .min_by_key(|(_, v)| **v)
        .map(|(ek, _)| ek.clone())
        .or_else(|| {
            map.iter()
                .filter(|(ek, _)| Some(ek.as_str()) != current_key)
                .min_by_key(|(_, v)| **v)
                .map(|(ek, _)| ek.clone())
        });
    match evict_key {
        Some(ek) => map.remove(&ek).is_some(),
        None => false,
    }
}

fn load_map(path: &Path) -> Option<BTreeMap<String, u64>> {
    if matches!(
        fs::symlink_metadata(path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound
    ) {
        return Some(BTreeMap::new());
    }
    let (bytes, _) =
        read_regular_file_bounded(path, true, MAX_EPOCHS_FILE_BYTES, "relay epochs").ok()?;
    serde_json::from_slice(&bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn epoch_store_persists_monotonically_reloads_and_avoids_key_collisions() {
        let dir = std::env::temp_dir().join(format!(
            "reach-epoch-store-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("relay-epochs.json");

        assert_ne!(
            EpochStore::key("a|b", "c", "s"),
            EpochStore::key("a", "b|c", "s")
        );

        let store = EpochStore::open(&path);
        assert_eq!(store.get("ctrl.test", "n1", "n1.test"), 0);
        store.record("ctrl.test", "n1", "n1.test", 5).unwrap();
        assert_eq!(store.get("ctrl.test", "n1", "n1.test"), 5);
        // Regressing epoch is ignored.
        store.record("ctrl.test", "n1", "n1.test", 3).unwrap();
        assert_eq!(store.get("ctrl.test", "n1", "n1.test"), 5);

        let reopened = EpochStore::open(&path);
        assert_eq!(reopened.get("ctrl.test", "n1", "n1.test"), 5);

        // Authenticated server restart (current_epoch == 0) resets persisted hint cleanly.
        reopened
            .sync_server_epoch("ctrl.test", "n1", "n1.test", 0)
            .unwrap();
        assert_eq!(reopened.get("ctrl.test", "n1", "n1.test"), 0);
        let after_reset = EpochStore::open(&path);
        assert_eq!(after_reset.get("ctrl.test", "n1", "n1.test"), 0);
        after_reset
            .sync_server_epoch("ctrl.test", "n1", "n1.test", 2)
            .unwrap();
        assert_eq!(EpochStore::open(&path).get("ctrl.test", "n1", "n1.test"), 2);

        // Transient disk persistence failure must NOT suppress retrying the same epoch!
        let blocked_dir = dir.join("blocked-parent");
        fs::write(&blocked_dir, b"regular-file-blocking-mkdir").unwrap();
        let blocked_path = blocked_dir.join("relay-epochs.json");
        let retry_store = EpochStore::open(&blocked_path);
        assert!(
            retry_store.record("ctrl.test", "n1", "n1.test", 7).is_err(),
            "first write must fail while parent is a regular file"
        );
        fs::remove_file(&blocked_dir).unwrap();
        retry_store
            .record("ctrl.test", "n1", "n1.test", 7)
            .expect("retry with identical epoch must flush unpersisted state once disk recovers");
        assert_eq!(
            EpochStore::open(&blocked_path).get("ctrl.test", "n1", "n1.test"),
            7
        );

        let _ = fs::remove_dir_all(&dir);
    }
}

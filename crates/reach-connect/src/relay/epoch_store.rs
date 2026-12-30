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
    sync::Mutex,
};

const MAX_EPOCHS_FILE_BYTES: u64 = 64 * 1024;
const MAX_STORED_KEYS: usize = 256;

/// Thread-safe, atomically-persisted map of length-prefixed `(control_sni, node_id, sni_label)` -> `last_accepted_epoch`.
pub struct EpochStore {
    path: PathBuf,
    entries: Mutex<BTreeMap<String, u64>>,
}

impl EpochStore {
    pub fn open(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let entries = load_map(&path).unwrap_or_default();
        Self {
            path,
            entries: Mutex::new(entries),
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
        let map = lock_or_recover(&self.entries);
        map.get(&k)
            .or_else(|| map.get(&Self::legacy_key(control_sni, node_id, sni_label)))
            .copied()
            .unwrap_or(0)
    }

    /// Record `epoch` iff it strictly advances the stored value, then atomically persist to disk
    /// while holding the store lock so concurrent callers cannot regress on-disk state.
    pub fn record(
        &self,
        control_sni: &str,
        node_id: &str,
        sni_label: &str,
        epoch: u64,
    ) -> Result<()> {
        if epoch == 0 {
            return Ok(());
        }
        let k = Self::key(control_sni, node_id, sni_label);
        let legacy = Self::legacy_key(control_sni, node_id, sni_label);
        let mut map = lock_or_recover(&self.entries);
        let cur = map
            .get(&k)
            .copied()
            .unwrap_or(0)
            .max(map.get(&legacy).copied().unwrap_or(0));
        if epoch <= cur {
            return Ok(());
        }
        map.remove(&legacy);
        if !map.contains_key(&k) && map.len() >= MAX_STORED_KEYS {
            evict_lowest(&mut map, Some(&k));
        }
        map.insert(k.clone(), epoch);
        persist_map(&self.path, &mut map, Some(&k))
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
        let k = Self::key(control_sni, node_id, sni_label);
        let legacy = Self::legacy_key(control_sni, node_id, sni_label);
        let mut map = lock_or_recover(&self.entries);
        if server_epoch == 0 {
            let removed_k = map.remove(&k).is_some();
            let removed_legacy = map.remove(&legacy).is_some();
            if !removed_k && !removed_legacy {
                return Ok(());
            }
            return persist_map(&self.path, &mut map, None);
        }
        if map.get(&k) == Some(&server_epoch) && !map.contains_key(&legacy) {
            return Ok(());
        }
        map.remove(&legacy);
        if !map.contains_key(&k) && map.len() >= MAX_STORED_KEYS {
            evict_lowest(&mut map, Some(&k));
        }
        map.insert(k.clone(), server_epoch);
        persist_map(&self.path, &mut map, Some(&k))
    }
}

fn persist_map(path: &Path, map: &mut BTreeMap<String, u64>, keep_key: Option<&str>) -> Result<()> {
    let mut bytes = serde_json::to_vec_pretty(&*map).context("failed to serialize relay epochs")?;
    while (bytes.len() as u64) > MAX_EPOCHS_FILE_BYTES && map.len() > 1 {
        if !evict_lowest(map, keep_key) {
            break;
        }
        bytes = serde_json::to_vec_pretty(&*map).context("failed to serialize relay epochs")?;
    }
    write_file_atomic(path, &bytes, true)
}

fn evict_lowest(map: &mut BTreeMap<String, u64>, keep_key: Option<&str>) -> bool {
    let evict_key = map
        .iter()
        .filter(|(ek, _)| Some(ek.as_str()) != keep_key)
        .min_by_key(|(_, v)| **v)
        .map(|(ek, _)| ek.clone());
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
        let _ = fs::remove_dir_all(&dir);
    }
}

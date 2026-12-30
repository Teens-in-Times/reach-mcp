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

/// Thread-safe, atomically-persisted map of `(control_sni|node_id|sni_label) -> last_accepted_epoch`.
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

    pub fn key(control_sni: &str, node_id: &str, sni_label: &str) -> String {
        format!("{control_sni}|{node_id}|{sni_label}")
    }

    pub fn get(&self, control_sni: &str, node_id: &str, sni_label: &str) -> u64 {
        let k = Self::key(control_sni, node_id, sni_label);
        lock_or_recover(&self.entries).get(&k).copied().unwrap_or(0)
    }

    /// Record `epoch` iff it strictly advances the stored value, then atomically persist to disk.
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
        let snapshot = {
            let mut map = lock_or_recover(&self.entries);
            let cur = map.get(&k).copied().unwrap_or(0);
            if epoch <= cur {
                return Ok(());
            }
            if !map.contains_key(&k) && map.len() >= MAX_STORED_KEYS {
                // Evict lowest-epoch entry to keep file strictly bounded.
                if let Some(evict_key) = map
                    .iter()
                    .min_by_key(|(_, v)| **v)
                    .map(|(ek, _)| ek.clone())
                {
                    map.remove(&evict_key);
                }
            }
            map.insert(k, epoch);
            map.clone()
        };
        let bytes =
            serde_json::to_vec_pretty(&snapshot).context("failed to serialize relay epochs")?;
        write_file_atomic(&self.path, &bytes, true)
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
    fn epoch_store_persists_monotonically_and_reloads() {
        let dir = std::env::temp_dir().join(format!(
            "reach-epoch-store-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("relay-epochs.json");

        let store = EpochStore::open(&path);
        assert_eq!(store.get("ctrl.test", "n1", "n1.test"), 0);
        store.record("ctrl.test", "n1", "n1.test", 5).unwrap();
        assert_eq!(store.get("ctrl.test", "n1", "n1.test"), 5);
        // Regressing epoch is ignored.
        store.record("ctrl.test", "n1", "n1.test", 3).unwrap();
        assert_eq!(store.get("ctrl.test", "n1", "n1.test"), 5);

        let reopened = EpochStore::open(&path);
        assert_eq!(reopened.get("ctrl.test", "n1", "n1.test"), 5);
        let _ = fs::remove_dir_all(&dir);
    }
}

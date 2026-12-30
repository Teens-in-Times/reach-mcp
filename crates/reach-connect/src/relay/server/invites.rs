//! One-time hashed invite token store and node revocation helpers for `reach-relay`.
//!
//! Security & concurrency guarantees:
//! - Only SHA-256 digests of invite tokens are ever persisted to `invites.json` (`0600` atomic write).
//! - All read-modify-write operations across `invites.json` and `nodes.json` (both in-process
//!   `consume_and_enroll` and separate CLI processes `reach-relay invite` / `reach-relay revoke`)
//!   are serialized by an OS-level exclusive advisory lock (`fs2::FileExt::lock_exclusive`) on
//!   a sibling `.relay-state.lock` file so revoked nodes can never be resurrected and invites
//!   cannot be lost across processes.
//! - Rejects Windows reserved device names and enforces case-insensitive uniqueness for `node_id`
//!   so mixed-case names can never overwrite another node's `.pub` file on Windows/macOS.

use anyhow::{Context, Result, bail, ensure};
use fs2::FileExt as _;
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    path::{Path, PathBuf},
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

use crate::{
    crypto::{
        ct_eq, decode_sha256_hex, ed25519_validate_public_key, hex_decode_fixed, hex_encode,
        random_bytes, sha256,
    },
    fs_util::{open_regular_file_checked, read_regular_file_bounded, write_file_atomic},
    relay::{proto::EnrollFrame, server::sni::validate_sni_hostname},
    sync_util::lock_or_recover,
};

const MAX_INVITES_FILE_BYTES: u64 = 256 * 1024;
const MAX_NODES_FILE_BYTES: u64 = 2 * 1024 * 1024;
const MAX_ACTIVE_INVITES: usize = 256;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct InviteFile {
    invites: Vec<InviteRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InviteRecord {
    pub node_id: String,
    pub sni_label: String,
    pub token_sha256: String,
    pub created_at_unix: u64,
    pub expires_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumed_at_unix: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MutableNodesFile {
    nodes: Vec<serde_json::Value>,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Cross-process RAII exclusive advisory lock serializing `invites.json` and `nodes.json` edits.
struct CrossProcessStateLock {
    file: File,
}

impl CrossProcessStateLock {
    fn acquire(nodes_path: &Path) -> Result<Self> {
        let base_dir = nodes_path.parent().unwrap_or_else(|| Path::new("."));
        if !base_dir.as_os_str().is_empty() {
            fs::create_dir_all(base_dir).with_context(|| {
                format!(
                    "failed to create relay state directory '{}'",
                    base_dir.display()
                )
            })?;
        }
        let lock_path = base_dir.join(".relay-state.lock");
        let mut opts = fs::OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let (file, _) =
            open_regular_file_checked(&lock_path, &mut opts, true, true, "relay state lock")?;
        file.lock_exclusive().with_context(|| {
            format!("failed to acquire exclusive lock '{}'", lock_path.display())
        })?;
        Ok(Self { file })
    }
}

impl Drop for CrossProcessStateLock {
    fn drop(&mut self) {
        let _ = fs2::FileExt::unlock(&self.file);
    }
}

/// Validate a safe `node_id` suitable for filenames (`<node_id>.pub`) and `nodes.json` keys.
pub fn validate_invite_node_id(node_id: &str) -> Result<()> {
    ensure!(
        !node_id.is_empty() && node_id.len() <= 64,
        "node_id must be 1..=64 ASCII characters"
    );
    ensure!(
        node_id != "." && node_id != "..",
        "node_id cannot be '.' or '..'"
    );
    ensure!(!node_id.ends_with('.'), "node_id cannot end with '.'");
    ensure!(
        node_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
        "node_id '{}' may contain only [a-zA-Z0-9._-]",
        node_id
    );
    ensure!(
        !crate::sanitize::is_windows_reserved_device_name(node_id),
        "node_id '{node_id}' uses a reserved OS device name"
    );
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileMetadataStamp {
    modified: Option<SystemTime>,
    len: u64,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    ctime: i64,
    #[cfg(unix)]
    ctime_nsec: i64,
    #[cfg(windows)]
    creation_time: u64,
    #[cfg(windows)]
    last_write_time: u64,
}

impl FileMetadataStamp {
    fn from_metadata(meta: &fs::Metadata) -> Self {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt as _;
        #[cfg(windows)]
        use std::os::windows::fs::MetadataExt as _;

        Self {
            modified: meta.modified().ok(),
            len: meta.len(),
            #[cfg(unix)]
            dev: meta.dev(),
            #[cfg(unix)]
            ino: meta.ino(),
            #[cfg(unix)]
            ctime: meta.ctime(),
            #[cfg(unix)]
            ctime_nsec: meta.ctime_nsec(),
            #[cfg(windows)]
            creation_time: meta.creation_time(),
            #[cfg(windows)]
            last_write_time: meta.last_write_time(),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct InviteFileHint {
    stamp: FileMetadataStamp,
    max_active_expires_at_unix: Option<u64>,
}

/// Thread-safe, cross-process-locked on-disk invite & node enrollment store bound to `(invites.json, nodes.json)`.
pub struct InviteStore {
    invites_path: PathBuf,
    nodes_path: PathBuf,
    io_lock: Mutex<()>,
    hint: Mutex<Option<InviteFileHint>>,
}

impl InviteStore {
    pub fn new(invites_path: impl Into<PathBuf>, nodes_path: impl Into<PathBuf>) -> Self {
        Self {
            invites_path: invites_path.into(),
            nodes_path: nodes_path.into(),
            io_lock: Mutex::new(()),
            hint: Mutex::new(None),
        }
    }

    pub fn default_path_for_nodes(nodes_path: &Path) -> PathBuf {
        nodes_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("invites.json")
    }

    pub fn invites_path(&self) -> &Path {
        &self.invites_path
    }

    pub fn nodes_path(&self) -> &Path {
        &self.nodes_path
    }

    /// Lightweight metadata check for `invites.json` presence.
    pub fn has_invites_file(&self) -> bool {
        fs::symlink_metadata(&self.invites_path).is_ok()
    }

    /// O(1) fast-reject gate for unauthenticated `EnrollFrame`s: avoids `spawn_blocking`,
    /// `.relay-state.lock` contention, and JSON disk reads whenever `invites.json` is absent
    /// or unchanged on disk with zero unconsumed, non-expired invites remaining.
    pub fn may_have_active_invites(&self) -> bool {
        let Ok(meta) = fs::symlink_metadata(&self.invites_path) else {
            *lock_or_recover(&self.hint) = None;
            return false;
        };
        let stamp = FileMetadataStamp::from_metadata(&meta);
        let guard = lock_or_recover(&self.hint);
        if let Some(cached) = *guard
            && cached.stamp == stamp
        {
            return cached
                .max_active_expires_at_unix
                .is_some_and(|max_exp| max_exp > now_unix());
        }
        true
    }

    fn refresh_hint_from_loaded(&self, inv_file: &InviteFile, now: u64) {
        let max_active_expires_at_unix = inv_file
            .invites
            .iter()
            .filter(|r| r.consumed_at_unix.is_none() && r.expires_at_unix > now)
            .map(|r| r.expires_at_unix)
            .max();
        if let Ok(meta) = fs::symlink_metadata(&self.invites_path) {
            *lock_or_recover(&self.hint) = Some(InviteFileHint {
                stamp: FileMetadataStamp::from_metadata(&meta),
                max_active_expires_at_unix,
            });
        } else {
            *lock_or_recover(&self.hint) = None;
        }
    }

    pub fn create_invite(
        &self,
        node_id: &str,
        raw_sni_label: &str,
        ttl_secs: u64,
    ) -> Result<(String, String, u64)> {
        validate_invite_node_id(node_id)?;
        let sni_label = validate_sni_hostname(raw_sni_label)?;
        ensure!(ttl_secs > 0, "invite TTL must be positive");
        let _mem_guard = lock_or_recover(&self.io_lock);
        let _file_lock = CrossProcessStateLock::acquire(&self.nodes_path)?;

        let now = now_unix();
        let expires_at_unix = now.saturating_add(ttl_secs);

        let nodes = load_mutable_nodes(&self.nodes_path)?;
        ensure!(
            !node_or_sni_exists(&nodes, node_id, &sni_label),
            "node_id '{node_id}' or sni_label '{sni_label}' is already enrolled in {}",
            self.nodes_path.display()
        );

        let mut inv_file = load_invite_file(&self.invites_path)?;
        inv_file
            .invites
            .retain(|r| r.consumed_at_unix.is_none() && r.expires_at_unix > now);
        ensure!(
            !inv_file.invites.iter().any(|r| {
                r.node_id.eq_ignore_ascii_case(node_id)
                    || r.sni_label.eq_ignore_ascii_case(&sni_label)
            }),
            "an active invite already exists for node_id '{node_id}' or sni_label '{sni_label}'"
        );
        ensure!(
            inv_file.invites.len() < MAX_ACTIVE_INVITES,
            "active invite limit ({MAX_ACTIVE_INVITES}) reached"
        );

        let token_bytes = random_bytes::<32>()?;
        let token_hex = hex_encode(&token_bytes);
        let token_sha256 = hex_encode(&sha256(token_hex.as_bytes()));
        inv_file.invites.push(InviteRecord {
            node_id: node_id.to_owned(),
            sni_label: sni_label.clone(),
            token_sha256,
            created_at_unix: now,
            expires_at_unix,
            consumed_at_unix: None,
        });
        save_invite_file(&self.invites_path, &inv_file)?;
        self.refresh_hint_from_loaded(&inv_file, now);
        Ok((token_hex, sni_label, expires_at_unix))
    }

    pub fn consume_and_enroll(&self, frame: &EnrollFrame) -> Result<(String, String)> {
        ensure!(frame.v == 1, "unsupported enroll frame version");
        ensure!(frame.op == "enroll", "invalid enroll op");
        validate_invite_node_id(&frame.node_id)?;
        let sni_label = validate_sni_hostname(&frame.sni_label)?;
        let pub_bytes = hex_decode_fixed::<32>(frame.public_key_hex.trim())
            .context("public_key_hex must be 64 hex characters (32-byte Ed25519 public key)")?;
        ed25519_validate_public_key(&pub_bytes)
            .context("invalid Ed25519 public key in enroll frame")?;

        let _mem_guard = lock_or_recover(&self.io_lock);
        let _file_lock = CrossProcessStateLock::acquire(&self.nodes_path)?;
        let now = now_unix();
        let mut inv_file = load_invite_file(&self.invites_path)?;
        let provided_hash = sha256(frame.invite_token.trim().as_bytes());

        let mut matched_idx: Option<usize> = None;
        for (idx, rec) in inv_file.invites.iter().enumerate() {
            let hash_matches = decode_sha256_hex(&rec.token_sha256)
                .map(|stored| ct_eq(&stored, &provided_hash))
                .unwrap_or(false);
            if hash_matches
                && rec.consumed_at_unix.is_none()
                && rec.expires_at_unix > now
                && rec.node_id == frame.node_id
                && rec.sni_label == sni_label
            {
                matched_idx = Some(idx);
            }
        }
        let Some(idx) = matched_idx else {
            self.refresh_hint_from_loaded(&inv_file, now);
            bail!("invalid, expired, or already-used invite token");
        };

        let mut nodes = load_mutable_nodes(&self.nodes_path)?;
        ensure!(
            !node_or_sni_exists(&nodes, &frame.node_id, &sni_label),
            "node_id '{}' or sni_label '{sni_label}' is already enrolled",
            frame.node_id
        );

        let base_dir = self.nodes_path.parent().unwrap_or_else(|| Path::new("."));
        let pub_rel = format!("enrolled-keys/{}.pub", frame.node_id.to_ascii_lowercase());
        let pub_path = base_dir.join(&pub_rel);
        let prev_pub = fs::read(&pub_path).ok();
        let pub_existed = prev_pub.is_some() || fs::symlink_metadata(&pub_path).is_ok();
        let pub_content = format!("{}\n", hex_encode(&pub_bytes));
        write_file_atomic(&pub_path, pub_content.as_bytes(), true)
            .with_context(|| format!("failed to write enrolled key '{}'", pub_path.display()))?;

        let prev_nodes = nodes.clone();
        nodes.nodes.push(serde_json::json!({
            "node_id": frame.node_id,
            "sni_label": sni_label,
            "auth": "ed25519",
            "key_file": pub_rel,
        }));
        if let Err(err) = save_mutable_nodes(&self.nodes_path, &nodes) {
            if let Some(prev) = &prev_pub {
                let _ = write_file_atomic(&pub_path, prev, true);
            } else if !pub_existed {
                let _ = fs::remove_file(&pub_path);
            }
            return Err(err);
        }

        inv_file.invites[idx].consumed_at_unix = Some(now);
        if let Err(err) = save_invite_file(&self.invites_path, &inv_file) {
            let _ = save_mutable_nodes(&self.nodes_path, &prev_nodes);
            if let Some(prev) = &prev_pub {
                let _ = write_file_atomic(&pub_path, prev, true);
            } else if !pub_existed {
                let _ = fs::remove_file(&pub_path);
            }
            return Err(err);
        }
        self.refresh_hint_from_loaded(&inv_file, now);

        Ok((frame.node_id.clone(), sni_label))
    }

    /// Revoke `node_id` (case-insensitively) across both `nodes.json` and unconsumed entries in
    /// `invites.json` under the shared cross-process state lock.
    /// Returns `(removed_enrolled_node, removed_pending_invite)`.
    pub fn revoke_node_or_invite(&self, node_id: &str) -> Result<(bool, bool)> {
        validate_invite_node_id(node_id)?;
        let _mem_guard = lock_or_recover(&self.io_lock);
        let _file_lock = CrossProcessStateLock::acquire(&self.nodes_path)?;

        let mut removed_node = false;
        if fs::symlink_metadata(&self.nodes_path).is_ok() {
            let mut nodes = load_mutable_nodes(&self.nodes_path)?;
            let removed_entries = retain_without_node(&mut nodes, node_id);
            if !removed_entries.is_empty() {
                save_mutable_nodes(&self.nodes_path, &nodes)?;
                cleanup_enrolled_key_files(&self.nodes_path, &removed_entries);
                removed_node = true;
            }
        }

        let mut removed_invite = false;
        if fs::symlink_metadata(&self.invites_path).is_ok() {
            let mut inv_file = load_invite_file(&self.invites_path)?;
            let before = inv_file.invites.len();
            inv_file
                .invites
                .retain(|rec| !rec.node_id.eq_ignore_ascii_case(node_id));
            if inv_file.invites.len() < before {
                save_invite_file(&self.invites_path, &inv_file)?;
                removed_invite = true;
            }
            self.refresh_hint_from_loaded(&inv_file, now_unix());
        }

        Ok((removed_node, removed_invite))
    }
}

pub fn revoke_node_in_file(nodes_path: &Path, node_id: &str) -> Result<bool> {
    validate_invite_node_id(node_id)?;
    let _file_lock = CrossProcessStateLock::acquire(nodes_path)?;
    let mut nodes = load_mutable_nodes(nodes_path)?;
    let removed_entries = retain_without_node(&mut nodes, node_id);
    if removed_entries.is_empty() {
        return Ok(false);
    }
    save_mutable_nodes(nodes_path, &nodes)?;
    cleanup_enrolled_key_files(nodes_path, &removed_entries);
    Ok(true)
}

fn retain_without_node(nodes: &mut MutableNodesFile, node_id: &str) -> Vec<serde_json::Value> {
    let mut removed = Vec::new();
    let mut kept = Vec::with_capacity(nodes.nodes.len());
    for entry in nodes.nodes.drain(..) {
        let matches = entry
            .get("node_id")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|existing| existing.eq_ignore_ascii_case(node_id));
        if matches {
            removed.push(entry);
        } else {
            kept.push(entry);
        }
    }
    nodes.nodes = kept;
    removed
}

fn cleanup_enrolled_key_files(nodes_path: &Path, removed_entries: &[serde_json::Value]) {
    let base_dir = nodes_path.parent().unwrap_or_else(|| Path::new("."));
    for entry in removed_entries {
        if let Some(kf) = entry.get("key_file").and_then(serde_json::Value::as_str)
            && let Some(file_name) = kf.strip_prefix("enrolled-keys/")
            && !file_name.is_empty()
            && !file_name.contains(['/', '\\'])
            && file_name != "."
            && file_name != ".."
        {
            let _ = fs::remove_file(base_dir.join("enrolled-keys").join(file_name));
        }
    }
}

fn node_or_sni_exists(nodes: &MutableNodesFile, node_id: &str, sni_label: &str) -> bool {
    nodes.nodes.iter().any(|entry| {
        let same_id = entry
            .get("node_id")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|existing| existing.eq_ignore_ascii_case(node_id));
        let same_sni = entry
            .get("sni_label")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|s| s.eq_ignore_ascii_case(sni_label));
        same_id || same_sni
    })
}

fn load_invite_file(path: &Path) -> Result<InviteFile> {
    if matches!(
        fs::symlink_metadata(path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound
    ) {
        return Ok(InviteFile {
            invites: Vec::new(),
        });
    }
    let (bytes, _) = read_regular_file_bounded(path, true, MAX_INVITES_FILE_BYTES, "invites file")?;
    serde_json::from_slice(&bytes)
        .with_context(|| format!("failed to parse invites file '{}'", path.display()))
}

fn save_invite_file(path: &Path, data: &InviteFile) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(data).context("failed to serialize invites file")?;
    write_file_atomic(path, &bytes, true)
}

fn load_mutable_nodes(path: &Path) -> Result<MutableNodesFile> {
    if matches!(
        fs::symlink_metadata(path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound
    ) {
        return Ok(MutableNodesFile { nodes: Vec::new() });
    }
    let (bytes, _) = read_regular_file_bounded(path, true, MAX_NODES_FILE_BYTES, "nodes.json")?;
    serde_json::from_slice(&bytes)
        .with_context(|| format!("failed to parse nodes registry '{}'", path.display()))
}

fn save_mutable_nodes(path: &Path, data: &MutableNodesFile) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(data).context("failed to serialize nodes registry")?;
    write_file_atomic(path, &bytes, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relay::server::auth::NodeRegistry;
    use ring::{
        rand::SystemRandom,
        signature::{Ed25519KeyPair, KeyPair},
    };
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "reach-relay-invites-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn invite_rejects_windows_reserved_names_and_case_collisions() {
        assert!(validate_invite_node_id("CON").is_err());
        assert!(validate_invite_node_id("nul.txt").is_err());
        assert!(validate_invite_node_id("com1").is_err());
        assert!(validate_invite_node_id("alice.").is_err());
        assert!(validate_invite_node_id("alice-1").is_ok());

        let dir = temp_dir("case-collision");
        let nodes_path = dir.join("nodes.json");
        let invites_path = dir.join("invites.json");
        fs::write(&nodes_path, r#"{"nodes":[]}"#).unwrap();
        let store = InviteStore::new(&invites_path, &nodes_path);
        assert!(!store.has_invites_file());
        let _ = store
            .create_invite("Alice", "alice.reach.internal", 600)
            .unwrap();
        assert!(store.has_invites_file());
        assert!(
            store
                .create_invite("alice", "other.reach.internal", 600)
                .is_err()
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn invite_create_enroll_replay_reject_and_revoke_lifecycle() {
        let dir = temp_dir("lifecycle");
        let nodes_path = dir.join("nodes.json");
        let invites_path = dir.join("invites.json");
        fs::write(&nodes_path, r#"{"nodes":[]}"#).unwrap();

        let store = InviteStore::new(&invites_path, &nodes_path);
        let (token, sni, _exp) = store
            .create_invite("alice", "alice.reach.internal", 3600)
            .unwrap();
        assert_eq!(sni, "alice.reach.internal");

        let on_disk = fs::read_to_string(&invites_path).unwrap();
        assert!(!on_disk.contains(&token));

        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pub_hex = hex_encode(kp.public_key().as_ref());

        let frame = EnrollFrame {
            v: 1,
            op: "enroll".to_owned(),
            invite_token: token.clone(),
            node_id: "alice".to_owned(),
            sni_label: "alice.reach.internal".to_owned(),
            public_key_hex: pub_hex,
        };
        assert!(store.may_have_active_invites());
        let (id, enrolled_sni) = store.consume_and_enroll(&frame).unwrap();
        assert_eq!(id, "alice");
        assert_eq!(enrolled_sni, "alice.reach.internal");
        // Once the sole invite is consumed, in-memory hint must fast-reject without disk reads!
        assert!(!store.may_have_active_invites());
        assert!(store.consume_and_enroll(&frame).is_err());

        let enrolled_pub = dir.join("enrolled-keys").join("alice.pub");
        assert!(enrolled_pub.is_file());
        let reg = NodeRegistry::load_file(&nodes_path).unwrap();
        assert!(reg.contains_sni("alice.reach.internal"));

        assert!(revoke_node_in_file(&nodes_path, "ALICE").unwrap());
        assert!(
            !enrolled_pub.exists(),
            "revoking an enrolled node must clean up its enrolled-keys/<node>.pub file"
        );
        assert!(!revoke_node_in_file(&nodes_path, "alice").unwrap());
        let reg2 = NodeRegistry::load_file(&nodes_path).unwrap();
        assert!(!reg2.contains_sni("alice.reach.internal"));

        let (pending_tok, _, _) = store
            .create_invite("bob", "bob.reach.internal", 3600)
            .unwrap();
        assert_eq!(
            store.revoke_node_or_invite("BOB").unwrap(),
            (false, true),
            "pending invite must be revocable prior to join"
        );
        let bob_frame = EnrollFrame {
            v: 1,
            op: "enroll".to_owned(),
            invite_token: pending_tok,
            node_id: "bob".to_owned(),
            sni_label: "bob.reach.internal".to_owned(),
            public_key_hex: hex_encode(kp.public_key().as_ref()),
        };
        assert!(
            store.consume_and_enroll(&bob_frame).is_err(),
            "revoked pending invite token must be rejected"
        );
        assert!(!store.may_have_active_invites());

        // Cross-process InviteStore writing a new invite invalidates the server store's cached negative hint.
        let cli_store = InviteStore::new(&invites_path, &nodes_path);
        let _ = cli_store
            .create_invite("carol", "carol.reach.internal", 3600)
            .unwrap();
        assert!(store.may_have_active_invites());

        let _ = fs::remove_dir_all(&dir);
    }
}

//! Server-side node registry and control-plane authentication verifier.

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
};

use crate::{
    relay::{
        proto::{AuthAlgorithm, AuthFrame, ServerAuthKey, verify_auth_frame},
        server::sni::validate_sni_hostname,
    },
    tls::cert::{FileFingerprint, read_canonical_file},
};

#[derive(Debug, Deserialize)]
struct NodesFile {
    nodes: Vec<NodeConfigEntry>,
}

#[derive(Debug, Deserialize)]
struct NodeKeyEntry {
    auth: AuthAlgorithm,
    key_file: PathBuf,
}

#[derive(Debug, Deserialize)]
struct NodeConfigEntry {
    node_id: String,
    sni_label: String,
    #[serde(default)]
    auth: Option<AuthAlgorithm>,
    #[serde(default)]
    key_file: Option<PathBuf>,
    #[serde(default)]
    keys: Option<Vec<NodeKeyEntry>>,
}

#[derive(Clone)]
struct RegisteredNode {
    sni_label: String,
    keys: Vec<ServerAuthKey>,
}

fn resolve_key_path(base_dir: &Path, key_file: &Path) -> PathBuf {
    if key_file.is_absolute() {
        key_file.to_path_buf()
    } else {
        base_dir.join(key_file)
    }
}

fn extract_node_key_specs(entry: &NodeConfigEntry) -> Result<Vec<(AuthAlgorithm, &Path)>> {
    match (&entry.keys, entry.auth, &entry.key_file) {
        (Some(_), Some(_), _) | (Some(_), _, Some(_)) => {
            anyhow::bail!(
                "node '{}' must specify either single (auth, key_file) or keys, not both",
                entry.node_id
            );
        }
        (Some(keys), None, None) => {
            ensure!(
                (1..=2).contains(&keys.len()),
                "node '{}' keys must contain 1 or 2 entries, got {}",
                entry.node_id,
                keys.len()
            );
            Ok(keys
                .iter()
                .map(|k| (k.auth, k.key_file.as_path()))
                .collect())
        }
        (None, Some(auth), Some(key_file)) => Ok(vec![(auth, key_file.as_path())]),
        (None, _, _) => {
            anyhow::bail!(
                "node '{}' must specify either (auth, key_file) or keys",
                entry.node_id
            );
        }
    }
}

#[derive(Clone)]
pub struct NodeRegistry {
    nodes: HashMap<String, RegisteredNode>,
    registered_snis: HashSet<String>,
}

impl NodeRegistry {
    pub fn load_file(path: &Path) -> Result<Self> {
        let (registry, _fps) = Self::load_file_with_fingerprints(path)?;
        Ok(registry)
    }

    pub(crate) fn load_file_with_fingerprints(path: &Path) -> Result<(Self, Vec<FileFingerprint>)> {
        let (raw_bytes, file_fp) = read_canonical_file(path)
            .with_context(|| format!("failed to read nodes registry '{}'", path.display()))?;
        let raw = std::str::from_utf8(&raw_bytes)
            .with_context(|| format!("nodes registry '{}' is not valid UTF-8", path.display()))?;
        let parsed: NodesFile = serde_json::from_str(raw)
            .with_context(|| format!("failed to parse nodes registry '{}'", path.display()))?;
        let base_dir = path.parent().unwrap_or_else(|| Path::new("."));
        let mut nodes = HashMap::new();
        let mut seen_lower_ids = HashSet::new();
        let mut seen_snis = HashSet::new();
        let mut fps = vec![file_fp];
        for entry in parsed.nodes {
            ensure!(!entry.node_id.is_empty(), "node_id must not be empty");
            ensure!(
                !entry.node_id.as_bytes().contains(&0),
                "node_id must not contain NUL bytes"
            );
            ensure!(
                seen_lower_ids.insert(entry.node_id.to_ascii_lowercase()),
                "duplicate node_id '{}' in registry (case-insensitive)",
                entry.node_id
            );
            let sni_label = validate_sni_hostname(&entry.sni_label)
                .with_context(|| format!("invalid sni_label for node '{}'", entry.node_id))?;
            ensure!(
                seen_snis.insert(sni_label.clone()),
                "duplicate sni_label '{sni_label}' in registry"
            );
            let specs = extract_node_key_specs(&entry)?;
            let mut keys = Vec::with_capacity(specs.len());
            for (alg, raw_key_path) in specs {
                let key_path = resolve_key_path(base_dir, raw_key_path);
                let (key_bytes, key_fp) = read_canonical_file(&key_path).with_context(|| {
                    format!("failed to read auth key for node '{}'", entry.node_id)
                })?;
                fps.push(key_fp);
                let key = ServerAuthKey::from_bytes(alg, &key_bytes).with_context(|| {
                    format!("failed to load auth key for node '{}'", entry.node_id)
                })?;
                keys.push(key);
            }
            nodes.insert(entry.node_id, RegisteredNode { sni_label, keys });
        }
        fps.sort_by(|a, b| a.canonical_path.cmp(&b.canonical_path));
        fps.dedup();
        Ok((
            Self {
                nodes,
                registered_snis: seen_snis,
            },
            fps,
        ))
    }

    pub fn from_entries(entries: Vec<(String, String, ServerAuthKey)>) -> Result<Self> {
        let multi = entries
            .into_iter()
            .map(|(node_id, sni, key)| (node_id, sni, vec![key]))
            .collect();
        Self::from_multi_key_entries(multi)
    }

    pub fn from_multi_key_entries(
        entries: Vec<(String, String, Vec<ServerAuthKey>)>,
    ) -> Result<Self> {
        let mut nodes = HashMap::new();
        let mut seen_lower_ids = HashSet::new();
        let mut seen_snis = HashSet::new();
        for (node_id, raw_sni, keys) in entries {
            ensure!(!node_id.is_empty(), "node_id must not be empty");
            ensure!(
                !node_id.as_bytes().contains(&0),
                "node_id must not contain NUL bytes"
            );
            ensure!(
                seen_lower_ids.insert(node_id.to_ascii_lowercase()),
                "duplicate node_id '{node_id}' in registry (case-insensitive)"
            );
            ensure!(
                (1..=2).contains(&keys.len()),
                "node '{node_id}' must have 1 or 2 auth keys"
            );
            let sni_label = validate_sni_hostname(&raw_sni)?;
            ensure!(
                seen_snis.insert(sni_label.clone()),
                "duplicate sni_label '{sni_label}' in registry"
            );
            nodes.insert(node_id, RegisteredNode { sni_label, keys });
        }
        Ok(Self {
            nodes,
            registered_snis: seen_snis,
        })
    }

    /// Return the normalized set of all currently registered `sni_label` hostnames.
    pub fn registered_sni_set(&self) -> &HashSet<String> {
        &self.registered_snis
    }

    /// Return `true` iff `sni_label` is currently registered in this `NodeRegistry`.
    pub fn contains_sni(&self, sni_label: &str) -> bool {
        self.registered_snis.contains(sni_label)
    }

    /// Number of currently registered nodes.
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Return `true` if no nodes are registered.
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Authenticate an incoming `AuthFrame` against the registry.
    ///
    /// Evaluates all configured keys (1 or 2) without short-circuiting.
    /// Returns `Ok(normalized_sni_label)` on success, or `Err((http_like_code, safe_reason))`
    /// without revealing secrets or allowing unauthorized SNI hijacking.
    pub fn authenticate(
        &self,
        control_sni: &str,
        server_nonce: &[u8; 32],
        frame: &AuthFrame,
    ) -> std::result::Result<String, (u16, &'static str)> {
        let Some(node) = self.nodes.get(&frame.node_id) else {
            return Err((401, "unknown node"));
        };
        let Ok(req_sni) = validate_sni_hostname(&frame.sni_label) else {
            return Err((403, "invalid sni_label"));
        };
        if req_sni != node.sni_label {
            return Err((403, "sni_label not authorized for node"));
        }
        let mut verified = false;
        for key in &node.keys {
            let ok = verify_auth_frame(control_sni, server_nonce, frame, key);
            verified |= ok;
        }
        if !verified {
            return Err((401, "invalid authentication signature"));
        }
        Ok(node.sni_label.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relay::proto::{HostAuthKey, build_auth_frame};
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "reach-relay-auth-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn dual_key_rotation_accepts_both_keys_and_rejects_unknown() {
        let dir = temp_dir("dual");
        let k1_bytes = b"0123456789abcdef0123456789abcdef";
        let k2_bytes = b"fedcba9876543210fedcba9876543210";
        let k3_bytes = b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let k1_path = dir.join("k1.psk");
        let k2_path = dir.join("k2.psk");
        std::fs::write(&k1_path, k1_bytes).unwrap();
        std::fs::write(&k2_path, k2_bytes).unwrap();

        let nodes_path = dir.join("nodes.json");
        std::fs::write(
            &nodes_path,
            serde_json::json!({
                "nodes": [{
                    "node_id": "node-a",
                    "sni_label": "a.relay.test",
                    "keys": [
                        { "auth": "hmac-sha256", "key_file": "k1.psk" },
                        { "auth": "hmac-sha256", "key_file": "k2.psk" }
                    ]
                }]
            })
            .to_string(),
        )
        .unwrap();

        let reg = NodeRegistry::load_file(&nodes_path).unwrap();
        assert!(reg.contains_sni("a.relay.test"));
        assert!(!reg.contains_sni("b.relay.test"));
        let sn = [1u8; 32];
        let cn = [2u8; 32];
        let hk1 = HostAuthKey::load(AuthAlgorithm::HmacSha256, &k1_path).unwrap();
        let hk2 = HostAuthKey::load(AuthAlgorithm::HmacSha256, &k2_path).unwrap();
        let f1 =
            build_auth_frame("ctrl.test", "node-a", "a.relay.test", 1, &sn, &cn, &hk1).unwrap();
        let f2 =
            build_auth_frame("ctrl.test", "node-a", "a.relay.test", 1, &sn, &cn, &hk2).unwrap();
        let f3 = build_auth_frame(
            "ctrl.test",
            "node-a",
            "a.relay.test",
            1,
            &sn,
            &cn,
            &HostAuthKey::HmacSha256(k3_bytes.to_vec()),
        )
        .unwrap();

        assert_eq!(
            reg.authenticate("ctrl.test", &sn, &f1),
            Ok("a.relay.test".to_owned())
        );
        assert_eq!(
            reg.authenticate("ctrl.test", &sn, &f2),
            Ok("a.relay.test".to_owned())
        );
        assert_eq!(
            reg.authenticate("ctrl.test", &sn, &f3),
            Err((401, "invalid authentication signature"))
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn nodes_json_rejects_empty_too_many_and_conflicting_keys() {
        let dir = temp_dir("invalid");
        let k_path = dir.join("k.psk");
        std::fs::write(&k_path, b"0123456789abcdef0123456789abcdef").unwrap();
        let nodes_path = dir.join("nodes.json");

        // 0 keys
        std::fs::write(
            &nodes_path,
            r#"{"nodes":[{"node_id":"n","sni_label":"n.test","keys":[]}]}"#,
        )
        .unwrap();
        assert!(NodeRegistry::load_file(&nodes_path).is_err());

        // 3 keys
        std::fs::write(
            &nodes_path,
            serde_json::json!({
                "nodes": [{
                    "node_id": "n",
                    "sni_label": "n.test",
                    "keys": [
                        { "auth": "hmac-sha256", "key_file": "k.psk" },
                        { "auth": "hmac-sha256", "key_file": "k.psk" },
                        { "auth": "hmac-sha256", "key_file": "k.psk" }
                    ]
                }]
            })
            .to_string(),
        )
        .unwrap();
        assert!(NodeRegistry::load_file(&nodes_path).is_err());

        // conflicting single + keys
        std::fs::write(
            &nodes_path,
            serde_json::json!({
                "nodes": [{
                    "node_id": "n",
                    "sni_label": "n.test",
                    "auth": "hmac-sha256",
                    "key_file": "k.psk",
                    "keys": [{ "auth": "hmac-sha256", "key_file": "k.psk" }]
                }]
            })
            .to_string(),
        )
        .unwrap();
        assert!(NodeRegistry::load_file(&nodes_path).is_err());

        // Case-insensitive duplicate node_id (`NodeA` vs `nodea`) must fail closed.
        std::fs::write(
            &nodes_path,
            serde_json::json!({
                "nodes": [
                    { "node_id": "NodeA", "sni_label": "a1.test", "auth": "hmac-sha256", "key_file": "k.psk" },
                    { "node_id": "nodea", "sni_label": "a2.test", "auth": "hmac-sha256", "key_file": "k.psk" }
                ]
            })
            .to_string(),
        )
        .unwrap();
        let dup_err = NodeRegistry::load_file(&nodes_path)
            .err()
            .expect("case-insensitive duplicate node_id must fail");
        assert!(format!("{dup_err:#}").contains("duplicate node_id"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}

//! Server-side node registry and control-plane authentication verifier.

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
};

use crate::relay::{
    proto::{AuthAlgorithm, AuthFrame, ServerAuthKey, verify_auth_frame},
    server::sni::validate_sni_hostname,
};

#[derive(Debug, Deserialize)]
struct NodesFile {
    nodes: Vec<NodeConfigEntry>,
}

#[derive(Debug, Deserialize)]
struct NodeConfigEntry {
    node_id: String,
    sni_label: String,
    auth: AuthAlgorithm,
    key_file: PathBuf,
}

#[derive(Clone)]
struct RegisteredNode {
    sni_label: String,
    key: ServerAuthKey,
}

#[derive(Clone)]
pub struct NodeRegistry {
    nodes: HashMap<String, RegisteredNode>,
}

impl NodeRegistry {
    pub fn load_file(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read nodes registry '{}'", path.display()))?;
        let parsed: NodesFile = serde_json::from_str(&raw)
            .with_context(|| format!("failed to parse nodes registry '{}'", path.display()))?;
        let base_dir = path.parent().unwrap_or_else(|| Path::new("."));
        let mut nodes = HashMap::new();
        for entry in parsed.nodes {
            ensure!(!entry.node_id.is_empty(), "node_id must not be empty");
            ensure!(
                !entry.node_id.as_bytes().contains(&0),
                "node_id must not contain NUL bytes"
            );
            let sni_label = validate_sni_hostname(&entry.sni_label)
                .with_context(|| format!("invalid sni_label for node '{}'", entry.node_id))?;
            let key_path = if entry.key_file.is_absolute() {
                entry.key_file
            } else {
                base_dir.join(entry.key_file)
            };
            let key = ServerAuthKey::load(entry.auth, &key_path)
                .with_context(|| format!("failed to load auth key for node '{}'", entry.node_id))?;
            ensure!(
                nodes
                    .insert(entry.node_id.clone(), RegisteredNode { sni_label, key })
                    .is_none(),
                "duplicate node_id '{}' in registry",
                entry.node_id
            );
        }
        Ok(Self { nodes })
    }

    pub fn from_entries(entries: Vec<(String, String, ServerAuthKey)>) -> Result<Self> {
        let mut nodes = HashMap::new();
        for (node_id, raw_sni, key) in entries {
            ensure!(!node_id.is_empty(), "node_id must not be empty");
            ensure!(
                !node_id.as_bytes().contains(&0),
                "node_id must not contain NUL bytes"
            );
            let sni_label = validate_sni_hostname(&raw_sni)?;
            ensure!(
                nodes
                    .insert(node_id.clone(), RegisteredNode { sni_label, key })
                    .is_none(),
                "duplicate node_id '{node_id}' in registry"
            );
        }
        Ok(Self { nodes })
    }

    /// Authenticate an incoming `AuthFrame` against the registry.
    ///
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
        if !verify_auth_frame(control_sni, server_nonce, frame, &node.key) {
            return Err((401, "invalid authentication signature"));
        }
        Ok(node.sni_label.clone())
    }
}

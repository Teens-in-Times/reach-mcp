//! Same-principal twin running cell detection using deterministic FNV-1a hashes.
//!
//! Security invariant: matching is strictly scoped to the exact same `principal.credential_id`.
//! A caller can never observe or infer the existence or cell ID of another principal's cell.
use std::{
    collections::{HashMap, HashSet},
    path::Path,
};
use tokio::time::Instant;

#[derive(Clone, Debug)]
pub(super) struct TwinEntry {
    pub(super) owner: String,
    pub(super) read_only: bool,
    pub(super) code_hash: u64,
    pub(super) cwd_hash: u64,
    pub(super) inputs_hash: u64,
    pub(super) started_at: Instant,
}

pub(super) fn fnv1a_64(bytes: &[u8]) -> u64 {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut hash = OFFSET;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}

pub(super) fn code_fingerprint(code: &str) -> u64 {
    fnv1a_64(code.trim().as_bytes())
}

pub(super) fn cwd_fingerprint(cwd: Option<&Path>) -> u64 {
    cwd.map(|p| fnv1a_64(p.to_string_lossy().as_bytes()))
        .unwrap_or(0)
}

pub(super) fn inputs_fingerprint(inputs: &[(String, String)]) -> u64 {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut sorted: Vec<(&str, &str)> = inputs
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    sorted.sort_unstable();
    let mut hash = OFFSET;
    for (k, v) in sorted {
        for &b in &(k.len() as u64).to_le_bytes() {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(PRIME);
        }
        for &b in k.as_bytes() {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(PRIME);
        }
        for &b in &(v.len() as u64).to_le_bytes() {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(PRIME);
        }
        for &b in v.as_bytes() {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(PRIME);
        }
    }
    hash
}

/// Prune closed/non-active cells from `index`, find the oldest matching active cell owned by
/// the exact same `owner`, and register `self_cell_id`.
#[allow(clippy::too_many_arguments)]
pub(super) fn check_and_register(
    index: &mut HashMap<String, TwinEntry>,
    live_active_ids: &HashSet<String>,
    self_cell_id: &str,
    owner: &str,
    read_only: bool,
    code_hash: u64,
    cwd_hash: u64,
    inputs_hash: u64,
    started_at: Instant,
) -> Option<String> {
    index.retain(|id, _| live_active_ids.contains(id));
    let twin = index
        .iter()
        .filter(|(id, entry)| {
            id.as_str() != self_cell_id
                && entry.owner == owner
                && entry.read_only == read_only
                && entry.code_hash == code_hash
                && entry.cwd_hash == cwd_hash
                && entry.inputs_hash == inputs_hash
        })
        .min_by_key(|(_, entry)| entry.started_at)
        .map(|(id, _)| id.clone());
    index.insert(
        self_cell_id.to_owned(),
        TwinEntry {
            owner: owner.to_owned(),
            read_only,
            code_hash,
            cwd_hash,
            inputs_hash,
            started_at,
        },
    );
    twin
}

pub(super) fn format_twin_notice(twin_id: &str) -> String {
    format!(
        "[note: an identical cell is already running as {twin_id} — consider Wait({{ id: \"{twin_id}\" }}) instead of duplicating work]"
    )
}

//! Durable before-images precede workspace writes. Recovery is explicit and version-guarded.
//! A journal is recovery material, not evidence of crash-atomic filesystem mutation.
mod storage;

pub use storage::remove;
use storage::{
    FinishDelta, MAX_MANIFEST_BYTES, Manifest, Phase, PreparedJournal, encode_json_line, load,
    persist_manifest_dir, prepare_inner,
};
#[cfg(test)]
use storage::{INLINE_BEFORE_FILE_LIMIT, flat_path, manifest_path, prepare};
pub(crate) use storage::{disk_usage_for, exists, is_reverted, mark_reverted, sweep_orphans};

use crate::{
    changes::{self, Change, Receipt},
    error::{Code, Failure, Result},
    policy::Policy,
    types::Durability,
};
use serde::Serialize;
#[cfg(test)]
use std::fs::{self, OpenOptions};
use std::{
    collections::{BTreeMap, HashMap},
    io::Write,
    path::{Path, PathBuf},
};
use uuid::Uuid;

pub use crate::types::Version;

#[derive(Debug, Serialize)]
pub struct InspectedFile {
    pub path: PathBuf,
    pub before: Version,
    pub proposed: Version,
    pub current: Version,
    pub matches_before: bool,
    pub matches_proposed: bool,
}
#[derive(Debug, Serialize)]
pub struct Inspection {
    pub source_task_id: Uuid,
    pub files: Vec<InspectedFile>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recorded_receipt: Option<Receipt>,
}
pub struct Commit {
    pub receipt: Receipt,
    pub recording_error: Option<Failure>,
    pub disk_bytes: u64,
}

#[cfg(test)]
pub fn commit(root: &Path, id: Uuid, owner: &str, changes: &[Change]) -> Result<Commit> {
    commit_with_durability(root, id, owner, changes, Durability::Balanced)
}

#[cfg(test)]
pub fn commit_with_durability(
    root: &Path,
    id: Uuid,
    owner: &str,
    changes: &[Change],
    durability: Durability,
) -> Result<Commit> {
    commit_with_options(root, id, owner, changes, durability, false)
}

pub fn commit_with_options(
    root: &Path,
    id: Uuid,
    owner: &str,
    changes: &[Change],
    durability: Durability,
    allow_binary_restore: bool,
) -> Result<Commit> {
    changes::validate_with_options(changes, allow_binary_restore)?;
    let mut prepared = prepare_inner(root, id, owner, changes, durability).map_err(|e| {
        Failure::new(
            e.code,
            format!("Cannot prepare durable before-images: {}", e.message),
            "This operation did not modify workspace files. Fix recovery storage before submitting distinct new work.",
        )
    })?;
    let receipt = changes::execute_prepared(changes, &prepared.hashes, durability)?;
    finish_commit(root, &mut prepared, receipt, durability)
}

#[cfg(test)]
#[cfg_attr(not(windows), allow(dead_code))]
fn commit_with(
    root: &Path,
    id: Uuid,
    owner: &str,
    changes: &[Change],
    apply: impl FnOnce(&[Change]) -> Result<Receipt>,
) -> Result<Commit> {
    changes::validate(changes)?;
    let mut prepared = prepare_inner(root, id, owner, changes, Durability::Balanced).map_err(|e| {
        Failure::new(
            e.code,
            format!("Cannot prepare durable before-images: {}", e.message),
            "This operation did not modify workspace files. Fix recovery storage before submitting distinct new work.",
        )
    })?;
    // No workspace write can happen before every before-image and the manifest are written.
    let receipt = apply(changes)?;
    finish_commit(root, &mut prepared, receipt, Durability::Balanced)
}

fn finish_commit(
    root: &Path,
    prepared: &mut PreparedJournal,
    receipt: Receipt,
    durability: Durability,
) -> Result<Commit> {
    let strict = durability.is_strict();
    let rec_res: Result<u64> = (|| -> Result<u64> {
        if let Some(mut handle) = prepared.handle.take() {
            let line = encode_json_line(&FinishDelta {
                finished: receipt.clone(),
            })?;
            if prepared.manifest_len.saturating_add(line.len() as u64) > MAX_MANIFEST_BYTES as u64 {
                return Err(Failure::new(
                    Code::InvalidState,
                    "Recovery manifest exceeds size limit",
                    "Inspect the returned per-file receipt before repeating any action.",
                ));
            }
            handle.write_all(&line)?;
            if strict {
                handle.sync_all()?;
            }
            Ok(prepared.disk_bytes + line.len() as u64)
        } else {
            let manifest = prepared.manifest.as_mut().ok_or_else(|| {
                Failure::new(
                    Code::Internal,
                    "Missing recovery manifest for directory-backed commit",
                    "Inspect the returned per-file receipt before repeating any action.",
                )
            })?;
            manifest.phase = Phase::Finished {
                receipt: receipt.clone(),
            };
            let new_manifest_len = persist_manifest_dir(root, manifest, strict)?;
            Ok(prepared.disk_bytes.saturating_sub(prepared.manifest_len) + new_manifest_len)
        }
    })();
    let (disk_bytes, recording_error) = match rec_res {
        Ok(b) => (b, None),
        Err(e) => (
            prepared.disk_bytes,
            Some(Failure::new(
                Code::DurabilityLost,
                format!("Files were processed but the recovery receipt could not be saved: {e}"),
                "Inspect the returned per-file receipt and Recover before repeating any action.",
            )),
        ),
    };
    Ok(Commit {
        receipt,
        recording_error,
        disk_bytes,
    })
}

pub fn inspect(root: &Path, id: Uuid, owner: &str, policy: &Policy) -> Result<Inspection> {
    let m = load(root, id, owner)?;
    let mut files = Vec::new();
    for f in m.files {
        let target = policy.check_canonical_no_follow_leaf(&f.path)?;
        let current = Version::of(changes::bytes_no_follow_leaf(&target)?.as_deref());
        files.push(InspectedFile {
            path: crate::util::clean_path(&target),
            matches_before: f.before == current,
            matches_proposed: f.proposed == current,
            before: f.before,
            proposed: f.proposed,
            current,
        });
    }
    Ok(Inspection {
        source_task_id: id,
        files,
        recorded_receipt: match m.phase {
            Phase::Prepared => None,
            Phase::Finished { receipt } => Some(receipt),
        },
    })
}
fn normalize_windows_version_key(raw: &str) -> String {
    let mut s = raw.replace('/', "\\");
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        if rest
            .as_bytes()
            .get(..4)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"UNC\\"))
        {
            s = format!(r"\\{}", &rest[4..]);
        } else {
            s = rest.to_owned();
        }
    }
    s.to_lowercase()
}
pub(super) fn normalize_version_key(path: &Path) -> String {
    if cfg!(windows) {
        normalize_windows_version_key(&path.to_string_lossy())
    } else if cfg!(target_os = "macos") {
        path.to_string_lossy().to_lowercase()
    } else {
        path.to_string_lossy().into_owned()
    }
}
#[cfg(test)]
pub fn restore_plan(
    root: &Path,
    id: Uuid,
    owner: &str,
    cwd: &Path,
    versions: &BTreeMap<PathBuf, Version>,
    policy: &Policy,
) -> Result<Vec<Change>> {
    let m = load(root, id, owner)?;
    restore_plan_with_manifest(root, id, m, cwd, versions, policy)
}

fn restore_plan_with_manifest(
    root: &Path,
    id: Uuid,
    m: Manifest,
    cwd: &Path,
    versions: &BTreeMap<PathBuf, Version>,
    policy: &Policy,
) -> Result<Vec<Change>> {
    let mut normalized_versions: std::collections::HashMap<String, &Version> =
        std::collections::HashMap::with_capacity(versions.len());
    for (p, v) in versions {
        let resolved = match p.to_str() {
            Some(s) => crate::files::resolve(cwd, s),
            None if p.is_absolute() => p.clone(),
            None => cwd.join(p),
        };
        let canon = policy.check_canonical_no_follow_leaf(&resolved)?;
        let key = normalize_version_key(&canon);
        if normalized_versions.insert(key, v).is_some() {
            return Err(Failure::invalid(format!(
                "Duplicate recovery target path in versions: {}",
                p.display()
            )));
        }
    }
    if normalized_versions.len() != m.files.len() {
        return Err(Failure::invalid(
            "Restore requires an explicit expected version for every journal path",
        ));
    }
    let mut changes = Vec::new();
    for (i, f) in m.files.into_iter().enumerate() {
        let target = policy.check_canonical_no_follow_leaf(&f.path)?;
        let before = changes::bytes_no_follow_leaf(&target)?;
        let expected = normalized_versions
            .get(&normalize_version_key(&target))
            .copied();
        if expected != Some(&Version::of(before.as_deref())) {
            return Err(Failure::conflict(format!(
                "Recovery target changed: {}",
                target.display()
            )));
        }
        let after = match f.before {
            Version::Absent => None,
            Version::Present { sha256 } => {
                let bytes = match f.before_inline {
                    Some(inline) => inline.into_bytes(),
                    None => changes::bytes(&root.join(id.to_string()).join(format!("{i}.before")))?
                        .ok_or_else(|| {
                            Failure::new(
                                Code::InvalidState,
                                "Recovery before-image missing",
                                "Restore from another trusted backup; no workspace write was attempted.",
                            )
                        })?,
                };
                changes::verify(&sha256, &bytes)?;
                Some(bytes)
            }
        };
        if before != after {
            changes.push(Change {
                path: target,
                before,
                after,
                matched_by: None,
            });
        }
    }
    if changes.is_empty() {
        return Err(Failure::new(
            Code::InvalidState,
            "Every file already matches its before-image",
            "No restoration is required.",
        ));
    }
    changes.sort_by_key(|c| c.after.is_none());
    Ok(changes)
}

/// Restore a journaled commit without hand-building version maps while preserving OCC
/// against unexpected external drift.
pub fn restore_plan_auto(
    root: &Path,
    id: Uuid,
    owner: &str,
    cwd: &Path,
    policy: &Policy,
) -> Result<Vec<Change>> {
    let m = load(root, id, owner)?;
    let mut versions = BTreeMap::new();
    for f in &m.files {
        let target = policy.check_canonical_no_follow_leaf(&f.path)?;
        let current = Version::of(changes::bytes_no_follow_leaf(&target)?.as_deref());
        if current != f.proposed && current != f.before {
            return Err(Failure::conflict(format!(
                "Recovery target changed externally since commit: {}",
                crate::policy::clean_path(&target).display()
            )));
        }
        versions.insert(target, current);
    }
    restore_plan_with_manifest(root, id, m, cwd, &versions, policy)
}

#[cfg(test)]
mod tests;

struct GroupFileState {
    target: PathBuf,
    latest_proposed: Version,
    earliest_task_id: Uuid,
    earliest_index: usize,
    earliest_before: Version,
    earliest_before_inline: Option<String>,
}

fn load_before_bytes(
    root: &Path,
    id: Uuid,
    index: usize,
    before_ver: &Version,
    before_inline: Option<String>,
) -> Result<Option<Vec<u8>>> {
    match before_ver {
        Version::Absent => Ok(None),
        Version::Present { sha256 } => {
            let bytes = match before_inline {
                Some(inline) => inline.into_bytes(),
                None => changes::bytes(&root.join(id.to_string()).join(format!("{index}.before")))?
                    .ok_or_else(|| {
                        Failure::new(
                            Code::InvalidState,
                            "Recovery before-image missing",
                            "Restore from another trusted backup; no workspace write was attempted.",
                        )
                    })?,
            };
            changes::verify(sha256, &bytes)?;
            Ok(Some(bytes))
        }
    }
}

/// Inspect a reverse-ordered group of commits (newest first -> oldest last) sharing a cell.
pub fn inspect_group(
    root: &Path,
    ids_rev: &[Uuid],
    owner: &str,
    policy: &Policy,
) -> Result<Inspection> {
    if ids_rev.len() <= 1 {
        let id = ids_rev.first().copied().ok_or_else(|| {
            Failure::new(
                Code::NotFound,
                "No recoverable commits in group",
                "Run a file mutation first.",
            )
        })?;
        return inspect(root, id, owner, policy);
    }
    let mut order: Vec<String> = Vec::new();
    let mut states: HashMap<String, (PathBuf, Version, Version)> = HashMap::new();
    let mut first_receipt = None;
    for (idx, &id) in ids_rev.iter().enumerate() {
        let m = load(root, id, owner)?;
        if idx == 0 {
            first_receipt = match m.phase {
                Phase::Prepared => None,
                Phase::Finished { receipt } => Some(receipt),
            };
        }
        for f in m.files {
            let target = policy.check_canonical_no_follow_leaf(&f.path)?;
            let key = normalize_version_key(&target);
            if let Some(entry) = states.get_mut(&key) {
                // Walking newest -> oldest: overwrite `before` with the earlier commit's before-image.
                entry.1 = f.before;
            } else {
                order.push(key.clone());
                states.insert(key, (target, f.before, f.proposed));
            }
        }
    }
    let mut files = Vec::with_capacity(order.len());
    for key in order {
        if let Some((target, before, proposed)) = states.remove(&key) {
            let current = Version::of(changes::bytes_no_follow_leaf(&target)?.as_deref());
            files.push(InspectedFile {
                path: crate::util::clean_path(&target),
                matches_before: before == current,
                matches_proposed: proposed == current,
                before,
                proposed,
                current,
            });
        }
    }
    Ok(Inspection {
        source_task_id: ids_rev[0],
        files,
        recorded_receipt: first_receipt,
    })
}

/// Build an atomic reverse-order restore plan for a group of commits (`ids_rev` newest-first).
/// Every touched file's live on-disk hash must match the group's final `proposed` state
/// (or already match its pre-group `before` state); any external drift aborts with `Conflict`.
pub fn restore_plan_group_auto(
    root: &Path,
    ids_rev: &[Uuid],
    owner: &str,
    cwd: &Path,
    policy: &Policy,
) -> Result<Vec<Change>> {
    if ids_rev.len() <= 1 {
        let id = ids_rev.first().copied().ok_or_else(|| {
            Failure::new(
                Code::NotFound,
                "No recoverable commits in group",
                "Run a file mutation first.",
            )
        })?;
        return restore_plan_auto(root, id, owner, cwd, policy);
    }

    let mut order: Vec<String> = Vec::new();
    let mut by_path: BTreeMap<String, GroupFileState> = BTreeMap::new();

    for &id in ids_rev {
        let m = load(root, id, owner)?;
        for (i, f) in m.files.into_iter().enumerate() {
            let target = policy.check_canonical_no_follow_leaf(&f.path)?;
            let key = normalize_version_key(&target);
            if let Some(entry) = by_path.get_mut(&key) {
                entry.earliest_task_id = id;
                entry.earliest_index = i;
                entry.earliest_before = f.before;
                entry.earliest_before_inline = f.before_inline;
            } else {
                order.push(key.clone());
                by_path.insert(
                    key,
                    GroupFileState {
                        target,
                        latest_proposed: f.proposed,
                        earliest_task_id: id,
                        earliest_index: i,
                        earliest_before: f.before,
                        earliest_before_inline: f.before_inline,
                    },
                );
            }
        }
    }

    let mut changes = Vec::new();
    for key in order {
        let Some(st) = by_path.remove(&key) else {
            continue;
        };
        let live_bytes = changes::bytes_no_follow_leaf(&st.target)?;
        let current = Version::of(live_bytes.as_deref());
        if current != st.latest_proposed && current != st.earliest_before {
            return Err(Failure::conflict(format!(
                "Recovery target changed externally since commit: {}",
                crate::policy::clean_path(&st.target).display()
            )));
        }
        let earliest_before_bytes = load_before_bytes(
            root,
            st.earliest_task_id,
            st.earliest_index,
            &st.earliest_before,
            st.earliest_before_inline,
        )?;
        if live_bytes != earliest_before_bytes {
            changes.push(Change {
                path: st.target,
                before: live_bytes,
                after: earliest_before_bytes,
                matched_by: None,
            });
        }
    }

    if changes.is_empty() {
        return Err(Failure::new(
            Code::InvalidState,
            "Every file already matches its before-image",
            "No restoration is required.",
        ));
    }
    changes.sort_by_key(|c| c.after.is_none());
    Ok(changes)
}

/// Lightweight manifest-only listing of display paths for a commit group (used by Admin UI).
pub fn group_file_paths(root: &Path, ids_rev: &[Uuid], owner: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for &id in ids_rev {
        let Ok(m) = load(root, id, owner) else {
            continue;
        };
        for f in m.files {
            let cleaned = crate::util::clean_path(&f.path);
            let key = normalize_version_key(&cleaned);
            if seen.insert(key) {
                out.push(cleaned.to_string_lossy().into_owned());
            }
        }
    }
    out
}

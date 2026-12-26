//! Cell-grouped multi-commit inspection and reverse-order restoration helpers.
use super::{
    InspectedFile, Inspection, Version,
    storage::{Phase, load},
};
use crate::{
    changes::{self, Change},
    error::{Code, Failure, Result},
    policy::Policy,
};
use std::{
    collections::{BTreeMap, HashMap},
    path::{Path, PathBuf},
};
use uuid::Uuid;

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
        return super::inspect(root, id, owner, policy);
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
            let key = super::normalize_version_key(&target);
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
        return super::restore_plan_auto(root, id, owner, cwd, policy);
    }

    let mut order: Vec<String> = Vec::new();
    let mut by_path: BTreeMap<String, GroupFileState> = BTreeMap::new();

    for &id in ids_rev {
        let m = load(root, id, owner)?;
        for (i, f) in m.files.into_iter().enumerate() {
            let target = policy.check_canonical_no_follow_leaf(&f.path)?;
            let key = super::normalize_version_key(&target);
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
            let key = super::normalize_version_key(&cleaned);
            if seen.insert(key) {
                out.push(cleaned.to_string_lossy().into_owned());
            }
        }
    }
    out
}

use super::scrub::scrub_write_only_error;
use crate::{
    changes,
    engine::schedule::Work,
    error::{Code, Failure, Result},
    files as file_ops,
    jobs::Jobs,
    operation::Mutation,
    policy::Policy,
};
use std::path::Path;

pub(in crate::engine) fn validate_mutation_targets(
    work: &Work,
    cwd: &Path,
    policy: &Policy,
) -> Result<()> {
    if let Work::Mutation(m) = work {
        for path in m.targets() {
            policy.check_canonical_no_follow_leaf(&file_ops::resolve(cwd, path))?;
        }
    }
    Ok(())
}

pub(super) fn implicit_occ_target(m: &Mutation) -> Option<(Option<&Path>, &str)> {
    match m {
        Mutation::Edit(a) if a.expected_sha256.is_none() => {
            if let Some(p) = a.path.as_deref() {
                Some((a.cwd.as_deref(), p))
            } else {
                a.files
                    .as_ref()
                    .and_then(|fs| fs.iter().find(|f| f.expected_sha256.is_none()))
                    .map(|f| (a.cwd.as_deref(), f.path.as_str()))
            }
        }
        Mutation::Write(a) if a.expected_sha256.is_none() => {
            Some((a.cwd.as_deref(), a.path.as_str()))
        }
        Mutation::Delete(a) if !a.empty_dir && a.expected_sha256.is_none() => {
            Some((a.cwd.as_deref(), a.path.as_str()))
        }
        Mutation::Rename(a) if a.expected_sha256.is_none() => {
            Some((a.cwd.as_deref(), a.from.as_str()))
        }
        _ => None,
    }
}

pub(super) fn lookup_implicit_occ(
    raw_path: &str,
    cwd: &Path,
    policy: &Policy,
    owner: &str,
    snapshots: &file_ops::SnapshotCache,
    require_exists: bool,
) -> Option<String> {
    let resolved = file_ops::resolve(cwd, raw_path);
    let canon = policy.check_canonical_no_follow_leaf(&resolved).ok()?;
    if require_exists && std::fs::symlink_metadata(&canon).is_err() {
        return None;
    }
    snapshots.latest_sha256_canonical(owner, &canon)
}

fn with_implicit_occ<'a>(
    work: &'a Work,
    cwd: &Path,
    policy: &Policy,
    owner: &str,
    snapshots: &file_ops::SnapshotCache,
) -> std::borrow::Cow<'a, Work> {
    match work {
        Work::Mutation(Mutation::Edit(a)) => {
            if let Some(ref p) = a.path {
                if a.expected_sha256.is_none()
                    && let Some(sha) = lookup_implicit_occ(p, cwd, policy, owner, snapshots, false)
                {
                    let mut cloned = a.clone();
                    cloned.expected_sha256 = Some(sha);
                    return std::borrow::Cow::Owned(Work::Mutation(Mutation::Edit(cloned)));
                }
            } else if a.files.is_some() {
                let mut changed = false;
                let mut cloned = a.clone();
                if let Some(ref mut list) = cloned.files {
                    for spec in list.iter_mut() {
                        if spec.expected_sha256.is_none()
                            && let Some(sha) = lookup_implicit_occ(
                                &spec.path, cwd, policy, owner, snapshots, false,
                            )
                        {
                            spec.expected_sha256 = Some(sha);
                            changed = true;
                        }
                    }
                }
                if changed {
                    return std::borrow::Cow::Owned(Work::Mutation(Mutation::Edit(cloned)));
                }
            }
        }
        Work::Mutation(Mutation::Write(a)) if a.expected_sha256.is_none() => {
            // Only inject cached OCC when the file still exists; allow recreating externally deleted files.
            if let Some(sha) = lookup_implicit_occ(&a.path, cwd, policy, owner, snapshots, true) {
                let mut cloned = a.clone();
                cloned.expected_sha256 = Some(sha);
                return std::borrow::Cow::Owned(Work::Mutation(Mutation::Write(cloned)));
            }
        }
        Work::Mutation(Mutation::Delete(a)) if !a.empty_dir && a.expected_sha256.is_none() => {
            if let Some(sha) = lookup_implicit_occ(&a.path, cwd, policy, owner, snapshots, false) {
                let mut cloned = a.clone();
                cloned.expected_sha256 = Some(sha);
                return std::borrow::Cow::Owned(Work::Mutation(Mutation::Delete(cloned)));
            }
        }
        Work::Mutation(Mutation::Rename(a)) if a.expected_sha256.is_none() => {
            if let Some(sha) = lookup_implicit_occ(&a.from, cwd, policy, owner, snapshots, false) {
                let mut cloned = a.clone();
                cloned.expected_sha256 = Some(sha);
                return std::borrow::Cow::Owned(Work::Mutation(Mutation::Rename(cloned)));
            }
        }
        _ => {}
    }
    std::borrow::Cow::Borrowed(work)
}

pub(in crate::engine) fn plan_work_checked(
    work: &Work,
    cwd: &Path,
    policy: &Policy,
    jobs: &Jobs,
    owner: &str,
    snapshots: &file_ops::SnapshotCache,
    can_read: bool,
) -> Result<Vec<changes::Change>> {
    let effective = with_implicit_occ(work, cwd, policy, owner, snapshots);
    effective.plan(cwd, policy, jobs, owner).map_err(|err| {
        if can_read {
            enrich_conflict_for(err, &effective, cwd, policy, owner, snapshots)
        } else {
            scrub_write_only_error(err, &effective)
        }
    })
}

fn enrich_conflict_for(
    mut err: Failure,
    work: &Work,
    cwd: &Path,
    policy: &Policy,
    owner: &str,
    snapshots: &file_ops::SnapshotCache,
) -> Failure {
    if err.code != Code::Conflict {
        return err;
    }
    let mut candidates: Vec<(&str, &str)> = Vec::new();
    match work {
        Work::Mutation(Mutation::Edit(a)) => {
            if let (Some(p), Some(exp)) = (a.path.as_deref(), a.expected_sha256.as_deref()) {
                candidates.push((p, exp));
            } else if let Some(files) = a.files.as_deref() {
                for f in files {
                    if let Some(exp) = f.expected_sha256.as_deref() {
                        candidates.push((f.path.as_str(), exp));
                    }
                }
            }
        }
        Work::Mutation(Mutation::Write(a)) => {
            if let Some(exp) = a.expected_sha256.as_deref() {
                candidates.push((a.path.as_str(), exp));
            }
        }
        Work::Mutation(Mutation::Delete(a)) => {
            if let Some(exp) = a.expected_sha256.as_deref() {
                candidates.push((a.path.as_str(), exp));
            }
        }
        Work::Mutation(Mutation::Rename(a)) => {
            if let Some(exp) = a.expected_sha256.as_deref() {
                candidates.push((a.from.as_str(), exp));
            }
        }
        _ => {}
    }
    for (path, expected) in candidates {
        if !file_ops::SnapshotCache::is_valid_prefix(expected) {
            continue;
        }
        let resolved = file_ops::resolve(cwd, path);
        if let Ok(canon) = policy.check_canonical_no_follow_leaf(&resolved)
            && let Ok(meta) = std::fs::symlink_metadata(&canon)
            && meta.file_type().is_file()
            && meta.len() <= file_ops::SnapshotCache::MAX_SINGLE_FILE as u64
            && let Ok(Some(current)) = changes::bytes_no_follow_leaf(&canon)
            && !file_ops::hash(&current).starts_with(&expected.trim().to_ascii_lowercase())
            && let Some(diff) = crate::context::conflict_diff_canonical(
                snapshots, owner, &canon, expected, &current,
            )
        {
            err.recovery = format!(
                "Changes since your expected version (use current v= above to reconcile without re-reading):\n{diff}"
            );
            break;
        }
    }
    err
}

pub(super) fn sync_snapshots_after_commit(
    snapshots: &file_ops::SnapshotCache,
    owner: &str,
    changes: &[changes::Change],
    receipt: &changes::Receipt,
) {
    if receipt.success {
        for (change, file_rec) in changes.iter().zip(receipt.files.iter()) {
            if file_rec.outcome == changes::Outcome::Applied {
                match (&change.after, &file_rec.sha256) {
                    (Some(after), Some(sha))
                        if after.len() <= file_ops::SnapshotCache::MAX_SINGLE_FILE =>
                    {
                        snapshots.record_written(owner, &change.path, sha, after.clone());
                    }
                    (Some(_), Some(sha)) => {
                        snapshots.record_written_sha256(owner, &change.path, sha);
                    }
                    _ => {
                        snapshots.invalidate_owner_path(owner, &change.path);
                    }
                }
            }
        }
    } else {
        for (change, file_rec) in changes.iter().zip(receipt.files.iter()) {
            match file_rec.outcome {
                changes::Outcome::Applied | changes::Outcome::RollbackFailed => {
                    snapshots.invalidate_owner_path(owner, &change.path);
                }
                changes::Outcome::RolledBack => {
                    snapshots.invalidate_fresh(owner, &change.path);
                }
                _ => {}
            }
        }
    }
}

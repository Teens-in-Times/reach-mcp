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
        _ => None,
    }
}

pub(in crate::engine) fn lookup_implicit_occ_from_canon(
    canon: &Path,
    owner: &str,
    snapshots: &file_ops::SnapshotCache,
    require_exists: bool,
) -> Option<String> {
    if require_exists && std::fs::symlink_metadata(canon).is_err() {
        return None;
    }
    snapshots.latest_sha256_canonical(owner, canon)
}

pub(in crate::engine) fn lookup_implicit_occ(
    raw_path: &str,
    cwd: &Path,
    policy: &Policy,
    owner: &str,
    snapshots: &file_ops::SnapshotCache,
    require_exists: bool,
) -> Option<String> {
    let resolved = file_ops::resolve(cwd, raw_path);
    let canon = policy.check_canonical_no_follow_leaf(&resolved).ok()?;
    lookup_implicit_occ_from_canon(&canon, owner, snapshots, require_exists)
}

/// Validate all mutation targets against `policy` while probing implicit OCC in the same pass (`T-1`).
pub(in crate::engine) fn validate_and_probe_implicit_occ(
    work: &Work,
    cwd: &Path,
    policy: &Policy,
    owner: &str,
    snapshots: &file_ops::SnapshotCache,
) -> Result<Option<bool>> {
    let Work::Mutation(m) = work else {
        return Ok(None);
    };
    let probe_raw = implicit_occ_target(m).map(|(_, p)| p);
    let is_write = matches!(m, Mutation::Write(_));
    let mut probed_canon: Option<std::path::PathBuf> = None;
    for path in m.targets() {
        let canon = policy.check_canonical_no_follow_leaf(&file_ops::resolve(cwd, path))?;
        if probed_canon.is_none()
            && let Some(target_raw) = probe_raw
            && Path::new(target_raw) == path
        {
            probed_canon = Some(canon);
        }
    }
    let Some(target_raw) = probe_raw else {
        return Ok(None);
    };
    let hit = match probed_canon {
        Some(ref canon) => {
            lookup_implicit_occ_from_canon(canon, owner, snapshots, is_write).is_some()
        }
        None => lookup_implicit_occ(target_raw, cwd, policy, owner, snapshots, is_write).is_some(),
    };
    Ok(Some(hit))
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
        _ => {}
    }
    const MAX_CONFLICT_FILES: usize = 3;
    const MAX_CONFLICT_RECOVERY_BYTES: usize = 1_500;
    const HEADER: &str = "Changes since your expected version (use current v= above to reconcile without re-reading):";
    const MIXED_HEADER: &str = "Changes since your expected version (diffs shown for cached files; read uncached files to reconcile):";

    let mut sections: Vec<String> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut has_diff = false;
    let mut has_miss = false;
    let mut used_bytes = HEADER.len().max(MIXED_HEADER.len()).max(err.recovery.len());

    for (path, expected) in candidates {
        if sections.len() >= MAX_CONFLICT_FILES {
            break;
        }
        if !file_ops::SnapshotCache::is_valid_prefix(expected) {
            continue;
        }
        let resolved = file_ops::resolve(cwd, path);
        let Ok(canon) = policy.check_canonical_no_follow_leaf(&resolved) else {
            continue;
        };
        if !seen.insert(canon.clone()) {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&canon) else {
            continue;
        };
        if !meta.file_type().is_file()
            || meta.len() > file_ops::SnapshotCache::MAX_SINGLE_FILE as u64
        {
            continue;
        }
        let Ok(Some(current)) = changes::bytes_no_follow_leaf(&canon) else {
            continue;
        };
        let current_sha = file_ops::hash(&current);
        if current_sha.starts_with(&expected.trim().to_ascii_lowercase()) {
            continue;
        }
        let section = match crate::context::conflict_diff_canonical(
            snapshots, owner, &canon, expected, &current,
        ) {
            Some(diff) => {
                has_diff = true;
                format!("\n[{path}]\n{diff}")
            }
            None => {
                has_miss = true;
                let sha8 = changes::wire_hash(&current_sha);
                format!("\n[{path}] Current version: v={sha8}. Read the file to reconcile.")
            }
        };
        let remain = MAX_CONFLICT_RECOVERY_BYTES.saturating_sub(used_bytes);
        if remain == 0 {
            break;
        }
        if section.len() <= remain {
            used_bytes += section.len();
            sections.push(section);
        } else {
            const TRUNC: &str = "\n... [diff truncated]";
            if remain <= TRUNC.len() + 16 {
                break;
            }
            let cap = remain - TRUNC.len();
            let mut end = cap.min(section.len());
            while end > 0 && !section.is_char_boundary(end) {
                end -= 1;
            }
            if end > 0 {
                sections.push(format!("{}{TRUNC}", &section[..end]));
            }
            break;
        }
    }
    if !sections.is_empty() {
        if has_diff {
            let header = if has_miss { MIXED_HEADER } else { HEADER };
            err.recovery = format!("{header}{}", sections.join(""));
        } else if err.recovery.is_empty() {
            err.recovery = sections.join("").trim_start_matches('\n').to_string();
        } else {
            err.recovery.push_str(&sections.join(""));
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        auth::Principal,
        config::Config,
        operation::{EditArgs, FileEditSpec},
        types::PathMode,
    };
    use std::fs;

    fn test_policy(root: &Path) -> (tempfile::TempDir, Policy) {
        let state = tempfile::tempdir().unwrap();
        let auth = state.path().join("credentials.json");
        fs::write(&auth, "{}").unwrap();
        let cfg = Config {
            listen: "127.0.0.1:1".parse().unwrap(),
            default_cwd: root.to_path_buf(),
            shell: Default::default(),
            mode: Default::default(),
            tool_surface: Default::default(),
            host_label: None,
            allowed_hosts: vec![],
            protected_paths: vec![],
            admin_listen: None,
            advanced: crate::config::AdvancedConfig {
                requests_per_minute: 240,
                durability: Default::default(),
                protect_sensitive_paths: true,
                ..crate::config::AdvancedConfig::default()
            },
            home_dir: state.path().to_path_buf(),
            config_file: Default::default(),
            auth_file: auth,
            state_dir: state.path().to_path_buf(),
            tickets_file: state.path().join("login-tickets.json"),
        };
        let mut p = Principal::full("tester");
        p.path_mode = PathMode::Allow;
        p.roots = vec![root.to_path_buf()];
        let policy = Policy::new(&cfg, &p).unwrap();
        (state, policy)
    }

    #[test]
    fn enrich_conflict_reports_up_to_three_files_and_cache_miss_sha8() {
        let dir = tempfile::tempdir().unwrap();
        let (_state, policy) = test_policy(dir.path());
        let cache = file_ops::SnapshotCache::default();
        let owner = "tester";

        let mut specs = Vec::new();
        let mut current_hashes = Vec::new();
        for idx in 0..4 {
            let p = dir.path().join(format!("f{idx}.txt"));
            let old = format!("old line {idx}\n");
            let new = format!("new line {idx}\n");
            fs::write(&p, &new).unwrap();
            let old_sha = file_ops::hash(old.as_bytes());
            let new_sha = file_ops::hash(new.as_bytes());
            current_hashes.push(changes::wire_hash(&new_sha).to_owned());
            if idx < 2 {
                let canon = std::fs::canonicalize(&p).unwrap();
                cache.record_written(owner, &canon, &old_sha, old.into_bytes());
            }
            specs.push(FileEditSpec {
                path: p.to_string_lossy().into_owned(),
                old_string: Some("old".to_owned()),
                new_string: Some("x".to_owned()),
                replace_all: false,
                start_line: None,
                end_line: None,
                symbol: None,
                edits: None,
                expected_sha256: Some(changes::wire_hash(&old_sha).to_owned()),
            });
        }
        let args: EditArgs = serde_json::from_value(serde_json::json!({
            "files": specs,
        }))
        .unwrap();
        let work = Work::Mutation(Mutation::Edit(args));
        let err = Failure::new(Code::Conflict, "conflict", "orig");
        let enriched = enrich_conflict_for(err, &work, dir.path(), &policy, owner, &cache);
        assert!(enriched.recovery.len() <= 1_500);
        assert!(enriched.recovery.starts_with(
            "Changes since your expected version (diffs shown for cached files; read uncached files to reconcile):"
        ));
        assert!(enriched.recovery.contains("f0.txt"));
        assert!(enriched.recovery.contains("f1.txt"));
        assert!(enriched.recovery.contains(&format!(
            "Current version: v={}. Read the file to reconcile.",
            current_hashes[2]
        )));
        // Capped at 3 files.
        assert!(!enriched.recovery.contains("f3.txt"));
    }
}

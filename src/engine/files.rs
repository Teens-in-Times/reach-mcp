use super::{Context, Hand, blocking, cancelled_failure, is_cancel_set, schedule::Work};
use crate::{
    Config,
    auth::Principal,
    changes,
    error::{Code, Failure, Result},
    files as file_ops,
    jobs::{Completion, Jobs},
    operation::{DeleteArgs, GlobArgs, GrepArgs, Mutation, ReadArgs},
    policy::{BasePolicy, Policy},
    results::{MutationReply, TaskOutput},
};
use std::{
    path::{Path, PathBuf},
    sync::atomic::Ordering,
};

impl Context<'_> {
    pub(crate) async fn read(self, a: ReadArgs) -> Result<file_ops::ReadEntry> {
        let snapshots = self.hand.snapshots.clone();
        let req_cwd = a.cwd.clone();
        self.with_policy_cwd(req_cwd, move |cwd, policy, principal| {
            file_ops::read_one_with_cache(cwd, &a, policy, &principal.id, Some(&snapshots))
        })
        .await
    }

    pub(crate) async fn glob(self, a: GlobArgs) -> Result<file_ops::SearchResult> {
        let req_cwd = a.cwd.clone();
        self.with_policy_cwd(req_cwd, move |cwd, policy, _| {
            file_ops::search(cwd, file_ops::Search::Glob(&a), policy)
        })
        .await
    }

    pub(crate) async fn grep(self, a: GrepArgs) -> Result<file_ops::SearchResult> {
        let req_cwd = a.cwd.clone();
        self.with_policy_cwd(req_cwd, move |cwd, policy, _| {
            file_ops::search(cwd, file_ops::Search::Grep(&a), policy)
        })
        .await
    }

    pub(crate) async fn mutation(self, m: Mutation) -> Result<MutationReply> {
        if let Mutation::Delete(a) = &m
            && a.empty_dir
        {
            return self.delete_empty_dir(a.clone()).await;
        }
        let is_edit = matches!(&m, Mutation::Edit(_));
        let is_write = matches!(&m, Mutation::Write(_));
        let implicit_occ_hit = if let Some((req_cwd, raw_path)) = implicit_occ_target(&m) {
            let config = self.hand.config.clone();
            let base_policy = self.hand.base_policy.clone();
            let principal = self.principal.clone();
            let default_cwd = self.default_cwd.map(Path::to_path_buf);
            let snapshots = self.hand.snapshots.clone();
            let req_cwd = req_cwd.map(Path::to_path_buf);
            let raw_path = raw_path.to_owned();
            blocking(move || {
                let policy = Policy::with_base(&base_policy, &config, &principal)?;
                let cwd = Hand::resolve_cwd_blocking(
                    &config,
                    &base_policy,
                    req_cwd.as_deref(),
                    default_cwd.as_deref(),
                    &principal,
                    Some(&policy),
                )?;
                Ok(lookup_implicit_occ(
                    &raw_path,
                    &cwd,
                    &policy,
                    &principal.id,
                    &snapshots,
                    is_write,
                )
                .is_some())
            })
            .await
            .ok()
        } else {
            None
        };
        let telemetry = self.hand.audit.telemetry().clone();
        let res = self
            .hand
            .submit_with_cancel_ct(
                self.principal,
                Work::Mutation(m),
                self.cancel.clone(),
                self.request_ct.clone(),
                self.internal_task_id,
                self.default_cwd.map(Path::to_path_buf),
            )
            .await;
        let failed = res.is_err()
            || matches!(
                &res,
                Ok(MutationReply::Task(report))
                    if matches!(report.phase, crate::jobs::Phase::Failed { .. })
            );
        match implicit_occ_hit {
            Some(true) => telemetry.record_occ_cache_hit(),
            Some(false) if failed => telemetry.record_occ_cache_miss(),
            _ => {}
        }
        if is_edit {
            record_edit_telemetry(&telemetry, &res);
        }
        res
    }

    async fn delete_empty_dir(self, a: DeleteArgs) -> Result<MutationReply> {
        if a.expected_sha256.is_some() {
            return Err(Failure::invalid(
                "`expected_sha256` cannot be combined with `empty_dir: true`",
            ));
        }
        if a.operation_id.is_some() {
            return Err(Failure::invalid(
                "`operation_id` cannot be combined with `empty_dir: true`",
            ));
        }
        if self.is_cancelled() {
            return Err(cancelled_failure());
        }
        let gate = if a.preview {
            None
        } else {
            Some(self.hand.jobs.mutation_gate.clone().lock_owned().await)
        };
        let config = self.hand.config.clone();
        let base_policy = self.hand.base_policy.clone();
        let principal = self.principal.clone();
        let default_cwd = self.default_cwd.map(Path::to_path_buf);
        let cancel = self.cancel.clone();
        blocking(move || {
            let _gate = gate;
            if is_cancel_set(&cancel) {
                return Err(cancelled_failure());
            }
            delete_empty_dir_blocking(&config, &base_policy, &principal, default_cwd.as_deref(), a)
        })
        .await
    }
}

fn record_edit_telemetry(
    telemetry: &crate::audit::telemetry::Telemetry,
    res: &Result<MutationReply>,
) {
    match res {
        Ok(reply) => {
            let receipt = match reply {
                MutationReply::Preview(_) => None,
                MutationReply::Task(report) => match &report.phase {
                    crate::jobs::Phase::Completed {
                        result: TaskOutput::Files(r),
                    } if r.success => Some(r),
                    crate::jobs::Phase::Failed { error, .. } => {
                        if is_edit_not_found_error(error) {
                            telemetry.record_edit_not_found();
                        }
                        None
                    }
                    _ => None,
                },
            };
            if let Some(rec) = receipt {
                for f in &rec.files {
                    if f.matched_by.as_deref() == Some("dedent") {
                        telemetry.record_dedent_edit_hit();
                    }
                }
            }
        }
        Err(err) => {
            if is_edit_not_found_error(err) {
                telemetry.record_edit_not_found();
            }
        }
    }
}

fn is_edit_not_found_error(err: &Failure) -> bool {
    err.code == Code::NotFound
        || (err.code == Code::Conflict
            && (err.message.contains("not found") || err.message.contains("did not match")))
}

pub(super) fn validate_mutation_targets(work: &Work, cwd: &Path, policy: &Policy) -> Result<()> {
    if let Work::Mutation(m) = work {
        for path in m.targets() {
            policy.check_canonical_no_follow_leaf(&file_ops::resolve(cwd, path))?;
        }
    }
    Ok(())
}

fn implicit_occ_target(m: &Mutation) -> Option<(Option<&Path>, &str)> {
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

fn lookup_implicit_occ(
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
            } else if let Some(ref files) = a.files {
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
                let _ = files;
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

pub(super) fn plan_work_checked(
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

fn dir_not_empty_failure() -> Failure {
    Failure::new(
        Code::Conflict,
        "Directory is not empty",
        "Remove or relocate files inside the directory first; Delete never deletes recursively.",
    )
}

fn delete_empty_dir_blocking(
    config: &Config,
    base_policy: &BasePolicy,
    principal: &Principal,
    default_cwd: Option<&Path>,
    a: DeleteArgs,
) -> Result<MutationReply> {
    let policy = Policy::with_base(base_policy, config, principal)?;
    let cwd = Hand::resolve_cwd_blocking(
        config,
        base_policy,
        a.cwd.as_deref(),
        default_cwd,
        principal,
        Some(&policy),
    )?;
    let raw_path = strip_trailing_dir_seps(&file_ops::resolve(&cwd, &a.path));
    let path = policy.check_canonical_no_follow_leaf(&raw_path)?;
    if policy.is_root(&path)? {
        return Err(Failure::new(
            Code::PermissionDenied,
            "Refusing to delete a filesystem root or granted workspace root directory",
            "Only empty subdirectories inside a workspace root may be deleted.",
        ));
    }
    let meta = match std::fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(Failure::new(
                Code::NotFound,
                "Directory not found",
                "Check the path or list its parent directory.",
            ));
        }
        Err(e) => return Err(e.into()),
    };
    #[cfg(windows)]
    let is_reparse_dir = {
        use std::os::windows::fs::MetadataExt;
        meta.is_dir() && (meta.file_attributes() & 0x0400 != 0)
    };
    #[cfg(not(windows))]
    let is_reparse_dir = false;
    if meta.file_type().is_symlink() || is_reparse_dir {
        return Err(Failure::new(
            Code::PermissionDenied,
            "Delete target is a symbolic link or directory junction",
            "Remove links/junctions with an explicit filesystem command.",
        ));
    }
    if !meta.is_dir() {
        return Err(Failure::invalid(
            "`empty_dir: true` requires a directory; omit it to delete a regular file",
        ));
    }
    if std::fs::read_dir(&path)?.next().transpose()?.is_some() {
        return Err(dir_not_empty_failure());
    }
    if !a.preview {
        std::fs::remove_dir(&path).map_err(|e| {
            let not_empty = e.kind() == std::io::ErrorKind::DirectoryNotEmpty
                || (cfg!(windows) && e.raw_os_error() == Some(145));
            if not_empty {
                dir_not_empty_failure()
            } else {
                e.into()
            }
        })?;
    }
    let outcome = if a.preview {
        changes::Outcome::Planned
    } else {
        changes::Outcome::Applied
    };
    Ok(MutationReply::Preview(changes::Receipt {
        preview: a.preview,
        success: true,
        crash_atomic: false,
        files: vec![changes::FileReceipt {
            path: crate::policy::clean_path(&path),
            before_sha256: None,
            sha256: None,
            outcome,
            error: None,
            diff: String::new(),
            diff_truncated: false,
            added_lines: 0,
            removed_lines: 0,
            matched_by: None,
        }],
        error: None,
        cwd: Some(cwd),
    }))
}

fn strip_trailing_dir_seps(path: &Path) -> PathBuf {
    use std::path::Component;
    #[cfg(windows)]
    let normalized = {
        let s = path.to_string_lossy();
        if s.starts_with(r"\\?\") && s.contains('/') {
            PathBuf::from(s.replace('/', r"\"))
        } else {
            path.to_path_buf()
        }
    };
    #[cfg(not(windows))]
    let normalized = path.to_path_buf();
    let mut comps: Vec<Component<'_>> = normalized.components().collect();
    while comps.len() > 1 {
        let is_trailing_dot = matches!(comps.last(), Some(Component::CurDir))
            || matches!(comps.last(), Some(Component::Normal(s)) if *s == ".");
        if is_trailing_dot {
            comps.pop();
        } else {
            break;
        }
    }
    let mut out = PathBuf::new();
    for c in comps {
        out.push(c.as_os_str());
    }
    out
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

fn is_symbol_leak_error(err: &Failure) -> bool {
    let msg = &err.message;
    let rec = &err.recovery;
    (msg.contains("Symbol `") && msg.contains("not found in"))
        || msg.contains("symbols indexed")
        || msg.contains("Multiple symbols matched")
        || msg.contains("Ambiguous symbol")
        || msg.contains("Available symbols")
        || msg.contains("Matches:")
        || rec.contains("available symbols")
        || rec.contains("Available symbols")
        || rec.contains("Matches:")
}

fn scrub_write_only_error(mut err: Failure, work: &Work) -> Failure {
    if is_symbol_leak_error(&err) {
        err.message = "Symbol could not be resolved in target file".into();
        err.recovery =
            "Read permission is required to inspect available symbols in this file.".into();
        return err;
    }
    match err.code {
        Code::Conflict => {
            if matches!(work, Work::Mutation(Mutation::Edit(_))) {
                err.message = "Edit target did not match current file".into();
                err.recovery = "Verify expected_sha256 and target text before retrying.".into();
            } else if err.message.contains("current v=") {
                err.message = "Version mismatch against current file".into();
                err.recovery = "Provide the current file version before retrying.".into();
            } else if matches!(work, Work::Mutation(Mutation::ApplyPatch(_))) {
                err.message = "Patch context did not match current file".into();
                err.recovery = "Verify expected_sha256 and patch context before retrying.".into();
            } else if matches!(work, Work::Recover { .. }) {
                err.message = "File conflict against current workspace state".into();
                err.recovery = "Verify expected_sha256 and current state before retrying.".into();
            }
        }
        Code::AmbiguousMatch => {
            err.message = "Target text matched multiple locations".into();
            err.recovery = "Provide more surrounding context to disambiguate.".into();
        }
        Code::InvalidArguments if err.message.contains("Overlapping line ranges") => {
            err.message = "Edit ranges overlap in target file".into();
            err.recovery = "Provide non-overlapping edit targets.".into();
        }
        Code::InvalidArguments
            if err.message.contains("exceeds ") && err.message.contains(" lines") =>
        {
            err.message = "Line range is out of bounds for the current file".into();
        }
        _ => {}
    }
    err
}

pub(super) fn scrub_write_only_receipt(
    receipt: &mut crate::changes::Receipt,
    work: &Work,
    is_preview: bool,
) {
    if let Some(err) = receipt.error.take() {
        receipt.error = Some(scrub_write_only_error(err, work));
    }
    for f in &mut receipt.files {
        f.diff.clear();
        f.diff_truncated = false;
        f.before_sha256 = None;
        f.sha256 = None;
        f.matched_by = None;
        if let Some(err) = f.error.take() {
            f.error = Some(scrub_write_only_error(err, work));
        }
        if is_preview {
            f.added_lines = 0;
            f.removed_lines = 0;
        }
    }
}

fn sync_snapshots_after_commit(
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

#[allow(clippy::too_many_arguments)]
pub(super) fn execute_mutation_blocking(
    jobs: &Jobs,
    tracked: &crate::jobs::Task,
    owner: &str,
    work: &Work,
    cwd: &Path,
    policy: &Policy,
    snapshots: &file_ops::SnapshotCache,
    can_read: bool,
) -> Result<Completion> {
    let id = crate::util::lock_or_recover(&tracked.record).task_id;
    let changes = plan_work_checked(work, cwd, policy, jobs, owner, snapshots, can_read)?;
    let committed = crate::journal::commit_with_durability(
        &jobs.recovery_root(),
        id,
        owner,
        &changes,
        jobs.durability(),
    )?;
    tracked
        .recovery_bytes
        .store(committed.disk_bytes, Ordering::Release);
    tracked.recovery.store(true, Ordering::Release);
    let mut out_receipt = committed.receipt.clone();
    if !can_read {
        scrub_write_only_receipt(&mut out_receipt, work, false);
    }
    let output = TaskOutput::Files(out_receipt);
    sync_snapshots_after_commit(snapshots, owner, &changes, &committed.receipt);
    if let Some(error) = committed.recording_error {
        Ok(Completion::Unknown {
            error,
            result: Some(output),
        })
    } else if committed.receipt.success {
        Ok(Completion::Completed { result: output })
    } else {
        let commit_err = committed.receipt.error.map(|e| {
            if can_read {
                e
            } else {
                scrub_write_only_error(e, work)
            }
        });
        Ok(Completion::Failed {
            error: commit_err.unwrap_or_else(|| {
                Failure::new(
                    Code::Io,
                    "File commit failed",
                    "Inspect every file outcome and Recover before retrying.",
                )
            }),
            result: Some(output),
        })
    }
}

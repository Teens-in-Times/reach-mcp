use super::{
    delete_dir::delete_empty_dir_blocking,
    occ::{implicit_occ_target, lookup_implicit_occ},
};
use crate::{
    engine::{
        Context, Hand, WorkspaceCache, blocking, cancelled_failure, is_cancel_set, schedule::Work,
    },
    error::{Code, Failure, Result},
    files as file_ops,
    operation::{DeleteArgs, GlobArgs, GrepArgs, Mutation, ReadArgs},
    policy::Policy,
    results::{MutationReply, TaskOutput},
};
use std::path::Path;

#[derive(Clone, Copy)]
enum MutationInvalidationKind {
    Rename,
    Delete,
    FileWriteOrPatch,
}

impl MutationInvalidationKind {
    fn of(m: &Mutation) -> Self {
        match m {
            Mutation::Rename(_) => Self::Rename,
            Mutation::Delete(_) => Self::Delete,
            Mutation::Write(_) | Mutation::Edit(_) | Mutation::ApplyPatch(_) => {
                Self::FileWriteOrPatch
            }
        }
    }
}

fn invalidate_receipt_paths(
    ws: &WorkspaceCache,
    kind: MutationInvalidationKind,
    receipt: &crate::changes::Receipt,
) {
    if receipt.preview {
        return;
    }
    for f in &receipt.files {
        let resolved = if f.path.is_absolute() {
            std::borrow::Cow::Borrowed(f.path.as_path())
        } else if let Some(ref base) = receipt.cwd {
            std::borrow::Cow::Owned(base.join(&f.path))
        } else {
            std::borrow::Cow::Borrowed(f.path.as_path())
        };
        match kind {
            MutationInvalidationKind::Rename => ws.invalidate_tree(&resolved),
            MutationInvalidationKind::Delete => ws.invalidate_file_mutation(&resolved, true),
            MutationInvalidationKind::FileWriteOrPatch => {
                let created_or_deleted =
                    f.before_sha256.is_none() || f.sha256.is_none() || !receipt.success;
                ws.invalidate_file_mutation(&resolved, created_or_deleted);
            }
        }
    }
}

fn invalidate_mutation_reply(
    ws: &WorkspaceCache,
    kind: MutationInvalidationKind,
    reply: &MutationReply,
) {
    let MutationReply::Task(report) = reply else {
        return;
    };
    let receipt = match &report.phase {
        crate::jobs::Phase::Completed {
            result: TaskOutput::Files(r),
        }
        | crate::jobs::Phase::Failed {
            result: Some(TaskOutput::Files(r)),
            ..
        }
        | crate::jobs::Phase::Unknown {
            result: Some(TaskOutput::Files(r)),
            ..
        } => Some(r),
        _ => None,
    };
    if let Some(rec) = receipt {
        invalidate_receipt_paths(ws, kind, rec);
    }
}

impl Context<'_> {
    pub(crate) async fn read(self, a: ReadArgs) -> Result<file_ops::ReadEntry> {
        let snapshots = self.hand.snapshots.clone();
        let tickets = self.hand.transfer_tickets.clone();
        let req_cwd = a.cwd.clone();
        self.with_policy_cwd(req_cwd, move |cwd, policy, principal| {
            let mut entry =
                file_ops::read_one_with_cache(cwd, &a, policy, &principal.id, Some(&snapshots))?;
            if a.download_ticket {
                crate::engine::transfer::attach_download_ticket_if_requested(
                    &mut entry,
                    cwd,
                    &a.path,
                    policy,
                    &tickets,
                    &principal.credential_id,
                );
            }
            Ok(entry)
        })
        .await
    }

    pub(crate) async fn glob(self, a: GlobArgs) -> Result<file_ops::SearchResult> {
        let workspace_cache = self.hand.workspace_cache.clone();
        let cancel = self.cancel.clone();
        let req_cwd = a.cwd.clone();
        self.with_policy_cwd(req_cwd, move |cwd, policy, _| {
            if workspace_cache.is_enabled() {
                file_ops::Search::Glob(&a).execute_with_cache(
                    cwd,
                    policy,
                    Some(&workspace_cache),
                    cancel.as_deref(),
                )
            } else {
                file_ops::search(cwd, file_ops::Search::Glob(&a), policy)
            }
        })
        .await
    }

    pub(crate) async fn grep(self, a: GrepArgs) -> Result<file_ops::SearchResult> {
        let snapshots = self.hand.snapshots.clone();
        let workspace_cache = self.hand.workspace_cache.clone();
        let cancel = self.cancel.clone();
        let req_cwd = a.cwd.clone();
        self.with_policy_cwd(req_cwd, move |cwd, policy, principal| {
            let res = if workspace_cache.is_enabled() {
                file_ops::Search::Grep(&a).execute_with_cache(
                    cwd,
                    policy,
                    Some(&workspace_cache),
                    cancel.as_deref(),
                )?
            } else {
                file_ops::search(cwd, file_ops::Search::Grep(&a), policy)?
            };
            for (canon_path, full_sha) in &res.observed_hashes {
                snapshots.record_observed_sha256_canonical(&principal.id, canon_path, full_sha);
            }
            Ok(res)
        })
        .await
    }

    pub(crate) async fn mutation(self, m: Mutation) -> Result<MutationReply> {
        if let Mutation::Delete(a) = &m
            && a.empty_dir
        {
            return self.delete_empty_dir(a.clone()).await;
        }
        let inv_kind = MutationInvalidationKind::of(&m);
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
                let cwd = Hand::resolve_cwd_blocking_with_mode(
                    &config,
                    &base_policy,
                    req_cwd.as_deref(),
                    default_cwd.as_deref(),
                    &principal,
                    Some(&policy),
                    is_write,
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
        let workspace_cache = self.hand.workspace_cache.clone();
        let res = self
            .hand
            .submit_with_cancel_ct(crate::engine::schedule::SubmitWorkArgs {
                principal: self.principal,
                work: Work::Mutation(m),
                cancel: self.cancel.clone(),
                request_ct: self.request_ct.clone(),
                internal_task_id: self.internal_task_id,
                default_cwd: self.default_cwd.map(Path::to_path_buf),
                cell_id: self.cell_id.clone(),
            })
            .await;
        if let Ok(ref reply) = res {
            invalidate_mutation_reply(&workspace_cache, inv_kind, reply);
        }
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
        if let Err(ref e) = res
            && e.code == Code::PermissionDenied
            && e.message
                .starts_with(crate::policy::POLICY_HOOK_DENIED_PREFIX)
        {
            telemetry.record_policy_hook_denial();
        } else if let Ok(MutationReply::Task(ref report)) = res
            && let crate::jobs::Phase::Failed { ref error, .. } = report.phase
            && error.code == Code::PermissionDenied
            && error
                .message
                .starts_with(crate::policy::POLICY_HOOK_DENIED_PREFIX)
        {
            telemetry.record_policy_hook_denial();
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
        let workspace_cache = self.hand.workspace_cache.clone();
        blocking(move || {
            let _gate = gate;
            if is_cancel_set(&cancel) {
                return Err(cancelled_failure());
            }
            delete_empty_dir_blocking(
                &config,
                &base_policy,
                &principal,
                default_cwd.as_deref(),
                &workspace_cache,
                a,
            )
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

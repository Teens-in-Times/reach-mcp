use super::{
    draft_edit,
    occ::{plan_work_checked, sync_snapshots_after_commit},
    scrub::{scrub_write_only_error, scrub_write_only_receipt},
};
use crate::{
    changes,
    engine::{WorkspaceCache, schedule::Work},
    error::{Code, Failure, Result},
    files as file_ops,
    jobs::{Completion, Jobs},
    operation::Mutation,
    policy::Policy,
    results::TaskOutput,
};
use std::{path::Path, sync::atomic::Ordering};

pub(in crate::engine) struct MutationExecCtx<'a> {
    pub(in crate::engine) jobs: &'a Jobs,
    pub(in crate::engine) tracked: &'a crate::jobs::Task,
    pub(in crate::engine) owner: &'a str,
    pub(in crate::engine) work: &'a Work,
    pub(in crate::engine) cwd: &'a Path,
    pub(in crate::engine) policy: &'a Policy,
    pub(in crate::engine) snapshots: &'a file_ops::SnapshotCache,
    pub(in crate::engine) edit_drafts: &'a file_ops::EditDraftStore,
    pub(in crate::engine) can_read: bool,
}

fn invalidate_workspace_after_commit(
    ws: &WorkspaceCache,
    work: &Work,
    changes: &[changes::Change],
    receipt: &changes::Receipt,
) {
    let force_tree = matches!(work, Work::Recover { .. }) || !receipt.success;
    for change in changes {
        if force_tree {
            ws.invalidate_tree(&change.path);
        } else {
            let created_or_deleted = change.before.is_none() || change.after.is_none();
            ws.invalidate_file_mutation(&change.path, created_or_deleted);
        }
    }
}

pub(in crate::engine) fn execute_mutation_blocking(ctx: MutationExecCtx<'_>) -> Result<Completion> {
    let MutationExecCtx {
        jobs,
        tracked,
        owner,
        work,
        cwd,
        policy,
        snapshots,
        edit_drafts,
        can_read,
    } = ctx;
    let id = crate::util::lock_or_recover(&tracked.record).task_id;
    let (changes, resumed_draft_id) = match work {
        Work::Mutation(Mutation::Edit(args)) if args.draft_id.is_some() || args.patch.is_some() => {
            let (planned, draft_id) =
                draft_edit::plan_draft_resume(args, policy, owner, edit_drafts, can_read)?;
            (planned, Some(draft_id))
        }
        _ => {
            let planned =
                match plan_work_checked(work, cwd, policy, jobs, owner, snapshots, can_read) {
                    Ok(c) => c,
                    Err(err) => {
                        if let Work::Mutation(m) = work
                            && let Some(staged_err) = draft_edit::try_stage_partial_edit(
                                m,
                                cwd,
                                policy,
                                owner,
                                snapshots,
                                edit_drafts,
                                can_read,
                            )
                        {
                            return Err(staged_err);
                        }
                        return Err(err);
                    }
                };
            (planned, None)
        }
    };
    if changes.is_empty()
        && let Work::Mutation(Mutation::Delete(d)) = work
        && d.if_exists
    {
        let receipt = if can_read {
            super::scrub::delete_if_exists_missing_receipt(Path::new(&d.path), false, None, true)
        } else {
            let target = policy.check_canonical_mutation(&file_ops::resolve(cwd, &d.path))?;
            super::scrub::delete_if_exists_missing_receipt(&target, false, None, false)
        };
        return Ok(Completion::Completed {
            result: TaskOutput::Files(receipt),
        });
    }
    let committed = match crate::journal::commit_with_options(
        &jobs.recovery_root(),
        id,
        owner,
        &changes,
        jobs.durability(),
        matches!(work, Work::Recover { .. }),
    ) {
        Ok(c) => c,
        Err(err) => {
            if let Some(ws) = snapshots.workspace_cache() {
                for change in &changes {
                    ws.invalidate_tree(&change.path);
                }
            }
            return Err(err);
        }
    };
    tracked
        .recovery_bytes
        .store(committed.disk_bytes, Ordering::Release);
    let suppress_recovery_flag =
        !can_read && matches!(work, Work::Mutation(Mutation::Delete(d)) if d.if_exists);
    if !suppress_recovery_flag {
        tracked.recovery.store(true, Ordering::Release);
    }
    sync_snapshots_after_commit(snapshots, owner, &changes, &committed.receipt);
    if let Some(ws) = snapshots.workspace_cache() {
        invalidate_workspace_after_commit(&ws, work, &changes, &committed.receipt);
    }
    let mut out_receipt = committed.receipt.clone();
    if can_read
        && committed.receipt.success
        && committed.recording_error.is_none()
        && matches!(work, Work::Mutation(Mutation::Edit(_)))
    {
        let _ = super::impact::populate_edit_impact_hints(
            &mut out_receipt,
            &changes,
            cwd,
            policy,
            owner,
            snapshots,
        );
    }
    if !can_read {
        scrub_write_only_receipt(&mut out_receipt, work, false);
    }
    let output = TaskOutput::Files(out_receipt);
    if committed.receipt.success
        && let Work::Recover { group_ids, .. } = work
    {
        jobs.mark_recovery_reverted(group_ids);
    }
    if committed.receipt.success
        && let Some(draft_id) = resumed_draft_id
    {
        edit_drafts.remove_owned(owner, &draft_id);
    }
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

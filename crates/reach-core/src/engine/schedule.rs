use super::{
    Hand, blocking, cancelled_failure, cancelled_not_started,
    cold_ops::ended_task,
    files::{
        MutationExecCtx, delete_if_exists_missing_receipt, execute_mutation_blocking,
        plan_work_checked, scrub_write_only_receipt, validate_and_probe_implicit_occ,
    },
    is_cancel_set,
};
use crate::{
    auth::Principal,
    changes,
    error::{Code, Failure, Result},
    jobs::{Completion, Jobs},
    operation::{Kind, Mutation, RecoverArgs},
    policy::Policy,
    results::MutationReply,
};
use serde::Serialize;
use std::{
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
};
use uuid::Uuid;

/// Scheduling covers journal-backed file mutations and recovery commits.
#[derive(Clone, Serialize)]
#[allow(clippy::large_enum_variant)]
pub(super) enum Work {
    Mutation(Mutation),
    Recover {
        args: RecoverArgs,
        source_id: Uuid,
        group_ids: Vec<Uuid>,
    },
}

impl Work {
    pub(super) fn kind(&self) -> Kind {
        match self {
            Self::Mutation(m) => m.kind(),
            Self::Recover { .. } => Kind::Recover,
        }
    }

    pub(super) fn options(&mut self) -> (Option<PathBuf>, Option<Uuid>, bool, u64) {
        match self {
            Self::Mutation(m) => {
                let (cwd, id, preview) = m.options();
                (cwd, id, preview, 10)
            }
            Self::Recover { args, .. } => {
                (args.cwd.take(), args.operation_id.take(), args.preview, 10)
            }
        }
    }

    pub(super) fn plan(
        &self,
        cwd: &Path,
        policy: &Policy,
        jobs: &Jobs,
        owner: &str,
    ) -> Result<Vec<changes::Change>> {
        match self {
            Self::Mutation(m) => m.plan(cwd, policy),
            Self::Recover { group_ids, .. } => {
                for &gid in group_ids {
                    ended_task(jobs, owner, gid)?;
                }
                crate::journal::restore_plan_group_auto(
                    &jobs.recovery_root(),
                    group_ids,
                    owner,
                    cwd,
                    policy,
                )
            }
        }
    }
}

impl Hand {
    async fn preview_work(
        &self,
        principal: Principal,
        work: Work,
        req_cwd: Option<PathBuf>,
        default_cwd: Option<PathBuf>,
        occ_probe: Option<Arc<std::sync::atomic::AtomicU8>>,
    ) -> Result<MutationReply> {
        let config = self.config.clone();
        let base_policy = self.base_policy.clone();
        let jobs = self.jobs.clone();
        let snapshots = self.snapshots.clone();
        let edit_drafts = self.edit_drafts.clone();
        blocking(move || {
            let policy = Policy::with_base(&base_policy, &config, &principal)?;
            let cwd = Self::resolve_cwd_blocking_with_mode(
                &config,
                &base_policy,
                req_cwd.as_deref(),
                default_cwd.as_deref(),
                &principal,
                Some(&policy),
                matches!(work, Work::Mutation(Mutation::Write(_))),
            )?;
            if let Some(hit) =
                validate_and_probe_implicit_occ(&work, &cwd, &policy, &principal.id, &snapshots)?
                && let Some(ref slot) = occ_probe
            {
                slot.store(
                    if hit { 2 } else { 1 },
                    std::sync::atomic::Ordering::Relaxed,
                );
            }
            let can_read = principal.allows("Read");
            let plan = match &work {
                Work::Mutation(Mutation::Edit(args))
                    if args.draft_id.is_some() || args.patch.is_some() =>
                {
                    super::files::draft_edit::plan_draft_resume(
                        args,
                        &policy,
                        &principal.id,
                        &edit_drafts,
                        can_read,
                    )?
                    .0
                }
                _ => plan_work_checked(
                    &work,
                    &cwd,
                    &policy,
                    &jobs,
                    &principal.id,
                    &snapshots,
                    can_read,
                )?,
            };
            if plan.is_empty()
                && let Work::Mutation(Mutation::Delete(ref d)) = work
                && d.if_exists
            {
                if can_read {
                    return Ok(delete_if_exists_missing_receipt(
                        Path::new(&d.path),
                        true,
                        Some(cwd),
                        true,
                    ));
                }
                let target =
                    policy.check_canonical_mutation(&crate::files::resolve(&cwd, &d.path))?;
                return Ok(delete_if_exists_missing_receipt(
                    &target,
                    true,
                    Some(cwd),
                    false,
                ));
            }
            let mut receipt =
                changes::execute_with_options(&plan, true, matches!(work, Work::Recover { .. }))?;
            receipt.cwd = Some(cwd);
            if !can_read {
                scrub_write_only_receipt(&mut receipt, &work, true);
            }
            Ok(receipt)
        })
        .await
        .map(MutationReply::Preview)
    }

    pub(super) async fn submit_with_cancel_ct(
        &self,
        args: SubmitWorkArgs<'_>,
    ) -> Result<MutationReply> {
        let SubmitWorkArgs {
            principal: p,
            mut work,
            cancel,
            request_ct,
            internal_task_id,
            default_cwd,
            cell_id,
            occ_probe,
        } = args;
        let (req_cwd, id, preview, wait) = work.options();
        if preview {
            return self
                .preview_work(p.clone(), work, req_cwd, default_cwd, occ_probe)
                .await;
        }
        let config = Arc::clone(&self.config);
        let base_policy = Arc::clone(&self.base_policy);
        let principal = p.clone();
        let jobs = Arc::clone(&self.jobs);
        let snapshots = Arc::clone(&self.snapshots);
        let edit_drafts = Arc::clone(&self.edit_drafts);
        enum SubmitOutcome {
            Done(Box<crate::jobs::Report>),
            Pending(Arc<crate::jobs::Task>),
        }
        let outcome = blocking(move || {
            let is_cancelled = || is_cancel_set(&cancel);
            if is_cancelled() {
                return Err(cancelled_failure());
            }
            let can_read = principal.allows("Read");
            let policy = Policy::with_base(&base_policy, &config, &principal)?;
            let cwd = Self::resolve_cwd_blocking_with_mode(
                &config,
                &base_policy,
                req_cwd.as_deref(),
                default_cwd.as_deref(),
                &principal,
                Some(&policy),
                matches!(work, Work::Mutation(Mutation::Write(_))),
            )?;
            if let Some(hit) =
                validate_and_probe_implicit_occ(&work, &cwd, &policy, &principal.id, &snapshots)?
                && let Some(ref slot) = occ_probe
            {
                slot.store(
                    if hit { 2 } else { 1 },
                    std::sync::atomic::Ordering::Relaxed,
                );
            }
            if let Work::Recover { group_ids, .. } = &work {
                for &gid in group_ids {
                    ended_task(&jobs, &principal.id, gid)?;
                }
            }
            let fast_permit = jobs.slots.clone().try_acquire_owned().ok();
            let (fast_permit, fast_gate) = match fast_permit {
                Some(p) => match jobs.mutation_gate.clone().try_lock_owned() {
                    Ok(g) => (Some(p), Some(g)),
                    Err(_) => (None, None),
                },
                None => (None, None),
            };
            let start_running = fast_permit.is_some();
            let (task, created) = jobs.start_owned_with_spec(crate::jobs::StartTaskSpec {
                owner: &principal.id,
                tool: work.kind(),
                cwd: &cwd,
                args: &work,
                id,
                internal_id: internal_task_id,
                start_running,
                cell_id: cell_id.as_deref(),
            })?;
            if !created {
                if is_cancelled() {
                    return Err(cancelled_failure());
                }
                return Ok(SubmitOutcome::Pending(task));
            }
            if fast_permit.is_some() && fast_gate.is_some() {
                let _permit = fast_permit;
                let _gate = fast_gate;
                let _active_guard = crate::jobs::ActiveTaskGuard::new(jobs.clone(), task.clone());
                if is_cancelled() || task.cancel.is_cancelled() {
                    drop(_gate);
                    let report = jobs.finish_and_snapshot(&task, cancelled_not_started());
                    return Ok(SubmitOutcome::Done(Box::new(report)));
                }
                let completion = execute_mutation_blocking(MutationExecCtx {
                    jobs: &jobs,
                    tracked: &task,
                    owner: &principal.id,
                    work: &work,
                    cwd: &cwd,
                    policy: &policy,
                    snapshots: &snapshots,
                    edit_drafts: &edit_drafts,
                    can_read,
                })
                .unwrap_or_else(|error| Completion::Failed {
                    error,
                    result: None,
                });
                drop(_gate);
                let report = jobs.finish_and_snapshot(&task, completion);
                return Ok(SubmitOutcome::Done(Box::new(report)));
            }
            if is_cancelled() {
                task.cancel.cancel();
            }
            tokio::spawn(run_work(WorkerArgs {
                jobs,
                task: Arc::clone(&task),
                owner: principal.id,
                work,
                cwd,
                policy,
                snapshots,
                edit_drafts,
                can_read,
                fast_permit,
                fast_gate,
            }));
            Ok(SubmitOutcome::Pending(task))
        })
        .await?;
        let report = match outcome {
            SubmitOutcome::Done(r) => *r,
            SubmitOutcome::Pending(t) => {
                self.jobs
                    .report_cancellable(&t, wait, request_ct.as_ref())
                    .await
            }
        };
        Ok(MutationReply::Task(report))
    }
}

async fn finish_blocking(jobs: &Arc<Jobs>, task: &Arc<crate::jobs::Task>, completion: Completion) {
    let jobs = jobs.clone();
    let task = task.clone();
    if let Err(err) = tokio::task::spawn_blocking(move || jobs.finish(&task, completion)).await {
        eprintln!("Warning: task finish blocking worker failed: {err}");
    }
}

struct WorkerArgs {
    jobs: Arc<Jobs>,
    task: Arc<crate::jobs::Task>,
    owner: String,
    work: Work,
    cwd: PathBuf,
    policy: Policy,
    snapshots: Arc<crate::files::SnapshotCache>,
    edit_drafts: Arc<crate::files::EditDraftStore>,
    can_read: bool,
    fast_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    fast_gate: Option<tokio::sync::OwnedMutexGuard<()>>,
}

async fn run_work(args: WorkerArgs) {
    let WorkerArgs {
        jobs,
        task,
        owner,
        work,
        cwd,
        policy,
        snapshots,
        edit_drafts,
        can_read,
        fast_permit,
        fast_gate,
    } = args;
    let _active_guard = crate::jobs::ActiveTaskGuard::new(jobs.clone(), task.clone());
    let already_running = fast_permit.is_some();
    let _permit = match fast_permit {
        Some(p) => p,
        None => tokio::select! {
            permit = jobs.slots.clone().acquire_owned() => match permit {
                Ok(p) => p,
                Err(_) => {
                    finish_blocking(
                        &jobs,
                        &task,
                        Completion::Interrupted {
                            error: Failure::new(
                                Code::Interrupted,
                                "Executor is shutting down",
                                "Retry after reconnecting.",
                            ),
                        },
                    )
                    .await;
                    return;
                }
            },
            _ = task.cancel.cancelled() => {
                finish_blocking(&jobs, &task, cancelled_not_started()).await;
                return;
            }
        },
    };
    let _gate = match fast_gate {
        Some(g) => g,
        None => tokio::select! {
            gate = jobs.mutation_gate.clone().lock_owned() => gate,
            _ = task.cancel.cancelled() => {
                finish_blocking(&jobs, &task, cancelled_not_started()).await;
                return;
            }
        },
    };
    if !already_running {
        let j = jobs.clone();
        let t = task.clone();
        match blocking(move || j.running(&t)).await {
            Ok(true) => {}
            Ok(false) => {
                finish_blocking(&jobs, &task, cancelled_not_started()).await;
                return;
            }
            Err(error) => {
                finish_blocking(
                    &jobs,
                    &task,
                    Completion::Failed {
                        error,
                        result: None,
                    },
                )
                .await;
                return;
            }
        }
    }
    if already_running && task.cancel.is_cancelled() {
        finish_blocking(&jobs, &task, cancelled_not_started()).await;
        return;
    }
    let j = jobs.clone();
    let tracked = task.clone();
    let completion = blocking(move || {
        execute_mutation_blocking(MutationExecCtx {
            jobs: &j,
            tracked: &tracked,
            owner: &owner,
            work: &work,
            cwd: &cwd,
            policy: &policy,
            snapshots: &snapshots,
            edit_drafts: &edit_drafts,
            can_read,
        })
    })
    .await;
    finish_blocking(
        &jobs,
        &task,
        completion.unwrap_or_else(|error| Completion::Failed {
            error,
            result: None,
        }),
    )
    .await;
}

pub(super) struct SubmitWorkArgs<'a> {
    pub(super) principal: &'a Principal,
    pub(super) work: Work,
    pub(super) cancel: Option<Arc<AtomicBool>>,
    pub(super) request_ct: Option<tokio_util::sync::CancellationToken>,
    pub(super) internal_task_id: Option<Uuid>,
    pub(super) default_cwd: Option<PathBuf>,
    pub(super) cell_id: Option<String>,
    pub(super) occ_probe: Option<Arc<std::sync::atomic::AtomicU8>>,
}

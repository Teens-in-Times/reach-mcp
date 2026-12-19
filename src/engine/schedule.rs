use super::{
    Context, Hand, blocking, cancelled_failure, cancelled_not_started,
    dispatch::ensure_allowed,
    files::{
        execute_mutation_blocking, plan_work_checked, scrub_write_only_receipt,
        validate_mutation_targets,
    },
    is_cancel_set,
    recover::ended_task,
    shell::run_shell_work,
};
use crate::{
    auth::Principal,
    changes,
    error::{Code, Failure, Result},
    jobs::{Completion, Jobs},
    operation::{
        InputArgs, Kind, Mutation, PollArgs, RecoverArgs, RecoveryAction, ShellArgs, TaskId,
        TasksArgs,
    },
    policy::Policy,
    results::{self, MutationReply, Reply},
};
use serde::Serialize;
use std::{
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
};
use uuid::Uuid;

/// Scheduling distinguishes ordinary command execution, file mutation planning, and recovery.
/// Individual file operation variants and their planners come from the operation registry.
#[derive(Clone, Serialize)]
pub(super) enum Work {
    Mutation(Mutation),
    Recover(RecoverArgs),
    Shell(ShellArgs),
}

impl Work {
    pub(super) fn kind(&self) -> Kind {
        match self {
            Self::Mutation(m) => m.kind(),
            Self::Recover(_) => Kind::Recover,
            Self::Shell(_) => Kind::Shell,
        }
    }

    pub(super) fn options(
        &mut self,
        default_shell_wait_secs: Option<u64>,
    ) -> (Option<PathBuf>, Option<Uuid>, bool, u64) {
        match self {
            Self::Mutation(m) => {
                let (cwd, id, preview) = m.options();
                (cwd, id, preview, 10)
            }
            Self::Recover(a) => (a.cwd.take(), a.operation_id.take(), a.preview, 10),
            Self::Shell(a) => (
                a.cwd.take(),
                a.operation_id.take(),
                false,
                a.wait_seconds
                    .take()
                    .map(|n| n.get())
                    .unwrap_or_else(|| default_shell_wait_secs.unwrap_or(10)),
            ),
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
            Self::Recover(a) => {
                ended_task(jobs, owner, a.source_task_id)?;
                let RecoveryAction::Restore { versions } = &a.recovery else {
                    return Err(Failure::invalid("Only restore is a background mutation"));
                };
                crate::journal::restore_plan(
                    &jobs.recovery_root(),
                    a.source_task_id,
                    owner,
                    cwd,
                    versions,
                    policy,
                )
            }
            Self::Shell(_) => Err(Failure::new(
                Code::Internal,
                "Command cannot produce a file plan",
                "Inspect executor routing.",
            )),
        }
    }
}

impl Hand {
    pub async fn inspect_task(
        &self,
        p: &Principal,
        task_id: Uuid,
        wait_seconds: u64,
    ) -> Result<Reply> {
        self.inspect_task_with_ct(p, task_id, wait_seconds, None)
            .await
    }

    pub async fn inspect_task_with_ct(
        &self,
        p: &Principal,
        task_id: Uuid,
        wait_seconds: u64,
        request_ct: Option<tokio_util::sync::CancellationToken>,
    ) -> Result<Reply> {
        ensure_allowed(p, "Tasks")?;
        let t = self.jobs.get_owned(&p.id, task_id)?;
        Ok(Reply::Tasks(results::TasksReply::Task(Box::new(
            self.jobs
                .report_cancellable(&t, wait_seconds, request_ct.as_ref())
                .await,
        ))))
    }

    async fn preview_work(
        &self,
        principal: Principal,
        work: Work,
        req_cwd: Option<PathBuf>,
        default_cwd: Option<PathBuf>,
    ) -> Result<MutationReply> {
        let config = self.config.clone();
        let base_policy = self.base_policy.clone();
        let jobs = self.jobs.clone();
        let snapshots = self.snapshots.clone();
        blocking(move || {
            let policy = Policy::with_base(&base_policy, &config, &principal)?;
            let cwd = Self::resolve_cwd_blocking(
                &config,
                &base_policy,
                req_cwd.as_deref(),
                default_cwd.as_deref(),
                &principal,
                Some(&policy),
            )?;
            validate_mutation_targets(&work, &cwd, &policy)?;
            let can_read = principal.allows("Read");
            let plan = plan_work_checked(
                &work,
                &cwd,
                &policy,
                &jobs,
                &principal.id,
                &snapshots,
                can_read,
            )?;
            let mut receipt = changes::execute(&plan, true)?;
            receipt.cwd = Some(cwd);
            if !can_read {
                scrub_write_only_receipt(&mut receipt, true);
            }
            Ok(receipt)
        })
        .await
        .map(MutationReply::Preview)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn submit_with_cancel_ct(
        &self,
        p: &Principal,
        mut work: Work,
        cancel: Option<Arc<AtomicBool>>,
        request_ct: Option<tokio_util::sync::CancellationToken>,
        internal_task_id: Option<Uuid>,
        default_cwd: Option<PathBuf>,
        default_shell_wait_secs: Option<u64>,
    ) -> Result<MutationReply> {
        let (req_cwd, id, preview, wait) = work.options(default_shell_wait_secs);
        if preview {
            return self
                .preview_work(p.clone(), work, req_cwd, default_cwd)
                .await;
        }
        let config = self.config.clone();
        let base_policy = self.base_policy.clone();
        let principal = p.clone();
        let jobs = self.jobs.clone();
        let owner = p.id.clone();
        let shell_kind = self.config.shell;
        let exec_limits = self.config.exec_limits.clone();
        let snapshots = self.snapshots.clone();
        let pwsh_pool = self.pwsh_pool.clone();
        // Reservation and worker dispatch share a non-cancellable blocking section. A disconnected
        // HTTP caller cannot leave a durable queued task with no worker to service it.
        // When a worker slot (and mutation gate if needed) is immediately free:
        // - File mutations execute plan + journal commit + finish inline in this single blocking
        //   thread (eliminating 3 thread-pool hops, `tokio::spawn`, and `Notify` wakeups).
        // - Shell commands reserve directly as `Running` to skip a `Queued -> Running` write.
        enum SubmitOutcome {
            Done(Box<crate::jobs::Report>),
            Pending(Arc<crate::jobs::Task>),
        }
        let outcome = blocking(move || {
            let is_cancelled = || is_cancel_set(&cancel);
            if is_cancelled() {
                return Err(cancelled_failure());
            }
            let is_shell = matches!(&work, Work::Shell(_));
            let can_read = principal.allows("Read");
            let policy = if is_shell {
                if can_read {
                    Policy::with_base(&base_policy, &config, &principal).ok()
                } else {
                    None
                }
            } else {
                Some(Policy::with_base(&base_policy, &config, &principal)?)
            };
            let cwd = Self::resolve_cwd_blocking(
                &config,
                &base_policy,
                req_cwd.as_deref(),
                default_cwd.as_deref(),
                &principal,
                if is_shell { None } else { policy.as_ref() },
            )?;
            if !is_shell {
                let pol = policy.as_ref().expect("file mutation policy");
                validate_mutation_targets(&work, &cwd, pol)?;
                if let Work::Recover(a) = &work {
                    ended_task(&jobs, &owner, a.source_task_id)?;
                }
            }
            let fast_permit = jobs.slots.clone().try_acquire_owned().ok();
            let (fast_permit, fast_gate) = match fast_permit {
                Some(p) if is_shell => (Some(p), None),
                Some(p) => match jobs.mutation_gate.clone().try_lock_owned() {
                    Ok(g) => (Some(p), Some(g)),
                    Err(_) => (None, None),
                },
                None => (None, None),
            };
            let start_running = fast_permit.is_some();
            let (task, created) = jobs.start_owned_with_phase_internal(
                &owner,
                work.kind(),
                &cwd,
                &work,
                id,
                internal_task_id,
                start_running,
            )?;
            if !created {
                if is_cancelled() {
                    return Err(cancelled_failure());
                }
                return Ok(SubmitOutcome::Pending(task));
            }
            if !is_shell && fast_permit.is_some() && fast_gate.is_some() {
                let _permit = fast_permit;
                let _gate = fast_gate;
                let _active_guard = crate::jobs::ActiveTaskGuard::new(jobs.clone(), task.clone());
                if is_cancelled() || task.cancel.is_cancelled() {
                    let report = jobs.finish_and_snapshot(&task, cancelled_not_started());
                    return Ok(SubmitOutcome::Done(Box::new(report)));
                }
                let policy = policy.expect("file mutation policy");
                let completion = execute_mutation_blocking(
                    &jobs, &task, &owner, &work, &cwd, &policy, &snapshots, can_read,
                )
                .unwrap_or_else(|error| Completion::Failed {
                    error,
                    result: None,
                });
                let report = jobs.finish_and_snapshot(&task, completion);
                return Ok(SubmitOutcome::Done(Box::new(report)));
            }
            if is_cancelled() {
                task.cancel.cancel();
            }
            tokio::spawn(run_work(WorkerArgs {
                jobs: jobs.clone(),
                task: task.clone(),
                owner,
                work,
                cwd,
                policy,
                shell_kind,
                exec_limits,
                snapshots,
                pwsh_pool,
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

impl Context<'_> {
    pub(crate) async fn tasks(self, a: TasksArgs) -> Result<results::TasksReply> {
        let cwd = match a.cwd {
            Some(c) => Some(
                self.hand
                    .resolve_cwd_checked(
                        Some(c),
                        self.default_cwd.map(Path::to_path_buf),
                        self.principal,
                        true,
                    )
                    .await?,
            ),
            None => None,
        };
        Ok(results::TasksReply::List(self.hand.jobs.list(
            &self.principal.id,
            cwd.as_deref(),
            a.limit.map(|n| n.get()).unwrap_or(5) as usize,
        )))
    }

    pub(crate) async fn cancel(self, a: TaskId) -> Result<results::CancelReply> {
        if self.is_cancelled() {
            return Err(cancelled_failure());
        }
        let t = self.hand.jobs.get_owned(&self.principal.id, a.task_id)?;
        self.hand.jobs.cancel(&t)?;
        Ok(results::CancelReply(
            self.hand
                .jobs
                .report_cancellable(&t, 10, self.request_ct.as_ref())
                .await,
        ))
    }

    pub(crate) async fn poll(self, a: PollArgs) -> Result<crate::jobs::PollReport> {
        let t = self.hand.jobs.get_owned(&self.principal.id, a.task_id)?;
        self.hand
            .jobs
            .poll_cancellable(
                &t,
                a.wait_seconds.map(|n| n.get()).unwrap_or(0),
                a.stdout_offset,
                a.stderr_offset,
                a.limit.map(|n| n.get()).unwrap_or(12000) as usize,
                a.tail,
                a.encoding,
                self.request_ct.as_ref(),
            )
            .await
    }

    pub(crate) async fn input(self, a: InputArgs) -> Result<results::InputReceipt> {
        if self.is_cancelled() {
            return Err(cancelled_failure());
        }
        let t = self.hand.jobs.get_owned(&self.principal.id, a.task_id)?;
        self.hand.jobs.input(&t, &a.text, a.eof).await?;
        Ok(results::InputReceipt {
            task_id: a.task_id,
            accepted_bytes: a.text.len(),
            stdin_closed: a.eof,
        })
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
    policy: Option<Policy>,
    shell_kind: crate::ShellKind,
    exec_limits: crate::config::ExecLimits,
    snapshots: Arc<crate::files::SnapshotCache>,
    pwsh_pool: Arc<crate::process::PwshPool>,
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
        shell_kind,
        exec_limits,
        snapshots,
        pwsh_pool,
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
                                "Inspect Tasks after reconnecting.",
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
    let _gate = if matches!(&work, Work::Shell(_)) {
        None
    } else if let Some(g) = fast_gate {
        Some(g)
    } else {
        Some(tokio::select! {
            gate = jobs.mutation_gate.clone().lock_owned() => gate,
            _ = task.cancel.cancelled() => {
                finish_blocking(&jobs, &task, cancelled_not_started()).await;
                return;
            }
        })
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
    // On the fast path (already reserved as Running), no OS process or journal commit has started
    // yet, so a pre-execution cancel still aborts cleanly for both Shell and file mutations.
    if already_running && task.cancel.is_cancelled() {
        finish_blocking(&jobs, &task, cancelled_not_started()).await;
        return;
    }
    let completion = if let Work::Shell(a) = work {
        run_shell_work(
            jobs.clone(),
            task.clone(),
            a,
            cwd,
            policy,
            shell_kind,
            exec_limits,
            pwsh_pool,
            can_read,
        )
        .await
    } else {
        let j = jobs.clone();
        let tracked = task.clone();
        let policy = policy.expect("file mutation policy");
        blocking(move || {
            execute_mutation_blocking(
                &j, &tracked, &owner, &work, &cwd, &policy, &snapshots, can_read,
            )
        })
        .await
    };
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

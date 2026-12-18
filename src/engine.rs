use crate::{
    Config,
    audit::Audit,
    auth::{CachedStore, Principal},
    changes,
    error::{Code, Failure, Result},
    files,
    jobs::{Completion, Jobs},
    operation::*,
    policy::{BasePolicy, Policy},
    process::TunnelStatus,
    results::{self, MutationReply, TaskOutput},
};
use serde::Serialize;
use serde_json::Value;
use std::{
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use uuid::Uuid;
#[derive(Clone)]
pub struct Hand {
    pub config: Arc<Config>,
    pub jobs: Arc<Jobs>,
    pub audit: Arc<Audit>,
    pub terminals: Arc<crate::terminal::Terminals>,
    pub code_mode: Arc<crate::code_mode::CodeMode>,
    pub(crate) base_policy: Arc<BasePolicy>,
    pub(crate) auth_cache: Arc<CachedStore>,
    pub(crate) snapshots: Arc<files::SnapshotCache>,
    pub(crate) tunnel: TunnelStatus,
    pub(crate) pwsh_pool: Arc<crate::process::PwshPool>,
}
impl Hand {
    /// Open all stateful subsystems cleanly under one instance with zero global mutable caches.
    pub fn open(config: Config) -> anyhow::Result<Self> {
        anyhow::ensure!(
            config.js_engine.is_compiled(),
            "JS engine '{}' is not enabled in this build",
            config.js_engine.as_str()
        );
        let code_mode = crate::code_mode::CodeMode::new_with_engine(config.js_engine)
            .with_default_max_output_tokens(config.default_max_output_tokens);
        Self::open_inner(config, code_mode)
    }
    /// Open `Hand` with an explicit `reach` worker executable path for Code Mode subprocesses.
    pub fn open_with_worker(config: Config, worker_exe: PathBuf) -> anyhow::Result<Self> {
        let code_mode = crate::code_mode::CodeMode::with_worker_exe(worker_exe)
            .with_default_max_output_tokens(config.default_max_output_tokens);
        Self::open_inner(config, code_mode)
    }
    fn open_inner(config: Config, code_mode: crate::code_mode::CodeMode) -> anyhow::Result<Self> {
        let jobs = Arc::new(Jobs::open_with_durability(
            &config.state_dir,
            config.durability,
        )?);
        let audit = Arc::new(Audit::open(&config.state_dir)?);
        let terminals = crate::terminal::Terminals::open_with_config(
            &config.state_dir,
            config.shell,
            config.exec_limits.clone(),
        )?;
        let base_policy = Arc::new(BasePolicy::new(&config)?);
        let auth_cache = Arc::new(CachedStore::new(config.auth_file.clone()));
        let snapshots = Arc::new(files::SnapshotCache::default());
        let tunnel = TunnelStatus::new(config.ssh.is_some());
        let pwsh_pool = Arc::new(crate::process::PwshPool::new(
            config.shell,
            config.exec_limits.clone(),
        ));
        Ok(Self {
            config: Arc::new(config),
            jobs,
            audit,
            terminals,
            code_mode: Arc::new(code_mode),
            base_policy,
            auth_cache,
            snapshots,
            tunnel,
            pwsh_pool,
        })
    }
    pub fn tunnel_status(&self) -> TunnelStatus {
        self.tunnel.clone()
    }
    pub fn warm_shell_pool(&self) {
        self.pwsh_pool.warm();
    }
    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn has_warm_shell_standby(&self) -> bool {
        #[cfg(windows)]
        {
            self.pwsh_pool.has_standby()
        }
        #[cfg(not(windows))]
        {
            false
        }
    }
    pub fn evict_idle_shell_pool(&self) {
        self.pwsh_pool.evict_idle();
    }
    pub fn shutdown_shell_pool(&self) {
        self.pwsh_pool.shutdown();
    }
}
/// Scheduling distinguishes ordinary command execution, file mutation planning, and recovery.
/// Individual file operation variants and their planners come from the operation registry.
#[derive(Clone, Serialize)]
enum Work {
    Mutation(Mutation),
    Recover(RecoverArgs),
    Shell(ShellArgs),
}
impl Work {
    fn kind(&self) -> Kind {
        match self {
            Self::Mutation(m) => m.kind(),
            Self::Recover(_) => Kind::Recover,
            Self::Shell(_) => Kind::Shell,
        }
    }
    fn options(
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
    fn plan(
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
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(f).await.map_err(|e| {
        Failure::new(
            Code::Internal,
            e.to_string(),
            "Inspect task state before repeating mutating work.",
        )
    })?
}
fn ensure_allowed(p: &Principal, op: &str) -> Result<()> {
    if !p.allows(op) {
        return Err(Failure::new(
            Code::PermissionDenied,
            "Operation is not permitted",
            "Inspect your token scopes or `ALL_TOOLS` in Code Mode.",
        ));
    }
    Ok(())
}
fn is_cancel_set(cancel: &Option<Arc<AtomicBool>>) -> bool {
    cancel.as_ref().is_some_and(|c| c.load(Ordering::SeqCst))
}
fn validate_mutation_targets(work: &Work, cwd: &Path, policy: &Policy) -> Result<()> {
    if let Work::Mutation(m) = work {
        for path in m.targets() {
            policy.check_canonical_no_follow_leaf(&files::resolve(cwd, path))?;
        }
    }
    Ok(())
}
fn lookup_implicit_occ(
    raw_path: &str,
    cwd: &Path,
    policy: &Policy,
    owner: &str,
    snapshots: &files::SnapshotCache,
) -> Option<String> {
    let resolved = files::resolve(cwd, raw_path);
    let canon = policy.check_canonical_no_follow_leaf(&resolved).ok()?;
    snapshots.latest_sha256_canonical(owner, &canon)
}

fn with_implicit_occ<'a>(
    work: &'a Work,
    cwd: &Path,
    policy: &Policy,
    owner: &str,
    snapshots: &files::SnapshotCache,
) -> std::borrow::Cow<'a, Work> {
    match work {
        Work::Mutation(Mutation::Edit(a)) if a.expected_sha256.is_none() => {
            if let Some(sha) = lookup_implicit_occ(&a.path, cwd, policy, owner, snapshots) {
                let mut cloned = a.clone();
                cloned.expected_sha256 = Some(sha);
                return std::borrow::Cow::Owned(Work::Mutation(Mutation::Edit(cloned)));
            }
        }
        Work::Mutation(Mutation::Write(a))
            if a.expected_sha256.is_none()
                && matches!(a.mode, Some(WriteMode::Replace | WriteMode::Append)) =>
        {
            if let Some(sha) = lookup_implicit_occ(&a.path, cwd, policy, owner, snapshots) {
                let mut cloned = a.clone();
                cloned.expected_sha256 = Some(sha);
                return std::borrow::Cow::Owned(Work::Mutation(Mutation::Write(cloned)));
            }
        }
        Work::Mutation(Mutation::Delete(a)) if !a.empty_dir && a.expected_sha256.is_none() => {
            if let Some(sha) = lookup_implicit_occ(&a.path, cwd, policy, owner, snapshots) {
                let mut cloned = a.clone();
                cloned.expected_sha256 = Some(sha);
                return std::borrow::Cow::Owned(Work::Mutation(Mutation::Delete(cloned)));
            }
        }
        Work::Mutation(Mutation::Rename(a)) if a.expected_sha256.is_none() => {
            if let Some(sha) = lookup_implicit_occ(&a.from, cwd, policy, owner, snapshots) {
                let mut cloned = a.clone();
                cloned.expected_sha256 = Some(sha);
                return std::borrow::Cow::Owned(Work::Mutation(Mutation::Rename(cloned)));
            }
        }
        _ => {}
    }
    std::borrow::Cow::Borrowed(work)
}

fn plan_work_checked(
    work: &Work,
    cwd: &Path,
    policy: &Policy,
    jobs: &Jobs,
    owner: &str,
    snapshots: &files::SnapshotCache,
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
fn ended_task(jobs: &Jobs, owner: &str, id: Uuid) -> Result<()> {
    let t = jobs.get_owned(owner, id)?;
    let r = t.record.lock().expect("task");
    if !r.phase.is_terminal() {
        return Err(Failure::new(
            Code::InvalidState,
            "Recovery source task is still active",
            "Wait for its confirmed outcome or cancel a queued task first.",
        ));
    }
    if matches!(r.phase, crate::jobs::Phase::Expired { .. }) {
        return Err(Failure::new(
            Code::OutputExpired,
            "Recovery source expired",
            "Use an independent backup; this task identity is retained and will not execute again.",
        ));
    }
    Ok(())
}
pub(crate) struct Context<'a> {
    hand: &'a Hand,
    principal: &'a Principal,
    cancel: Option<Arc<AtomicBool>>,
    request_ct: Option<tokio_util::sync::CancellationToken>,
    internal_task_id: Option<Uuid>,
    default_cwd: Option<&'a Path>,
    default_shell_wait_secs: Option<u64>,
}
impl Hand {
    fn validate_cwd_component_form(p: &Path) -> Result<()> {
        if !p.is_absolute()
            && (p.has_root()
                || matches!(p.components().next(), Some(std::path::Component::Prefix(_))))
        {
            return Err(Failure::invalid(
                "cwd must be either fully absolute or a plain relative path",
            ));
        }
        Ok(())
    }
    fn resolve_cwd_blocking(
        config: &Config,
        base_policy: &BasePolicy,
        requested: Option<&Path>,
        default_cwd: Option<&Path>,
        p: &Principal,
        policy: Option<&Policy>,
    ) -> Result<PathBuf> {
        if let Some(d) = default_cwd {
            Self::validate_cwd_component_form(d)?;
        }
        if let Some(req) = requested {
            Self::validate_cwd_component_form(req)?;
        }
        let root_base = match policy {
            Some(pol) => pol.effective_default_cwd(config, p),
            None => base_policy.effective_default_cwd(config, p),
        };
        let base = match default_cwd {
            Some(d) if d.is_absolute() => d.to_path_buf(),
            Some(d) => root_base.join(d),
            None => root_base.to_path_buf(),
        };
        let candidate = match requested {
            Some(req) if req.is_absolute() => req.to_path_buf(),
            Some(req) => base.join(req),
            None => base,
        };
        if let Some(pol) = policy {
            let canon = pol.check_canonical(&candidate)?;
            if !canon.is_dir() {
                return Err(Failure::invalid(format!(
                    "cwd must be an existing directory (resolved: {})",
                    crate::policy::clean_path(&canon).display()
                )));
            }
            return Ok(canon);
        }
        if !candidate.is_dir() {
            return Err(Failure::invalid(format!(
                "cwd must be an existing directory (resolved: {})",
                crate::policy::clean_path(&candidate).display()
            )));
        }
        Ok(std::fs::canonicalize(candidate)?)
    }
    pub(crate) async fn resolve_cwd(
        &self,
        requested: Option<PathBuf>,
        default_cwd: Option<PathBuf>,
        p: &Principal,
    ) -> Result<PathBuf> {
        let enforce_policy = !p.allows("Shell") && !p.allows("TerminalOpen");
        self.resolve_cwd_checked(requested, default_cwd, p, enforce_policy)
            .await
    }
    pub(crate) async fn resolve_cwd_checked(
        &self,
        requested: Option<PathBuf>,
        default_cwd: Option<PathBuf>,
        p: &Principal,
        enforce_policy: bool,
    ) -> Result<PathBuf> {
        let config = self.config.clone();
        let base_policy = self.base_policy.clone();
        let principal = p.clone();
        blocking(move || {
            let pol = if enforce_policy {
                Some(Policy::with_base(&base_policy, &config, &principal)?)
            } else {
                None
            };
            Self::resolve_cwd_blocking(
                &config,
                &base_policy,
                requested.as_deref(),
                default_cwd.as_deref(),
                &principal,
                pol.as_ref(),
            )
        })
        .await
    }
    #[cfg(test)]
    pub async fn execute(&self, name: &str, args: Value) -> Result<Value> {
        self.execute_for(&Principal::full("test"), name, args)
            .await
            .map(|r| serde_json::to_value(r).expect("typed reply"))
    }
    pub async fn execute_for(&self, p: &Principal, name: &str, args: Value) -> Result<Reply> {
        self.execute_operation(p, Operation::decode(name, args)?)
            .await
    }
    #[cfg(test)]
    pub(crate) async fn execute_for_cancellable(
        &self,
        p: &Principal,
        name: &str,
        args: Value,
        cancel: Arc<AtomicBool>,
        internal_task_id: Option<Uuid>,
        default_cwd: Option<&Path>,
    ) -> Result<Reply> {
        self.execute_operation_with_cancel(
            p,
            Operation::decode(name, args)?,
            Some(cancel),
            internal_task_id,
            default_cwd,
            None,
        )
        .await
    }
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn execute_for_cancellable_raw(
        &self,
        p: &Principal,
        name: &str,
        args_json: &str,
        cancel: Arc<AtomicBool>,
        internal_task_id: Option<Uuid>,
        default_cwd: Option<&Path>,
        default_shell_wait_secs: Option<u64>,
    ) -> Result<Reply> {
        self.execute_operation_with_cancel(
            p,
            Operation::decode_str(name, args_json)?,
            Some(cancel),
            internal_task_id,
            default_cwd,
            default_shell_wait_secs,
        )
        .await
    }
    pub async fn execute_operation(&self, p: &Principal, operation: Operation) -> Result<Reply> {
        self.execute_operation_with_ct(p, operation, None).await
    }
    pub async fn execute_operation_with_ct(
        &self,
        p: &Principal,
        operation: Operation,
        request_ct: Option<tokio_util::sync::CancellationToken>,
    ) -> Result<Reply> {
        self.execute_operation_inner(p, operation, None, request_ct, None, None, None)
            .await
    }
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
    async fn execute_operation_with_cancel(
        &self,
        p: &Principal,
        operation: Operation,
        cancel: Option<Arc<AtomicBool>>,
        internal_task_id: Option<Uuid>,
        default_cwd: Option<&Path>,
        default_shell_wait_secs: Option<u64>,
    ) -> Result<Reply> {
        self.execute_operation_inner(
            p,
            operation,
            cancel,
            None,
            internal_task_id,
            default_cwd,
            default_shell_wait_secs,
        )
        .await
    }
    #[allow(clippy::too_many_arguments)]
    async fn execute_operation_inner(
        &self,
        p: &Principal,
        operation: Operation,
        cancel: Option<Arc<AtomicBool>>,
        request_ct: Option<tokio_util::sync::CancellationToken>,
        internal_task_id: Option<Uuid>,
        default_cwd: Option<&Path>,
        default_shell_wait_secs: Option<u64>,
    ) -> Result<Reply> {
        ensure_allowed(p, operation.name())?;
        operation
            .dispatch(Context {
                hand: self,
                principal: p,
                cancel,
                request_ct,
                internal_task_id,
                default_cwd,
                default_shell_wait_secs,
            })
            .await
    }
    async fn submit_with_cancel(
        &self,
        p: &Principal,
        work: Work,
        cancel: Option<Arc<AtomicBool>>,
        internal_task_id: Option<Uuid>,
        default_cwd: Option<PathBuf>,
        default_shell_wait_secs: Option<u64>,
    ) -> Result<MutationReply> {
        self.submit_with_cancel_ct(
            p,
            work,
            cancel,
            None,
            internal_task_id,
            default_cwd,
            default_shell_wait_secs,
        )
        .await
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
    async fn submit_with_cancel_ct(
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
    async fn cwd(&self, cwd: Option<PathBuf>) -> Result<PathBuf> {
        self.hand
            .resolve_cwd(cwd, self.default_cwd.map(Path::to_path_buf), self.principal)
            .await
    }
    async fn with_policy_cwd<T: Send + 'static>(
        self,
        req_cwd: Option<PathBuf>,
        f: impl FnOnce(&Path, &Policy, &Principal) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let config = self.hand.config.clone();
        let base_policy = self.hand.base_policy.clone();
        let principal = self.principal.clone();
        let default_cwd = self.default_cwd.map(Path::to_path_buf);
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
            f(&cwd, &policy, &principal)
        })
        .await
    }
    pub(crate) async fn info(self, _: Empty) -> Result<results::Info> {
        let roots: Vec<PathBuf> = match self.principal.path_mode {
            crate::auth::PathMode::Allow => {
                if self.principal.roots.is_empty() {
                    vec![crate::policy::clean_path(&self.hand.config.default_cwd)]
                } else {
                    self.principal
                        .roots
                        .iter()
                        .map(|r| crate::policy::clean_path(r))
                        .collect()
                }
            }
            crate::auth::PathMode::All | crate::auth::PathMode::Deny => Vec::new(),
        };
        let denied_paths: Vec<PathBuf> = match self.principal.path_mode {
            crate::auth::PathMode::Deny => self
                .principal
                .denied_paths
                .iter()
                .map(|p| crate::policy::clean_path(p))
                .collect(),
            crate::auth::PathMode::All | crate::auth::PathMode::Allow => Vec::new(),
        };
        let prompt_mode = self
            .hand
            .config
            .resolve_prompt_mode(None, self.principal.prompt_mode);
        let host_label = (prompt_mode == crate::config::PromptMode::Remote)
            .then(|| self.hand.config.effective_host_label());
        let base_policy = self.hand.base_policy.clone();
        let cfg = self.hand.config.clone();
        let p_for_cwd = self.principal.clone();
        let default_cwd = blocking(move || {
            // In `Deny` mode, `effective_default_cwd` does not scan `p.roots` and only keeps
            // returning `config.default_cwd` for compatibility (tool execution still enforces
            // `check_canonical` fail-closed). Prefer `effective_default_cwd_if_allowed` so a
            // denied default cwd is not reported as active in `info()`.
            let resolved = Policy::with_base(&base_policy, &cfg, &p_for_cwd)
                .ok()
                .and_then(|pol| pol.effective_default_cwd_if_allowed(&cfg, &p_for_cwd))
                .unwrap_or_else(|| {
                    if p_for_cwd.path_mode == crate::auth::PathMode::Deny {
                        PathBuf::new()
                    } else {
                        base_policy.effective_default_cwd(&cfg, &p_for_cwd)
                    }
                });
            Ok(crate::policy::clean_path(&resolved))
        })
        .await?;
        let shell = self.hand.config.shell.resolve().as_str();
        let available_shells = crate::config::detected_shells().names();
        Ok(results::Info {
            server: "reach",
            version: env!("CARGO_PKG_VERSION"),
            os: std::env::consts::OS,
            shell,
            available_shells,
            default_cwd,
            path_mode: self.principal.path_mode,
            roots,
            denied_paths,
            prompt_mode,
            host_label,
            principal: self.principal.id.clone(),
            scopes: self.principal.scopes.clone(),
            js_engine: self.hand.code_mode.engine_name(),
            stateless_http: true,
            pty: true,
            terminal_backend: crate::terminal::backend(),
        })
    }
    pub(crate) async fn read(self, a: ReadArgs) -> Result<files::ReadEntry> {
        let snapshots = self.hand.snapshots.clone();
        let req_cwd = a.cwd.clone();
        self.with_policy_cwd(req_cwd, move |cwd, policy, principal| {
            files::read_one_with_cache(cwd, &a, policy, &principal.id, Some(&snapshots))
        })
        .await
    }
    pub(crate) async fn read_many(self, a: ReadManyArgs) -> Result<files::ReadBatch> {
        let snapshots = self.hand.snapshots.clone();
        let req_cwd = a.cwd.clone();
        self.with_policy_cwd(req_cwd, move |cwd, policy, principal| {
            files::read_many_with_cache(cwd, &a, policy, &principal.id, Some(&snapshots))
        })
        .await
    }
    pub(crate) async fn glob(self, a: GlobArgs) -> Result<files::SearchResult> {
        let req_cwd = a.cwd.clone();
        self.with_policy_cwd(req_cwd, move |cwd, policy, _| {
            files::search(cwd, files::Search::Glob(&a), policy)
        })
        .await
    }
    pub(crate) async fn grep(self, a: GrepArgs) -> Result<files::SearchResult> {
        let req_cwd = a.cwd.clone();
        self.with_policy_cwd(req_cwd, move |cwd, policy, _| {
            files::search(cwd, files::Search::Grep(&a), policy)
        })
        .await
    }
    pub(crate) async fn mutation(self, m: Mutation) -> Result<MutationReply> {
        if let Mutation::Delete(a) = &m
            && a.empty_dir
        {
            return self.delete_empty_dir(a.clone()).await;
        }
        self.hand
            .submit_with_cancel_ct(
                self.principal,
                Work::Mutation(m),
                self.cancel.clone(),
                self.request_ct.clone(),
                self.internal_task_id,
                self.default_cwd.map(Path::to_path_buf),
                self.default_shell_wait_secs,
            )
            .await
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
    pub(crate) async fn shell(self, a: ShellArgs) -> Result<results::ShellReply> {
        validate_shell_args(&a)?;
        let MutationReply::Task(r) = self
            .hand
            .submit_with_cancel_ct(
                self.principal,
                Work::Shell(a),
                self.cancel.clone(),
                self.request_ct.clone(),
                self.internal_task_id,
                self.default_cwd.map(Path::to_path_buf),
                self.default_shell_wait_secs,
            )
            .await?
        else {
            unreachable!("command has no preview")
        };
        Ok(results::ShellReply(r))
    }
    pub(crate) async fn recover(self, a: RecoverArgs) -> Result<results::RecoveryReply> {
        if matches!(a.recovery, RecoveryAction::Inspect) {
            ended_task(&self.hand.jobs, &self.principal.id, a.source_task_id)?;
            let jobs = self.hand.jobs.clone();
            let config = self.hand.config.clone();
            let base_policy = self.hand.base_policy.clone();
            let principal = self.principal.clone();
            blocking(move || {
                let policy = Policy::with_base(&base_policy, &config, &principal)?;
                crate::journal::inspect(
                    &jobs.recovery_root(),
                    a.source_task_id,
                    &principal.id,
                    &policy,
                )
            })
            .await
            .map(results::RecoveryReply::Inspection)
        } else {
            self.hand
                .submit_with_cancel(
                    self.principal,
                    Work::Recover(a),
                    self.cancel.clone(),
                    self.internal_task_id,
                    self.default_cwd.map(Path::to_path_buf),
                    None,
                )
                .await
                .map(results::RecoveryReply::Mutation)
        }
    }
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
    fn is_cancelled(&self) -> bool {
        is_cancel_set(&self.cancel)
    }
    async fn run_terminal_cancellable<T: Send + 'static>(
        self,
        f: impl FnOnce(&crate::terminal::Terminals, &str) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        if self.is_cancelled() {
            return Err(cancelled_failure());
        }
        let m = self.hand.terminals.clone();
        let owner = self.principal.id.clone();
        let cancel = self.cancel.clone();
        blocking(move || {
            if is_cancel_set(&cancel) {
                return Err(cancelled_failure());
            }
            f(&m, &owner)
        })
        .await
    }
    pub(crate) async fn terminal_open(
        self,
        mut a: crate::terminal::OpenArgs,
    ) -> Result<crate::terminal::Record> {
        if self.is_cancelled() {
            return Err(cancelled_failure());
        }
        let cwd = self.cwd(a.cwd.take()).await?;
        let m = self.hand.terminals.clone();
        let owner = self.principal.id.clone();
        let cancel = self.cancel.clone();
        blocking(move || m.create_cancellable(&owner, &cwd, a, cancel.as_deref())).await
    }
    pub(crate) async fn terminal_read(
        self,
        a: crate::terminal::ReadArgs,
    ) -> Result<crate::terminal::ReadReceipt> {
        self.hand
            .terminals
            .read_cancellable(&self.principal.id, a, self.request_ct.as_ref())
            .await
    }
    pub(crate) async fn terminal_input(
        self,
        a: crate::terminal::InputArgs,
    ) -> Result<crate::terminal::InputReceipt> {
        if self.is_cancelled() {
            return Err(cancelled_failure());
        }
        self.hand.terminals.input(&self.principal.id, a).await
    }
    pub(crate) async fn terminal_resize(
        self,
        a: crate::terminal::ResizeArgs,
    ) -> Result<crate::terminal::Record> {
        self.run_terminal_cancellable(move |m, owner| m.resize(owner, a))
            .await
    }
    pub(crate) async fn terminal_close(
        self,
        a: crate::terminal::Id,
    ) -> Result<crate::terminal::Record> {
        self.run_terminal_cancellable(move |m, owner| m.close(owner, a.terminal_id))
            .await
    }
    pub(crate) async fn terminals(self, _: Empty) -> Result<results::TerminalList> {
        let m = self.hand.terminals.clone();
        let owner = self.principal.id.clone();
        Ok(results::TerminalList {
            terminals: blocking(move || Ok(m.list(&owner))).await?,
        })
    }
}
fn validate_shell_args(a: &ShellArgs) -> Result<()> {
    let has_cmd = a.command.as_deref().is_some_and(|s| !s.trim().is_empty());
    let has_argv = a.argv.is_some();
    match (has_cmd, has_argv) {
        (true, true) => {
            return Err(Failure::invalid(
                "Provide either `command` or `argv`, not both",
            ));
        }
        (false, false) => {
            return Err(Failure::invalid(
                "Provide either a non-blank `command` or `argv`",
            ));
        }
        (false, true) => {
            if a.argv.as_ref().is_some_and(|v| v[0].trim().is_empty()) {
                return Err(Failure::invalid("argv[0] executable must not be blank"));
            }
            if a.shell.is_some() {
                return Err(Failure::invalid(
                    "`shell` override cannot be combined with direct `argv` execution",
                ));
            }
        }
        (true, false) => {}
    }
    if a.env.len() > 128
        || a.env.iter().map(|(k, v)| k.len() + v.len()).sum::<usize>() > 16384
        || a.env
            .iter()
            .any(|(k, v)| k.is_empty() || k.contains(['=', '\0']) || v.contains('\0'))
    {
        return Err(Failure::invalid(
            "Invalid shell environment variables (max 128 entries / 16 KiB)",
        ));
    }
    if let Some(cmd) = &a.command {
        if cmd.contains('\0') {
            return Err(Failure::invalid("Shell command must not contain NUL bytes"));
        }
        if cmd.len() > 256 * 1024 {
            return Err(Failure::invalid("Shell command exceeds 256 KiB"));
        }
    }
    if let Some(argv) = &a.argv {
        let total: usize = argv.iter().map(String::len).sum();
        if argv.iter().any(|arg| arg.contains('\0')) {
            return Err(Failure::invalid("Shell argv must not contain NUL bytes"));
        }
        if total > 256 * 1024 {
            return Err(Failure::invalid("Shell argv exceeds 256 KiB"));
        }
    }
    if a.stdin.as_ref().is_some_and(|s| s.len() > 256 * 1024) {
        return Err(Failure::invalid("Shell stdin exceeds 256 KiB"));
    }
    Ok(())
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
    let raw_path = strip_trailing_dir_seps(&files::resolve(&cwd, &a.path));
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

fn cancelled_failure() -> Failure {
    Failure::new(
        Code::Interrupted,
        "Operation was cancelled before it started",
        "Start a new call if the action is still needed.",
    )
}
fn cancelled_not_started() -> Completion {
    Completion::Cancelled {
        result: None,
        not_started: true,
    }
}
fn enrich_conflict_for(
    mut err: Failure,
    work: &Work,
    cwd: &Path,
    policy: &Policy,
    owner: &str,
    snapshots: &files::SnapshotCache,
) -> Failure {
    if err.code != Code::Conflict {
        return err;
    }
    let (target_path, expected) = match work {
        Work::Mutation(Mutation::Edit(a)) => (Some(a.path.as_str()), a.expected_sha256.as_deref()),
        Work::Mutation(Mutation::Write(a)) => (Some(a.path.as_str()), a.expected_sha256.as_deref()),
        Work::Mutation(Mutation::Delete(a)) => {
            (Some(a.path.as_str()), a.expected_sha256.as_deref())
        }
        Work::Mutation(Mutation::Rename(a)) => {
            (Some(a.from.as_str()), a.expected_sha256.as_deref())
        }
        _ => (None, None),
    };
    if let (Some(path), Some(expected)) = (target_path, expected)
        && files::SnapshotCache::is_valid_prefix(expected)
    {
        let resolved = files::resolve(cwd, path);
        if let Ok(canon) = policy.check_canonical(&resolved)
            && let Ok(meta) = std::fs::metadata(&canon)
            && meta.is_file()
            && meta.len() <= files::SnapshotCache::MAX_SINGLE_FILE as u64
            && let Ok(Some(current)) = changes::bytes(&canon)
            && !files::hash(&current).starts_with(&expected.trim().to_ascii_lowercase())
            && let Some(diff) = crate::context::conflict_diff_canonical(
                snapshots, owner, &canon, expected, &current,
            )
        {
            err.recovery = format!(
                "Changes since your expected version (use current v= above to reconcile without re-reading):\n{diff}"
            );
        }
    }
    err
}
async fn finish_blocking(jobs: &Arc<Jobs>, task: &Arc<crate::jobs::Task>, completion: Completion) {
    let jobs = jobs.clone();
    let task = task.clone();
    let _ = tokio::task::spawn_blocking(move || jobs.finish(&task, completion)).await;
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
    snapshots: Arc<files::SnapshotCache>,
    pwsh_pool: Arc<crate::process::PwshPool>,
    can_read: bool,
    fast_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    fast_gate: Option<tokio::sync::OwnedMutexGuard<()>>,
}
#[allow(clippy::too_many_arguments)]
async fn run_shell_work(
    jobs: Arc<Jobs>,
    task: Arc<crate::jobs::Task>,
    args: ShellArgs,
    cwd: PathBuf,
    policy: Option<Policy>,
    shell_kind: crate::ShellKind,
    exec_limits: crate::config::ExecLimits,
    pwsh_pool: Arc<crate::process::PwshPool>,
    can_read: bool,
) -> Result<Completion> {
    let effective_shell = args
        .command
        .as_ref()
        .map(|_| args.shell.unwrap_or(shell_kind).resolve());
    let cmd_text = args.command.clone();
    let mut res = crate::process::shell(jobs, task, args, shell_kind, exec_limits, pwsh_pool)
        .await
        .map_err(Failure::from);
    if let Ok(ref mut comp) = res
        && !matches!(comp, Completion::Cancelled { .. })
        && let Some(cmd) = comp.command_mut()
        && cmd.exit_code.is_some_and(|c| c != 0)
        && cmd.hint.is_none()
    {
        let diag_stderr = match cmd.stderr_tail.as_deref() {
            Some(tail) if !tail.is_empty() => format!("{}\n{tail}", cmd.stderr),
            _ => cmd.stderr.clone(),
        };
        cmd.hint = crate::context::diagnose_shell_error(
            effective_shell,
            cmd_text.as_deref(),
            cmd.exit_code,
            &diag_stderr,
        );
    }
    if can_read
        && let Some(policy) = policy
        && let Ok(ref mut comp) = res
        && !matches!(comp, Completion::Cancelled { .. })
        && let Some(cmd) = comp.command_mut()
        && cmd.exit_code.is_some_and(|c| c != 0)
        && cmd.error_context.is_empty()
    {
        let stdout = cmd.stdout.clone();
        let stderr = cmd.stderr.clone();
        let stdout_tail = cmd.stdout_tail.clone();
        let stderr_tail = cmd.stderr_tail.clone();
        if let Ok(snippets) = blocking(move || {
            Ok(crate::context::extract_error_context(
                &cwd,
                &policy,
                &stdout,
                &stderr,
                stdout_tail.as_deref(),
                stderr_tail.as_deref(),
            ))
        })
        .await
        {
            cmd.error_context = snippets;
        }
    }
    res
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

fn scrub_write_only_error(mut err: Failure, work: &Work) -> Failure {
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
            }
        }
        Code::AmbiguousMatch => {
            err.message = "Target text matched multiple locations".into();
            err.recovery = "Provide more surrounding context to disambiguate.".into();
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

fn scrub_write_only_receipt(receipt: &mut crate::changes::Receipt, is_preview: bool) {
    for f in &mut receipt.files {
        f.diff.clear();
        f.diff_truncated = false;
        if is_preview {
            f.before_sha256 = None;
            f.added_lines = 0;
            f.removed_lines = 0;
        }
    }
}

fn sync_snapshots_after_commit(
    snapshots: &files::SnapshotCache,
    owner: &str,
    changes: &[changes::Change],
    receipt: &changes::Receipt,
) {
    if receipt.success {
        for (change, file_rec) in changes.iter().zip(receipt.files.iter()) {
            if file_rec.outcome == changes::Outcome::Applied {
                match (&change.after, &file_rec.sha256) {
                    (Some(after), Some(sha))
                        if after.len() <= files::SnapshotCache::MAX_SINGLE_FILE =>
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
fn execute_mutation_blocking(
    jobs: &Jobs,
    tracked: &crate::jobs::Task,
    owner: &str,
    work: &Work,
    cwd: &Path,
    policy: &Policy,
    snapshots: &files::SnapshotCache,
    can_read: bool,
) -> Result<Completion> {
    let id = tracked.record.lock().expect("task").task_id;
    let changes = plan_work_checked(work, cwd, policy, jobs, owner, snapshots, can_read)?;
    let committed = crate::journal::commit_with_durability(
        &jobs.recovery_root(),
        id,
        owner,
        &changes,
        jobs.durability(),
    )?;
    // A successful commit persisted its manifest, so recovery is inspectable now.
    tracked
        .recovery_bytes
        .store(committed.disk_bytes, Ordering::Release);
    tracked.recovery.store(true, Ordering::Release);
    let mut out_receipt = committed.receipt.clone();
    if !can_read {
        scrub_write_only_receipt(&mut out_receipt, false);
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
        Ok(Completion::Failed {
            error: committed.receipt.error.unwrap_or_else(|| {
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

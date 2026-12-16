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
    sync::Arc,
};
use uuid::Uuid;
#[derive(Clone)]
pub struct Hand {
    pub config: Arc<Config>,
    pub jobs: Arc<Jobs>,
    pub audit: Arc<Audit>,
    pub terminals: Arc<crate::terminal::Terminals>,
    pub(crate) base_policy: Arc<BasePolicy>,
    pub(crate) auth_cache: Arc<CachedStore>,
    pub(crate) snapshots: Arc<files::SnapshotCache>,
    pub(crate) tunnel: TunnelStatus,
}
impl Hand {
    /// Open all stateful subsystems cleanly under one instance with zero global mutable caches.
    pub fn open(config: Config) -> anyhow::Result<Self> {
        let jobs = Arc::new(Jobs::open(&config.state_dir)?);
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
        Ok(Self {
            config: Arc::new(config),
            jobs,
            audit,
            terminals,
            base_policy,
            auth_cache,
            snapshots,
            tunnel,
        })
    }
    pub fn tunnel_status(&self) -> TunnelStatus {
        self.tunnel.clone()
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
    fn options(&mut self) -> (Option<PathBuf>, Option<Uuid>, bool, u64) {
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
                a.wait_seconds.take().map(|n| n.get()).unwrap_or(10),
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
}
impl Hand {
    fn resolve_cwd_blocking(
        config: &Config,
        requested: Option<&Path>,
        p: &Principal,
    ) -> Result<PathBuf> {
        let base = p.roots.first().unwrap_or(&config.default_cwd);
        let candidate = match requested {
            Some(req) if req.is_absolute() => req.to_path_buf(),
            Some(req) => base.join(req),
            None => base.to_path_buf(),
        };
        if !candidate.is_dir() {
            return Err(Failure::invalid(format!(
                "cwd must be an existing directory (resolved: {})",
                crate::policy::clean_path(&candidate).display()
            )));
        }
        Ok(std::fs::canonicalize(candidate)?)
    }
    async fn cwd(&self, requested: Option<PathBuf>, p: &Principal) -> Result<PathBuf> {
        let config = self.config.clone();
        let principal = p.clone();
        blocking(move || Self::resolve_cwd_blocking(&config, requested.as_deref(), &principal))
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
    pub async fn execute_operation(&self, p: &Principal, operation: Operation) -> Result<Reply> {
        if !p.allows(operation.name()) {
            return Err(Failure::new(
                Code::PermissionDenied,
                "Operation is not permitted",
                "Use Discover for permitted operations.",
            ));
        }
        operation
            .dispatch(Context {
                hand: self,
                principal: p,
            })
            .await
    }
    async fn submit(&self, p: &Principal, mut work: Work) -> Result<MutationReply> {
        let (req_cwd, id, preview, wait) = work.options();
        let config = self.config.clone();
        let base_policy = self.base_policy.clone();
        let principal = p.clone();
        let jobs = self.jobs.clone();
        let owner = p.id.clone();
        let shell_kind = self.config.shell;
        let exec_limits = self.config.exec_limits.clone();
        if preview {
            return blocking(move || {
                let cwd = Self::resolve_cwd_blocking(&config, req_cwd.as_deref(), &principal)?;
                let policy = Policy::with_base(&base_policy, &config, &principal)?;
                if let Work::Mutation(m) = &work
                    && let Some(path) = m.target()
                {
                    policy.check(&files::resolve(&cwd, path))?;
                }
                changes::execute(&work.plan(&cwd, &policy, &jobs, &owner)?, true)
            })
            .await
            .map(MutationReply::Preview);
        }
        // Reservation and worker dispatch share a non-cancellable blocking section. A disconnected
        // HTTP caller cannot leave a durable queued task with no worker to service it.
        // When a worker slot (and mutation gate if needed) is immediately free, reserve directly
        // as `Running` to skip a redundant `Queued -> Running` fsync cycle.
        let t = blocking(move || {
            let cwd = Self::resolve_cwd_blocking(&config, req_cwd.as_deref(), &principal)?;
            let is_shell = matches!(&work, Work::Shell(_));
            let policy = if is_shell {
                None
            } else {
                let pol = Policy::with_base(&base_policy, &config, &principal)?;
                if let Work::Mutation(m) = &work
                    && let Some(path) = m.target()
                {
                    pol.check(&files::resolve(&cwd, path))?;
                }
                Some(pol)
            };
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
            let (task, created) =
                jobs.start_owned_with_phase(&owner, work.kind(), &cwd, &work, id, start_running)?;
            if created {
                tokio::spawn(run_work(
                    jobs.clone(),
                    task.clone(),
                    owner,
                    work,
                    cwd,
                    policy,
                    shell_kind,
                    exec_limits,
                    fast_permit,
                    fast_gate,
                ));
            }
            Ok(task)
        })
        .await?;
        Ok(MutationReply::Task(self.jobs.report(&t, wait).await))
    }
}
impl Context<'_> {
    async fn cwd(&self, cwd: Option<PathBuf>) -> Result<PathBuf> {
        self.hand.cwd(cwd, self.principal).await
    }
    pub(crate) async fn info(self, _: Empty) -> Result<results::Info> {
        let roots: Vec<PathBuf> = if self.principal.roots.is_empty() {
            vec![crate::policy::clean_path(&self.hand.config.default_cwd)]
        } else {
            self.principal
                .roots
                .iter()
                .map(|r| crate::policy::clean_path(r))
                .collect()
        };
        let default_cwd = roots
            .first()
            .cloned()
            .unwrap_or_else(|| crate::policy::clean_path(&self.hand.config.default_cwd));
        let shell = self.hand.config.shell.resolve().as_str();
        let available_shells = crate::config::detected_shells().names();
        Ok(results::Info {
            server: "reach",
            version: env!("CARGO_PKG_VERSION"),
            os: std::env::consts::OS,
            shell,
            available_shells,
            default_cwd,
            roots,
            principal: self.principal.id.clone(),
            scopes: self.principal.scopes.clone(),
            profile: self.principal.profile,
            stateless_http: true,
            pty: true,
            terminal_backend: crate::terminal::backend(),
        })
    }
    pub(crate) async fn read(self, a: ReadArgs) -> Result<files::ReadBatch> {
        let config = self.hand.config.clone();
        let base_policy = self.hand.base_policy.clone();
        let snapshots = self.hand.snapshots.clone();
        let principal = self.principal.clone();
        blocking(move || {
            let cwd = Hand::resolve_cwd_blocking(&config, a.cwd.as_deref(), &principal)?;
            let policy = Policy::with_base(&base_policy, &config, &principal)?;
            files::read_with_cache(&cwd, &a, &policy, Some(&snapshots))
        })
        .await
    }
    pub(crate) async fn glob(self, a: GlobArgs) -> Result<files::SearchResult> {
        let config = self.hand.config.clone();
        let base_policy = self.hand.base_policy.clone();
        let principal = self.principal.clone();
        blocking(move || {
            let cwd = Hand::resolve_cwd_blocking(&config, a.cwd.as_deref(), &principal)?;
            let policy = Policy::with_base(&base_policy, &config, &principal)?;
            files::search(&cwd, files::Search::Glob(&a), &policy)
        })
        .await
    }
    pub(crate) async fn grep(self, a: GrepArgs) -> Result<files::SearchResult> {
        let config = self.hand.config.clone();
        let base_policy = self.hand.base_policy.clone();
        let principal = self.principal.clone();
        blocking(move || {
            let cwd = Hand::resolve_cwd_blocking(&config, a.cwd.as_deref(), &principal)?;
            let policy = Policy::with_base(&base_policy, &config, &principal)?;
            files::search(&cwd, files::Search::Grep(&a), &policy)
        })
        .await
    }
    pub(crate) async fn image(self, a: ImageArgs) -> Result<crate::image::Image> {
        let config = self.hand.config.clone();
        let base_policy = self.hand.base_policy.clone();
        let principal = self.principal.clone();
        blocking(move || {
            let cwd = Hand::resolve_cwd_blocking(&config, a.cwd.as_deref(), &principal)?;
            let policy = Policy::with_base(&base_policy, &config, &principal)?;
            crate::image::load(&cwd, &a, &policy)
        })
        .await
    }
    pub(crate) async fn mutation(self, m: Mutation) -> Result<MutationReply> {
        self.hand.submit(self.principal, Work::Mutation(m)).await
    }
    pub(crate) async fn shell(self, a: ShellArgs) -> Result<crate::jobs::Report> {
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
        if a.stdin.as_ref().is_some_and(|s| s.len() > 256 * 1024) {
            return Err(Failure::invalid("Shell stdin exceeds 256 KiB"));
        }
        let MutationReply::Task(r) = self.hand.submit(self.principal, Work::Shell(a)).await? else {
            unreachable!("command has no preview")
        };
        Ok(r)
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
                .submit(self.principal, Work::Recover(a))
                .await
                .map(results::RecoveryReply::Mutation)
        }
    }
    pub(crate) async fn tasks(self, a: TasksArgs) -> Result<results::TasksReply> {
        if let Some(id) = a.task_id {
            let t = self.hand.jobs.get_owned(&self.principal.id, id)?;
            Ok(results::TasksReply::Task(
                self.hand
                    .jobs
                    .report(&t, a.wait_seconds.map(|n| n.get()).unwrap_or(0))
                    .await,
            ))
        } else {
            let cwd = match a.cwd {
                Some(c) => Some(self.cwd(Some(c)).await?),
                None => None,
            };
            Ok(results::TasksReply::List(self.hand.jobs.list(
                &self.principal.id,
                cwd.as_deref(),
                a.limit.map(|n| n.get()).unwrap_or(5) as usize,
            )))
        }
    }
    pub(crate) async fn cancel(self, a: TaskId) -> Result<crate::jobs::Report> {
        let t = self.hand.jobs.get_owned(&self.principal.id, a.task_id)?;
        self.hand.jobs.cancel(&t)?;
        Ok(self.hand.jobs.report(&t, 10).await)
    }
    pub(crate) async fn poll(self, a: PollArgs) -> Result<crate::jobs::PollReport> {
        let t = self.hand.jobs.get_owned(&self.principal.id, a.task_id)?;
        self.hand
            .jobs
            .poll(
                &t,
                a.wait_seconds.map(|n| n.get()).unwrap_or(0),
                a.stdout_offset,
                a.stderr_offset,
                a.limit.map(|n| n.get()).unwrap_or(12000) as usize,
                a.tail,
                a.encoding,
            )
            .await
    }
    pub(crate) async fn input(self, a: InputArgs) -> Result<results::InputReceipt> {
        let t = self.hand.jobs.get_owned(&self.principal.id, a.task_id)?;
        self.hand.jobs.input(&t, &a.text, a.eof).await?;
        Ok(results::InputReceipt {
            task_id: a.task_id,
            accepted_bytes: a.text.len(),
            stdin_closed: a.eof,
        })
    }
    pub(crate) async fn terminal_open(
        self,
        mut a: crate::terminal::OpenArgs,
    ) -> Result<crate::terminal::Record> {
        let cwd = self.cwd(a.cwd.take()).await?;
        let m = self.hand.terminals.clone();
        let owner = self.principal.id.clone();
        blocking(move || m.create(&owner, &cwd, a)).await
    }
    pub(crate) async fn terminal_read(
        self,
        a: crate::terminal::ReadArgs,
    ) -> Result<crate::terminal::ReadReceipt> {
        self.hand.terminals.read(&self.principal.id, a).await
    }
    pub(crate) async fn terminal_input(
        self,
        a: crate::terminal::InputArgs,
    ) -> Result<crate::terminal::InputReceipt> {
        self.hand.terminals.input(&self.principal.id, a).await
    }
    pub(crate) async fn terminal_resize(
        self,
        a: crate::terminal::ResizeArgs,
    ) -> Result<crate::terminal::Record> {
        let m = self.hand.terminals.clone();
        let owner = self.principal.id.clone();
        blocking(move || m.resize(&owner, a)).await
    }
    pub(crate) async fn terminal_close(
        self,
        a: crate::terminal::Id,
    ) -> Result<crate::terminal::Record> {
        let m = self.hand.terminals.clone();
        let owner = self.principal.id.clone();
        blocking(move || m.close(&owner, a.terminal_id)).await
    }
    pub(crate) async fn terminals(self, _: Empty) -> Result<results::TerminalList> {
        let m = self.hand.terminals.clone();
        let owner = self.principal.id.clone();
        Ok(results::TerminalList {
            terminals: blocking(move || Ok(m.list(&owner))).await?,
        })
    }
}
async fn finish_blocking(jobs: &Arc<Jobs>, task: &Arc<crate::jobs::Task>, completion: Completion) {
    let jobs = jobs.clone();
    let task = task.clone();
    let _ = tokio::task::spawn_blocking(move || jobs.finish(&task, completion)).await;
}
#[allow(clippy::too_many_arguments)]
async fn run_work(
    jobs: Arc<Jobs>,
    task: Arc<crate::jobs::Task>,
    owner: String,
    work: Work,
    cwd: PathBuf,
    policy: Option<Policy>,
    shell_kind: crate::ShellKind,
    exec_limits: crate::config::ExecLimits,
    fast_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    fast_gate: Option<tokio::sync::OwnedMutexGuard<()>>,
) {
    let already_running = fast_permit.is_some();
    let _permit = match fast_permit {
        Some(p) => p,
        None => tokio::select! {
            permit=jobs.slots.clone().acquire_owned()=>match permit{Ok(p)=>p,Err(_)=>{finish_blocking(&jobs,&task,Completion::Interrupted{error:Failure::new(Code::Interrupted,"Executor is shutting down","Inspect Tasks after reconnecting.")}).await;return;}},
            _=task.cancel.cancelled()=>{finish_blocking(&jobs,&task,Completion::Cancelled{result:None,not_started:true}).await;return;}
        },
    };
    let _gate = if matches!(&work, Work::Shell(_)) {
        None
    } else if let Some(g) = fast_gate {
        Some(g)
    } else {
        Some(
            tokio::select! {gate=jobs.mutation_gate.clone().lock_owned()=>gate,_=task.cancel.cancelled()=>{finish_blocking(&jobs,&task,Completion::Cancelled{result:None,not_started:true}).await;return;}},
        )
    };
    if !already_running {
        let j = jobs.clone();
        let t = task.clone();
        let started = tokio::task::spawn_blocking(move || j.running(&t))
            .await
            .map_err(|e| {
                Failure::new(
                    Code::Internal,
                    e.to_string(),
                    "Inspect task state before repeating mutating work.",
                )
            })
            .and_then(|r| r);
        match started {
            Ok(true) => {}
            Ok(false) => {
                finish_blocking(
                    &jobs,
                    &task,
                    Completion::Cancelled {
                        result: None,
                        not_started: true,
                    },
                )
                .await;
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
    let completion = if let Work::Shell(a) = work {
        crate::process::shell(jobs.clone(), task.clone(), a, shell_kind, exec_limits)
            .await
            .map_err(Failure::from)
    } else {
        let id = task.record.lock().expect("task").task_id;
        let j = jobs.clone();
        let tracked = task.clone();
        let policy = policy.expect("file mutation policy");
        blocking(move || {
            let changes = work.plan(&cwd, &policy, &j, &owner)?;
            let committed = crate::journal::commit(&j.recovery_root(), id, &owner, &changes)?;
            // A successful commit persisted its manifest, so recovery is inspectable now.
            tracked
                .recovery
                .store(true, std::sync::atomic::Ordering::Release);
            let output = TaskOutput::Files(committed.receipt.clone());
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

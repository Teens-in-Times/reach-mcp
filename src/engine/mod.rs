mod dispatch;
mod files;
mod info;
mod recover;
mod schedule;
mod shell;

use crate::{
    Config,
    audit::Audit,
    auth::{CachedStore, Principal},
    error::{Code, Failure, Result},
    files as file_ops,
    jobs::{Completion, Jobs},
    policy::BasePolicy,
    process::{LiveTail, TunnelStatus},
    results::Reply,
};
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
    pub(crate) snapshots: Arc<file_ops::SnapshotCache>,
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
        let snapshots = Arc::new(file_ops::SnapshotCache::default());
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

impl crate::code_mode::CodeModeHost for Hand {
    fn audit(&self) -> &Arc<Audit> {
        &self.audit
    }

    fn code_mode(&self) -> &Arc<crate::code_mode::CodeMode> {
        &self.code_mode
    }

    fn resolve_tool_surface(&self, principal: &Principal) -> crate::types::ToolSurface {
        self.config
            .resolve_tool_surface(principal.request_tool_surface, principal.tool_surface)
    }

    fn resolve_cwd_checked<'a>(
        &'a self,
        requested: Option<PathBuf>,
        default_cwd: Option<PathBuf>,
        principal: &'a Principal,
        enforce_policy: bool,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<PathBuf>> + Send + 'a>> {
        Box::pin(Hand::resolve_cwd_checked(
            self,
            requested,
            default_cwd,
            principal,
            enforce_policy,
        ))
    }

    fn refresh_principal<'a>(
        &'a self,
        cred_id: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<Principal>> + Send + 'a>> {
        Box::pin(async move {
            match self.auth_cache.load().await {
                Ok(store) => store.refresh_principal(cred_id),
                Err(_) => None,
            }
        })
    }

    fn is_task_running(&self, owner: &str, task_id: Uuid) -> bool {
        self.jobs
            .get_owned(owner, task_id)
            .ok()
            .is_some_and(|task| {
                !crate::util::lock_or_recover(&task.record)
                    .phase
                    .is_terminal()
            })
    }

    fn cancel_task(&self, owner: &str, task_id: Uuid) {
        if let Ok(task) = self.jobs.get_owned(owner, task_id) {
            let _ = self.jobs.cancel(&task);
        }
    }

    fn load_spill(
        &self,
        store_key: &str,
        key: &str,
    ) -> Option<(crate::code_mode::common::SharedRawJson, usize)> {
        self.code_mode.load_spill(store_key, key)
    }

    fn execute_for_cancellable_raw<'a>(
        &'a self,
        principal: &'a Principal,
        name: &'a str,
        args_json: &'a str,
        cancel: Arc<AtomicBool>,
        internal_task_id: Option<Uuid>,
        default_cwd: Option<&'a Path>,
        live_tail: Option<Arc<LiveTail>>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Reply>> + Send + 'a>> {
        Box::pin(Hand::execute_for_cancellable_raw(
            self,
            principal,
            name,
            args_json,
            cancel,
            internal_task_id,
            default_cwd,
            live_tail,
        ))
    }
}

pub(crate) struct Context<'a> {
    pub(super) hand: &'a Hand,
    pub(super) principal: &'a Principal,
    pub(super) cancel: Option<Arc<AtomicBool>>,
    pub(super) request_ct: Option<tokio_util::sync::CancellationToken>,
    pub(super) internal_task_id: Option<Uuid>,
    pub(super) default_cwd: Option<&'a Path>,
    pub(super) live_tail: Option<Arc<LiveTail>>,
}

impl Context<'_> {
    pub(super) async fn cwd(&self, cwd: Option<PathBuf>) -> Result<PathBuf> {
        self.hand
            .resolve_cwd(cwd, self.default_cwd.map(Path::to_path_buf), self.principal)
            .await
    }

    pub(super) async fn with_policy_cwd<T: Send + 'static>(
        self,
        req_cwd: Option<PathBuf>,
        f: impl FnOnce(&Path, &crate::policy::Policy, &Principal) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let config = self.hand.config.clone();
        let base_policy = self.hand.base_policy.clone();
        let principal = self.principal.clone();
        let default_cwd = self.default_cwd.map(Path::to_path_buf);
        blocking(move || {
            let policy = crate::policy::Policy::with_base(&base_policy, &config, &principal)?;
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

    pub(super) fn is_cancelled(&self) -> bool {
        is_cancel_set(&self.cancel)
    }
}

pub(super) async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    tokio::task::spawn_blocking(f).await.map_err(|e| {
        Failure::new(
            Code::Internal,
            e.to_string(),
            "Inspect task state before repeating mutating work.",
        )
    })?
}

pub(super) fn is_cancel_set(cancel: &Option<Arc<AtomicBool>>) -> bool {
    cancel.as_ref().is_some_and(|c| c.load(Ordering::SeqCst))
}

pub(super) fn cancelled_failure() -> Failure {
    Failure::new(
        Code::Interrupted,
        "Operation was cancelled before it started",
        "Start a new call if the action is still needed.",
    )
}

pub(super) fn cancelled_not_started() -> Completion {
    Completion::Cancelled {
        result: None,
        not_started: true,
    }
}

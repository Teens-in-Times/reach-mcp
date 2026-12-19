use super::{Context, blocking, cancelled_failure, is_cancel_set};
use crate::{error::Result, operation::Empty, policy::Policy, results};
use std::path::PathBuf;

impl Context<'_> {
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
        let tool_surface = self.hand.config.resolve_tool_surface(
            self.principal.request_tool_surface,
            self.principal.tool_surface,
        );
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
            tool_surface,
            host_label,
            principal: self.principal.id.clone(),
            scopes: self.principal.scopes.clone(),
            js_engine: self.hand.code_mode.engine_name(),
            stateless_http: true,
            pty: true,
            terminal_backend: crate::terminal::backend(),
        })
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

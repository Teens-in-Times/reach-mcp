use super::{Context, blocking, cancelled_failure};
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
            crate::auth::PathMode::Deny | crate::auth::PathMode::Allow => self
                .principal
                .denied_paths
                .iter()
                .map(|p| crate::policy::clean_path(p))
                .collect(),
            crate::auth::PathMode::All => Vec::new(),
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
            let pol = Policy::with_base(&base_policy, &cfg, &p_for_cwd)?;
            let resolved = pol.resolve_default_cwd(&cfg, &p_for_cwd)?;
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

    pub(crate) async fn proc_open(
        self,
        mut a: crate::terminal::ProcOpenArgs,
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

    pub(crate) async fn proc_read(
        self,
        a: crate::terminal::ProcReadArgs,
    ) -> Result<crate::terminal::ReadReceipt> {
        let receipt = self
            .hand
            .terminals
            .read_cancellable(&self.principal.id, a, self.request_ct.as_ref())
            .await?;
        if receipt.dropped_bytes > 0 {
            self.hand.audit.telemetry().record_proc_cursor_gap();
        }
        Ok(receipt)
    }

    pub(crate) async fn proc_send(
        self,
        a: crate::terminal::ProcSendArgs,
    ) -> Result<crate::terminal::SendReceipt> {
        if self.is_cancelled() {
            return Err(cancelled_failure());
        }
        if let Ok(tid) = self.hand.terminals.resolve_owned(&self.principal.id, &a.id)
            && let Some(is_pty) = self.hand.terminals.is_pty_owned(&self.principal.id, tid)
        {
            let has_star = self.principal.scopes.iter().any(|s| s == "*");
            let req = if is_pty { "terminal" } else { "exec" };
            if !has_star && !self.principal.scopes.iter().any(|s| s == req) {
                return Err(crate::error::Failure::new(
                    crate::error::Code::PermissionDenied,
                    format!("Sending input to this process requires `{req}` scope"),
                    "Inspect your token scopes.",
                ));
            }
        }
        let receipt = self
            .hand
            .terminals
            .send_cancellable(&self.principal.id, a, self.request_ct.as_ref())
            .await?;
        if receipt.conpty_newline_rewritten {
            self.hand
                .audit
                .telemetry()
                .record_alias_rewrites_for_agent(self.principal.client_kind, 1);
        }
        Ok(receipt)
    }
}

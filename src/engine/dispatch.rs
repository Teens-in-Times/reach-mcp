use super::{Context, Hand, blocking};
use crate::{
    Config,
    auth::Principal,
    changes,
    error::{Code, Failure, Result},
    files as file_ops,
    operation::{Mutation, Operation},
    policy::{BasePolicy, Policy},
    process::LiveTail,
    results::Reply,
};
use serde_json::Value;
use std::{
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
};
use uuid::Uuid;

impl crate::operation::Mutation {
    pub fn plan(&self, cwd: &Path, policy: &Policy) -> Result<Vec<changes::Change>> {
        match self {
            Self::Write(a) => file_ops::plan_write(cwd, a, policy),
            Self::Edit(a) => file_ops::plan_edit(cwd, a, policy),
            Self::ApplyPatch(a) => crate::patch::plan(cwd, a, policy),
            Self::Delete(a) => file_ops::plan_delete(cwd, a, policy),
            Self::Rename(a) => file_ops::plan_rename(cwd, a, policy),
        }
    }
}

impl crate::operation::Operation {
    pub(crate) async fn dispatch(self, ctx: Context<'_>) -> Result<Reply> {
        match self {
            Self::Read(a) => ctx.read(a).await.map(Reply::Read),
            Self::Glob(a) => ctx.glob(a).await.map(Reply::Glob),
            Self::Grep(a) => ctx.grep(a).await.map(Reply::Grep),
            Self::Shell(a) => ctx.shell(a).await.map(Reply::Shell),
            Self::ProcOpen(a) => ctx.proc_open(a).await.map(Reply::ProcOpen),
            Self::ProcRead(a) => ctx.proc_read(a).await.map(|r| Reply::ProcRead(Box::new(r))),
            Self::ProcSend(a) => ctx.proc_send(a).await.map(Reply::ProcSend),
            Self::Recover(a) => ctx.recover(a).await.map(Reply::Recover),
            Self::Info(a) => ctx.info(a).await.map(Reply::Info),
            Self::Write(a) => ctx.mutation(Mutation::Write(a)).await.map(Reply::Write),
            Self::Edit(a) => ctx.mutation(Mutation::Edit(a)).await.map(Reply::Edit),
            Self::ApplyPatch(a) => ctx
                .mutation(Mutation::ApplyPatch(a))
                .await
                .map(Reply::ApplyPatch),
            Self::Delete(a) => ctx.mutation(Mutation::Delete(a)).await.map(Reply::Delete),
            Self::Rename(a) => ctx.mutation(Mutation::Rename(a)).await.map(Reply::Rename),
        }
    }
}

pub(super) fn ensure_allowed(p: &Principal, op: &str) -> Result<()> {
    if !p.allows(op) {
        return Err(Failure::new(
            Code::PermissionDenied,
            "Operation is not permitted",
            "Inspect your token scopes or call help() in Code Mode.",
        ));
    }
    Ok(())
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

    pub(super) fn resolve_cwd_blocking(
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
        let candidate = if let Some(req) = requested.filter(|r| r.is_absolute()) {
            req.to_path_buf()
        } else if let Some(d) = default_cwd.filter(|d| d.is_absolute()) {
            match requested {
                Some(req) => d.join(req),
                None => d.to_path_buf(),
            }
        } else {
            let root_base = match policy {
                Some(pol) => pol.resolve_default_cwd(config, p)?,
                None => base_policy.resolve_default_cwd(config, p)?,
            };
            let base = match default_cwd {
                Some(d) => root_base.join(d),
                None => root_base,
            };
            match requested {
                Some(req) => base.join(req),
                None => base,
            }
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
        let enforce_policy = !p.allows("Shell") && !p.allows("ProcOpen");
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

    fn record_normalize_stats(&self, stats: crate::normalize::NormalizeStats) {
        let tel = self.audit.telemetry();
        for _ in 0..stats.alias_rewrites {
            tel.record_alias_rewrite();
        }
        for _ in 0..stats.bound_clamps {
            tel.record_bound_clamp();
        }
    }

    #[cfg(test)]
    pub async fn execute(&self, name: &str, args: Value) -> Result<Value> {
        self.execute_for(&Principal::full("test"), name, args)
            .await
            .map(|r| serde_json::to_value(r).expect("typed reply"))
    }

    pub async fn execute_for(&self, p: &Principal, name: &str, args: Value) -> Result<Reply> {
        let (op, stats) = Operation::decode_with_stats(name, args)?;
        self.record_normalize_stats(stats);
        self.execute_operation(p, op).await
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
        let (op, stats) = Operation::decode_with_stats(name, args)?;
        self.record_normalize_stats(stats);
        self.execute_operation_with_cancel(p, op, Some(cancel), internal_task_id, default_cwd, None)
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
        live_tail: Option<Arc<LiveTail>>,
    ) -> Result<Reply> {
        let (op, stats) = Operation::decode_str_with_stats(name, args_json)?;
        self.record_normalize_stats(stats);
        self.execute_operation_with_cancel(
            p,
            op,
            Some(cancel),
            internal_task_id,
            default_cwd,
            live_tail,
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

    async fn execute_operation_with_cancel(
        &self,
        p: &Principal,
        operation: Operation,
        cancel: Option<Arc<AtomicBool>>,
        internal_task_id: Option<Uuid>,
        default_cwd: Option<&Path>,
        live_tail: Option<Arc<LiveTail>>,
    ) -> Result<Reply> {
        self.execute_operation_inner(
            p,
            operation,
            cancel,
            None,
            internal_task_id,
            default_cwd,
            live_tail,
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
        live_tail: Option<Arc<LiveTail>>,
    ) -> Result<Reply> {
        let started = std::time::Instant::now();
        let op_name = operation.name();
        if let Err(err) = ensure_allowed(p, op_name) {
            self.audit.telemetry().record_inner_op(
                &p.id,
                op_name,
                false,
                started.elapsed().as_millis() as u64,
                Some(err.code.as_str()),
            );
            return Err(err);
        }
        if let Operation::ProcOpen(ref a) = operation {
            let required = if a.pty { "terminal" } else { "exec" };
            let permitted = p.scopes.iter().any(|s| s == "*" || s == required);
            if !permitted {
                let err = Failure::new(
                    Code::PermissionDenied,
                    format!("proc_open(pty={}) requires `{required}` scope", a.pty),
                    "Use a credential with the required scope or omit `pty: true`.",
                );
                self.audit.telemetry().record_inner_op(
                    &p.id,
                    op_name,
                    false,
                    started.elapsed().as_millis() as u64,
                    Some(err.code.as_str()),
                );
                return Err(err);
            }
        }
        let res = operation
            .dispatch(Context {
                hand: self,
                principal: p,
                cancel,
                request_ct,
                internal_task_id,
                default_cwd,
                live_tail,
            })
            .await;
        let (ok, err_code) = match &res {
            Ok(Reply::Shell(shell)) if shell.failed() => (
                false,
                Some(
                    shell
                        .error
                        .as_ref()
                        .map_or(Code::ExecutionFailed.as_str(), |e| e.code.as_str()),
                ),
            ),
            Ok(reply) if reply.execution_failed() => (false, Some(Code::ExecutionFailed.as_str())),
            Ok(_) => (true, None),
            Err(err) => (false, Some(err.code.as_str())),
        };
        self.audit.telemetry().record_inner_op(
            &p.id,
            op_name,
            ok,
            started.elapsed().as_millis() as u64,
            err_code,
        );
        res
    }
}

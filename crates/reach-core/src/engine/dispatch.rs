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
            Self::Delete(a) => file_ops::plan_delete(cwd, a, policy),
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
            Self::Transfer(a) => ctx.transfer(a).await.map(Reply::Transfer),
            Self::Write(a) => ctx.mutation(Mutation::Write(a)).await.map(Reply::Write),
            Self::Edit(a) => ctx.mutation(Mutation::Edit(a)).await.map(Reply::Edit),
            Self::Delete(a) => ctx.mutation(Mutation::Delete(a)).await.map(Reply::Delete),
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

    fn missing_cwd_error(resolved: &Path, is_non_dir: bool) -> Failure {
        let display = crate::policy::clean_path(resolved);
        let recovery = if is_non_dir {
            "Target path is not a directory; pass its parent directory as cwd."
        } else {
            "Pass an existing parent directory as cwd, or create a file under it via tools.write first."
        };
        Failure::new(
            Code::InvalidArguments,
            format!(
                "cwd must be an existing directory (resolved: {})",
                display.display()
            ),
            recovery,
        )
    }

    fn verify_virtual_cwd(canon: &Path) -> Result<()> {
        match std::fs::symlink_metadata(canon) {
            Ok(meta) if meta.is_dir() => return Ok(()),
            Ok(meta) if crate::policy::is_symlink_or_reparse(&meta) => {
                if std::fs::metadata(canon).is_ok_and(|m| m.is_dir()) {
                    return Ok(());
                }
                return Err(Self::missing_cwd_error(canon, true));
            }
            Ok(_) => return Err(Self::missing_cwd_error(canon, true)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotADirectory => {
                return Err(Self::missing_cwd_error(canon, true));
            }
            Err(e) => return Err(e.into()),
        }
        // Path does not exist yet: walk ancestors to the longest existing one and require
        // it to be a directory (rejects `existing_file.txt/sub` and missing drive roots).
        let mut cur = canon.parent();
        while let Some(anc) = cur {
            match std::fs::metadata(anc) {
                Ok(meta) if meta.is_dir() => return Ok(()),
                Ok(_) => return Err(Self::missing_cwd_error(canon, true)),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    cur = anc.parent();
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotADirectory => {
                    return Err(Self::missing_cwd_error(canon, true));
                }
                Err(e) => return Err(e.into()),
            }
        }
        Err(Self::missing_cwd_error(canon, false))
    }

    pub(super) fn resolve_cwd_blocking(
        config: &Config,
        base_policy: &BasePolicy,
        requested: Option<&Path>,
        default_cwd: Option<&Path>,
        p: &Principal,
        policy: Option<&Policy>,
    ) -> Result<PathBuf> {
        Self::resolve_cwd_blocking_with_mode(
            config,
            base_policy,
            requested,
            default_cwd,
            p,
            policy,
            false,
        )
    }

    pub(crate) fn resolve_cwd_blocking_with_mode(
        config: &Config,
        base_policy: &BasePolicy,
        requested: Option<&Path>,
        default_cwd: Option<&Path>,
        p: &Principal,
        policy: Option<&Policy>,
        allow_missing: bool,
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
            if canon.is_dir() {
                return Ok(canon);
            }
            if allow_missing {
                Self::verify_virtual_cwd(&canon)?;
                return Ok(canon);
            }
            let is_non_dir = std::fs::symlink_metadata(&canon).is_ok();
            return Err(Self::missing_cwd_error(&canon, is_non_dir));
        }
        if candidate.is_dir() {
            return Ok(std::fs::canonicalize(candidate)?);
        }
        if allow_missing {
            let canon = match crate::policy::normalize(&candidate) {
                Ok(c) => c,
                Err(e) if e.code == Code::NotFound => {
                    return Err(Self::missing_cwd_error(&candidate, false));
                }
                Err(e) => return Err(e),
            };
            Self::verify_virtual_cwd(&canon)?;
            return Ok(canon);
        }
        let is_non_dir = std::fs::symlink_metadata(&candidate).is_ok();
        Err(Self::missing_cwd_error(&candidate, is_non_dir))
    }

    pub(crate) async fn resolve_cwd(
        &self,
        requested: Option<PathBuf>,
        default_cwd: Option<PathBuf>,
        p: &Principal,
    ) -> Result<PathBuf> {
        let enforce_policy = !p.allows("Shell") && !p.allows("ProcOpen");
        self.resolve_cwd_checked(requested, default_cwd, p, enforce_policy, false)
            .await
    }

    pub(crate) async fn resolve_cwd_checked(
        &self,
        requested: Option<PathBuf>,
        default_cwd: Option<PathBuf>,
        p: &Principal,
        enforce_policy: bool,
        allow_missing: bool,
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
            Self::resolve_cwd_blocking_with_mode(
                &config,
                &base_policy,
                requested.as_deref(),
                default_cwd.as_deref(),
                &principal,
                pol.as_ref(),
                allow_missing,
            )
        })
        .await
    }

    fn record_normalize_stats(
        &self,
        agent: crate::types::CodingAgentKind,
        op_name: &str,
        stats: crate::normalize::NormalizeStats,
    ) {
        let tel = self.audit.telemetry();
        if stats.dialect_hits > 0 {
            tel.record_dialect_hits_for_agent(agent, stats.dialect_hits);
        }
        for key in &stats.rewritten_keys {
            tel.record_alias_rewrite_key(agent, op_name, key);
        }
        let unkeyed = stats
            .alias_rewrites
            .saturating_sub(stats.rewritten_keys.len() as u64);
        if unkeyed > 0 {
            tel.record_alias_rewrites_for_agent(agent, unkeyed);
        }
        if stats.bound_clamps > 0 {
            tel.record_bound_clamps(stats.bound_clamps);
        }
    }

    fn record_decode_failure(
        &self,
        agent: crate::types::CodingAgentKind,
        raw_name: &str,
        err: &Failure,
    ) {
        let op_name = match crate::operation::OperationKind::from_name(raw_name) {
            Some(kind) => kind.as_str(),
            None => raw_name,
        };
        self.audit
            .telemetry()
            .record_unknown_field_from_error(agent, op_name, &err.message);
    }

    #[cfg(test)]
    pub async fn execute(&self, name: &str, args: Value) -> Result<Value> {
        self.execute_for(&Principal::full("test"), name, args)
            .await
            .map(|r| serde_json::to_value(r).expect("typed reply"))
    }

    pub async fn execute_for(&self, p: &Principal, name: &str, args: Value) -> Result<Reply> {
        let (op, stats) = Operation::decode_for_principal(p, name, args)
            .inspect_err(|e| self.record_decode_failure(p.client_kind, name, e))?;
        self.record_normalize_stats(p.client_kind, op.name(), stats);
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
        let (op, stats) = Operation::decode_for_principal(p, name, args)
            .inspect_err(|e| self.record_decode_failure(p.client_kind, name, e))?;
        self.record_normalize_stats(p.client_kind, op.name(), stats);
        self.execute_operation_inner(DispatchRequest {
            principal: p,
            operation: op,
            cancel: Some(cancel),
            request_ct: None,
            internal_task_id,
            default_cwd,
            live_tail: None,
            cell_id: None,
            shell_saved_bytes: None,
        })
        .await
    }

    pub(crate) async fn execute_for_cancellable_raw(
        &self,
        call: crate::code_mode::CancellableRawCall<'_>,
    ) -> Result<Reply> {
        let (op, stats) =
            Operation::decode_str_for_principal(call.principal, call.name, call.args_json)
                .inspect_err(|e| {
                    self.record_decode_failure(call.principal.client_kind, call.name, e)
                })?;
        self.record_normalize_stats(call.principal.client_kind, op.name(), stats);
        self.execute_operation_inner(DispatchRequest {
            principal: call.principal,
            operation: op,
            cancel: Some(call.cancel),
            request_ct: None,
            internal_task_id: call.internal_task_id,
            default_cwd: call.default_cwd,
            live_tail: call.live_tail,
            cell_id: call.cell_id.map(str::to_owned),
            shell_saved_bytes: None,
        })
        .await
    }

    pub(crate) async fn execute_for_cancellable_raw_v2(
        &self,
        call: crate::code_mode::CancellableRawCall<'_>,
        positional: bool,
    ) -> (Result<Reply>, crate::code_mode::InnerCallV2Outcome) {
        use crate::audit::telemetry_db::TelemetryOpCallInsert;
        use crate::audit::telemetry_v2::{classify_structured_failure, sanitize_inner_op_meta};
        use crate::operation::OperationKind;
        use serde::Deserialize as _;
        use std::sync::atomic::{AtomicU64, Ordering};

        let ts_ms = crate::util::now_ms();
        let started = std::time::Instant::now();
        let kind = OperationKind::from_name(call.name);
        let op_pascal = kind.map(OperationKind::as_str);

        let parsed_raw = {
            let mut de = serde_json::Deserializer::from_str(call.args_json);
            Value::deserialize(&mut de)
                .ok()
                .filter(|_| de.end().is_ok())
        };

        let Some(k) = kind else {
            let err = match Operation::decode_str_with_stats(call.name, call.args_json) {
                Ok(_) => Failure::invalid("Unknown operation"),
                Err(e) => e,
            };
            self.record_decode_failure(call.principal.client_kind, call.name, &err);
            let meta = sanitize_inner_op_meta(
                None,
                positional,
                parsed_raw.as_ref(),
                &[],
                &[],
                Some(&err.message),
                self.config.shell,
            );
            let (cat, sub, tip) =
                classify_structured_failure(None, err.code, &err.message, &err.recovery, false);
            let row = TelemetryOpCallInsert {
                ts_ms,
                op_name: meta.op_name,
                call_form: meta.call_form,
                keys_json: meta.keys_json,
                aliases_json: meta.aliases_json,
                unknown_keys_json: meta.unknown_keys_json,
                clamps_json: meta.clamps_json,
                shell_flavor: meta.shell_flavor,
                compact_mode: meta.compact_mode,
                dur_ms: started.elapsed().as_millis() as u64,
                ok: false,
                err_cat: Some(cat),
                err_sub: Some(sub),
            };
            return (
                Err(err),
                crate::code_mode::InnerCallV2Outcome {
                    op_pascal: None,
                    op_call: Some(row),
                    shell_saved_bytes: 0,
                    tip_emitted: tip,
                },
            );
        };

        let Some(raw_val) = parsed_raw else {
            let err = match Operation::decode_str_with_stats(call.name, call.args_json) {
                Ok(_) => Failure::invalid("Invalid JSON arguments"),
                Err(e) => e,
            };
            self.record_decode_failure(call.principal.client_kind, call.name, &err);
            let meta = sanitize_inner_op_meta(
                Some(k),
                positional,
                None,
                &[],
                &[],
                Some(&err.message),
                self.config.shell,
            );
            let (cat, sub, tip) =
                classify_structured_failure(Some(k), err.code, &err.message, &err.recovery, false);
            let row = TelemetryOpCallInsert {
                ts_ms,
                op_name: meta.op_name,
                call_form: meta.call_form,
                keys_json: meta.keys_json,
                aliases_json: meta.aliases_json,
                unknown_keys_json: meta.unknown_keys_json,
                clamps_json: meta.clamps_json,
                shell_flavor: meta.shell_flavor,
                compact_mode: meta.compact_mode,
                dur_ms: started.elapsed().as_millis() as u64,
                ok: false,
                err_cat: Some(cat),
                err_sub: Some(sub),
            };
            return (
                Err(err),
                crate::code_mode::InnerCallV2Outcome {
                    op_pascal,
                    op_call: Some(row),
                    shell_saved_bytes: 0,
                    tip_emitted: tip,
                },
            );
        };

        let raw_backup = raw_val.clone();
        let (norm_val, stats) = match crate::normalize::normalize_args_with_stats_for_dialect(
            k,
            call.principal.dialect,
            raw_val,
        ) {
            Ok(pair) => pair,
            Err(err) => {
                self.record_decode_failure(call.principal.client_kind, call.name, &err);
                let meta = sanitize_inner_op_meta(
                    Some(k),
                    positional,
                    Some(&raw_backup),
                    &[],
                    &[],
                    Some(&err.message),
                    self.config.shell,
                );
                let (cat, sub, tip) = classify_structured_failure(
                    Some(k),
                    err.code,
                    &err.message,
                    &err.recovery,
                    false,
                );
                let row = TelemetryOpCallInsert {
                    ts_ms,
                    op_name: meta.op_name,
                    call_form: meta.call_form,
                    keys_json: meta.keys_json,
                    aliases_json: meta.aliases_json,
                    unknown_keys_json: meta.unknown_keys_json,
                    clamps_json: meta.clamps_json,
                    shell_flavor: meta.shell_flavor,
                    compact_mode: meta.compact_mode,
                    dur_ms: started.elapsed().as_millis() as u64,
                    ok: false,
                    err_cat: Some(cat),
                    err_sub: Some(sub),
                };
                return (
                    Err(err),
                    crate::code_mode::InnerCallV2Outcome {
                        op_pascal,
                        op_call: Some(row),
                        shell_saved_bytes: 0,
                        tip_emitted: tip,
                    },
                );
            }
        };

        let norm_snapshot = norm_val.clone();
        let op =
            match Operation::decode_pre_normalized_for_dialect(k, call.principal.dialect, norm_val)
            {
                Ok(op) => op,
                Err(err) => {
                    self.record_decode_failure(call.principal.client_kind, call.name, &err);
                    let meta = sanitize_inner_op_meta(
                        Some(k),
                        positional,
                        Some(&norm_snapshot),
                        &stats.rewritten_keys,
                        &stats.clamped_keys,
                        Some(&err.message),
                        self.config.shell,
                    );
                    let (cat, sub, tip) = classify_structured_failure(
                        Some(k),
                        err.code,
                        &err.message,
                        &err.recovery,
                        false,
                    );
                    let row = TelemetryOpCallInsert {
                        ts_ms,
                        op_name: meta.op_name,
                        call_form: meta.call_form,
                        keys_json: meta.keys_json,
                        aliases_json: meta.aliases_json,
                        unknown_keys_json: meta.unknown_keys_json,
                        clamps_json: meta.clamps_json,
                        shell_flavor: meta.shell_flavor,
                        compact_mode: meta.compact_mode,
                        dur_ms: started.elapsed().as_millis() as u64,
                        ok: false,
                        err_cat: Some(cat),
                        err_sub: Some(sub),
                    };
                    return (
                        Err(err),
                        crate::code_mode::InnerCallV2Outcome {
                            op_pascal,
                            op_call: Some(row),
                            shell_saved_bytes: 0,
                            tip_emitted: tip,
                        },
                    );
                }
            };

        let meta = sanitize_inner_op_meta(
            Some(k),
            positional,
            Some(&norm_snapshot),
            &stats.rewritten_keys,
            &stats.clamped_keys,
            None,
            self.config.shell,
        );
        self.record_normalize_stats(call.principal.client_kind, op.name(), stats);
        let shell_saved_sink = Arc::new(AtomicU64::new(0));
        let res = self
            .execute_operation_inner(DispatchRequest {
                principal: call.principal,
                operation: op,
                cancel: Some(call.cancel),
                request_ct: None,
                internal_task_id: call.internal_task_id,
                default_cwd: call.default_cwd,
                live_tail: call.live_tail,
                cell_id: call.cell_id.map(str::to_owned),
                shell_saved_bytes: Some(Arc::clone(&shell_saved_sink)),
            })
            .await;

        let dur_ms = started.elapsed().as_millis() as u64;
        let shell_saved = shell_saved_sink.load(Ordering::Relaxed);
        let (ok, err_cat, err_sub, tip_emitted) = match &res {
            Ok(reply) if reply.execution_failed() => {
                let (cat, sub, tip) = classify_reply_failure_v2(k, reply);
                (false, Some(cat), Some(sub), tip)
            }
            Ok(_) => (true, None, None, None),
            Err(err) => {
                let (cat, sub, tip) = classify_structured_failure(
                    Some(k),
                    err.code,
                    &err.message,
                    &err.recovery,
                    false,
                );
                (false, Some(cat), Some(sub), tip)
            }
        };

        let row = TelemetryOpCallInsert {
            ts_ms,
            op_name: meta.op_name,
            call_form: meta.call_form,
            keys_json: meta.keys_json,
            aliases_json: meta.aliases_json,
            unknown_keys_json: meta.unknown_keys_json,
            clamps_json: meta.clamps_json,
            shell_flavor: meta.shell_flavor,
            compact_mode: meta.compact_mode,
            dur_ms,
            ok,
            err_cat,
            err_sub,
        };
        (
            res,
            crate::code_mode::InnerCallV2Outcome {
                op_pascal,
                op_call: Some(row),
                shell_saved_bytes: shell_saved,
                tip_emitted,
            },
        )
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
        self.execute_operation_inner(DispatchRequest {
            principal: p,
            operation,
            cancel: None,
            request_ct,
            internal_task_id: None,
            default_cwd: None,
            live_tail: None,
            cell_id: None,
            shell_saved_bytes: None,
        })
        .await
    }

    async fn execute_operation_inner(&self, req: DispatchRequest<'_>) -> Result<Reply> {
        let DispatchRequest {
            principal: p,
            operation,
            cancel,
            request_ct,
            internal_task_id,
            default_cwd,
            live_tail,
            cell_id,
            shell_saved_bytes,
        } = req;
        let started = std::time::Instant::now();
        let op_name = operation.name();
        if let Err(err) = ensure_allowed(p, op_name) {
            self.audit.telemetry().record_inner_op_for_agent(
                p.client_kind,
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
                self.audit.telemetry().record_inner_op_for_agent(
                    p.client_kind,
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
                cell_id,
                shell_saved_bytes,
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
        self.audit.telemetry().record_inner_op_for_agent(
            p.client_kind,
            &p.id,
            op_name,
            ok,
            started.elapsed().as_millis() as u64,
            err_code,
        );
        res
    }
}

struct DispatchRequest<'a> {
    principal: &'a Principal,
    operation: Operation,
    cancel: Option<Arc<AtomicBool>>,
    request_ct: Option<tokio_util::sync::CancellationToken>,
    internal_task_id: Option<Uuid>,
    default_cwd: Option<&'a Path>,
    live_tail: Option<Arc<LiveTail>>,
    cell_id: Option<String>,
    shell_saved_bytes: Option<Arc<std::sync::atomic::AtomicU64>>,
}

fn classify_reply_failure_v2(
    kind: crate::operation::OperationKind,
    reply: &Reply,
) -> (
    crate::audit::telemetry_v2::ErrorCategory,
    crate::audit::telemetry_v2::ErrorSubkind,
    Option<crate::audit::telemetry_v2::TipEmitted>,
) {
    use crate::audit::telemetry_v2::{
        ErrorCategory, ErrorSubkind, TipEmitted, classify_structured_failure,
    };

    let from_failure = |f: &Failure, is_nonzero: bool| {
        classify_structured_failure(Some(kind), f.code, &f.message, &f.recovery, is_nonzero)
    };
    let from_mutation = |m: &crate::results::MutationReply| match m {
        crate::results::MutationReply::Preview(rec) => rec
            .error
            .as_ref()
            .or_else(|| rec.files.iter().find_map(|f| f.error.as_ref()))
            .map(|f| from_failure(f, false)),
        crate::results::MutationReply::Task(r) => match &r.phase {
            crate::jobs::Phase::Failed { error, .. }
            | crate::jobs::Phase::Interrupted { error }
            | crate::jobs::Phase::Unknown { error, .. } => Some(from_failure(error, false)),
            _ => None,
        },
    };
    match reply {
        Reply::Shell(s) => {
            let nonzero = s.exit_code.is_some_and(|c| c != 0);
            if let Some(ref err) = s.error {
                from_failure(err, nonzero)
            } else {
                (
                    ErrorCategory::ExecAndCapacity,
                    ErrorSubkind::ShellNonzeroExit,
                    None,
                )
            }
        }
        Reply::Write(m)
        | Reply::Edit(m)
        | Reply::Delete(m)
        | Reply::Recover(crate::results::RecoveryReply::Mutation(m)) => {
            from_mutation(m).unwrap_or((
                ErrorCategory::EditFailure,
                ErrorSubkind::OldStringNotFound,
                Some(TipEmitted::EditClosestSegment),
            ))
        }
        Reply::ProcOpen(r) => r.error.as_ref().map_or(
            (
                ErrorCategory::ExecAndCapacity,
                ErrorSubkind::ShellNonzeroExit,
                None,
            ),
            |e| from_failure(e, false),
        ),
        Reply::ProcSend(r) => r.error.as_ref().map_or(
            (
                ErrorCategory::ExecAndCapacity,
                ErrorSubkind::ShellNonzeroExit,
                None,
            ),
            |e| from_failure(e, false),
        ),
        Reply::ProcRead(r) => r.error.as_ref().map_or(
            (
                ErrorCategory::ExecAndCapacity,
                ErrorSubkind::ShellNonzeroExit,
                None,
            ),
            |e| from_failure(e, false),
        ),
        _ => (
            ErrorCategory::ExecAndCapacity,
            ErrorSubkind::ExecutionError,
            None,
        ),
    }
}

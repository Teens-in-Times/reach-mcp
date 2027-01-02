//! Cold Tool operations (`info`, `recover`, `transfer`) dispatched on `Context`.

use super::{Context, WorkspaceCache, blocking, schedule::Work};
use crate::{
    error::{Code, Failure, Result},
    files as file_ops,
    jobs::Jobs,
    operation::{Empty, RecoverArgs, TransferArgs},
    policy::Policy,
    results::{self, MutationReply, TaskOutput, TransferReply},
};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
};
use uuid::Uuid;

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
}

fn invalidate_after_recovery(ws: &WorkspaceCache, reply: &MutationReply) {
    let MutationReply::Task(report) = reply else {
        return;
    };
    let receipt = match &report.phase {
        crate::jobs::Phase::Completed {
            result: TaskOutput::Files(r),
        }
        | crate::jobs::Phase::Failed {
            result: Some(TaskOutput::Files(r)),
            ..
        }
        | crate::jobs::Phase::Unknown {
            result: Some(TaskOutput::Files(r)),
            ..
        } => Some(r),
        _ => None,
    };
    let Some(rec) = receipt else {
        return;
    };
    if rec.preview {
        return;
    }
    for f in &rec.files {
        let resolved = if f.path.is_absolute() {
            std::borrow::Cow::Borrowed(f.path.as_path())
        } else if let Some(ref base) = rec.cwd {
            std::borrow::Cow::Owned(base.join(&f.path))
        } else {
            std::borrow::Cow::Borrowed(f.path.as_path())
        };
        ws.invalidate_tree(&resolved);
    }
}

pub(super) fn ended_task(jobs: &Jobs, owner: &str, id: Uuid) -> Result<()> {
    let t = jobs.get_owned(owner, id)?;
    let r = crate::util::lock_or_recover(&t.record);
    if !r.phase.is_terminal() {
        return Err(Failure::new(
            Code::InvalidState,
            "Recovery source task is still active",
            "Wait for its confirmed outcome before recovering.",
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

impl Context<'_> {
    pub(crate) async fn recover(self, a: RecoverArgs) -> Result<results::RecoveryReply> {
        if a.last && a.id.is_some() {
            return Err(Failure::invalid(
                "Provide either `id` or `last: true`, not both",
            ));
        }
        let (source_id, group_ids) = match a.id.as_deref() {
            Some(raw) => {
                let id = self
                    .hand
                    .jobs
                    .resolve_recovery_task(&self.principal.id, raw)?;
                (id, vec![id])
            }
            None => {
                let (latest, _cell_id, ids) = self
                    .hand
                    .jobs
                    .latest_recovery_group(&self.principal.id)
                    .ok_or_else(|| {
                        Failure::new(
                            Code::NotFound,
                            "No recoverable file commit found for this principal",
                            "Run a file mutation first or pass an explicit `id`.",
                        )
                    })?;
                (latest, ids)
            }
        };
        if !a.restore {
            if a.preview || a.operation_id.is_some() {
                return Err(Failure::invalid(
                    "`preview` and `operation_id` require `restore: true`",
                ));
            }
            for &gid in &group_ids {
                ended_task(&self.hand.jobs, &self.principal.id, gid)?;
            }
            let can_read = self.principal.allows("Read");
            let jobs = self.hand.jobs.clone();
            let config = self.hand.config.clone();
            let base_policy = self.hand.base_policy.clone();
            let principal = self.principal.clone();
            let work_for_scrub = Work::Recover {
                args: a,
                source_id,
                group_ids: group_ids.clone(),
            };
            blocking(move || {
                let policy = Policy::with_base(&base_policy, &config, &principal)?;
                let mut inspection = crate::journal::inspect_group(
                    &jobs.recovery_root(),
                    &group_ids,
                    &principal.id,
                    &policy,
                )?;
                if !can_read {
                    let redact = |v: &mut crate::journal::Version| {
                        if let crate::journal::Version::Present { sha256 } = v {
                            *sha256 = "redacted".into();
                        }
                    };
                    for f in &mut inspection.files {
                        redact(&mut f.before);
                        redact(&mut f.proposed);
                        redact(&mut f.current);
                    }
                    if let Some(ref mut receipt) = inspection.recorded_receipt {
                        super::files::scrub_write_only_receipt(receipt, &work_for_scrub, false);
                    }
                }
                Ok(inspection)
            })
            .await
            .map(results::RecoveryReply::Inspection)
        } else {
            let workspace_cache = self.hand.workspace_cache.clone();
            let reply = self
                .hand
                .submit_with_cancel_ct(super::schedule::SubmitWorkArgs {
                    principal: self.principal,
                    work: Work::Recover {
                        args: a,
                        source_id,
                        group_ids,
                    },
                    cancel: self.cancel.clone(),
                    request_ct: self.request_ct.clone(),
                    internal_task_id: self.internal_task_id,
                    default_cwd: self.default_cwd.map(Path::to_path_buf),
                    cell_id: self.cell_id.clone(),
                    occ_probe: None,
                })
                .await?;
            invalidate_after_recovery(&workspace_cache, &reply);
            Ok(results::RecoveryReply::Mutation(reply))
        }
    }
}

impl Context<'_> {
    pub(crate) async fn transfer(self, a: TransferArgs) -> Result<TransferReply> {
        let action = a.action.trim().to_ascii_lowercase();
        match action.as_str() {
            "download_ticket" => {
                if !self.principal.allows("Read") {
                    return Err(Failure::new(
                        Code::PermissionDenied,
                        "transfer download_ticket requires read scope",
                        "Use a credential with read scope to mint file download tickets.",
                    ));
                }
                let raw_path = a
                    .path
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        Failure::invalid(
                            "transfer({ action: \"download_ticket\" }) requires `path`",
                        )
                    })?
                    .to_owned();
                let ttl = a.ttl_s.map(|n| n.get());
                let tickets = self.hand.transfer_tickets.clone();
                let req_cwd = a.cwd.clone();
                self.with_policy_cwd(req_cwd, move |cwd, policy, principal| {
                    let resolved = file_ops::resolve(cwd, &raw_path);
                    let canon = policy.check_canonical(&resolved)?;
                    let meta = fs::metadata(&canon)?;
                    if !meta.is_file() {
                        return Err(Failure::invalid(
                            "transfer download_ticket requires a regular file",
                        ));
                    }
                    let size = meta.len();
                    let mime = sniff_file_mime(&canon)?;
                    let (rec, expires_in_s) =
                        tickets.issue(canon, Some(principal.credential_id.clone()), ttl)?;
                    let download_path = format!("/transfer/{}", rec.ticket);
                    Ok(TransferReply {
                        action: "download_ticket".to_owned(),
                        ticket: Some(rec.ticket),
                        download_path: Some(download_path),
                        url_path: None,
                        expires_in_s: Some(expires_in_s),
                        mime_type: Some(mime),
                        bytes: Some(size),
                        revoked: None,
                    })
                })
                .await
            }
            "revoke" | "revoke_ticket" => {
                if !self.principal.allows("Read") {
                    return Err(Failure::new(
                        Code::PermissionDenied,
                        "transfer revoke requires read scope",
                        "Use a credential with read scope to revoke download tickets.",
                    ));
                }
                let ticket = a
                    .ticket
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        Failure::invalid("transfer({ action: \"revoke\" }) requires `ticket`")
                    })?;
                let revoked = self
                    .hand
                    .transfer_tickets
                    .revoke_for_credential(ticket, &self.principal.credential_id);
                Ok(TransferReply {
                    action: "revoke".to_owned(),
                    ticket: Some(ticket.to_owned()),
                    download_path: None,
                    url_path: None,
                    expires_in_s: None,
                    mime_type: None,
                    bytes: None,
                    revoked: Some(revoked),
                })
            }
            "upload_hint" => {
                if !self.principal.allows("Write") {
                    return Err(Failure::new(
                        Code::PermissionDenied,
                        "transfer upload_hint requires write scope",
                        "Use a credential with write scope to request upload URL hints.",
                    ));
                }
                let raw_path = a
                    .path
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        Failure::invalid("transfer({ action: \"upload_hint\" }) requires `path`")
                    })?
                    .to_owned();
                let req_cwd = a.cwd.clone();
                self.with_policy_cwd(req_cwd, move |cwd, policy, _| {
                    let resolved = file_ops::resolve(cwd, &raw_path);
                    policy.check(&resolved)?;
                    let encoded = percent_encode_query_value(&resolved.display().to_string());
                    Ok(TransferReply {
                        action: "upload_hint".to_owned(),
                        ticket: None,
                        download_path: None,
                        url_path: Some(format!("/files?path={encoded}")),
                        expires_in_s: None,
                        mime_type: None,
                        bytes: None,
                        revoked: None,
                    })
                })
                .await
            }
            other => Err(Failure::invalid(format!(
                "unknown transfer action '{other}'; expected one of: download_ticket, revoke, upload_hint"
            ))),
        }
    }
}

fn sniff_file_mime(canon: &Path) -> Result<String> {
    let mut f = crate::changes::open_regular_read(canon, true).map_err(|e| {
        Failure::new(
            Code::Io,
            format!("failed to open file for transfer: {e}"),
            "Check file permissions and try again.",
        )
    })?;
    let mut head = [0u8; 4096];
    let n = f.read(&mut head)?;
    Ok(crate::media::sniff_http_content_type(&head[..n])
        .split(';')
        .next()
        .unwrap_or("application/octet-stream")
        .to_owned())
}

fn percent_encode_query_value(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 16);
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/') {
            out.push(b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

//! Engine handlers for cold `transfer` and `git` primitives, plus `read(..., { download_ticket })`.
use super::{Context, blocking};
use crate::{
    error::{Code, Failure, Result},
    files::{self as file_ops, ReadEntry},
    operation::{GitArgs, TransferArgs},
    policy::Policy,
    results::TransferReply,
};
use std::{fs, io::Read, path::Path};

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

    pub(crate) async fn git(self, a: GitArgs) -> Result<file_ops::git::GitReply> {
        self.hand.audit.telemetry().record_git_call();
        let config = self.hand.config.clone();
        let base_policy = self.hand.base_policy.clone();
        let principal = self.principal.clone();
        let default_cwd = self.default_cwd.map(Path::to_path_buf);
        let req_cwd = a.cwd.clone();
        let (cwd, policy) = blocking(move || {
            let policy = Policy::with_base(&base_policy, &config, &principal)?;
            let cwd = super::Hand::resolve_cwd_blocking_with_mode(
                &config,
                &base_policy,
                req_cwd.as_deref(),
                default_cwd.as_deref(),
                &principal,
                Some(&policy),
                false,
            )?;
            Ok((cwd, policy))
        })
        .await?;
        file_ops::git::run_git_op(&cwd, &policy, &a).await
    }
}

/// Attaches a short-lived `/transfer/<ticket>` path to media/binary `ReadEntry` results when
/// `download_ticket: true` was requested. Checks entry variant BEFORE issuing a ticket so
/// non-media reads never consume a ticket slot.
pub(super) fn attach_download_ticket_if_requested(
    entry: &mut ReadEntry,
    cwd: &Path,
    raw_path: &str,
    policy: &Policy,
    tickets: &crate::transfer::TransferTicketStore,
    credential_id: &str,
) {
    let entry_path = match entry {
        ReadEntry::Image(i) => i.path.to_string_lossy().into_owned(),
        ReadEntry::Audio(a) => a.path.to_string_lossy().into_owned(),
        ReadEntry::Blob(b) => b.path.to_string_lossy().into_owned(),
        ReadEntry::MediaMeta(m) => m.path.to_string_lossy().into_owned(),
        ReadEntry::BinaryChunk(c) => c.path.to_string_lossy().into_owned(),
        _ => return,
    };
    let target_str = if entry_path.is_empty() {
        raw_path
    } else {
        entry_path.as_str()
    };
    let resolved = file_ops::resolve(cwd, target_str);
    let Ok(canon) = policy.check_canonical(&resolved) else {
        return;
    };
    let Ok(meta) = fs::metadata(&canon) else {
        return;
    };
    if !meta.is_file() {
        return;
    }
    let Ok((rec, _)) = tickets.issue(canon, Some(credential_id.to_owned()), None) else {
        return;
    };
    let dl = format!("/transfer/{}", rec.ticket);
    match entry {
        ReadEntry::Image(i) => i.download_path = Some(dl),
        ReadEntry::Audio(a) => a.download_path = Some(dl),
        ReadEntry::Blob(b) => b.download_path = Some(dl),
        ReadEntry::MediaMeta(m) => m.download_path = Some(dl),
        ReadEntry::BinaryChunk(c) => c.download_path = Some(dl),
        _ => {}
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

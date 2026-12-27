//! Streaming `PUT /files?path=...` upload handler (256 MiB cap, atomic temp-file rename,
//! RAII temp cleanup, fail-closed `If-Match` OCC with pre-rename TOCTOU re-verification).
use super::{FileQuery, failure_to_response, json_err};
use crate::{auth::Principal, engine::Hand, files as file_ops, policy::Policy};
use axum::body::HttpBody;
use axum::{
    body::Body,
    extract::{Extension, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    time::Instant,
};
use tokio::io::AsyncWriteExt;

pub(super) const MAX_UPLOAD_BYTES: u64 = 256 * 1024 * 1024;

/// RAII guard that removes the temporary upload file if the handler exits early or is cancelled.
struct TempCleanup {
    path: Option<PathBuf>,
}

impl TempCleanup {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempCleanup {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

#[cfg(unix)]
const O_NOFOLLOW: i32 = {
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "aarch64", target_arch = "arm")
    ))]
    {
        0x8000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    {
        0x20000
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    {
        0
    }
};

async fn open_temp_file_nofollow(path: &Path) -> std::io::Result<tokio::fs::File> {
    let mut opts = tokio::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    if O_NOFOLLOW != 0 {
        opts.custom_flags(O_NOFOLLOW);
    }
    opts.open(path).await
}

#[derive(Clone)]
enum IfMatchCond {
    Any,
    Weak,
    StrongTags(Vec<String>),
}

/// Fail-closed `If-Match` parser using `headers.get_all(IF_MATCH)`:
/// rejects duplicate headers or non-UTF-8 values with `400 Bad Request`.
fn parse_if_match(headers: &HeaderMap) -> Result<Option<IfMatchCond>, &'static str> {
    let mut vals = headers.get_all(header::IF_MATCH).iter();
    let Some(first) = vals.next() else {
        return Ok(None);
    };
    if vals.next().is_some() {
        return Err("Duplicate If-Match header; provide at most one value");
    }
    let raw = first
        .to_str()
        .map_err(|_| "If-Match header must be valid UTF-8")?
        .trim();
    if raw.is_empty() {
        return Err("If-Match header must not be empty");
    }
    if raw == "*" {
        return Ok(Some(IfMatchCond::Any));
    }
    let mut tags = Vec::new();
    for part in raw.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if p.starts_with("W/") || p.starts_with("w/") {
            return Ok(Some(IfMatchCond::Weak));
        }
        let unquoted = p
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or(p);
        if unquoted.len() < 8 || !unquoted.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(
                "If-Match ETag must be `*` or a strong SHA-256 hex prefix (>= 8 hex chars)",
            );
        }
        tags.push(unquoted.to_ascii_lowercase());
    }
    if tags.is_empty() {
        return Err("If-Match header contained no valid ETag");
    }
    Ok(Some(IfMatchCond::StrongTags(tags)))
}

fn check_if_match_against_disk(cond: &IfMatchCond, target: &Path) -> Result<(), Box<Response>> {
    let exists = match std::fs::symlink_metadata(target) {
        Ok(meta) => {
            if crate::policy::is_symlink_or_reparse(&meta) {
                return Err(Box::new(json_err(
                    StatusCode::FORBIDDEN,
                    "Target path must not be a symlink",
                )));
            }
            true
        }
        Err(_) => false,
    };
    match cond {
        IfMatchCond::Any => {
            if !exists {
                return Err(Box::new(json_err(
                    StatusCode::PRECONDITION_FAILED,
                    "If-Match: * failed because target file does not exist",
                )));
            }
            Ok(())
        }
        IfMatchCond::Weak => Err(Box::new(json_err(
            StatusCode::PRECONDITION_FAILED,
            "Weak ETags are not accepted for If-Match",
        ))),
        IfMatchCond::StrongTags(tags) => {
            if !exists {
                return Err(Box::new(json_err(
                    StatusCode::PRECONDITION_FAILED,
                    "If-Match failed because target file does not exist",
                )));
            }
            let Ok(mut f) = crate::changes::open_regular_read(target, true) else {
                return Err(Box::new(json_err(
                    StatusCode::PRECONDITION_FAILED,
                    "If-Match failed: unable to read target file",
                )));
            };
            let Ok(current_sha) = crate::media::stream_sha256(&mut f) else {
                return Err(Box::new(json_err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Failed to hash target file for If-Match",
                )));
            };
            if tags.iter().any(|t| current_sha.starts_with(t)) {
                Ok(())
            } else {
                Err(Box::new(json_err(
                    StatusCode::PRECONDITION_FAILED,
                    "If-Match SHA-256 mismatch; file changed on disk",
                )))
            }
        }
    }
}

/// `PUT /files?path=...` (requires Bearer token + `Write` scope).
pub(in crate::http) async fn handle_put_file(
    State(hand): State<Hand>,
    Extension(principal): Extension<Principal>,
    headers: HeaderMap,
    Query(q): Query<FileQuery>,
    body: Body,
) -> Response {
    let started = Instant::now();
    if !principal.allows("Write") {
        hand.audit
            .try_record(&principal, "TransferWrite", started, false);
        return json_err(
            StatusCode::FORBIDDEN,
            "Write scope is required for PUT /files",
        );
    }
    if headers.contains_key(header::IF_MATCH) && !principal.allows("Read") {
        hand.audit
            .try_record(&principal, "TransferWrite", started, false);
        return json_err(
            StatusCode::FORBIDDEN,
            "Read scope is required to use If-Match on PUT /files",
        );
    }
    let if_match = match parse_if_match(&headers) {
        Ok(c) => c,
        Err(msg) => {
            hand.audit
                .try_record(&principal, "TransferWrite", started, false);
            return json_err(StatusCode::BAD_REQUEST, msg);
        }
    };

    let base_policy_c = hand.base_policy.clone();
    let config_c = hand.config.clone();
    let principal_c = principal.clone();
    let telemetry_c = hand.audit.telemetry_arc();
    let raw_path = q.path.clone();
    let req_cwd = q.cwd.clone();
    let if_match_c = if_match.clone();
    let (resolved, target) = match tokio::task::spawn_blocking(move || {
        let policy = Policy::with_base(&base_policy_c, &config_c, &principal_c)
            .map_err(|e| Box::new(failure_to_response(e)))?;
        let cwd = Hand::resolve_cwd_blocking_with_mode(
            &config_c,
            &base_policy_c,
            req_cwd.as_deref().map(Path::new),
            None,
            &principal_c,
            Some(&policy),
            true,
        )
        .map_err(|e| Box::new(failure_to_response(e)))?;
        let resolved = file_ops::resolve(&cwd, &raw_path);
        let target = policy.check_canonical_mutation(&resolved).map_err(|e| {
            if e.code == crate::error::Code::PermissionDenied
                && e.message
                    .starts_with(crate::policy::POLICY_HOOK_DENIED_PREFIX)
            {
                telemetry_c.record_policy_hook_denial();
            }
            Box::new(failure_to_response(e))
        })?;
        if let Ok(meta) = std::fs::symlink_metadata(&target)
            && (meta.is_dir() || crate::policy::is_symlink_or_reparse(&meta))
        {
            return Err(Box::new(json_err(
                StatusCode::FORBIDDEN,
                "Target path must not be a directory or symlink",
            )));
        }
        if let Some(ref cond) = if_match_c {
            check_if_match_against_disk(cond, &target)?;
        }
        Ok::<_, Box<Response>>((resolved, target))
    })
    .await
    {
        Ok(Ok(pair)) => pair,
        Ok(Err(resp)) => {
            hand.audit
                .try_record(&principal, "TransferWrite", started, false);
            return *resp;
        }
        Err(e) => {
            hand.audit
                .try_record(&principal, "TransferWrite", started, false);
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string());
        }
    };

    let Some(parent) = target.parent() else {
        hand.audit
            .try_record(&principal, "TransferWrite", started, false);
        return json_err(
            StatusCode::BAD_REQUEST,
            "Target path has no parent directory",
        );
    };
    if let Err(e) = tokio::fs::create_dir_all(parent).await {
        hand.audit
            .try_record(&principal, "TransferWrite", started, false);
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string());
    }
    let parent_for_check = parent.to_path_buf();
    let base_policy_p = hand.base_policy.clone();
    let config_p = hand.config.clone();
    let principal_p = principal.clone();
    let canon_parent = match tokio::task::spawn_blocking(move || {
        let policy = Policy::with_base(&base_policy_p, &config_p, &principal_p)
            .map_err(|e| Box::new(failure_to_response(e)))?;
        policy
            .check_canonical(&parent_for_check)
            .map_err(|e| Box::new(failure_to_response(e)))
    })
    .await
    {
        Ok(Ok(p)) => p,
        Ok(Err(resp)) => {
            hand.audit
                .try_record(&principal, "TransferWrite", started, false);
            return *resp;
        }
        Err(e) => {
            hand.audit
                .try_record(&principal, "TransferWrite", started, false);
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string());
        }
    };

    let mut rand_suffix = [0u8; 8];
    if let Err(e) = getrandom::fill(&mut rand_suffix) {
        hand.audit
            .try_record(&principal, "TransferWrite", started, false);
        return json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("Failed to generate temporary filename entropy: {e}"),
        );
    }
    let suffix_hex: String = rand_suffix.iter().map(|b| format!("{b:02x}")).collect();
    let tmp_path = canon_parent.join(format!(".reach_put_{suffix_hex}.tmp"));
    let mut cleanup = TempCleanup::new(tmp_path.clone());

    let mut tmp_file = match open_temp_file_nofollow(&tmp_path).await {
        Ok(f) => f,
        Err(e) => {
            hand.audit
                .try_record(&principal, "TransferWrite", started, false);
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string());
        }
    };

    let mut hasher = Sha256::new();
    let mut written: u64 = 0;
    let mut body = body;
    loop {
        let next = tokio::time::timeout(
            std::time::Duration::from_secs(60),
            std::future::poll_fn(|cx| std::pin::Pin::new(&mut body).poll_frame(cx)),
        )
        .await;
        let frame_res = match next {
            Ok(Some(res)) => res,
            Ok(None) => break,
            Err(_) => {
                hand.audit
                    .try_record(&principal, "TransferWrite", started, false);
                return json_err(StatusCode::REQUEST_TIMEOUT, "Upload stream timed out");
            }
        };
        let frame = match frame_res {
            Ok(f) => f,
            Err(e) => {
                hand.audit
                    .try_record(&principal, "TransferWrite", started, false);
                return json_err(
                    StatusCode::BAD_REQUEST,
                    &format!("Upload stream error: {e}"),
                );
            }
        };
        let Ok(chunk) = frame.into_data() else {
            continue;
        };
        written = written.saturating_add(chunk.len() as u64);
        if written > MAX_UPLOAD_BYTES {
            hand.audit
                .try_record(&principal, "TransferWrite", started, false);
            return json_err(
                StatusCode::PAYLOAD_TOO_LARGE,
                "Upload exceeds 256 MiB maximum size",
            );
        }
        hasher.update(&chunk);
        if let Err(e) = tmp_file.write_all(&chunk).await {
            hand.audit
                .try_record(&principal, "TransferWrite", started, false);
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string());
        }
    }
    if let Err(e) = tmp_file.flush().await {
        hand.audit
            .try_record(&principal, "TransferWrite", started, false);
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string());
    }
    if let Err(e) = tmp_file.sync_data().await {
        hand.audit
            .try_record(&principal, "TransferWrite", started, false);
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string());
    }
    drop(tmp_file);

    // Re-verify credential liveness, Write scope, canonical policy, and `If-Match` before rename.
    let store = match hand.auth_cache.load().await {
        Ok(s) => s,
        Err(_) => {
            hand.audit
                .try_record(&principal, "TransferWrite", started, false);
            return json_err(
                StatusCode::SERVICE_UNAVAILABLE,
                "Credential store unavailable",
            );
        }
    };
    let fresh_principal = store.refresh_principal(&principal.credential_id);
    let Some(fresh_principal) = fresh_principal else {
        hand.audit
            .try_record(&principal, "TransferWrite", started, false);
        return json_err(
            StatusCode::UNAUTHORIZED,
            "Credential was revoked or expired during upload",
        );
    };
    if !fresh_principal.allows("Write") {
        hand.audit
            .try_record(&fresh_principal, "TransferWrite", started, false);
        return json_err(
            StatusCode::FORBIDDEN,
            "Write scope is no longer permitted for PUT /files",
        );
    }
    if if_match.is_some() && !fresh_principal.allows("Read") {
        hand.audit
            .try_record(&fresh_principal, "TransferWrite", started, false);
        return json_err(
            StatusCode::FORBIDDEN,
            "Read scope is no longer permitted to use If-Match on PUT /files",
        );
    }
    let base_policy_c = hand.base_policy.clone();
    let config_c = hand.config.clone();
    let fresh_principal_c = fresh_principal.clone();
    let telemetry_c2 = hand.audit.telemetry_arc();
    let resolved_c = resolved.clone();
    let if_match_c = if_match.clone();
    let target = match tokio::task::spawn_blocking(move || {
        let policy = Policy::with_base(&base_policy_c, &config_c, &fresh_principal_c)
            .map_err(|e| Box::new(failure_to_response(e)))?;
        let target = policy.check_canonical_mutation(&resolved_c).map_err(|e| {
            if e.code == crate::error::Code::PermissionDenied
                && e.message
                    .starts_with(crate::policy::POLICY_HOOK_DENIED_PREFIX)
            {
                telemetry_c2.record_policy_hook_denial();
            }
            Box::new(failure_to_response(e))
        })?;
        if let Ok(meta) = std::fs::symlink_metadata(&target)
            && (meta.is_dir() || crate::policy::is_symlink_or_reparse(&meta))
        {
            return Err(Box::new(json_err(
                StatusCode::FORBIDDEN,
                "Target path must not be a directory or symlink",
            )));
        }
        if let Some(ref cond) = if_match_c {
            if !fresh_principal_c.allows("Read") {
                return Err(Box::new(json_err(
                    StatusCode::FORBIDDEN,
                    "Read scope is no longer permitted to use If-Match on PUT /files",
                )));
            }
            check_if_match_against_disk(cond, &target)?;
        }
        Ok::<_, Box<Response>>(target)
    })
    .await
    {
        Ok(Ok(t)) => t,
        Ok(Err(resp)) => {
            hand.audit
                .try_record(&principal, "TransferWrite", started, false);
            return *resp;
        }
        Err(e) => {
            hand.audit
                .try_record(&principal, "TransferWrite", started, false);
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string());
        }
    };

    if let Err(e) = tokio::fs::rename(&tmp_path, &target).await {
        hand.audit
            .try_record(&principal, "TransferWrite", started, false);
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string());
    }
    cleanup.disarm();

    let sha256 = format!("{:x}", hasher.finalize());
    hand.snapshots
        .record_written_sha256(&principal.id, &target, &sha256);
    hand.audit
        .try_record(&principal, "TransferWrite", started, true);
    (
        StatusCode::OK,
        axum::Json(json!({
            "status": "ok",
            "path": target.display().to_string(),
            "bytes": written,
            "sha256": sha256,
        })),
    )
        .into_response()
}

#[cfg(all(test, unix))]
mod tests {
    use super::open_temp_file_nofollow;

    #[tokio::test]
    async fn open_temp_file_nofollow_refuses_symlink_and_allows_new_file() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let regular = tmp.path().join("ok.tmp");
        let _f = open_temp_file_nofollow(&regular)
            .await
            .expect("new temp file must open");
        assert!(regular.is_file());

        let target = tmp.path().join("outside.txt");
        let link = tmp.path().join("link.tmp");
        std::os::unix::fs::symlink(&target, &link).expect("create symlink");
        let err = open_temp_file_nofollow(&link)
            .await
            .expect_err("symlink temp file must be refused");
        assert!(matches!(
            err.kind(),
            std::io::ErrorKind::AlreadyExists | std::io::ErrorKind::Other
        ));
        assert!(!target.exists());
    }
}

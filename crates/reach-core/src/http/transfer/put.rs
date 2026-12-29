//! Streaming `PUT /files?path=...` upload handler (256 MiB cap, atomic temp-file rename,
//! RAII temp cleanup, fail-closed `If-Match` OCC with pre-rename TOCTOU re-verification).
use super::{FileQuery, failure_to_response, internal_err, json_err};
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
    time::{Duration, Instant},
};
use tokio::io::AsyncWriteExt;

pub(super) const MAX_UPLOAD_BYTES: u64 = 256 * 1024 * 1024;
pub(super) const UPLOAD_FRAME_TIMEOUT: Duration = Duration::from_secs(60);
pub(super) const MAX_UPLOAD_TOTAL_DURATION: Duration = Duration::from_secs(1800);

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

async fn open_temp_file_nofollow(path: &Path) -> std::io::Result<tokio::fs::File> {
    let mut opts = tokio::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        let flags = crate::util::O_NOFOLLOW | crate::util::O_NONBLOCK;
        if flags != 0 {
            opts.custom_flags(flags);
        }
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
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(Box::new(internal_err(e))),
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
            return internal_err(e);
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
        return internal_err(e);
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
            return internal_err(e);
        }
    };

    let mut rand_suffix = [0u8; 8];
    if let Err(e) = getrandom::fill(&mut rand_suffix) {
        hand.audit
            .try_record(&principal, "TransferWrite", started, false);
        return internal_err(format!(
            "Failed to generate temporary filename entropy: {e}"
        ));
    }
    let suffix_hex: String = rand_suffix.iter().map(|b| format!("{b:02x}")).collect();
    let tmp_path = canon_parent.join(format!(".reach_put_{suffix_hex}.tmp"));

    let mut tmp_file = match open_temp_file_nofollow(&tmp_path).await {
        Ok(f) => f,
        Err(e) => {
            hand.audit
                .try_record(&principal, "TransferWrite", started, false);
            return internal_err(e);
        }
    };
    let mut cleanup = TempCleanup::new(tmp_path.clone());

    // Stream upload body into temp file WITHOUT holding `mutation_gate` so slow/large uploads
    // never block concurrent `tools.edit` / `tools.write` / `PUT /files` mutations.
    let (written, hasher) = match stream_upload_body_to_file(
        body,
        &mut tmp_file,
        UPLOAD_FRAME_TIMEOUT,
        MAX_UPLOAD_TOTAL_DURATION,
    )
    .await
    {
        Ok(pair) => pair,
        Err(resp) => {
            hand.audit
                .try_record(&principal, "TransferWrite", started, false);
            return *resp;
        }
    };
    if let Err(e) = tmp_file.flush().await {
        hand.audit
            .try_record(&principal, "TransferWrite", started, false);
        return internal_err(e);
    }
    if let Err(e) = tmp_file.sync_data().await {
        hand.audit
            .try_record(&principal, "TransferWrite", started, false);
        return internal_err(e);
    }
    drop(tmp_file);

    // Re-verify credential liveness & scopes before acquiring `mutation_gate`.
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

    let sha256 = format!("{:x}", hasher.finalize());

    // Acquire `mutation_gate` AFTER body streaming completes, and execute canonical policy check,
    // `symlink_metadata`, `If-Match` verification, atomic `std::fs::rename`, AND both
    // `WorkspaceCache` + `SnapshotCache` updates inside ONE `spawn_blocking` critical section
    // while `_gate` is held so concurrent mutations can never regress the OCC SHA-256 baseline.
    let gate = hand.jobs.mutation_gate.clone().lock_owned().await;
    let base_policy_c = hand.base_policy.clone();
    let config_c = hand.config.clone();
    let fresh_principal_c = fresh_principal.clone();
    let telemetry_c2 = hand.audit.telemetry_arc();
    let workspace_cache_c = hand.workspace_cache.clone();
    let snapshots_c = hand.snapshots.clone();
    let sha256_c = sha256.clone();
    let resolved_c = resolved.clone();
    let if_match_c = if_match.clone();
    let tmp_path_for_rename = tmp_path.clone();
    let target = match tokio::task::spawn_blocking(move || {
        let _gate = gate;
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
        if target.parent() != tmp_path_for_rename.parent() {
            return Err(Box::new(json_err(
                StatusCode::CONFLICT,
                "Target parent directory changed concurrently during upload",
            )));
        }
        match std::fs::symlink_metadata(&tmp_path_for_rename) {
            Ok(tmp_meta)
                if tmp_meta.is_file() && !crate::policy::is_symlink_or_reparse(&tmp_meta) => {}
            _ => {
                return Err(Box::new(json_err(
                    StatusCode::CONFLICT,
                    "Staged upload temporary file was modified or replaced before commit",
                )));
            }
        }
        let existed_before = match std::fs::symlink_metadata(&target) {
            Ok(meta) => {
                if meta.is_dir() || crate::policy::is_symlink_or_reparse(&meta) {
                    return Err(Box::new(json_err(
                        StatusCode::FORBIDDEN,
                        "Target path must not be a directory or symlink",
                    )));
                }
                true
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(Box::new(internal_err(e))),
        };
        if let Some(ref cond) = if_match_c {
            if !fresh_principal_c.allows("Read") {
                return Err(Box::new(json_err(
                    StatusCode::FORBIDDEN,
                    "Read scope is no longer permitted to use If-Match on PUT /files",
                )));
            }
            check_if_match_against_disk(cond, &target)?;
        }
        std::fs::rename(&tmp_path_for_rename, &target).map_err(|e| Box::new(internal_err(e)))?;
        workspace_cache_c.invalidate_file_mutation(&target, !existed_before);
        snapshots_c.record_written_sha256(&fresh_principal_c.id, &target, &sha256_c);
        Ok::<_, Box<Response>>(target)
    })
    .await
    {
        Ok(Ok(t)) => t,
        Ok(Err(resp)) => {
            hand.audit
                .try_record(&fresh_principal, "TransferWrite", started, false);
            return *resp;
        }
        Err(e) => {
            hand.audit
                .try_record(&fresh_principal, "TransferWrite", started, false);
            return internal_err(e);
        }
    };
    cleanup.disarm();
    hand.audit
        .try_record(&fresh_principal, "TransferWrite", started, true);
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

trait UploadChunkSource {
    fn poll_next_chunk(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<axum::body::Bytes, String>>>;
}

impl UploadChunkSource for Body {
    fn poll_next_chunk(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<axum::body::Bytes, String>>> {
        loop {
            match std::pin::Pin::new(&mut *self).poll_frame(cx) {
                std::task::Poll::Pending => return std::task::Poll::Pending,
                std::task::Poll::Ready(None) => return std::task::Poll::Ready(None),
                std::task::Poll::Ready(Some(Ok(frame))) => {
                    if let Ok(chunk) = frame.into_data() {
                        return std::task::Poll::Ready(Some(Ok(chunk)));
                    }
                }
                std::task::Poll::Ready(Some(Err(e))) => {
                    return std::task::Poll::Ready(Some(Err(e.to_string())));
                }
            }
        }
    }
}

async fn stream_upload_body_to_file(
    mut body: Body,
    tmp_file: &mut tokio::fs::File,
    frame_timeout: Duration,
    total_timeout: Duration,
) -> Result<(u64, Sha256), Box<Response>> {
    stream_upload_frames_to_file(&mut body, tmp_file, frame_timeout, total_timeout).await
}

async fn stream_upload_frames_to_file(
    source: &mut impl UploadChunkSource,
    tmp_file: &mut tokio::fs::File,
    frame_timeout: Duration,
    total_timeout: Duration,
) -> Result<(u64, Sha256), Box<Response>> {
    let upload_deadline = Instant::now() + total_timeout;
    let mut hasher = Sha256::new();
    let mut written: u64 = 0;
    loop {
        let Some(remaining) = upload_deadline.checked_duration_since(Instant::now()) else {
            return Err(Box::new(json_err(
                StatusCode::REQUEST_TIMEOUT,
                "Upload stream timed out",
            )));
        };
        let timeout_dur = frame_timeout.min(remaining);
        let chunk = match tokio::time::timeout(
            timeout_dur,
            std::future::poll_fn(|cx| source.poll_next_chunk(cx)),
        )
        .await
        {
            Ok(Some(Ok(bytes))) => bytes,
            Ok(None) => break,
            Ok(Some(Err(e))) => {
                return Err(Box::new(json_err(
                    StatusCode::BAD_REQUEST,
                    &format!("Upload stream error: {e}"),
                )));
            }
            Err(_) => {
                return Err(Box::new(json_err(
                    StatusCode::REQUEST_TIMEOUT,
                    "Upload stream timed out",
                )));
            }
        };
        written = written.saturating_add(chunk.len() as u64);
        if written > MAX_UPLOAD_BYTES {
            return Err(Box::new(json_err(
                StatusCode::PAYLOAD_TOO_LARGE,
                "Upload exceeds 256 MiB maximum size",
            )));
        }
        hasher.update(&chunk);
        if let Err(e) = tmp_file.write_all(&chunk).await {
            return Err(Box::new(internal_err(e)));
        }
    }
    Ok((written, hasher))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn slow_upload_body_hits_total_deadline_and_cleans_temp_file() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let tmp_path = tmp.path().join("slow.tmp");
        let cleanup = TempCleanup::new(tmp_path.clone());
        let mut tmp_file = open_temp_file_nofollow(&tmp_path).await.expect("open temp");

        // Trickle one chunk every 30ms (faster than frame_timeout=80ms) past total_timeout=100ms.
        struct SlowSource {
            sleep: std::pin::Pin<Box<tokio::time::Sleep>>,
        }
        impl UploadChunkSource for SlowSource {
            fn poll_next_chunk(
                &mut self,
                cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Option<Result<axum::body::Bytes, String>>> {
                match self.sleep.as_mut().poll(cx) {
                    std::task::Poll::Pending => std::task::Poll::Pending,
                    std::task::Poll::Ready(()) => {
                        self.sleep
                            .as_mut()
                            .reset(tokio::time::Instant::now() + Duration::from_millis(30));
                        std::task::Poll::Ready(Some(Ok(axum::body::Bytes::from_static(b"x"))))
                    }
                }
            }
        }
        let mut source = SlowSource {
            sleep: Box::pin(tokio::time::sleep(Duration::from_millis(30))),
        };
        let err_resp = stream_upload_frames_to_file(
            &mut source,
            &mut tmp_file,
            Duration::from_millis(80),
            Duration::from_millis(100),
        )
        .await
        .expect_err("slow upload must hit total deadline");
        assert_eq!(err_resp.status(), StatusCode::REQUEST_TIMEOUT);
        assert_eq!(
            err_resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        assert_eq!(
            err_resp
                .headers()
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .unwrap(),
            "nosniff"
        );

        drop(tmp_file);
        drop(cleanup);
        assert!(!tmp_path.exists());
    }

    #[tokio::test]
    async fn internal_err_sanitizes_response_and_sets_security_headers() {
        let resp = internal_err("os error 13: /secret/internal/path");
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        assert_eq!(
            resp.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
            "nosniff"
        );
        let bytes = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(!text.contains("/secret/internal/path"));
        assert!(!text.contains("os error"));
        assert!(text.contains("Internal server error"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn open_temp_file_nofollow_refuses_symlink_and_fifo_and_allows_new_file() {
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

        let fifo = tmp.path().join("fifo.tmp");
        let c_fifo = std::ffi::CString::new(fifo.to_str().expect("utf8")).expect("cstr");
        unsafe extern "C" {
            fn mkfifo(path: *const std::ffi::c_char, mode: u32) -> std::ffi::c_int;
        }
        assert_eq!(unsafe { mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        let err = open_temp_file_nofollow(&fifo)
            .await
            .expect_err("fifo temp file must be refused without blocking");
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
    }
}

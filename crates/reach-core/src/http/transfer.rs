//! Streaming HTTP file transfer endpoints (`/files` GET/PUT with `If-Match` OCC and `/transfer/{ticket}`).

use crate::{
    auth::Principal, engine::Hand, error::Code, files as file_ops, policy::Policy,
    transfer::TicketRecord,
};
use axum::{
    body::{Body, HttpBody},
    extract::{Extension, Path as AxumPath, Query, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt, SeekFrom};
use tokio_util::io::ReaderStream;

#[derive(Debug, Deserialize)]
pub(super) struct FileQuery {
    pub(super) path: String,
    #[serde(default)]
    pub(super) cwd: Option<String>,
}

/// Rejects query-string credential smuggling (`?token=`, `?access_token=`, `?bearer=`,
/// `?auth=`, `?authorization=`) after percent-decoding query keys.
pub(super) fn has_forbidden_token_query(uri: &axum::http::Uri) -> bool {
    let Some(q) = uri.query() else {
        return false;
    };
    for pair in q.split('&') {
        let raw_key = pair.split_once('=').map_or(pair, |(k, _)| k);
        let decoded = percent_decode_ascii(raw_key).trim().to_ascii_lowercase();
        if matches!(
            decoded.as_str(),
            "token" | "access_token" | "bearer" | "auth" | "authorization"
        ) {
            return true;
        }
    }
    false
}

fn percent_decode_ascii(s: &str) -> String {
    percent_encoding::percent_decode_str(s)
        .decode_utf8_lossy()
        .into_owned()
}

fn json_err(status: StatusCode, msg: &str) -> Response {
    let mut resp = (status, axum::Json(json!({ "error": msg }))).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp
}

fn internal_err(err: impl std::fmt::Display) -> Response {
    eprintln!("HTTP transfer internal error: {err}");
    json_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal server error")
}

fn failure_to_response(err: crate::error::Failure) -> Response {
    let status = match err.code {
        Code::InvalidArguments => StatusCode::BAD_REQUEST,
        Code::PermissionDenied => StatusCode::FORBIDDEN,
        Code::NotFound => StatusCode::NOT_FOUND,
        Code::Conflict => StatusCode::PRECONDITION_FAILED,
        Code::CapacityExceeded => StatusCode::PAYLOAD_TOO_LARGE,
        _ => return internal_err(&err.message),
    };
    json_err(status, &err.message)
}

/// `GET` / `HEAD` `/files?path=...` (requires Bearer token + `Read` scope).
pub(super) async fn handle_get_or_head_file(
    State(hand): State<Hand>,
    Extension(principal): Extension<Principal>,
    method: Method,
    headers: HeaderMap,
    Query(q): Query<FileQuery>,
) -> Response {
    let started = Instant::now();
    if !principal.allows("Read") {
        hand.audit
            .try_record(&principal, "TransferRead", started, false);
        return json_err(StatusCode::FORBIDDEN, "Read scope is required for /files");
    }
    let hand_c = hand.clone();
    let principal_c = principal.clone();
    let raw_path = q.path.clone();
    let req_cwd = q.cwd.clone();
    let resolved = match tokio::task::spawn_blocking(move || {
        resolve_file_for_principal(&hand_c, &principal_c, &raw_path, req_cwd.as_deref())
    })
    .await
    {
        Ok(Ok(p)) => p,
        Ok(Err(resp)) => {
            hand.audit
                .try_record(&principal, "TransferRead", started, false);
            return *resp;
        }
        Err(e) => {
            hand.audit
                .try_record(&principal, "TransferRead", started, false);
            return internal_err(e);
        }
    };
    let is_head = method == Method::HEAD;
    let resp = stream_file_response(&resolved, &headers, is_head).await;
    let ok = resp.status().is_success();
    if ok && !is_head {
        hand.audit.telemetry().record_transfer_download();
    }
    hand.audit
        .try_record(&principal, "TransferRead", started, ok);
    resp
}

/// `GET` / `HEAD` `/transfer/{ticket}` (ticket-authenticated, live revocation & policy re-verified).
/// Consumes `TicketRecord` and `Principal` already verified and injected by `middleware::authenticate`
/// to eliminate duplicate ticket-table lookups, falling back to direct lookup if invoked without middleware.
pub(super) async fn handle_transfer_ticket(
    State(hand): State<Hand>,
    AxumPath(ticket): AxumPath<String>,
    method: Method,
    headers: HeaderMap,
    ext_rec: Option<Extension<TicketRecord>>,
    ext_principal: Option<Extension<Principal>>,
) -> Response {
    let rec = match ext_rec {
        Some(Extension(rec)) => {
            if rec.expires_at <= Instant::now() {
                return json_err(
                    StatusCode::NOT_FOUND,
                    "Download ticket is invalid or expired",
                );
            }
            rec
        }
        None => {
            let Some(rec) = hand.transfer_tickets.get(&ticket) else {
                return json_err(
                    StatusCode::NOT_FOUND,
                    "Download ticket is invalid or expired",
                );
            };
            rec
        }
    };

    let principal = match ext_principal {
        Some(Extension(p)) => p,
        None => {
            let store = match hand.auth_cache.load().await {
                Ok(s) => s,
                Err(_) => {
                    return json_err(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "Credential store unavailable",
                    );
                }
            };
            let Some(cred_id) = rec.credential_id.as_deref() else {
                return json_err(StatusCode::UNAUTHORIZED, "Ticket has no credential binding");
            };
            let Some(principal) = store.refresh_principal(cred_id) else {
                hand.transfer_tickets.revoke_credential(cred_id);
                return json_err(
                    StatusCode::UNAUTHORIZED,
                    "Issuing credential has been revoked",
                );
            };
            principal
        }
    };

    let started = Instant::now();
    if !principal.allows("Read") {
        hand.audit
            .try_record(&principal, "TransferTicket", started, false);
        return json_err(
            StatusCode::FORBIDDEN,
            "Issuing credential no longer permitted",
        );
    }
    let base_policy = hand.base_policy.clone();
    let config = hand.config.clone();
    let principal_c = principal.clone();
    let rec_path = rec.path.clone();
    let canon = match tokio::task::spawn_blocking(move || {
        let policy = Policy::with_base(&base_policy, &config, &principal_c)?;
        policy.check_canonical(&rec_path)
    })
    .await
    {
        Ok(Ok(p)) => p,
        Ok(Err(e)) => {
            hand.audit
                .try_record(&principal, "TransferTicket", started, false);
            return failure_to_response(e);
        }
        Err(e) => {
            hand.audit
                .try_record(&principal, "TransferTicket", started, false);
            return internal_err(e);
        }
    };

    let is_head = method == Method::HEAD;
    let resp = stream_file_response(&canon, &headers, is_head).await;
    let ok = resp.status().is_success();
    if ok && !is_head {
        hand.audit.telemetry().record_transfer_download();
    }
    hand.audit
        .try_record(&principal, "TransferTicket", started, ok);
    resp
}

pub(super) fn resolve_file_for_principal(
    hand: &Hand,
    principal: &Principal,
    raw_path: &str,
    req_cwd: Option<&str>,
) -> Result<PathBuf, Box<Response>> {
    let policy = Policy::with_base(&hand.base_policy, &hand.config, principal)
        .map_err(|e| Box::new(failure_to_response(e)))?;
    let cwd = Hand::resolve_cwd_blocking_with_mode(
        &hand.config,
        &hand.base_policy,
        req_cwd.map(Path::new),
        None,
        principal,
        Some(&policy),
        false,
    )
    .map_err(|e| Box::new(failure_to_response(e)))?;
    let resolved = file_ops::resolve(&cwd, raw_path);
    policy
        .check_canonical(&resolved)
        .map_err(|e| Box::new(failure_to_response(e)))
}

async fn stream_file_response(path: &Path, headers: &HeaderMap, is_head: bool) -> Response {
    let owned = path.to_path_buf();
    let std_file =
        match tokio::task::spawn_blocking(move || crate::changes::open_regular_read(&owned, true))
            .await
        {
            Ok(Ok(f)) => f,
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                return json_err(StatusCode::NOT_FOUND, "File not found");
            }
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::InvalidInput => {
                return json_err(StatusCode::BAD_REQUEST, "Target path is not a regular file");
            }
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                return json_err(StatusCode::FORBIDDEN, "Target path cannot be opened");
            }
            Ok(Err(e)) => return internal_err(e),
            Err(e) => return internal_err(e),
        };
    let mut file = tokio::fs::File::from_std(std_file);
    let meta = match file.metadata().await {
        Ok(m) if m.is_file() => m,
        Ok(_) => return json_err(StatusCode::BAD_REQUEST, "Target path is not a regular file"),
        Err(e) => return internal_err(e),
    };
    let total_len = meta.len();

    let mut head_buf = [0u8; 4096];
    let n = file.read(&mut head_buf).await.unwrap_or(0);
    let content_type = crate::media::sniff_http_content_type(&head_buf[..n]);

    let range_req = match headers.get(header::RANGE) {
        None => None,
        Some(v) => {
            let Ok(s) = v.to_str() else {
                return range_not_satisfiable(total_len, is_head);
            };
            match parse_byte_range(s, total_len) {
                Some(r) => Some(r),
                None => return range_not_satisfiable(total_len, is_head),
            }
        }
    };

    let (status, start, len, content_range) = match range_req {
        Some((s, e)) => (
            StatusCode::PARTIAL_CONTENT,
            s,
            e - s + 1,
            Some(format!("bytes {s}-{e}/{total_len}")),
        ),
        None => (StatusCode::OK, 0, total_len, None),
    };

    let disposition = build_content_disposition(path);
    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CONTENT_LENGTH, len.to_string())
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CACHE_CONTROL, "no-store")
        .header("x-content-type-options", "nosniff");
    if let Ok(hv) = HeaderValue::from_str(&disposition) {
        builder = builder.header(header::CONTENT_DISPOSITION, hv);
    }
    if let Some(cr) = content_range {
        builder = builder.header(header::CONTENT_RANGE, cr);
    }

    if is_head {
        return builder.body(Body::empty()).unwrap_or_else(|_| {
            json_err(StatusCode::INTERNAL_SERVER_ERROR, "Response build error")
        });
    }

    if let Err(e) = file.seek(SeekFrom::Start(start)).await {
        return internal_err(e);
    }
    let stream = ReaderStream::with_capacity(file.take(len), 64 * 1024);
    builder
        .body(Body::from_stream(stream))
        .unwrap_or_else(|_| json_err(StatusCode::INTERNAL_SERVER_ERROR, "Response build error"))
}

fn range_not_satisfiable(total_len: u64, is_head: bool) -> Response {
    let mut builder = Response::builder()
        .status(StatusCode::RANGE_NOT_SATISFIABLE)
        .header(header::CONTENT_RANGE, format!("bytes */{total_len}"))
        .header(header::CACHE_CONTROL, "no-store")
        .header("x-content-type-options", "nosniff");
    if is_head {
        builder
            .body(Body::empty())
            .unwrap_or_else(|_| StatusCode::RANGE_NOT_SATISFIABLE.into_response())
    } else {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
        builder
            .body(Body::from(
                json!({ "error": "Requested range not satisfiable" }).to_string(),
            ))
            .unwrap_or_else(|_| StatusCode::RANGE_NOT_SATISFIABLE.into_response())
    }
}

/// Strict RFC 9110 single-range parser: accepts only ASCII digits (rejects `+` signs and
/// multi-range lists).
fn parse_byte_range(raw: &str, total_len: u64) -> Option<(u64, u64)> {
    if total_len == 0 {
        return None;
    }
    let spec = raw.trim().strip_prefix("bytes=")?;
    if spec.contains(',') {
        return None;
    }
    let (start_s, end_s) = spec.split_once('-')?;
    let is_digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());

    if start_s.is_empty() {
        if !is_digits(end_s) {
            return None;
        }
        let suffix: u64 = end_s.parse().ok()?;
        if suffix == 0 {
            return None;
        }
        let start = total_len.saturating_sub(suffix);
        return Some((start, total_len - 1));
    }
    if !is_digits(start_s) {
        return None;
    }
    let start: u64 = start_s.parse().ok()?;
    if start >= total_len {
        return None;
    }
    let end = if end_s.is_empty() {
        total_len - 1
    } else {
        if !is_digits(end_s) {
            return None;
        }
        let parsed: u64 = end_s.parse().ok()?;
        if parsed < start {
            return None;
        }
        parsed.min(total_len - 1)
    };
    Some((start, end))
}

/// Builds a safe `Content-Disposition: attachment` header with strictly visible ASCII fallback
/// in `filename="..."` plus RFC 5987 `filename*=UTF-8''...` when non-ASCII characters appear.
fn build_content_disposition(path: &Path) -> String {
    let raw_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("download.bin");
    let mut ascii = String::with_capacity(raw_name.len());
    let mut has_non_ascii = false;
    for ch in raw_name.chars() {
        if ch.is_ascii() {
            let b = ch as u8;
            if (0x20..=0x7E).contains(&b) && !matches!(ch, '"' | '\\' | ';') {
                ascii.push(ch);
            } else {
                ascii.push('_');
            }
        } else {
            has_non_ascii = true;
            ascii.push('_');
        }
    }
    if ascii.trim_matches('_').is_empty() {
        ascii = "download.bin".to_owned();
    }
    if !has_non_ascii {
        return format!("attachment; filename=\"{ascii}\"");
    }
    let mut pct = String::with_capacity(raw_name.len() * 3);
    for b in raw_name.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            pct.push(*b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut pct, "%{b:02X}");
        }
    }
    format!("attachment; filename=\"{ascii}\"; filename*=UTF-8''{pct}")
}

#[cfg(test)]
mod get_tests {
    use super::*;

    #[test]
    fn parse_byte_range_strict_digits() {
        assert_eq!(parse_byte_range("bytes=0-9", 100), Some((0, 9)));
        assert_eq!(parse_byte_range("bytes=90-", 100), Some((90, 99)));
        assert_eq!(parse_byte_range("bytes=-10", 100), Some((90, 99)));
        assert_eq!(parse_byte_range("bytes=+0-5", 100), None);
        assert_eq!(parse_byte_range("bytes=0-+5", 100), None);
        assert_eq!(parse_byte_range("bytes=100-120", 100), None);
        assert_eq!(parse_byte_range("bytes=0-1,2-3", 100), None);
    }

    #[test]
    fn content_disposition_handles_utf8_and_strips_controls() {
        let h = build_content_disposition(Path::new("/tmp/语音\"test\r\n.mp3"));
        assert!(h.starts_with("attachment; filename=\""));
        assert!(h.contains("filename*=UTF-8''"));
        assert!(!h.contains('\r') && !h.contains('\n'));
    }

    #[test]
    fn forbidden_token_query_decodes_percent_encoding() {
        let u: axum::http::Uri = "/transfer/rt_abc?%74oken=secret".parse().unwrap();
        assert!(has_forbidden_token_query(&u));
        let u2: axum::http::Uri = "/files?path=a.txt&access_token=xyz".parse().unwrap();
        assert!(has_forbidden_token_query(&u2));
        let u3: axum::http::Uri = "/files?path=a.txt".parse().unwrap();
        assert!(!has_forbidden_token_query(&u3));
    }
}

pub(super) const MAX_UPLOAD_BYTES: u64 = 256 * 1024 * 1024;
pub(super) const UPLOAD_FRAME_TIMEOUT: Duration = Duration::from_secs(60);
pub(super) const MAX_UPLOAD_TOTAL_DURATION: Duration = Duration::from_secs(1800);

/// RAII guard that removes the temporary upload file if the handler exits early or is cancelled.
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
    let suffix_hex = hex::encode(rand_suffix);
    let tmp_path = canon_parent.join(format!(".reach_put_{suffix_hex}.tmp"));

    let mut tmp_file = match open_temp_file_nofollow(&tmp_path).await {
        Ok(f) => f,
        Err(e) => {
            hand.audit
                .try_record(&principal, "TransferWrite", started, false);
            return internal_err(e);
        }
    };
    let cleanup = scopeguard::guard(tmp_path.clone(), |p| {
        let _ = std::fs::remove_file(p);
    });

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

    let sha256 = hex::encode(hasher.finalize());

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
    scopeguard::ScopeGuard::into_inner(cleanup);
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
mod put_tests {
    use super::*;

    #[tokio::test]
    async fn slow_upload_body_hits_total_deadline_and_cleans_temp_file() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let tmp_path = tmp.path().join("slow.tmp");
        let cleanup = scopeguard::guard(tmp_path.clone(), |p| {
            let _ = std::fs::remove_file(p);
        });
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

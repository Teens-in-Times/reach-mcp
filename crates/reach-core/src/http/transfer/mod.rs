//! Streaming HTTP file transfer endpoints (`/files` and `/transfer/{ticket}`).
//!
//! Zero-token, zero-V8-heap streaming file download (`GET`/`HEAD` with RFC 9110 `Range` 206/416,
//! magic-byte `Content-Type`, RFC 5987 `Content-Disposition`, `X-Content-Type-Options: nosniff`)
//! and streaming upload (`PUT /files` in `put.rs`, 256 MiB cap, `If-Match` OCC).
mod put;

pub(super) use put::handle_put_file;

use crate::{
    auth::Principal, engine::Hand, error::Code, files as file_ops, policy::Policy,
    transfer::TicketRecord,
};
use axum::{
    body::Body,
    extract::{Extension, Path as AxumPath, Query, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use serde_json::json;
use std::{
    path::{Path, PathBuf},
    time::Instant,
};
use tokio::io::{AsyncReadExt, AsyncSeekExt, SeekFrom};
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
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (from_hex(bytes[i + 1]), from_hex(bytes[i + 2]))
        {
            out.push((h << 4) | l);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn from_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(super) fn json_err(status: StatusCode, msg: &str) -> Response {
    let mut resp = (status, axum::Json(json!({ "error": msg }))).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp
}

pub(super) fn internal_err(err: impl std::fmt::Display) -> Response {
    eprintln!("HTTP transfer internal error: {err}");
    json_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal server error")
}

pub(super) fn failure_to_response(err: crate::error::Failure) -> Response {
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
mod tests {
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

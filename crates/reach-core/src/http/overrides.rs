//! Fail-closed per-request HTTP header/query overrides (`mode`, `surface`, `cwd`, `max_output_tokens`).
use crate::types::{MAX_MAX_OUTPUT_TOKENS, MIN_MAX_OUTPUT_TOKENS};

#[derive(Clone, Copy, Debug)]
pub(super) struct RequestPromptMode(pub(super) Option<crate::config::PromptMode>);

#[derive(Clone, Copy, Debug)]
pub(super) struct RequestToolSurface(pub(super) Option<crate::types::ToolSurface>);

#[derive(Clone, Debug)]
pub(super) struct RequestDefaultCwd(pub(super) Option<std::path::PathBuf>);

#[derive(Clone, Copy, Debug)]
pub(super) struct RequestMaxOutputTokens(pub(super) Option<usize>);

/// Extract a single named query parameter with strict fail-closed key matching:
/// percent-decodes every query key (rejecting malformed `%` escapes with `key_err`) and compares
/// case-insensitively (`%6dode=`, `Mode=`, `MODE=` all match `"mode"` and trigger duplicate or
/// value validation instead of silently falling back to defaults).
fn extract_single_query_param<'a>(
    uri: &'a axum::http::Uri,
    target_lower: &str,
    dup_err: &'static str,
    key_err: &'static str,
) -> std::result::Result<Option<&'a str>, &'static str> {
    let Some(query) = uri.query() else {
        return Ok(None);
    };
    let mut found: Option<&'a str> = None;
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let decoded_key = percent_decode_utf8(k).map_err(|_| key_err)?;
        if decoded_key.trim().eq_ignore_ascii_case(target_lower) {
            if found.is_some() {
                return Err(dup_err);
            }
            found = Some(v);
        }
    }
    Ok(found)
}

fn parse_request_prompt_mode(
    raw: &str,
    err_msg: &'static str,
) -> std::result::Result<Option<crate::config::PromptMode>, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(err_msg);
    }
    if trimmed.eq_ignore_ascii_case("auto") {
        return Ok(None);
    }
    crate::config::PromptMode::parse(trimmed)
        .map(Some)
        .ok_or(err_msg)
}

pub(super) fn extract_request_prompt_mode(
    headers: &axum::http::HeaderMap,
    uri: &axum::http::Uri,
) -> std::result::Result<Option<crate::config::PromptMode>, &'static str> {
    const HEADER_ERR: &str = "Invalid X-Reach-Mode header; expected 'auto', 'code', or 'remote'";
    const QUERY_ERR: &str = "Invalid mode query parameter; expected 'auto', 'code', or 'remote'";
    const DUP_ERR: &str = "Duplicate mode query parameter; provide at most one value";
    const KEY_ERR: &str = "Invalid percent-encoding in query parameter name";

    let mut header_values = headers.get_all("x-reach-mode").iter();
    if let Some(first) = header_values.next() {
        if header_values.next().is_some() {
            return Err("Duplicate X-Reach-Mode header; provide at most one value");
        }
        let s = first.to_str().map_err(|_| HEADER_ERR)?;
        return parse_request_prompt_mode(s, HEADER_ERR);
    }
    if let Some(v) = extract_single_query_param(uri, "mode", DUP_ERR, KEY_ERR)? {
        let decoded = percent_decode_utf8(v).map_err(|_| QUERY_ERR)?;
        return parse_request_prompt_mode(&decoded, QUERY_ERR);
    }
    Ok(None)
}

fn parse_request_tool_surface(
    raw: &str,
    err_msg: &'static str,
) -> std::result::Result<Option<crate::types::ToolSurface>, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(err_msg);
    }
    if trimmed.eq_ignore_ascii_case("auto") {
        return Ok(None);
    }
    crate::types::ToolSurface::parse(trimmed)
        .map(Some)
        .ok_or(err_msg)
}

pub(super) fn extract_request_tool_surface(
    headers: &axum::http::HeaderMap,
    uri: &axum::http::Uri,
) -> std::result::Result<Option<crate::types::ToolSurface>, &'static str> {
    const HEADER_ERR: &str =
        "Invalid X-Reach-Surface header; expected 'auto', 'split', or 'unified'";
    const QUERY_ERR: &str =
        "Invalid surface query parameter; expected 'auto', 'split', or 'unified'";
    const DUP_ERR: &str = "Duplicate surface query parameter; provide at most one value";
    const KEY_ERR: &str = "Invalid percent-encoding in query parameter name";

    let mut header_values = headers.get_all("x-reach-surface").iter();
    if let Some(first) = header_values.next() {
        if header_values.next().is_some() {
            return Err("Duplicate X-Reach-Surface header; provide at most one value");
        }
        let s = first.to_str().map_err(|_| HEADER_ERR)?;
        return parse_request_tool_surface(s, HEADER_ERR);
    }
    if let Some(v) = extract_single_query_param(uri, "surface", DUP_ERR, KEY_ERR)? {
        let decoded = percent_decode_utf8(v).map_err(|_| QUERY_ERR)?;
        return parse_request_tool_surface(&decoded, QUERY_ERR);
    }
    Ok(None)
}

fn is_absolute_request_cwd(s: &str) -> bool {
    std::path::Path::new(s).is_absolute()
}

pub(crate) fn percent_decode_utf8(raw: &str) -> std::result::Result<String, ()> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = *bytes.get(i + 1).ok_or(())?;
            let lo = *bytes.get(i + 2).ok_or(())?;
            let hex = |b: u8| -> std::result::Result<u8, ()> {
                match b {
                    b'0'..=b'9' => Ok(b - b'0'),
                    b'a'..=b'f' => Ok(b - b'a' + 10),
                    b'A'..=b'F' => Ok(b - b'A' + 10),
                    _ => Err(()),
                }
            };
            out.push((hex(hi)? << 4) | hex(lo)?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ())
}

fn parse_request_default_cwd(
    raw: &str,
    err_msg: &'static str,
) -> std::result::Result<Option<std::path::PathBuf>, &'static str> {
    if raw.contains('\0') {
        return Err(err_msg);
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(err_msg);
    }
    if trimmed.eq_ignore_ascii_case("auto") || trimmed.eq_ignore_ascii_case("inherit") {
        return Ok(None);
    }
    if !is_absolute_request_cwd(trimmed) {
        return Err(err_msg);
    }
    Ok(Some(std::path::PathBuf::from(trimmed)))
}

pub(super) fn extract_request_default_cwd(
    headers: &axum::http::HeaderMap,
    uri: &axum::http::Uri,
) -> std::result::Result<Option<std::path::PathBuf>, &'static str> {
    const HEADER_ERR: &str =
        "Invalid X-Reach-Cwd header; expected an absolute path, 'auto', or 'inherit'";
    const QUERY_ERR: &str =
        "Invalid cwd query parameter; expected an absolute path, 'auto', or 'inherit'";
    const DUP_ERR: &str = "Duplicate cwd query parameter; provide at most one value";
    const KEY_ERR: &str = "Invalid percent-encoding in query parameter name";

    let mut header_values = headers.get_all("x-reach-cwd").iter();
    if let Some(first) = header_values.next() {
        if header_values.next().is_some() {
            return Err("Duplicate X-Reach-Cwd header; provide at most one value");
        }
        let s = first.to_str().map_err(|_| HEADER_ERR)?;
        return parse_request_default_cwd(s, HEADER_ERR);
    }
    if let Some(v) = extract_single_query_param(uri, "cwd", DUP_ERR, KEY_ERR)? {
        let decoded = percent_decode_utf8(v).map_err(|_| QUERY_ERR)?;
        return parse_request_default_cwd(&decoded, QUERY_ERR);
    }
    Ok(None)
}

fn parse_request_max_output_tokens(
    raw: &str,
    err_msg: &'static str,
) -> std::result::Result<Option<usize>, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(err_msg);
    }
    if trimmed.eq_ignore_ascii_case("auto") || trimmed.eq_ignore_ascii_case("inherit") {
        return Ok(None);
    }
    let val = trimmed.parse::<usize>().map_err(|_| err_msg)?;
    if !(MIN_MAX_OUTPUT_TOKENS..=MAX_MAX_OUTPUT_TOKENS).contains(&val) {
        return Err(err_msg);
    }
    Ok(Some(val))
}

pub(super) fn extract_request_max_output_tokens(
    headers: &axum::http::HeaderMap,
    uri: &axum::http::Uri,
) -> std::result::Result<Option<usize>, &'static str> {
    const HEADER_ERR: &str = "Invalid X-Reach-Max-Output-Tokens header; expected 'auto' or an integer within allowed bounds";
    const QUERY_ERR: &str = "Invalid max_output_tokens query parameter; expected 'auto' or an integer within allowed bounds";
    const DUP_ERR: &str = "Duplicate max_output_tokens query parameter; provide at most one value";
    const KEY_ERR: &str = "Invalid percent-encoding in query parameter name";

    let mut header_values = headers.get_all("x-reach-max-output-tokens").iter();
    if let Some(first) = header_values.next() {
        if header_values.next().is_some() {
            return Err("Duplicate X-Reach-Max-Output-Tokens header; provide at most one value");
        }
        let s = first.to_str().map_err(|_| HEADER_ERR)?;
        return parse_request_max_output_tokens(s, HEADER_ERR);
    }
    if let Some(v) = extract_single_query_param(uri, "max_output_tokens", DUP_ERR, KEY_ERR)? {
        let decoded = percent_decode_utf8(v).map_err(|_| QUERY_ERR)?;
        return parse_request_max_output_tokens(&decoded, QUERY_ERR);
    }
    Ok(None)
}

fn is_antigravity_name(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    let is_agy_token = lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|t| t == "agy");
    lower.contains("antigravity") || is_agy_token
}

fn match_client_max_output_tokens(raw: &str) -> Option<usize> {
    if is_antigravity_name(raw) {
        Some(2_200)
    } else {
        let lower = raw.to_ascii_lowercase();
        if lower.contains("claude-code") || lower.contains("claude") {
            Some(6_000)
        } else {
            None
        }
    }
}

/// Returns true when MCP `initialize` `clientInfo.name` (or fallback `title`) identifies Antigravity.
pub(crate) fn is_antigravity_client(name: &str, title: Option<&str>) -> bool {
    is_antigravity_name(name) || title.is_some_and(is_antigravity_name)
}

/// Host-adaptive default output token cap derived from MCP `initialize` `clientInfo.name`
/// (with fallback to `clientInfo.title` when `name` does not match).
/// Only takes effect when server config, credential cap, HTTP override, and per-call args
/// do not explicitly specify a budget.
pub(super) fn client_default_max_output_tokens(
    client_name: &str,
    client_title: Option<&str>,
) -> Option<usize> {
    match_client_max_output_tokens(client_name)
        .or_else(|| client_title.and_then(match_client_max_output_tokens))
}

pub(super) fn attach_signature(
    mut err: crate::error::Failure,
    name: &str,
) -> crate::error::Failure {
    if let Some(sig) = crate::catalog::signature(name) {
        err.recovery = format!("Signature: {sig}");
    }
    err
}

pub(super) fn reject_duplicate_aliases(
    arguments: &serde_json::Value,
    pairs: &[(&str, &str)],
    tool_name: &str,
) -> crate::error::Result<()> {
    if let Some(obj) = arguments.as_object() {
        for &(canonical, alias) in pairs {
            if obj.contains_key(canonical) && obj.contains_key(alias) {
                return Err(attach_signature(
                    crate::error::Failure::invalid(format!(
                        "Conflicting duplicate arguments: provide `{canonical}` or `{alias}`, not both"
                    )),
                    tool_name,
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        client_default_max_output_tokens, extract_request_max_output_tokens,
        extract_request_prompt_mode, extract_request_tool_surface, is_antigravity_client,
    };

    #[test]
    fn client_default_max_output_tokens_respects_agy_token_boundaries() {
        assert_eq!(
            client_default_max_output_tokens("Antigravity", None),
            Some(2_200)
        );
        assert_eq!(
            client_default_max_output_tokens("agy-cli", None),
            Some(2_200)
        );
        assert_eq!(client_default_max_output_tokens("AGY", None), Some(2_200));
        assert_eq!(
            client_default_max_output_tokens("unknown-client", Some("Antigravity IDE")),
            Some(2_200)
        );
        assert_eq!(
            client_default_max_output_tokens("unknown-client", Some("agy")),
            Some(2_200)
        );
        assert_eq!(
            client_default_max_output_tokens("claude-code", Some("Antigravity")),
            Some(6_000)
        );
        assert_eq!(
            client_default_max_output_tokens("generic-host", Some("Claude Desktop")),
            Some(6_000)
        );
        assert_eq!(client_default_max_output_tokens("strategy-bot", None), None);
        assert_eq!(
            client_default_max_output_tokens("legacy-client", None),
            None
        );
        assert_eq!(client_default_max_output_tokens("imagery-mcp", None), None);
    }

    #[test]
    fn is_antigravity_client_matches_name_and_title_strictly() {
        assert!(is_antigravity_client("antigravity", None));
        assert!(is_antigravity_client("agy-mcp", None));
        assert!(is_antigravity_client("mcp-client", Some("Antigravity")));
        assert!(is_antigravity_client("mcp-client", Some("AGY Desktop")));
        assert!(!is_antigravity_client("strategy-bot", None));
        assert!(!is_antigravity_client("legacy-client", None));
        assert!(!is_antigravity_client("imagery-mcp", None));
        assert!(!is_antigravity_client("claude-code", None));
    }

    #[test]
    fn query_override_keys_are_percent_decoded_and_case_normalized() {
        let headers = axum::http::HeaderMap::new();
        let u_pct: axum::http::Uri = "/mcp?%6dode=remote".parse().unwrap();
        assert_eq!(
            extract_request_prompt_mode(&headers, &u_pct),
            Ok(Some(crate::config::PromptMode::Remote))
        );
        let u_case: axum::http::Uri = "/mcp?Mode=code".parse().unwrap();
        assert_eq!(
            extract_request_prompt_mode(&headers, &u_case),
            Ok(Some(crate::config::PromptMode::Code))
        );
        let u_dup: axum::http::Uri = "/mcp?mode=code&%4dode=remote".parse().unwrap();
        assert!(extract_request_prompt_mode(&headers, &u_dup).is_err());

        let u_bad_val: axum::http::Uri = "/mcp?Surface=invalid".parse().unwrap();
        assert!(extract_request_tool_surface(&headers, &u_bad_val).is_err());

        let u_bad_pct: axum::http::Uri = "/mcp?%ZZ=1".parse().unwrap();
        assert!(extract_request_max_output_tokens(&headers, &u_bad_pct).is_err());
    }
}

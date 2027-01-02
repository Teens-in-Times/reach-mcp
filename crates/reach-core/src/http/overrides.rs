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

#[derive(Clone, Copy, Debug)]
pub(super) struct RequestCallLimitMs(
    pub(super) Option<Option<super::deadline::HostDeadlinePolicy>>,
);

#[derive(Clone, Copy, Debug)]
pub(super) struct RequestContextTokens(pub(super) Option<u64>);

#[derive(Clone, Copy, Debug)]
pub(super) struct RequestDialect(pub(super) Option<crate::operation::DialectSetting>);

#[derive(Clone, Copy, Debug)]
pub(super) struct RequestPromptStyle(pub(super) Option<crate::types::PromptStyle>);

#[derive(Clone, Debug)]
pub(super) struct RequestMcpSessionId(pub(super) Option<String>);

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

fn parse_request_call_limit_ms(
    raw: &str,
    err_msg: &'static str,
) -> std::result::Result<Option<Option<super::deadline::HostDeadlinePolicy>>, &'static str> {
    const MAX_CALL_LIMIT_MS: u64 = 3_600_000;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(err_msg);
    }
    if trimmed.eq_ignore_ascii_case("auto") || trimmed.eq_ignore_ascii_case("inherit") {
        return Ok(None);
    }
    if trimmed == "0" || trimmed.eq_ignore_ascii_case("off") {
        return Ok(Some(None));
    }
    let val = trimmed.parse::<u64>().map_err(|_| err_msg)?;
    if val <= super::deadline::HOST_DEADLINE_RESERVE_MS || val > MAX_CALL_LIMIT_MS {
        return Err(err_msg);
    }
    Ok(Some(Some(super::deadline::HostDeadlinePolicy {
        limit_ms: val,
        reserve_ms: super::deadline::HOST_DEADLINE_RESERVE_MS,
    })))
}

pub(super) fn extract_request_context_tokens(
    headers: &axum::http::HeaderMap,
) -> std::result::Result<Option<u64>, &'static str> {
    const HEADER_ERR: &str =
        "Invalid X-Reach-Context-Tokens header; expected an integer 0..=10000000";
    const MAX_CTX_TOKENS: u64 = 10_000_000;

    let mut header_values = headers.get_all("x-reach-context-tokens").iter();
    let Some(first) = header_values.next() else {
        return Ok(None);
    };
    if header_values.next().is_some() {
        return Err("Duplicate X-Reach-Context-Tokens header; provide at most one value");
    }
    let raw = first.to_str().map_err(|_| HEADER_ERR)?;
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(HEADER_ERR);
    }
    let val = trimmed.parse::<u64>().map_err(|_| HEADER_ERR)?;
    if val > MAX_CTX_TOKENS {
        return Err(HEADER_ERR);
    }
    Ok(Some(val))
}

pub(super) fn extract_request_call_limit_ms(
    headers: &axum::http::HeaderMap,
    uri: &axum::http::Uri,
) -> std::result::Result<Option<Option<super::deadline::HostDeadlinePolicy>>, &'static str> {
    const HEADER_ERR: &str = "Invalid X-Reach-Call-Limit-Ms header; expected 'auto', 'off', or an integer 5001..=3600000";
    const QUERY_ERR: &str = "Invalid call_limit_ms query parameter; expected 'auto', 'off', or an integer 5001..=3600000";
    const DUP_ERR: &str = "Duplicate call_limit_ms query parameter; provide at most one value";
    const KEY_ERR: &str = "Invalid percent-encoding in query parameter name";

    let mut header_values = headers.get_all("x-reach-call-limit-ms").iter();
    if let Some(first) = header_values.next() {
        if header_values.next().is_some() {
            return Err("Duplicate X-Reach-Call-Limit-Ms header; provide at most one value");
        }
        let s = first.to_str().map_err(|_| HEADER_ERR)?;
        return parse_request_call_limit_ms(s, HEADER_ERR);
    }
    if let Some(v) = extract_single_query_param(uri, "call_limit_ms", DUP_ERR, KEY_ERR)? {
        let decoded = percent_decode_utf8(v).map_err(|_| QUERY_ERR)?;
        return parse_request_call_limit_ms(&decoded, QUERY_ERR);
    }
    Ok(None)
}

fn extract_strict_query_param<'a>(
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
        if decoded_key != decoded_key.trim()
            && decoded_key.trim().eq_ignore_ascii_case(target_lower)
        {
            return Err(key_err);
        }
        if decoded_key.eq_ignore_ascii_case(target_lower) {
            if found.is_some() {
                return Err(dup_err);
            }
            found = Some(v);
        }
    }
    Ok(found)
}

fn parse_strict_request_dialect(
    raw: &str,
    allow_http_ows: bool,
    err_msg: &'static str,
) -> std::result::Result<crate::operation::DialectSetting, &'static str> {
    if raw.bytes().any(|b| !(0x20..0x7f).contains(&b)) {
        return Err(err_msg);
    }
    let token = if allow_http_ows {
        raw.trim_matches(' ')
    } else {
        if raw.contains(' ') {
            return Err(err_msg);
        }
        raw
    };
    if token.is_empty() {
        return Err(err_msg);
    }
    crate::operation::DialectSetting::parse(token).ok_or(err_msg)
}

pub(super) fn extract_request_dialect(
    headers: &axum::http::HeaderMap,
    uri: &axum::http::Uri,
) -> std::result::Result<Option<crate::operation::DialectSetting>, &'static str> {
    const HEADER_ERR: &str = "Invalid X-Reach-Dialect header; expected 'auto', 'canonical', 'claude_code', 'codex', or 'antigravity'";
    const QUERY_ERR: &str = "Invalid dialect query parameter; expected 'auto', 'canonical', 'claude_code', 'codex', or 'antigravity'";
    const DUP_ERR: &str = "Duplicate dialect query parameter; provide at most one value";
    const KEY_ERR: &str = "Invalid query parameter name for dialect override";

    let mut header_values = headers.get_all("x-reach-dialect").iter();
    let header_parsed = if let Some(first) = header_values.next() {
        if header_values.next().is_some() {
            return Err("Duplicate X-Reach-Dialect header; provide at most one value");
        }
        let s = first.to_str().map_err(|_| HEADER_ERR)?;
        Some(parse_strict_request_dialect(s, true, HEADER_ERR)?)
    } else {
        None
    };

    let query_parsed =
        if let Some(v) = extract_strict_query_param(uri, "dialect", DUP_ERR, KEY_ERR)? {
            let decoded = percent_decode_utf8(v).map_err(|_| QUERY_ERR)?;
            Some(parse_strict_request_dialect(&decoded, false, QUERY_ERR)?)
        } else {
            None
        };

    if let (Some(h), Some(q)) = (header_parsed, query_parsed)
        && h != q
    {
        return Err("Conflicting X-Reach-Dialect header and dialect query parameter");
    }
    Ok(header_parsed.or(query_parsed))
}

fn parse_strict_request_prompt_style(
    raw: &str,
    allow_http_ows: bool,
    err_msg: &'static str,
) -> std::result::Result<crate::types::PromptStyle, &'static str> {
    if raw.bytes().any(|b| !(0x20..0x7f).contains(&b)) {
        return Err(err_msg);
    }
    let token = if allow_http_ows {
        raw.trim_matches(' ')
    } else {
        if raw.contains(' ') {
            return Err(err_msg);
        }
        raw
    };
    if token.is_empty() {
        return Err(err_msg);
    }
    crate::types::PromptStyle::parse(token).ok_or(err_msg)
}

pub(super) fn extract_request_prompt_style(
    headers: &axum::http::HeaderMap,
    uri: &axum::http::Uri,
) -> std::result::Result<Option<crate::types::PromptStyle>, &'static str> {
    const HEADER_ERR: &str = "Invalid X-Reach-Prompt-Style header; expected 'guided' or 'lean'";
    const QUERY_ERR: &str = "Invalid prompt_style query parameter; expected 'guided' or 'lean'";
    const DUP_ERR: &str = "Duplicate prompt_style query parameter; provide at most one value";
    const KEY_ERR: &str = "Invalid query parameter name for prompt_style override";

    let mut header_values = headers.get_all("x-reach-prompt-style").iter();
    let header_parsed = if let Some(first) = header_values.next() {
        if header_values.next().is_some() {
            return Err("Duplicate X-Reach-Prompt-Style header; provide at most one value");
        }
        let s = first.to_str().map_err(|_| HEADER_ERR)?;
        Some(parse_strict_request_prompt_style(s, true, HEADER_ERR)?)
    } else {
        None
    };

    let query_parsed =
        if let Some(v) = extract_strict_query_param(uri, "prompt_style", DUP_ERR, KEY_ERR)? {
            let decoded = percent_decode_utf8(v).map_err(|_| QUERY_ERR)?;
            Some(parse_strict_request_prompt_style(
                &decoded, false, QUERY_ERR,
            )?)
        } else {
            None
        };

    if let (Some(h), Some(q)) = (header_parsed, query_parsed)
        && h != q
    {
        return Err("Conflicting X-Reach-Prompt-Style header and prompt_style query parameter");
    }
    Ok(header_parsed.or(query_parsed))
}

pub(super) fn extract_request_mcp_session_id(
    headers: &axum::http::HeaderMap,
) -> std::result::Result<Option<String>, &'static str> {
    const HEADER_ERR: &str =
        "Invalid Mcp-Session-Id header; expected visible ASCII (1..=256 bytes)";
    let mut header_values = headers.get_all("mcp-session-id").iter();
    let Some(first) = header_values.next() else {
        return Ok(None);
    };
    if header_values.next().is_some() {
        return Err("Duplicate Mcp-Session-Id header; provide at most one value");
    }
    let s = first.to_str().map_err(|_| HEADER_ERR)?;
    if s.bytes().any(|b| !(0x20..0x7f).contains(&b)) {
        return Err(HEADER_ERR);
    }
    let trimmed = s.trim_matches(' ');
    if trimmed.is_empty()
        || trimmed.len() > 256
        || !trimmed.bytes().all(|b| (0x21..=0x7e).contains(&b))
    {
        return Err(HEADER_ERR);
    }
    Ok(Some(trimmed.to_owned()))
}

pub(crate) use crate::types::CodingAgentKind;

/// Differentiated default output budget and automatic LLM per-call ceiling for a coding agent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AgentTruncProfile {
    pub(crate) kind: CodingAgentKind,
    pub(crate) default_max_output_tokens: Option<usize>,
    pub(crate) per_call_cap_tokens: Option<usize>,
    pub(crate) is_antigravity: bool,
}

impl AgentTruncProfile {
    pub(crate) const fn for_kind(kind: CodingAgentKind) -> Self {
        match kind {
            // Antigravity CLI hard-truncates tool outputs at 10 KiB & times out at 180 s.
            // Hard-clamping per-call LLM budgets to 2,200 tokens keeps responses under the
            // 9,200 B JSON-escaped wire cap so Reach's 7-Class digest + _out_N always wins.
            CodingAgentKind::Antigravity => Self {
                kind,
                default_max_output_tokens: Some(2_200),
                per_call_cap_tokens: Some(2_200),
                is_antigravity: true,
            },
            // OpenAI Codex CLI middle-truncates tool outputs at ~10 KiB / 256 lines.
            CodingAgentKind::Codex => Self {
                kind,
                default_max_output_tokens: Some(2_200),
                per_call_cap_tokens: Some(2_200),
                is_antigravity: false,
            },
            // Claude Code warns at 10k tokens and offloads to disk at 50k chars (~12.5k tokens).
            CodingAgentKind::ClaudeCode => Self {
                kind,
                default_max_output_tokens: Some(6_000),
                per_call_cap_tokens: Some(10_000),
                is_antigravity: false,
            },
            // Gemini CLI offloads to a temp file past 40,000 chars (~10k tokens).
            CodingAgentKind::GeminiCli => Self {
                kind,
                default_max_output_tokens: Some(8_000),
                per_call_cap_tokens: Some(9_500),
                is_antigravity: false,
            },
            // Cursor spills large MCP outputs into temporary workspace files (~32 KiB).
            CodingAgentKind::Cursor => Self {
                kind,
                default_max_output_tokens: Some(6_000),
                per_call_cap_tokens: Some(8_000),
                is_antigravity: false,
            },
            // Windsurf / Cline / Roo Code / OpenCode / VS Code Copilot / Zed.
            CodingAgentKind::IdeAgent => Self {
                kind,
                default_max_output_tokens: Some(6_000),
                per_call_cap_tokens: Some(8_000),
                is_antigravity: false,
            },
            CodingAgentKind::Generic => Self {
                kind,
                default_max_output_tokens: None,
                per_call_cap_tokens: None,
                is_antigravity: false,
            },
        }
    }
}

/// Detect the coding agent profile from MCP `initialize` `clientInfo.name`, fallback
/// `clientInfo.title`, and optional HTTP `User-Agent` header.
pub(crate) fn detect_agent_profile(
    client_name: &str,
    client_title: Option<&str>,
    user_agent: Option<&str>,
) -> AgentTruncProfile {
    let kind = crate::types::detect_coding_agent_kind(client_name, client_title, user_agent);
    let mut profile = AgentTruncProfile::for_kind(kind);
    if crate::types::is_antigravity_agent_str(client_name)
        || client_title.is_some_and(crate::types::is_antigravity_agent_str)
        || user_agent.is_some_and(crate::types::is_antigravity_agent_str)
    {
        profile.is_antigravity = true;
    }
    profile
}

/// Returns true when MCP `initialize` `clientInfo.name` (or fallback `title`) identifies Antigravity.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn is_antigravity_client(name: &str, title: Option<&str>) -> bool {
    crate::types::is_antigravity_agent_str(name)
        || title.is_some_and(crate::types::is_antigravity_agent_str)
}

/// Host-adaptive default output token cap derived from MCP `initialize` `clientInfo.name`
/// (with fallback to `clientInfo.title` when `name` does not match).
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn client_default_max_output_tokens(
    client_name: &str,
    client_title: Option<&str>,
) -> Option<usize> {
    detect_agent_profile(client_name, client_title, None).default_max_output_tokens
}

pub(super) fn attach_signature_for_dialect(
    mut err: crate::error::Failure,
    name: &str,
    dialect: crate::operation::DialectKind,
) -> crate::error::Failure {
    if let Some(sig) = crate::catalog::signature_for_dialect(name, dialect) {
        err.recovery = format!("Signature: {sig}");
    }
    err
}

pub(super) fn reject_duplicate_aliases_for_dialect(
    arguments: &mut serde_json::Value,
    pairs: &[(&str, &str)],
    tool_name: &str,
    dialect: crate::operation::DialectKind,
) -> crate::error::Result<()> {
    if let Some(obj) = arguments.as_object_mut() {
        for &(canonical, alias) in pairs {
            let has_canonical = obj.get(canonical).is_some_and(|v| !v.is_null());
            let has_alias = obj.get(alias).is_some_and(|v| !v.is_null());
            if has_canonical && has_alias {
                return Err(attach_signature_for_dialect(
                    crate::error::Failure::invalid(format!(
                        "Conflicting duplicate arguments: provide `{canonical}` or `{alias}`, not both"
                    )),
                    tool_name,
                    dialect,
                ));
            }
        }
        // Prune null-valued alias keys (or null canonical when a non-null alias is present)
        // so serde #[serde(alias = "...")] does not fail with `duplicate field` on `null`.
        for &(canonical, alias) in pairs {
            if obj.get(alias).is_some_and(serde_json::Value::is_null) {
                obj.remove(alias);
            } else if obj.get(alias).is_some()
                && obj.get(canonical).is_some_and(serde_json::Value::is_null)
            {
                obj.remove(canonical);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        CodingAgentKind, client_default_max_output_tokens, detect_agent_profile,
        extract_request_max_output_tokens, extract_request_prompt_mode,
        extract_request_tool_surface, is_antigravity_client,
    };

    #[test]
    fn detect_agent_profile_differentiates_coding_agents_and_ua_fallback() {
        let agy = detect_agent_profile("agy-cli", None, None);
        assert_eq!(agy.kind, CodingAgentKind::Antigravity);
        assert_eq!(agy.default_max_output_tokens, Some(2_200));
        assert_eq!(agy.per_call_cap_tokens, Some(2_200));
        assert!(agy.is_antigravity);

        let codex = detect_agent_profile("openai-codex", None, None);
        assert_eq!(codex.kind, CodingAgentKind::Codex);
        assert_eq!(codex.default_max_output_tokens, Some(2_200));
        assert_eq!(codex.per_call_cap_tokens, Some(2_200));
        assert!(!codex.is_antigravity);

        let claude = detect_agent_profile("claude-code", None, None);
        assert_eq!(claude.kind, CodingAgentKind::ClaudeCode);
        assert_eq!(claude.default_max_output_tokens, Some(6_000));
        assert_eq!(claude.per_call_cap_tokens, Some(10_000));

        let gemini = detect_agent_profile("gemini-cli", None, None);
        assert_eq!(gemini.kind, CodingAgentKind::GeminiCli);
        assert_eq!(gemini.default_max_output_tokens, Some(8_000));
        assert_eq!(gemini.per_call_cap_tokens, Some(9_500));

        let cursor = detect_agent_profile("Cursor", None, None);
        assert_eq!(cursor.kind, CodingAgentKind::Cursor);
        assert_eq!(cursor.default_max_output_tokens, Some(6_000));
        assert_eq!(cursor.per_call_cap_tokens, Some(8_000));

        let windsurf = detect_agent_profile("windsurf-mcp", None, None);
        assert_eq!(windsurf.kind, CodingAgentKind::IdeAgent);
        assert_eq!(windsurf.default_max_output_tokens, Some(6_000));
        assert_eq!(windsurf.per_call_cap_tokens, Some(8_000));

        let vscode = detect_agent_profile("Visual Studio Code", None, None);
        assert_eq!(vscode.kind, CodingAgentKind::IdeAgent);
        assert_eq!(vscode.default_max_output_tokens, Some(6_000));
        assert_eq!(vscode.per_call_cap_tokens, Some(8_000));

        // User-Agent fallback when clientInfo is absent/generic.
        let ua_codex = detect_agent_profile("mcp-client", None, Some("codex/0.9.1"));
        assert_eq!(ua_codex.kind, CodingAgentKind::Codex);
        assert_eq!(ua_codex.per_call_cap_tokens, Some(2_200));

        // Generic clients remain unclamped and avoid substring false positives.
        let generic = detect_agent_profile("custom-runner", None, Some("reqwest/0.12"));
        assert_eq!(generic.kind, CodingAgentKind::Generic);
        assert_eq!(generic.default_max_output_tokens, None);
        assert_eq!(generic.per_call_cap_tokens, None);
        assert!(!generic.is_antigravity);
    }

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

        let u_lim: axum::http::Uri = "/mcp?call_limit_ms=25000".parse().unwrap();
        assert_eq!(
            super::extract_request_call_limit_ms(&headers, &u_lim)
                .unwrap()
                .flatten()
                .map(|p| p.limit_ms),
            Some(25_000)
        );
        let u_lim_off: axum::http::Uri = "/mcp?call_limit_ms=off".parse().unwrap();
        assert_eq!(
            super::extract_request_call_limit_ms(&headers, &u_lim_off),
            Ok(Some(None))
        );
        let u_lim_bad: axum::http::Uri = "/mcp?call_limit_ms=3000".parse().unwrap();
        assert!(super::extract_request_call_limit_ms(&headers, &u_lim_bad).is_err());
    }
}

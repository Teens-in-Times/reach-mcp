//! Output-stream secret redaction (PEM keys, JWTs, API tokens, URL/header credentials, and
//! bounded high-entropy secret detection with false-positive guards for hex/SHA-256/UUID/paths).

use regex::{Captures, Regex, RegexSet};
use std::{borrow::Cow, sync::LazyLock};

struct RedactionPatterns {
    any_known_set: RegexSet,
    pem_key: Regex,
    pem_key_truncated: Regex,
    jwt: Regex,
    reach_token: Regex,
    github_token: Regex,
    sk_key: Regex,
    npm_token: Regex,
    slack_token: Regex,
    google_api_key: Regex,
    aws_key: Regex,
    url_creds: Regex,
    query_secret: Regex,
    auth_header: Regex,
    header_secret: Regex,
    kv_assign_secret: Regex,
}

fn compile_static(pat: &str) -> Option<Regex> {
    Regex::new(pat).ok()
}

const fn build_high_entropy_table() -> [bool; 256] {
    let mut t = [false; 256];
    let mut b = 0usize;
    while b < 256 {
        let c = b as u8;
        t[b] = c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'=' | b'_' | b'-');
        b += 1;
    }
    t
}

const HIGH_ENTROPY_BYTE: [bool; 256] = build_high_entropy_table();

#[inline]
fn is_high_entropy_lead_delim(b: u8) -> bool {
    b.is_ascii_whitespace()
        || b == 0x0B
        || matches!(
            b,
            b'\'' | b'"' | b'`' | b'=' | b':' | b',' | b'(' | b'{' | b'['
        )
}

#[inline]
fn is_high_entropy_lead_ok(snapshot: &str, bytes: &[u8], idx: usize) -> bool {
    if idx == 0 {
        return true;
    }
    let prev = bytes[idx - 1];
    if prev < 0x80 {
        is_high_entropy_lead_delim(prev)
    } else {
        snapshot[..idx]
            .chars()
            .next_back()
            .is_some_and(char::is_whitespace)
    }
}

#[inline]
fn is_high_entropy_trail_ok(snapshot: &str, bytes: &[u8], idx: usize) -> bool {
    if idx >= bytes.len() {
        return true;
    }
    let next = bytes[idx];
    if next < 0x80 {
        next == 0x0B || is_high_entropy_trail_delim(next)
    } else {
        snapshot[idx..]
            .chars()
            .next()
            .is_some_and(char::is_whitespace)
    }
}

#[inline]
fn is_high_entropy_trail_delim(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b'\'' | b'"' | b'`' | b',' | b';' | b')' | b'}' | b']' | b'&' | b'#'
        )
}

static PATTERNS: LazyLock<Option<RedactionPatterns>> = LazyLock::new(|| {
    const P_PEM: &str =
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----";
    const P_PEM_TRUNC: &str = r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*";
    const P_JWT: &str = r"\beyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}(?:\.[A-Za-z0-9_-]{4,})?\b";
    const P_REACH: &str = r"\breach_[0-9a-fA-F]{32}\.[0-9a-fA-F]{64}\b";
    const P_GITHUB: &str = r"\b(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{12,}\b";
    const P_SK: &str = r"\bsk[-_](?:proj-|ant-|svcacct-|live-|test-)?[A-Za-z0-9_-]{12,}\b";
    const P_NPM: &str = r"\bnpm_[A-Za-z0-9_-]{12,}\b";
    const P_SLACK: &str = r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b";
    const P_GOOGLE: &str = r"\bAIza[0-9A-Za-z_-]{20,}\b";
    const P_AWS: &str = r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b";
    const P_URL: &str = r"(?i)((?:https?|postgres(?:ql)?|mysql|mariadb|rediss?|mongodb(?:\+srv)?|amqps?|smtps?|ftps?)://)([^/\s@]*:[^/\s@]+|[^/\s@:]{6,})@";
    const P_QUERY: &str =
        r#"(?i)([?&](?:token|access_token|api_key|apikey|secret|password|csrf|auth)=)([^&\s#'"]+)"#;
    const P_AUTH: &str = r"(?i)\b(Bearer|Basic|Token|ApiKey)\s+([A-Za-z0-9._~+/=-]{8,})";
    const P_HEADER: &str = r#"(?i)(["']?(?:x-(?:antigravity|codeium)-csrf-token|authorization|x-api-key)["']?\s*[:=]\s*)("(?:\\.|[^"\\\n]){4,}"|'(?:\\.|[^'\\\n]){4,}'|(?:[A-Za-z][A-Za-z0-9_-]{1,20}[ \t]+)?[^\s,;'"}\]]{4,})"#;
    const P_KV: &str = r##"(?i)(["']?\b([A-Za-z0-9_-]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API[_-]?KEY|PRIVATE[_-]?KEY|ACCESS[_-]?KEY|SECRET[_-]?KEY|CSRF[_-]?TOKEN)[A-Za-z0-9_-]*)\b["']?\s*[:=]\s*)((?:b|r#*)?"(?:\\.|[^"\\\n]){4,}"#*|(?:b)?'(?:\\.|[^'\\\n]){4,}'|[^\s'"`;,}{)\]]{6,})"##;

    let any_known_set = RegexSet::new([
        P_PEM,
        P_PEM_TRUNC,
        P_JWT,
        P_REACH,
        P_GITHUB,
        P_SK,
        P_NPM,
        P_SLACK,
        P_GOOGLE,
        P_AWS,
        P_URL,
        P_QUERY,
        P_AUTH,
        P_HEADER,
        P_KV,
    ])
    .ok()?;

    Some(RedactionPatterns {
        any_known_set,
        pem_key: compile_static(P_PEM)?,
        pem_key_truncated: compile_static(P_PEM_TRUNC)?,
        jwt: compile_static(P_JWT)?,
        reach_token: compile_static(P_REACH)?,
        github_token: compile_static(P_GITHUB)?,
        sk_key: compile_static(P_SK)?,
        npm_token: compile_static(P_NPM)?,
        slack_token: compile_static(P_SLACK)?,
        google_api_key: compile_static(P_GOOGLE)?,
        aws_key: compile_static(P_AWS)?,
        url_creds: compile_static(P_URL)?,
        query_secret: compile_static(P_QUERY)?,
        auth_header: compile_static(P_AUTH)?,
        header_secret: compile_static(P_HEADER)?,
        kv_assign_secret: compile_static(P_KV)?,
    })
});

fn shannon_entropy(s: &str) -> f64 {
    let mut counts = [0u32; 128];
    let mut total = 0u32;
    for b in s.bytes() {
        if (b as usize) < 128 {
            counts[b as usize] += 1;
            total += 1;
        }
    }
    if total == 0 {
        return 0.0;
    }
    let total_f = f64::from(total);
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = f64::from(c) / total_f;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn is_uuid(s: &str) -> bool {
    if s.len() != 36 {
        return false;
    }
    let b = s.as_bytes();
    b[8] == b'-'
        && b[13] == b'-'
        && b[18] == b'-'
        && b[23] == b'-'
        && b.iter()
            .enumerate()
            .all(|(i, &ch)| matches!(i, 8 | 13 | 18 | 23) || ch.is_ascii_hexdigit())
}

fn is_quoted_literal(val: &str) -> bool {
    let t = val.trim();
    t.starts_with('"')
        || t.starts_with('\'')
        || t.starts_with("b\"")
        || t.starts_with("b'")
        || (t.starts_with('r') && t[1..].trim_start_matches('#').starts_with('"'))
}

fn strip_matching_quotes(val: &str) -> &str {
    let t = val.trim();
    if let Some(rest) = t.strip_prefix("b\"").and_then(|s| s.strip_suffix('"')) {
        return rest;
    }
    if let Some(rest) = t.strip_prefix('r') {
        let hashes = rest.bytes().take_while(|&b| b == b'#').count();
        let after = &rest[hashes..];
        if after.starts_with('"')
            && after.len() >= 2 + hashes
            && after[after.len() - hashes..].bytes().all(|b| b == b'#')
            && after.as_bytes()[after.len() - hashes - 1] == b'"'
        {
            return &after[1..after.len() - hashes - 1];
        }
    }
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        &t[1..t.len() - 1]
    } else {
        t
    }
}

fn redacted_preserving_quotes(val: &str) -> &'static str {
    let t = val.trim();
    if (t.starts_with('"') && t.ends_with('"'))
        || t.starts_with("b\"")
        || (t.starts_with('r') && t[1..].trim_start_matches('#').starts_with('"'))
    {
        "\"[REDACTED]\""
    } else if t.starts_with('\'') && t.ends_with('\'') {
        "'[REDACTED]'"
    } else {
        "[REDACTED]"
    }
}

fn is_non_secret_auth_token(scheme: &str, cred: &str) -> bool {
    if cred.to_ascii_uppercase().starts_with("HTTP/") {
        return true;
    }
    // Never exempt Bearer/ApiKey credentials via short-word or snake_case identifier heuristics.
    if scheme.eq_ignore_ascii_case("bearer") || scheme.eq_ignore_ascii_case("apikey") {
        return false;
    }
    if cred.len() < 16 && cred.bytes().all(|b| b.is_ascii_alphabetic()) {
        return true;
    }
    // Preserve prose/doc references like `Token auth_token_file` (strict metadata suffix only).
    cred.len() < 32
        && cred.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
        && (cred.ends_with("_file")
            || cred.ends_with("_path")
            || cred.ends_with("_dir")
            || cred.ends_with("_header")
            || cred.ends_with("_env"))
}

fn is_dotted_code_member_expr(s: &str) -> bool {
    if !s.contains('.') {
        return false;
    }
    let mut count = 0usize;
    for seg in s.split('.') {
        let seg = seg.trim_end_matches('?');
        if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') {
            return false;
        }
        count += 1;
    }
    count >= 2
}

fn is_code_call_expr(bare: &str) -> bool {
    let Some(paren_idx) = bare.find('(') else {
        return false;
    };
    if paren_idx == 0 {
        return false;
    }
    let callee = &bare[..paren_idx];
    callee
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && callee
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'?'))
}

fn is_non_secret_code_value(raw: &str) -> bool {
    if is_quoted_literal(raw) {
        return false;
    }
    let trimmed = raw.trim();
    let bare = trimmed.trim_end_matches([',', ';', ')', '>', '}']);
    if (bare.starts_with('&') && bare.len() > 1 && bare.as_bytes()[1].is_ascii_alphabetic())
        || is_code_call_expr(bare)
        || bare.contains("::")
        || bare.contains("->")
        || is_dotted_code_member_expr(bare)
    {
        return true;
    }
    matches!(
        bare,
        "String"
            | "&str"
            | "str"
            | "PathBuf"
            | "Path"
            | "bool"
            | "usize"
            | "isize"
            | "u8"
            | "u16"
            | "u32"
            | "u64"
            | "i32"
            | "i64"
            | "None"
            | "true"
            | "false"
            | "null"
            | "undefined"
            | "string"
            | "number"
            | "boolean"
    ) || bare.starts_with("Option<")
        || bare.starts_with("Vec<")
        || bare.starts_with("Arc<")
        || bare.starts_with("Result<")
        || bare.starts_with("Cow<")
}

fn is_non_secret_key_name(key: &str, value_is_quoted: bool) -> bool {
    let lower = key.to_ascii_lowercase();
    let always_safe_meta = lower.ends_with("_file")
        || lower.ends_with("_path")
        || lower.ends_with("_dir")
        || lower.ends_with("_ttl")
        || lower.ends_with("_ttl_secs")
        || lower.ends_with("_count")
        || lower.ends_with("_limit")
        || lower.ends_with("_cap")
        || lower.ends_with("_mode")
        || lower.ends_with("_enabled")
        || lower == "max_output_tokens"
        || lower.ends_with("_max_output_tokens")
        || lower == "redact_secrets";
    if always_safe_meta {
        return true;
    }
    if value_is_quoted {
        return false;
    }
    lower.ends_with("_header")
        || lower.ends_with("_headers")
        || lower.ends_with("_domain")
        || lower.ends_with("_regex")
        || lower.ends_with("_pattern")
        || lower.ends_with("_rule")
        || lower.ends_with("_kind")
        || lower.ends_with("_type")
        || lower.ends_with("_status")
        || lower.ends_with("_error")
        || lower.ends_with("_err")
        || lower.ends_with("_msg")
}

fn is_likely_high_entropy_secret(token: &str, prefix_ctx: &str) -> bool {
    if token.starts_with("[REDACTED") || is_uuid(token) {
        return false;
    }
    // Preserve pure hex/lowercase kebab identifiers (SHA-256 hashes, SPKI pins, git SHAs, slugs).
    if token
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return false;
    }
    if token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    // Preserve URLs and filesystem paths.
    if prefix_ctx.ends_with("://")
        || prefix_ctx.ends_with('/')
        || prefix_ctx.ends_with('\\')
        || token.starts_with("https://")
        || token.starts_with("http://")
    {
        return false;
    }
    // Preserve obvious base64 data URIs or long base64 payloads > 256 chars (e.g. image/file chunks).
    if token.len() > 256 {
        return false;
    }
    let mut classes = 0u8;
    if token.bytes().any(|b| b.is_ascii_lowercase()) {
        classes += 1;
    }
    if token.bytes().any(|b| b.is_ascii_uppercase()) {
        classes += 1;
    }
    if token.bytes().any(|b| b.is_ascii_digit()) {
        classes += 1;
    }
    if token.bytes().any(|b| matches!(b, b'+' | b'/' | b'=')) {
        classes += 1;
    }
    classes >= 3 && shannon_entropy(token) >= 4.2
}

fn replace_if_changed<F>(text: &str, re: &Regex, mut f: F) -> Option<String>
where
    F: FnMut(&Captures<'_>) -> Option<String>,
{
    let mut out: Option<String> = None;
    let mut last = 0usize;
    for caps in re.captures_iter(text) {
        let Some(m) = caps.get(0) else { continue };
        if let Some(rep) = f(&caps) {
            let buf = out.get_or_insert_with(|| String::with_capacity(text.len()));
            buf.push_str(&text[last..m.start()]);
            buf.push_str(&rep);
            last = m.end();
        }
    }
    if let Some(mut buf) = out {
        buf.push_str(&text[last..]);
        Some(buf)
    } else {
        None
    }
}

/// Scrub secret tokens, private keys, credentials, and high-entropy secret strings from `input`.
/// Returns `Cow::Borrowed` without allocating when no secret patterns match.
pub fn redact_secrets(input: &str) -> Cow<'_, str> {
    if input.is_empty() {
        return Cow::Borrowed(input);
    }
    let Some(pats) = PATTERNS.as_ref() else {
        return Cow::Borrowed(input);
    };

    let mut cur: Cow<'_, str> = Cow::Borrowed(input);

    // Single-pass RegexSet pre-screen: 99.9% of plain code/JSON/log lines match none of the 15
    // credential patterns and skip straight to the byte-table high-entropy scan. When any rule
    // matches, run the exact ordered cascade on the matched rules so earlier replacements (e.g.
    // JWT inside an Authorization header) mark `[REDACTED:...]` before generic header/KV rules.
    let matched = pats.any_known_set.matches(input);
    if matched.matched_any() {
        macro_rules! apply_if {
            ($idx:literal, $re:expr, $rep:expr) => {
                if matched.matched($idx)
                    && let Cow::Owned(next) = $re.replace_all(&cur, $rep)
                {
                    cur = Cow::Owned(next);
                }
            };
        }

        apply_if!(0, pats.pem_key, "[REDACTED:PRIVATE_KEY]");
        apply_if!(1, pats.pem_key_truncated, "[REDACTED:PRIVATE_KEY]");
        apply_if!(2, pats.jwt, "[REDACTED:JWT]");
        apply_if!(3, pats.reach_token, "[REDACTED:REACH_TOKEN]");
        apply_if!(4, pats.github_token, "[REDACTED:GITHUB_TOKEN]");
        apply_if!(5, pats.sk_key, "[REDACTED:SK_KEY]");
        apply_if!(6, pats.npm_token, "[REDACTED:NPM_TOKEN]");
        apply_if!(7, pats.slack_token, "[REDACTED:SLACK_TOKEN]");
        apply_if!(8, pats.google_api_key, "[REDACTED:GOOGLE_API_KEY]");
        apply_if!(9, pats.aws_key, "[REDACTED:AWS_KEY]");
        apply_if!(10, pats.url_creds, "${1}[REDACTED]@");

        if matched.matched(11)
            && let Some(next) = replace_if_changed(&cur, &pats.query_secret, |caps| {
                let prefix = caps.get(1).map_or("", |m| m.as_str());
                let val = caps.get(2).map_or("", |m| m.as_str());
                if val.starts_with("[REDACTED") {
                    None
                } else {
                    Some(format!("{prefix}[REDACTED]"))
                }
            })
        {
            cur = Cow::Owned(next);
        }

        if matched.matched(12)
            && let Some(next) = replace_if_changed(&cur, &pats.auth_header, |caps| {
                let scheme = caps.get(1).map_or("", |m| m.as_str());
                let cred = caps.get(2).map_or("", |m| m.as_str());
                if cred.starts_with("[REDACTED") || is_non_secret_auth_token(scheme, cred) {
                    None
                } else {
                    Some(format!("{scheme} [REDACTED]"))
                }
            })
        {
            cur = Cow::Owned(next);
        }

        if matched.matched(13)
            && let Some(next) = replace_if_changed(&cur, &pats.header_secret, |caps| {
                let prefix = caps.get(1).map_or("", |m| m.as_str());
                let val = caps.get(2).map_or("", |m| m.as_str());
                let inner = strip_matching_quotes(val);
                if inner.starts_with("[REDACTED")
                    || inner.contains("[REDACTED")
                    || inner.eq_ignore_ascii_case("bearer")
                    || inner.eq_ignore_ascii_case("basic")
                    || inner.eq_ignore_ascii_case("token")
                    || is_non_secret_code_value(val)
                {
                    None
                } else {
                    Some(format!("{prefix}{}", redacted_preserving_quotes(val)))
                }
            })
        {
            cur = Cow::Owned(next);
        }

        if matched.matched(14)
            && let Some(next) = replace_if_changed(&cur, &pats.kv_assign_secret, |caps| {
                let prefix = caps.get(1).map_or("", |m| m.as_str());
                let key_name = caps.get(2).map_or("", |m| m.as_str());
                let val = caps.get(3).map_or("", |m| m.as_str());
                let inner = strip_matching_quotes(val);
                let quoted = is_quoted_literal(val);
                if inner.starts_with("[REDACTED")
                    || is_non_secret_key_name(key_name, quoted)
                    || is_non_secret_code_value(val)
                {
                    None
                } else {
                    Some(format!("{prefix}{}", redacted_preserving_quotes(val)))
                }
            })
        {
            cur = Cow::Owned(next);
        }
    }

    // Fast 256-byte lookup-table high-entropy token scan (replaces 16th regex DFA pass).
    let snapshot = cur.as_ref();
    let bytes = snapshot.as_bytes();
    let len = bytes.len();
    let mut out: Option<String> = None;
    let mut last_copied = 0usize;
    let mut i = 0usize;
    while i < len {
        if HIGH_ENTROPY_BYTE[bytes[i] as usize] {
            let mut lead_ok = is_high_entropy_lead_ok(snapshot, bytes, i);
            let mut start = i;
            i += 1;
            while i < len && HIGH_ENTROPY_BYTE[bytes[i] as usize] {
                i += 1;
            }
            let end = i;
            // `=` is both a base64 character (`HIGH_ENTROPY_BYTE`) and a lead delimiter:
            // when a run begins after non-lead punctuation (e.g. `?sig=...`, `&key=...`,
            // `cfg.val=...`, `$KEY=...`), promote `start` past the first `=` so secrets
            // assigned after `=` are never bypassed.
            if !lead_ok
                && end - start >= 33
                && let Some(rel) = memchr::memchr(b'=', &bytes[start..end])
            {
                let after_eq = start + rel + 1;
                if end - after_eq >= 32 {
                    start = after_eq;
                    lead_ok = true;
                }
            }
            if lead_ok && end - start >= 32 {
                let next_ok = is_high_entropy_trail_ok(snapshot, bytes, end);
                if next_ok {
                    let mut ctx_start = start.saturating_sub(12);
                    while ctx_start < start && !snapshot.is_char_boundary(ctx_start) {
                        ctx_start += 1;
                    }
                    let prefix_ctx = &snapshot[ctx_start..start];
                    let tok = &snapshot[start..end];
                    if is_likely_high_entropy_secret(tok, prefix_ctx) {
                        let buf = out.get_or_insert_with(|| String::with_capacity(snapshot.len()));
                        buf.push_str(&snapshot[last_copied..start]);
                        buf.push_str("[REDACTED:HIGH_ENTROPY]");
                        last_copied = end;
                    }
                }
            }
        } else {
            i += 1;
        }
    }
    if let Some(mut buf) = out {
        buf.push_str(&snapshot[last_copied..]);
        cur = Cow::Owned(buf);
    }

    cur
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_known_tokens_keys_urls_and_high_entropy_secrets() {
        let sample = concat!(
            "token=ghp_1234567890abcdef1234567890abcdef1234\n",
            "openai=sk-proj-AbCdEf0123456789XyZ987\n",
            "aws=AKIAIOSFODNN7EXAMPLE\n",
            "url=https://alice:s3cr3tPass@example.com/repo.git?api_key=my_secret_123\n",
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.sig12345\n",
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\n",
            "rand=aB3$notMatched vs K9xP2mQ7vR4zL8nW5cT1yF6hJ3dG0sA9=\n"
        );
        let scrubbed = redact_secrets(sample);
        assert!(!scrubbed.contains("ghp_1234567890"), "{scrubbed}");
        assert!(!scrubbed.contains("sk-proj-AbCdEf"), "{scrubbed}");
        assert!(!scrubbed.contains("AKIAIOSFODNN7EXAMPLE"), "{scrubbed}");
        assert!(!scrubbed.contains("s3cr3tPass"), "{scrubbed}");
        assert!(!scrubbed.contains("my_secret_123"), "{scrubbed}");
        assert!(!scrubbed.contains("eyJhbGciOiJIUzI1NiJ9"), "{scrubbed}");
        assert!(!scrubbed.contains("MIIEpAIBAAKCAQEA"), "{scrubbed}");
        assert!(
            !scrubbed.contains("K9xP2mQ7vR4zL8nW5cT1yF6hJ3dG0sA9="),
            "{scrubbed}"
        );
        assert!(scrubbed.contains("[REDACTED:PRIVATE_KEY]"), "{scrubbed}");
        assert!(scrubbed.contains("[REDACTED:GITHUB_TOKEN]"), "{scrubbed}");
    }

    #[test]
    fn preserves_sha256_hex_uuids_plain_code_and_borrows_without_alloc() {
        let safe = concat!(
            "sha256=4f7b94d58e12ab34cd56ef78901234567890abcdef1234567890abcdef123456 ",
            "id=550e8400-e29b-41d4-a716-446655440000 ",
            "Basic HTTP/1.1 Token auth_token_file ",
            "pub auth_token_file: Option<PathBuf>, password: String, ",
            "let token = text.trim(); let auth_token = req.auth_header.as_deref(); ",
            "let cap = principal.client_max_output_tokens_cap; const LEASE_TOKEN_DOMAIN: &[u8] = b\"reach-fleet-lease-v1\";"
        );
        let out = redact_secrets(safe);
        assert!(
            matches!(out, Cow::Borrowed(_)),
            "expected zero-alloc Cow::Borrowed, got {out}"
        );
        assert_eq!(out, safe);
    }

    #[test]
    fn redacts_json_kv_secrets_without_double_redacting_bearer_header() {
        let sample = concat!(
            r#"{"api_key": "my_secret_2026", "password": "CorrectHorse99!", "access_token": "tok_live_987654"}"#,
            "\nAuthorization: Bearer secret_token_12345678\n"
        );
        let scrubbed = redact_secrets(sample);
        assert!(!scrubbed.contains("my_secret_2026"), "{scrubbed}");
        assert!(!scrubbed.contains("CorrectHorse99!"), "{scrubbed}");
        assert!(!scrubbed.contains("tok_live_987654"), "{scrubbed}");
        assert!(!scrubbed.contains("secret_token_12345678"), "{scrubbed}");

        let tricky = concat!(
            "Authorization: Bearer my_super_secret_key\n",
            "const API_KEY = b\"my_real_byte_secret\";\n",
            "const SECRET = r#\"hunter2_raw_prod\"#;\n",
            "api_key=v1.a9f3e2c1b4d5 auth_token=sess.abc123def password=(paren_secret_99)\n",
            "auth_tokens=\"tok_alpha_1,tok_beta_2\" api_key_prefix=\"tok_live_secret\" db_password_field=\"CorrectHorse99!\"\n"
        );
        let scrubbed_tricky = redact_secrets(tricky);
        for leaked in [
            "my_super_secret_key",
            "my_real_byte_secret",
            "hunter2_raw_prod",
            "v1.a9f3e2c1b4d5",
            "sess.abc123def",
            "paren_secret_99",
            "tok_alpha_1",
            "tok_live_secret",
            "CorrectHorse99!",
        ] {
            assert!(
                !scrubbed_tricky.contains(leaked),
                "leaked {leaked:?} in: {scrubbed_tricky}"
            );
        }
        assert!(
            scrubbed.contains(r#""api_key": "[REDACTED]""#),
            "{scrubbed}"
        );
        assert!(
            scrubbed.contains("Authorization: Bearer [REDACTED]"),
            "{scrubbed}"
        );
        assert!(
            !scrubbed.contains("[REDACTED] [REDACTED]"),
            "must not double-redact Bearer header: {scrubbed}"
        );

        // Escaped JSON quotes, camelCase/kebab keys, DSNs, token-only URLs, multi-token auth, truncated PEM.
        let extra = concat!(
            r#"{"token": "abc\"secret123", "apiKey": "key_live_999", "SECRET_KEY": "my_sk_777"}"#,
            "\npostgres://admin:dbPass99@db.internal:5432/app\n",
            "redis://:cacheSecret88@127.0.0.1:6379/0\n",
            "https://deploy_token_12345@gitlab.com/org/repo.git\n",
            "Authorization: CustomScheme custom_secret_999\n",
            "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIPartialTruncatedKey"
        );
        let s2 = redact_secrets(extra);
        assert!(!s2.contains("secret123"), "{s2}");
        assert!(!s2.contains("key_live_999"), "{s2}");
        assert!(!s2.contains("my_sk_777"), "{s2}");
        assert!(!s2.contains("dbPass99"), "{s2}");
        assert!(!s2.contains("cacheSecret88"), "{s2}");
        assert!(!s2.contains("deploy_token_12345"), "{s2}");
        assert!(!s2.contains("custom_secret_999"), "{s2}");
        assert!(!s2.contains("PartialTruncatedKey"), "{s2}");
        let json_line = s2.lines().next().unwrap();
        let parsed: serde_json::Value =
            serde_json::from_str(json_line).expect("redacted JSON must remain valid JSON");
        assert_eq!(parsed["token"], "[REDACTED]");
        assert_eq!(parsed["apiKey"], "[REDACTED]");
        assert_eq!(parsed["SECRET_KEY"], "[REDACTED]");

        // Bare standalone Reach credential token (`reach_<32hex>.<64hex>`) is redacted cleanly.
        let bare = format!("printed token: reach_{}.{}", "a".repeat(32), "b".repeat(64));
        let scrubbed_bare = redact_secrets(&bare);
        assert_eq!(scrubbed_bare, "printed token: [REDACTED:REACH_TOKEN]");
    }

    #[test]
    fn fast_regexset_and_byte_table_scan_borrows_512kib_clean_text_rapidly() {
        let mut chunk = String::with_capacity(512 * 1024 + 256);
        for i in 0..8_000 {
            chunk.push_str(&format!(
                "pub fn compute_metric_{i}(input: &str) -> usize {{ input.len() + {i} }} // sha=a3f5c8e90123456789abcdef01234567\n"
            ));
        }
        assert!(chunk.len() >= 512 * 1024);
        let t0 = std::time::Instant::now();
        for _ in 0..20 {
            let out = redact_secrets(&chunk);
            assert!(
                matches!(out, Cow::Borrowed(_)),
                "clean 512 KiB code corpus must borrow with zero allocation"
            );
        }
        let avg_ms = t0.elapsed().as_secs_f64() * 1000.0 / 20.0;
        eprintln!("[C-1 bench] redact_secrets(512 KiB clean Rust corpus) avg: {avg_ms:.3} ms");
    }

    #[test]
    fn high_entropy_scanner_redacts_after_equals_and_unicode_whitespace() {
        // 36-char high-entropy secret (>= 32 chars, upper+lower+digit, entropy > 4.5, no known prefix).
        let secret = "aZ9kL2mN8pQ4rS7tV1wX5yB3cD6fG0hJ9qW2";
        let cases = [
            format!("https://cdn.example.test/obj?sig={secret}&exp=999"),
            format!("https://cdn.example.test/obj?a=1&key={secret}&b=2"),
            format!("cfg.val={secret}"),
            format!("$MY_CUSTOM_CRED={secret}"),
            format!("prefix\u{00A0}{secret}\u{00A0}suffix"),
            format!("prefix\u{3000}{secret}\u{3000}suffix"),
            format!("prefix\x0b{secret}\x0bsuffix"),
        ];
        for input in &cases {
            let scrubbed = redact_secrets(input);
            assert!(
                !scrubbed.contains(secret),
                "high-entropy secret leaked in {input:?} -> {scrubbed:?}"
            );
            assert!(
                scrubbed.contains("[REDACTED:HIGH_ENTROPY]"),
                "expected HIGH_ENTROPY tag for {input:?} -> {scrubbed:?}"
            );
        }

        // Low-entropy or pure-hex values after '=' must still borrow cleanly without false positives.
        let benign = "https://example.test/commit?sha=0123456789abcdef0123456789abcdef01234567&mode=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        assert!(
            matches!(redact_secrets(benign), Cow::Borrowed(_)),
            "benign query params must not trigger false-positive high-entropy redaction"
        );
    }
}

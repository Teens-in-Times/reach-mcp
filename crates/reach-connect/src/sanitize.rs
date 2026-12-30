//! Error classification, credential/path redaction, and SSH token safety checks.

use std::borrow::Cow;

pub fn is_safe_ssh_token(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with('-')
        && value.bytes().all(|b| b > 0x20 && b != 0x7f && b != b'%')
}

/// Return true if `raw` (or its stem before `.`) is a Windows reserved DOS device name.
pub fn is_windows_reserved_device_name(raw: &str) -> bool {
    let stem = raw
        .trim()
        .split('.')
        .next()
        .unwrap_or(raw)
        .trim_end_matches(' ');
    matches!(
        stem.to_ascii_lowercase().as_str(),
        "con"
            | "prn"
            | "aux"
            | "nul"
            | "com1"
            | "com2"
            | "com3"
            | "com4"
            | "com5"
            | "com6"
            | "com7"
            | "com8"
            | "com9"
            | "lpt1"
            | "lpt2"
            | "lpt3"
            | "lpt4"
            | "lpt5"
            | "lpt6"
            | "lpt7"
            | "lpt8"
            | "lpt9"
    )
}

pub fn classify_tunnel_error(msg: &str) -> &'static str {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("remote port forwarding failed") || lower.contains("address already in use") {
        "forward_port_busy"
    } else if lower.contains("remote host identification has changed")
        || lower.contains("host key verification failed")
    {
        "host_key_mismatch"
    } else if lower.contains("permission denied")
        || lower.contains("authentication failed")
        || lower.contains("too many authentication failures")
    {
        "auth_failed"
    } else if lower.contains("connection refused") {
        "connection_refused"
    } else if lower.contains("timed out") || lower.contains("timeout") {
        "connection_timed_out"
    } else {
        "other"
    }
}

fn is_windows_drive_path(token: &str) -> bool {
    let b = token.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/')
}

fn is_unc_path(token: &str) -> bool {
    if let Some(rest) = token.strip_prefix("\\\\") {
        let mut parts = rest.split('\\');
        return parts.next().is_some_and(|s| !s.is_empty())
            && parts.next().is_some_and(|s| !s.is_empty());
    }
    if let Some(rest) = token.strip_prefix("//") {
        let mut parts = rest.split('/');
        return parts.next().is_some_and(|s| !s.is_empty())
            && parts.next().is_some_and(|s| !s.is_empty());
    }
    false
}

fn is_unix_abs_path(token: &str) -> bool {
    token.len() > 1 && token.starts_with('/') && !token.starts_with("//")
}

fn is_path_like(token: &str) -> bool {
    is_windows_drive_path(token)
        || is_unc_path(token)
        || is_unix_abs_path(token)
        || token.starts_with("~/")
        || token.starts_with("~\\")
}

fn split_uri_scheme(token: &str) -> Option<(&str, &str)> {
    let (scheme, rest) = token.split_once("://")?;
    let first = scheme.as_bytes().first()?;
    if first.is_ascii_alphabetic()
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        Some((scheme, rest))
    } else {
        None
    }
}

fn is_user_at_host(token: &str) -> bool {
    let Some((userinfo, host_and_path)) = token.rsplit_once('@') else {
        return false;
    };
    let host = host_and_path.split(['/', '?', '#']).next().unwrap_or("");
    let user_ok = match userinfo.split_once(':') {
        Some((user, pass)) => {
            !user.is_empty()
                && !pass.is_empty()
                && user
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '%'))
                && pass.chars().all(|c| !c.is_whitespace() && !c.is_control())
        }
        None => {
            !userinfo.is_empty()
                && userinfo
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '%'))
        }
    };
    user_ok
        && !host.is_empty()
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':' | '[' | ']'))
}

fn redact_quoted_paths(msg: &str) -> String {
    let mut out = String::with_capacity(msg.len());
    let mut chars = msg.char_indices().peekable();
    let mut prev_alnum = false;
    while let Some((start, ch)) = chars.next() {
        if ch == '"' || (ch == '\'' && !prev_alnum) {
            let quote = ch;
            let mut end_idx = None;
            let mut abort_nl_idx = None;
            let mut inner_prev_alnum = false;
            while let Some((idx, c)) = chars.next() {
                if c == '\r' || c == '\n' {
                    abort_nl_idx = Some(idx);
                    break;
                }
                if c == quote {
                    // Keep intra-word apostrophes inside single-quoted paths (e.g. '/Users/O'Connor/id_rsa')
                    // when a later closing single quote exists on the same line.
                    let next_is_alnum = chars
                        .peek()
                        .is_some_and(|&(_, next_c)| next_c.is_ascii_alphanumeric());
                    let same_line_tail = msg[idx + 1..].split(['\r', '\n']).next().unwrap_or("");
                    if quote == '\''
                        && inner_prev_alnum
                        && next_is_alnum
                        && same_line_tail.contains('\'')
                    {
                        inner_prev_alnum = false;
                        continue;
                    }
                    end_idx = Some(idx);
                    break;
                }
                inner_prev_alnum = c.is_ascii_alphanumeric();
            }
            if let Some(end) = end_idx {
                let inner = &msg[start + 1..end];
                if is_path_like(inner) {
                    out.push(quote);
                    out.push_str("<path>");
                    out.push(quote);
                } else {
                    out.push_str(&msg[start..=end]);
                }
            } else if let Some(nl_idx) = abort_nl_idx {
                out.push_str(&msg[start..=nl_idx]);
            } else {
                out.push_str(&msg[start..]);
            }
            prev_alnum = false;
        } else {
            out.push(ch);
            prev_alnum = ch.is_ascii_alphanumeric();
        }
    }
    out
}

fn redact_query_creds(rest: &str) -> Option<String> {
    let (base, q) = rest.split_once('?')?;
    let ql = q.to_ascii_lowercase();
    ["token=", "key=", "secret=", "pass", "auth=", "sig="]
        .iter()
        .any(|p| ql.contains(p))
        .then(|| format!("{base}?<redacted>"))
}

fn redact_cred_token(core: &str) -> Option<String> {
    if let Some((scheme, rest)) = split_uri_scheme(core) {
        if scheme.eq_ignore_ascii_case("file") {
            return Some(format!("{scheme}://<path>"));
        }
        if is_user_at_host(rest) {
            return Some(format!("{scheme}://<redacted>"));
        }
        return redact_query_creds(rest).map(|r| format!("{scheme}://{r}"));
    }
    if is_user_at_host(core) {
        return Some("<redacted>".to_owned());
    }
    None
}

fn sanitize_token_core(core: &str) -> Cow<'_, str> {
    if is_path_like(core) {
        return Cow::Borrowed("<path>");
    }
    if let Some(redacted) = redact_cred_token(core) {
        return Cow::Owned(redacted);
    }
    if let Some((lhs, rhs)) = core.split_once('=') {
        if is_path_like(rhs) {
            return Cow::Owned(format!("{lhs}=<path>"));
        }
        if let Some(redacted) = redact_cred_token(rhs) {
            return Cow::Owned(format!("{lhs}={redacted}"));
        }
    }
    if core.starts_with('-')
        && core.len() > 2
        && core.as_bytes()[1].is_ascii_alphabetic()
        && is_path_like(&core[2..])
    {
        return Cow::Owned(format!("{}<path>", &core[..2]));
    }
    Cow::Borrowed(core)
}

pub fn sanitize_tunnel_error(msg: &str) -> String {
    let pre = redact_quoted_paths(msg);
    let mut out = String::with_capacity(pre.len().min(240));
    let mut prev_was_path = false;
    for (i, word) in pre.split_whitespace().enumerate() {
        let prefix_len = word
            .find(|c: char| !matches!(c, '(' | '[' | '{' | '"' | '\''))
            .unwrap_or(word.len());
        let suffix_start = word
            .rfind(|c: char| !matches!(c, ')' | ']' | '}' | '"' | '\'' | ',' | ';' | ':'))
            .map_or(prefix_len, |idx| {
                idx + word[idx..].chars().next().map_or(0, char::len_utf8)
            });
        let (prefix, rest) = word.split_at(prefix_len);
        let core_end = suffix_start.saturating_sub(prefix_len).min(rest.len());
        let (core, suffix) = rest.split_at(core_end);
        // Preserve trailing `]` when part of IPv6 `user@[::1]`.
        let (core, suffix) = if core.contains("@[") && suffix.starts_with(']') {
            (&rest[..core_end + 1], &rest[core_end + 1..])
        } else {
            (core, suffix)
        };
        let core_no_dot = core.trim_end_matches('.');
        let trail_dots = &core[core_no_dot.len()..];
        // Collapse unquoted space-containing path continuations like `C:\Program Files\...`.
        if prev_was_path
            && prefix.is_empty()
            && !is_path_like(core_no_dot)
            && !core_no_dot.contains('=')
            && (core_no_dot.contains('/') || core_no_dot.contains('\\'))
        {
            out.push_str(trail_dots);
            out.push_str(suffix);
            prev_was_path = suffix.is_empty();
            continue;
        }
        if i > 0 {
            out.push(' ');
        }
        let replacement = sanitize_token_core(core_no_dot);
        prev_was_path = replacement.ends_with("<path>") && suffix.is_empty();
        out.push_str(prefix);
        out.push_str(&replacement);
        out.push_str(trail_dots);
        out.push_str(suffix);
    }
    out.chars().take(240).collect()
}

pub fn record_tunnel_stderr_line(
    line: &str,
    last: &mut Option<String>,
    saw_forward_busy: &mut bool,
) {
    let trimmed = line.trim();
    if !trimmed.is_empty() {
        if trimmed
            .to_ascii_lowercase()
            .contains("remote port forwarding failed")
        {
            *saw_forward_busy = true;
        }
        let safe = sanitize_tunnel_error(trimmed);
        *last = Some(safe.chars().take(240).collect::<String>());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_tunnel_error_kinds() {
        assert_eq!(
            classify_tunnel_error("Error: remote port forwarding failed for listen port 8080"),
            "forward_port_busy"
        );
        assert_eq!(
            classify_tunnel_error("Permission denied (publickey)."),
            "auth_failed"
        );
        assert_eq!(
            classify_tunnel_error("Host key verification failed."),
            "host_key_mismatch"
        );
        assert_eq!(
            classify_tunnel_error("ssh: connect to host example.com port 22: Connection refused"),
            "connection_refused"
        );
        assert_eq!(
            classify_tunnel_error("Connection timed out"),
            "connection_timed_out"
        );
        assert_eq!(classify_tunnel_error("unexpected EOF"), "other");
    }

    #[test]
    fn sanitizes_paths_and_user_at_host() {
        let raw = "Identity file /home/alice/.ssh/id_ed25519 rejected for alice@prod.example.com and C:\\Users\\alice\\key";
        let sanitized = sanitize_tunnel_error(raw);
        assert!(!sanitized.contains("/home/alice"));
        assert!(!sanitized.contains("alice@prod.example.com"));
        assert!(!sanitized.contains("C:\\Users\\alice"));
        assert!(sanitized.contains("<path>"));
        assert!(sanitized.contains("<redacted>"));
    }

    #[test]
    fn sanitizes_unc_glued_quoted_and_ipv6() {
        let san = sanitize_tunnel_error(
            r#"IdentityFile=/home/alice/.ssh/id_rsa \\filesrv\share\key "C:\Program Files\OpenSSH\id_ed25519" alice@[::1]"#,
        );
        assert!(!san.contains("/home/alice"), "got: {san}");
        assert!(!san.contains("filesrv"), "got: {san}");
        assert!(!san.contains("Program Files"), "got: {san}");
        assert!(!san.contains("alice@[::1]"), "got: {san}");
        assert!(san.contains("IdentityFile=<path>"), "got: {san}");
        assert!(san.contains("<redacted>"), "got: {san}");
    }

    #[test]
    fn sanitizes_uri_and_password_credentials() {
        let san = sanitize_tunnel_error(
            "proxy failed: ssh://alice@prod.example.com alice:s3cr3t@prod.example.com http://alice:p@ss@proxy.corp:8080/api",
        );
        assert!(!san.contains("alice"), "got: {san}");
        assert!(!san.contains("s3cr3t"), "got: {san}");
        assert!(!san.contains("p@ss"), "got: {san}");
        assert!(!san.contains("prod.example.com"), "got: {san}");
        assert!(!san.contains("proxy.corp"), "got: {san}");
        assert!(san.contains("ssh://<redacted>"), "got: {san}");
        assert!(san.contains("http://<redacted>"), "got: {san}");

        let san2 = sanitize_tunnel_error(
            r#"bad key file:///home/alice/.ssh/id_rsa ~/.ssh/id_ed25519 ~\.ssh\config Config=~/.ssh/config"#,
        );
        assert!(!san2.contains("alice"), "got: {san2}");
        assert!(!san2.contains("id_ed25519"), "got: {san2}");
        assert!(!san2.contains("config"), "got: {san2}");
        assert!(san2.contains("file://<path>"), "got: {san2}");
        assert!(san2.contains("Config=<path>"), "got: {san2}");

        let san3 = sanitize_tunnel_error(
            "failed https://alice:s3cr3t@prod.example.com?token=abc alice:s3cr3t@proxy.corp:8080#frag",
        );
        assert!(!san3.contains("alice"), "got: {san3}");
        assert!(!san3.contains("s3cr3t"), "got: {san3}");
        assert!(!san3.contains("prod.example.com"), "got: {san3}");
        assert!(!san3.contains("proxy.corp"), "got: {san3}");
        assert!(san3.contains("https://<redacted>"), "got: {san3}");
        let san4 = sanitize_tunnel_error("alice%40corp@bastion.local https://host/a?token=secret1");
        assert!(
            !san4.contains("alice%40") && !san4.contains("secret1"),
            "got: {san4}"
        );
        assert!(san4.contains("https://host/a?<redacted>"), "got: {san4}");
    }

    #[test]
    fn sanitizes_contraction_apostrophe_before_quoted_path() {
        let raw = "Couldn't load key '/Users/alice/My Secret Keys/id_rsa' for login";
        let san = sanitize_tunnel_error(raw);
        assert!(!san.contains("alice"), "got: {san}");
        assert!(!san.contains("Secret"), "got: {san}");
        assert!(san.contains("Couldn't load key '<path>'"), "got: {san}");
    }

    #[test]
    fn record_tunnel_stderr_line_sanitizes_before_240_char_truncation() {
        let prefix = "x".repeat(220);
        let raw = format!(r#"{prefix} "/Users/alice/My Private Vault/id_ed25519""#);
        let mut last = None;
        let mut saw_busy = false;
        record_tunnel_stderr_line(&raw, &mut last, &mut saw_busy);
        let recorded = last.expect("recorded error");
        assert!(!recorded.contains("alice"), "got: {recorded}");
        assert!(!recorded.contains("Private"), "got: {recorded}");
        assert!(!recorded.contains("Vault"), "got: {recorded}");
    }

    #[test]
    fn sanitizes_single_quoted_path_with_interior_apostrophes_and_reserved_names() {
        let raw = "Couldn't open '/Users/O'Connor/alice's_keys/id_ed25519' due to permission";
        let san = sanitize_tunnel_error(raw);
        assert!(!san.contains("O'Connor"), "got: {san}");
        assert!(!san.contains("alice's_keys"), "got: {san}");
        assert!(
            san.contains("Couldn't open '<path>' due to permission"),
            "got: {san}"
        );

        let multiline = "unclosed 'can't token\nfailed to open '/Users/Alice Secret/id_ed25519'";
        let san_ml = sanitize_tunnel_error(multiline);
        assert!(!san_ml.contains("Alice Secret"), "got: {san_ml}");

        for reserved in ["CON", "prn", "Aux.txt", "NUL", "com1", "LPT9.key"] {
            assert!(
                is_windows_reserved_device_name(reserved),
                "expected reserved: {reserved}"
            );
        }
        for valid in ["con1", "com10", "lpt0", "node-1", "alice"] {
            assert!(
                !is_windows_reserved_device_name(valid),
                "expected non-reserved: {valid}"
            );
        }
    }
}

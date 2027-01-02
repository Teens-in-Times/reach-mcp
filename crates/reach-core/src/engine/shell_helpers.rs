use std::collections::BTreeMap;

pub(super) const SH_INLINE_STREAM_LIMIT: usize = 64 * 1024;
pub(super) const SH_JSON_INLINE_LIMIT: usize = 512 * 1024;
/// Upper bound for exempting valid JSON stdout from compaction (covers >512 KiB JSON so it
/// falls cleanly through to pure-stdout `_out_N` spill + `r.json()` recovery).
pub(super) const SH_JSON_COMPACT_EXEMPT_LIMIT: usize = 2 * 1024 * 1024;
pub(super) const SH_QUIET_TAIL_LINES: usize = 5;

/// Returns true when `s` trimmed looks like a JSON object/array and parses as valid JSON.
pub(super) fn is_valid_json_stdout(s: &str) -> bool {
    let t = s.trim();
    let looks_json =
        (t.starts_with('{') && t.ends_with('}')) || (t.starts_with('[') && t.ends_with(']'));
    looks_json && serde_json::from_str::<serde::de::IgnoredAny>(t).is_ok()
}

/// Returns true when `s` is multi-line NDJSON / JSON Lines (`>= 2` non-empty lines, each
/// wrapped in `{...}`, with bounded head/tail `serde_json` verification).
pub(super) fn is_valid_ndjson_stdout(s: &str) -> bool {
    let trimmed = s.trim();
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') || !trimmed.contains('\n') {
        return false;
    }
    let mut non_empty = 0usize;
    let mut tail_ring = [""; 4];
    for raw_line in trimmed.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if !line.starts_with('{') || !line.ends_with('}') {
            return false;
        }
        if non_empty < 4 && serde_json::from_str::<serde::de::IgnoredAny>(line).is_err() {
            return false;
        }
        tail_ring[non_empty % 4] = line;
        non_empty += 1;
    }
    if non_empty < 2 {
        return false;
    }
    if non_empty > 4 {
        let check_count = (non_empty - 4).min(4);
        for i in 0..check_count {
            let line = tail_ring[(non_empty - 1 - i) % 4];
            if serde_json::from_str::<serde::de::IgnoredAny>(line).is_err() {
                return false;
            }
        }
    }
    true
}

/// Detect port-already-in-use errors (`EADDRINUSE` / WSAEADDRINUSE) in shell output.
pub(super) fn is_port_in_use_error(stdout: &str, stderr: &str) -> bool {
    let has_os_error = |lower: &str, code: &str| {
        let needle = format!("os error {code}");
        let bytes = lower.as_bytes();
        let mut from = 0;
        while let Some(rel) = lower[from..].find(&needle) {
            let end = from + rel + needle.len();
            if bytes.get(end).is_none_or(|b| !b.is_ascii_digit()) {
                return true;
            }
            from = end;
        }
        false
    };
    let has_specific = |lower: &str| {
        lower.contains("eaddrinuse")
            || lower.contains("only one usage of each socket address")
            || has_os_error(lower, "98")
            || has_os_error(lower, "48")
            || has_os_error(lower, "10048")
    };
    if !stderr.is_empty() {
        let lower = stderr.to_ascii_lowercase();
        if has_specific(&lower) || lower.contains("address already in use") {
            return true;
        }
    }
    if !stdout.is_empty() {
        let lower = stdout.to_ascii_lowercase();
        if has_specific(&lower)
            || (lower.contains("address already in use")
                && (lower.contains("bind")
                    || lower.contains("listen")
                    || lower.contains("socket")
                    || lower.contains("error:")
                    || lower.contains("failed to")))
        {
            return true;
        }
    }
    false
}

/// Strip unambiguous leading POSIX `VAR=val` environment prefixes from a PowerShell command
/// and merge them into `env` (explicit `env` entries always take precedence).
/// Returns the original command untouched if no unambiguous prefix+command pair is found.
pub(super) fn strip_powershell_posix_env_prefix(
    cmd: &str,
    env: &mut BTreeMap<String, String>,
) -> String {
    let mut rest = cmd.trim_start();
    let mut parsed: BTreeMap<String, String> = BTreeMap::new();

    while let Some((key, val, after)) = parse_one_posix_env_assign(rest) {
        parsed.insert(key, val);
        rest = after;
    }

    if parsed.is_empty() {
        return cmd.to_owned();
    }
    let trimmed_rest = rest.trim_start();
    if trimmed_rest.is_empty()
        || trimmed_rest.starts_with([';', '|', '&', '=', '(', '{', '\n', '\r'])
        || has_unquoted_compound_sep(trimmed_rest)
    {
        return cmd.to_owned();
    }

    let current_bytes: usize = env.iter().map(|(k, v)| k.len() + v.len()).sum();
    let added_bytes: usize = parsed.iter().map(|(k, v)| k.len() + v.len()).sum();
    if env.len() + parsed.len() > 128 || current_bytes + added_bytes > 16_384 {
        return cmd.to_owned();
    }
    for (k, v) in parsed {
        env.entry(k).or_insert(v);
    }
    trimmed_rest.to_owned()
}

fn has_unquoted_compound_sep(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
        } else if in_double {
            if b == b'`' {
                i += 2;
                continue;
            }
            if b == b'$' && bytes.get(i + 1) == Some(&b'(') {
                return true;
            }
            if b == b'"' {
                in_double = false;
            }
        } else {
            match b {
                b'\'' => in_single = true,
                b'"' => in_double = true,
                b'`' => {
                    i += 2;
                    continue;
                }
                b';' | b'|' | b'&' | b'\n' | b'\r' => return true,
                _ => {}
            }
        }
        i += 1;
    }
    false
}

fn parse_one_posix_env_assign(s: &str) -> Option<(String, String, &str)> {
    let bytes = s.as_bytes();
    if bytes.is_empty() || !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return None;
    }
    let mut i = 1;
    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
        i += 1;
    }
    if i >= bytes.len() || bytes[i] != b'=' {
        return None;
    }
    let key = &s[..i];
    let val_start = i + 1;
    if val_start >= bytes.len() {
        return None;
    }
    let (val, end_idx) = match bytes[val_start] {
        b'\'' => {
            let mut j = val_start + 1;
            while j < bytes.len() && bytes[j] != b'\'' {
                j += 1;
            }
            if j >= bytes.len() {
                return None;
            }
            (s[val_start + 1..j].to_owned(), j + 1)
        }
        b'"' => {
            let mut j = val_start + 1;
            let mut out = String::new();
            while j < bytes.len() && bytes[j] != b'"' {
                if bytes[j] == b'$' || bytes[j] == b'`' || bytes[j] == b'\n' || bytes[j] == b'\r' {
                    return None;
                }
                if bytes[j] == b'\\' && j + 1 < bytes.len() {
                    let ch = s[j + 1..].chars().next()?;
                    out.push(ch);
                    j += 1 + ch.len_utf8();
                    continue;
                }
                let ch = s[j..].chars().next()?;
                out.push(ch);
                j += ch.len_utf8();
            }
            if j >= bytes.len() {
                return None;
            }
            (out, j + 1)
        }
        _ => {
            let mut j = val_start;
            while j < bytes.len() && !bytes[j].is_ascii_whitespace() {
                if matches!(
                    bytes[j],
                    b';' | b'|'
                        | b'&'
                        | b'<'
                        | b'>'
                        | b'('
                        | b')'
                        | b'`'
                        | b'$'
                        | b'"'
                        | b'\''
                        | b'\n'
                        | b'\r'
                ) {
                    return None;
                }
                j += 1;
            }
            (s[val_start..j].to_owned(), j)
        }
    };
    // Must be followed by ASCII space or tab before the next token/command.
    if end_idx >= bytes.len() || !matches!(bytes[end_idx], b' ' | b'\t') {
        return None;
    }
    let after = s[end_idx..].trim_start_matches([' ', '\t']);
    Some((key.to_owned(), val, after))
}

/// Strip decorative ANSI SGR sequences (`\x1b\[[0-9;]*m`) and normalize `\r` progress-bar
/// overwrites (keeping final overwritten text per line).
pub(crate) fn clean_piped_output(raw: &str) -> String {
    let stripped = strip_ansi_sgr(raw);
    if !stripped.contains('\r') {
        return stripped;
    }
    let normalized = stripped.replace("\r\n", "\n");
    if !normalized.contains('\r') {
        return normalized;
    }
    let mut out = String::with_capacity(normalized.len());
    for chunk in normalized.split_inclusive('\n') {
        let (line, nl) = match chunk.strip_suffix('\n') {
            Some(l) => (l, "\n"),
            None => (chunk, ""),
        };
        if line.contains('\r') {
            let final_seg = line.rsplit('\r').find(|s| !s.is_empty()).unwrap_or("");
            out.push_str(final_seg);
        } else {
            out.push_str(line);
        }
        out.push_str(nl);
    }
    out
}

const MAX_OSC_BYTES: usize = 2048;

/// Strip decorative ANSI SGR, safe CSI erase/private-mode, and bounded OSC sequences
/// (`\x1b]...` terminated by BEL `\x07` or ST `\x1b\\`, hard-capped at 2,048 bytes).
/// Replaces CSI cursor-forward (`\x1b[<n>C`) with a single space so columns do not merge.
fn strip_ansi_sgr(s: &str) -> String {
    if !s.contains('\x1b') {
        return s.to_owned();
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'[' => {
                    let mut j = i + 2;
                    let is_private = j < bytes.len() && bytes[j] == b'?';
                    if is_private {
                        j += 1;
                    }
                    let params_start = j;
                    while j < bytes.len() && (bytes[j].is_ascii_digit() || bytes[j] == b';') {
                        j += 1;
                    }
                    if j < bytes.len() {
                        let term = bytes[j];
                        if is_private {
                            if matches!(term, b'h' | b'l') {
                                i = j + 1;
                                continue;
                            }
                        } else {
                            match term {
                                b'm' | b'K' | b'J' => {
                                    i = j + 1;
                                    continue;
                                }
                                b'C' if bytes[params_start..j]
                                    .iter()
                                    .all(|b| b.is_ascii_digit()) =>
                                {
                                    let param = &bytes[params_start..j];
                                    if param.is_empty() || param.iter().any(|&b| b != b'0') {
                                        out.push(b' ');
                                    }
                                    i = j + 1;
                                    continue;
                                }
                                _ => {}
                            }
                        }
                    }
                }
                b']' => {
                    let osc_start = i + 2;
                    let osc_limit = bytes.len().min(osc_start + MAX_OSC_BYTES);
                    let mut j = osc_start;
                    let mut end = None;
                    while j < osc_limit {
                        if bytes[j] == 0x07 {
                            end = Some(j + 1);
                            break;
                        }
                        if bytes[j] == 0x1b {
                            if j + 1 < bytes.len() && bytes[j + 1] == b'\\' && j + 1 < osc_limit {
                                end = Some(j + 2);
                            }
                            break;
                        }
                        j += 1;
                    }
                    if let Some(next_i) = end {
                        i = next_i;
                        continue;
                    }
                }
                _ => {}
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(&e.into_bytes()).into_owned())
}

pub(super) fn tail_utf8_slice(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut start = s.len() - max_bytes;
    while start < s.len() && !s.is_char_boundary(start) {
        start += 1;
    }
    &s[start..]
}

pub(super) fn last_n_lines(s: &str, n: usize) -> String {
    if n == 0 || s.is_empty() {
        return String::new();
    }
    let body = s
        .strip_suffix("\r\n")
        .or_else(|| s.strip_suffix('\n'))
        .unwrap_or(s);
    if body.is_empty() {
        return String::new();
    }
    let tail_start = memchr::memrchr_iter(b'\n', body.as_bytes())
        .nth(n - 1)
        .map_or(0, |idx| idx + 1);
    let mut out = String::with_capacity(body.len().saturating_sub(tail_start) + 1);
    for (idx, line) in body[tail_start..].lines().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(line);
    }
    if s.ends_with('\n') && !out.is_empty() {
        out.push('\n');
    }
    out
}

pub(super) fn head_tail_truncate(s: &mut String, max_bytes: usize, spill_key: Option<&str>) {
    if s.len() <= max_bytes {
        return;
    }
    let marker_est = 96usize;
    if max_bytes <= marker_est + 64 {
        truncate_utf8(s, max_bytes);
        return;
    }
    let head_target = ((max_bytes - marker_est) * 2) / 5;
    let mut head_end = head_target.min(s.len());
    while head_end > 0 && !s.is_char_boundary(head_end) {
        head_end -= 1;
    }
    if let Some(nl) = s[..head_end].rfind('\n')
        && nl >= head_end.saturating_sub(256)
    {
        head_end = nl + 1;
    }
    let head = &s[..head_end];
    let tail_budget = max_bytes.saturating_sub(head.len() + marker_est);
    let mut tail_start = s.len().saturating_sub(tail_budget).max(head_end);
    while tail_start < s.len() && !s.is_char_boundary(tail_start) {
        tail_start += 1;
    }
    if let Some(nl) = s[tail_start..].find('\n')
        && nl < 256
        && tail_start + nl + 1 < s.len()
    {
        tail_start += nl + 1;
    }
    let tail = &s[tail_start..];
    let omitted = s.len().saturating_sub(head.len() + tail.len());
    let marker = match spill_key {
        Some(k) => format!("\n... [{omitted} bytes omitted; full output in load(\"{k}\")] ...\n"),
        None => format!("\n... [{omitted} bytes omitted] ...\n"),
    };
    let mut combined = String::with_capacity(head.len() + marker.len() + tail.len());
    combined.push_str(head);
    combined.push_str(&marker);
    combined.push_str(tail);
    if combined.len() > max_bytes {
        truncate_utf8(&mut combined, max_bytes);
    }
    *s = combined;
}

pub(super) fn tail_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut start = s.len() - max_bytes;
    while start < s.len() && !s.is_char_boundary(start) {
        start += 1;
    }
    s[start..].to_owned()
}

pub(super) fn combine_spill_streams(stdout: &str, stderr: &str) -> String {
    if stderr.is_empty() {
        return stdout.to_owned();
    }
    if stdout.is_empty() {
        return stderr.to_owned();
    }
    const SEP: &str = "\n--- stderr ---\n";
    const MAX_COMBINED: usize = crate::code_mode::store::MAX_SPILL_BYTES;
    if stdout.len() + SEP.len() + stderr.len() <= MAX_COMBINED {
        return format!("{stdout}{SEP}{stderr}");
    }
    let stderr_cap = (MAX_COMBINED / 4).min(stderr.len());
    let stderr_slice = tail_utf8(stderr, stderr_cap);
    let stdout_cap = MAX_COMBINED.saturating_sub(SEP.len() + stderr_slice.len());
    let mut out = stdout.to_owned();
    truncate_utf8(&mut out, stdout_cap);
    format!("{out}{SEP}{stderr_slice}")
}

fn truncate_utf8(s: &mut String, max_bytes: usize) {
    if s.len() <= max_bytes {
        return;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_posix_env_prefix_respects_explicit_env() {
        let mut env = BTreeMap::new();
        env.insert("RUST_LOG".to_owned(), "warn".to_owned());
        let out = strip_powershell_posix_env_prefix(
            "RUST_LOG=debug FOO='bar baz' PORT=8080 cargo test",
            &mut env,
        );
        assert_eq!(out, "cargo test");
        assert_eq!(env.get("RUST_LOG").map(String::as_str), Some("warn"));
        assert_eq!(env.get("FOO").map(String::as_str), Some("bar baz"));
        assert_eq!(env.get("PORT").map(String::as_str), Some("8080"));
    }

    #[test]
    fn strip_posix_env_prefix_leaves_bare_assignment_alone() {
        let mut env = BTreeMap::new();
        let out = strip_powershell_posix_env_prefix("FOO=bar", &mut env);
        assert_eq!(out, "FOO=bar");
        assert!(env.is_empty());
    }

    #[test]
    fn strip_posix_env_prefix_decodes_utf8_escape() {
        let mut env = BTreeMap::new();
        let out = strip_powershell_posix_env_prefix("FOO=\"\\中\" echo hi", &mut env);
        assert_eq!(out, "echo hi");
        assert_eq!(env.get("FOO").map(String::as_str), Some("中"));
    }

    #[test]
    fn strip_posix_env_prefix_duplicate_last_wins() {
        let mut env = BTreeMap::new();
        let out = strip_powershell_posix_env_prefix("A=1 A=2 echo hi", &mut env);
        assert_eq!(out, "echo hi");
        assert_eq!(env.get("A").map(String::as_str), Some("2"));

        let mut explicit = BTreeMap::new();
        explicit.insert("A".to_owned(), "explicit".to_owned());
        let out2 = strip_powershell_posix_env_prefix("A=1 A=2 echo hi", &mut explicit);
        assert_eq!(out2, "echo hi");
        assert_eq!(explicit.get("A").map(String::as_str), Some("explicit"));
    }

    #[test]
    fn port_in_use_error_avoids_stdout_test_name_false_positives() {
        assert!(!is_port_in_use_error(
            "test server::address already in use ... ok",
            ""
        ));
        assert!(is_port_in_use_error("", "Error: Address already in use"));
        assert!(is_port_in_use_error(
            "failed to bind socket: Address already in use",
            ""
        ));
        assert!(is_port_in_use_error("EADDRINUSE on :8080", ""));
    }

    #[test]
    fn strip_posix_env_prefix_skips_compound_commands() {
        let mut env = BTreeMap::new();
        assert_eq!(
            strip_powershell_posix_env_prefix("FOO=bar cmd1; cmd2", &mut env),
            "FOO=bar cmd1; cmd2"
        );
        assert_eq!(
            strip_powershell_posix_env_prefix("FOO=bar cmd1 && cmd2", &mut env),
            "FOO=bar cmd1 && cmd2"
        );
        assert_eq!(
            strip_powershell_posix_env_prefix("FOO=bar cmd1 | cmd2", &mut env),
            "FOO=bar cmd1 | cmd2"
        );
        assert!(env.is_empty());

        let out = strip_powershell_posix_env_prefix("FOO=bar echo \"a;b|c&&d\"", &mut env);
        assert_eq!(out, "echo \"a;b|c&&d\"");
        assert_eq!(env.get("FOO").map(String::as_str), Some("bar"));
    }

    #[test]
    fn strip_posix_env_prefix_skips_powershell_escaped_quote_and_lone_amp() {
        let mut env = BTreeMap::new();
        let backslash_quote = "FOO=secret echo \"foo\\\"; other-cmd";
        assert_eq!(
            strip_powershell_posix_env_prefix(backslash_quote, &mut env),
            backslash_quote
        );
        let lone_amp = "FOO=bar cmd1 & cmd2";
        assert_eq!(
            strip_powershell_posix_env_prefix(lone_amp, &mut env),
            lone_amp
        );
        assert!(env.is_empty());

        let backtick_quote = "FOO=bar echo \"foo`\";ok\"";
        assert_eq!(
            strip_powershell_posix_env_prefix(backtick_quote, &mut env),
            "echo \"foo`\";ok\""
        );
        assert_eq!(env.get("FOO").map(String::as_str), Some("bar"));
    }

    #[test]
    fn port_in_use_error_enforces_os_error_digit_boundary() {
        assert!(!is_port_in_use_error("", "failed: os error 980"));
        assert!(!is_port_in_use_error("os error 482", ""));
        assert!(!is_port_in_use_error("", "os error 100480"));
        assert!(is_port_in_use_error("", "bind failed: os error 98"));
        assert!(is_port_in_use_error("bind failed: os error 48", ""));
        assert!(is_port_in_use_error("", "os error 10048: in use"));
    }

    #[test]
    fn valid_json_stdout_detects_objects_and_arrays() {
        assert!(is_valid_json_stdout("  {\"a\": 1, \"b\": [true]} \n"));
        assert!(is_valid_json_stdout("[1,2,3]"));
        assert!(!is_valid_json_stdout("plain text"));
        assert!(!is_valid_json_stdout("{broken json"));
    }

    #[test]
    fn strip_posix_env_prefix_skips_double_quoted_subexpression() {
        let mut env = BTreeMap::new();
        let cmd = "FOO=secret echo \"$(cmd1; cmd2)\"";
        assert_eq!(strip_powershell_posix_env_prefix(cmd, &mut env), cmd);
        assert!(env.is_empty());
        assert!(has_unquoted_compound_sep("echo \"$(cmd1; cmd2)\""));
    }

    #[test]
    fn strip_ansi_osc8_bel_and_st() {
        let bel = "before \x1b]8;;https://example.com\x07link\x1b]8;;\x07 after";
        assert_eq!(strip_ansi_sgr(bel), "before link after");

        let st = "before \x1b]8;;https://example.com\x1b\\link\x1b]8;;\x1b\\ after";
        assert_eq!(strip_ansi_sgr(st), "before link after");
    }

    #[test]
    fn strip_ansi_csi_erase_and_private_mode() {
        assert_eq!(strip_ansi_sgr("a\x1b[2Kb"), "ab");
        assert_eq!(strip_ansi_sgr("\x1b[2Jclear"), "clear");
        assert_eq!(strip_ansi_sgr("\x1b[?25lhidden\x1b[?25h"), "hidden");
    }

    #[test]
    fn strip_ansi_cursor_forward_inserts_space() {
        assert_eq!(strip_ansi_sgr("col1\x1b[2Ccol2"), "col1 col2");
        assert_eq!(strip_ansi_sgr("col1\x1b[Ccol2"), "col1 col2");
        assert_eq!(strip_ansi_sgr("col1\x1b[0Ccol2"), "col1col2");
        assert_eq!(strip_ansi_sgr("col1\x1b[00Ccol2"), "col1col2");
    }

    #[test]
    fn strip_ansi_unterminated_osc_preserves_bytes_safely() {
        let short = "ok\x1b]8;;unterminated";
        assert_eq!(strip_ansi_sgr(short), short);

        let long_payload = "x".repeat(MAX_OSC_BYTES + 16);
        let long = format!("head\x1b]8;;{long_payload}\x07tail");
        assert_eq!(strip_ansi_sgr(&long), long);
    }

    #[test]
    fn strip_ansi_preserves_multibyte_utf8() {
        let s = "héllo \x1b[32m世界\x1b[0m \x1b]8;;https://ex.com/🚀\x07日本語\x1b]8;;\x07!";
        assert_eq!(strip_ansi_sgr(s), "héllo 世界 日本語!");
    }

    #[test]
    fn last_n_lines_normalizes_trailing_crlf_and_preserves_intraline_cr() {
        assert_eq!(last_n_lines("a\r\nb\r\nc\r\n", 2), "b\nc\n");
        assert_eq!(last_n_lines("\r\n", 1), "");
        assert_eq!(
            last_n_lines("Running...\rtest result: ok\r\n", 1),
            "Running...\rtest result: ok\n"
        );
    }
}

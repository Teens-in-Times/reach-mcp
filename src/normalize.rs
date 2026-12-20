//! Deterministic argument normalization, upper-bound clamping, path pre-cleaning,
//! and unknown-field recovery hints for `Operation::decode` / `Operation::decode_str`.
use crate::error::{Failure, Result};
use crate::operation::{Operation, OperationKind};
use serde::Deserialize;
use serde_json::{Map, Value};
use std::borrow::Cow;

/// Counters emitted by argument normalization (must not depend on `crate::audit`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct NormalizeStats {
    pub alias_rewrites: u64,
    pub bound_clamps: u64,
}

fn fmt_decode_err<E: std::fmt::Display>(
    op_name: &str,
    err: serde_path_to_error::Error<E>,
) -> Failure {
    let path = err.path().to_string();
    let inner = err.into_inner();
    let failure = if path.is_empty() || path == "." {
        Failure::invalid(inner.to_string())
    } else {
        Failure::invalid(format!("{path}: {inner}"))
    };
    enrich_decode_failure(op_name, failure)
}

fn decode_value<T: serde::de::DeserializeOwned>(
    kind: OperationKind,
    args: Value,
) -> Result<(T, NormalizeStats)> {
    let op_name = kind.as_str();
    let (args, stats) = normalize_args_with_stats(kind, args)?;
    let decoded = serde_path_to_error::deserialize(args).map_err(|e| fmt_decode_err(op_name, e))?;
    Ok((decoded, stats))
}

fn decode_json_str<T: serde::de::DeserializeOwned>(
    kind: OperationKind,
    args: &str,
) -> Result<(T, NormalizeStats)> {
    let mut de = serde_json::Deserializer::from_str(args);
    let value = Value::deserialize(&mut de).map_err(|e| Failure::invalid(e.to_string()))?;
    de.end().map_err(|e| Failure::invalid(e.to_string()))?;
    decode_value(kind, value)
}

impl Operation {
    pub fn decode(name: &str, args: Value) -> Result<Self> {
        Self::decode_with_stats(name, args).map(|(op, _)| op)
    }

    pub fn decode_with_stats(name: &str, args: Value) -> Result<(Self, NormalizeStats)> {
        let Some(kind) = OperationKind::from_name(name) else {
            return Err(Failure::invalid("Unknown operation"));
        };
        Self::decode_kind_with_stats(kind, args)
    }

    pub fn decode_kind_with_stats(
        kind: OperationKind,
        args: Value,
    ) -> Result<(Self, NormalizeStats)> {
        macro_rules! dec {
            ($variant:ident) => {{
                let (v, stats) = decode_value(kind, args)?;
                Ok((Self::$variant(v), stats))
            }};
        }
        match kind {
            OperationKind::Read => dec!(Read),
            OperationKind::ReadMany => dec!(ReadMany),
            OperationKind::Glob => dec!(Glob),
            OperationKind::Grep => dec!(Grep),
            OperationKind::Shell => dec!(Shell),
            OperationKind::Tasks => dec!(Tasks),
            OperationKind::Cancel => dec!(Cancel),
            OperationKind::Poll => dec!(Poll),
            OperationKind::Input => dec!(Input),
            OperationKind::Info => dec!(Info),
            OperationKind::TerminalOpen => dec!(TerminalOpen),
            OperationKind::TerminalRead => dec!(TerminalRead),
            OperationKind::TerminalInput => dec!(TerminalInput),
            OperationKind::TerminalResize => dec!(TerminalResize),
            OperationKind::TerminalClose => dec!(TerminalClose),
            OperationKind::Terminals => dec!(Terminals),
            OperationKind::Recover => dec!(Recover),
            OperationKind::Write => dec!(Write),
            OperationKind::Edit => dec!(Edit),
            OperationKind::ApplyPatch => dec!(ApplyPatch),
            OperationKind::Delete => dec!(Delete),
            OperationKind::Rename => dec!(Rename),
        }
    }

    pub fn decode_str(name: &str, args: &str) -> Result<Self> {
        Self::decode_str_with_stats(name, args).map(|(op, _)| op)
    }

    pub fn decode_str_with_stats(name: &str, args: &str) -> Result<(Self, NormalizeStats)> {
        let Some(kind) = OperationKind::from_name(name) else {
            return Err(Failure::invalid("Unknown operation"));
        };
        macro_rules! dec {
            ($variant:ident) => {{
                let (v, stats) = decode_json_str(kind, args)?;
                Ok((Self::$variant(v), stats))
            }};
        }
        match kind {
            OperationKind::Read => dec!(Read),
            OperationKind::ReadMany => dec!(ReadMany),
            OperationKind::Glob => dec!(Glob),
            OperationKind::Grep => dec!(Grep),
            OperationKind::Shell => dec!(Shell),
            OperationKind::Tasks => dec!(Tasks),
            OperationKind::Cancel => dec!(Cancel),
            OperationKind::Poll => dec!(Poll),
            OperationKind::Input => dec!(Input),
            OperationKind::Info => dec!(Info),
            OperationKind::TerminalOpen => dec!(TerminalOpen),
            OperationKind::TerminalRead => dec!(TerminalRead),
            OperationKind::TerminalInput => dec!(TerminalInput),
            OperationKind::TerminalResize => dec!(TerminalResize),
            OperationKind::TerminalClose => dec!(TerminalClose),
            OperationKind::Terminals => dec!(Terminals),
            OperationKind::Recover => dec!(Recover),
            OperationKind::Write => dec!(Write),
            OperationKind::Edit => dec!(Edit),
            OperationKind::ApplyPatch => dec!(ApplyPatch),
            OperationKind::Delete => dec!(Delete),
            OperationKind::Rename => dec!(Rename),
        }
    }
}

/// Normalize raw JSON arguments for a known operation before strict serde deserialization.
#[allow(dead_code)]
pub fn normalize_args(kind: OperationKind, args: Value) -> Result<Value> {
    normalize_args_with_stats(kind, args).map(|(v, _)| v)
}

/// Normalize raw JSON arguments for a known operation before strict serde deserialization,
/// returning counters for alias rewrites (including `end_line` conversion) and upper-bound clamps.
///
/// Order of operations:
/// 1. Unambiguous alias renaming (with immediate conflict rejection and `Shell.timeout > 300` guard).
/// 2. Upper-bound clamping of valid positive integers on read/wait parameters.
/// 3. Deterministic path pre-cleaning (trim, `file://` URI stripping, `~` expansion).
pub fn normalize_args_with_stats(
    kind: OperationKind,
    mut args: Value,
) -> Result<(Value, NormalizeStats)> {
    let mut stats = NormalizeStats::default();
    let Some(map) = args.as_object_mut() else {
        return Ok((args, stats));
    };

    normalize_aliases(kind, map, &mut stats)?;
    clamp_upper_bounds(kind, map, &mut stats);
    clean_paths(kind, map);

    Ok((args, stats))
}

fn normalize_aliases(
    kind: OperationKind,
    map: &mut Map<String, Value>,
    stats: &mut NormalizeStats,
) -> Result<()> {
    match kind {
        OperationKind::Read => {
            apply_aliases(
                map,
                &[
                    ("path", &["file_path", "file"]),
                    ("offset", &["start_line"]),
                    ("limit", &["max_lines", "lines"]),
                ],
                None,
                stats,
            )?;
            normalize_end_line(map, stats)?;
        }
        OperationKind::ReadMany => {
            apply_aliases(
                map,
                &[
                    ("paths", &["files"]),
                    ("offset", &["start_line"]),
                    ("limit", &["max_lines", "lines"]),
                ],
                None,
                stats,
            )?;
            normalize_end_line(map, stats)?;
        }
        OperationKind::Glob => apply_aliases(
            map,
            &[("pattern", &["glob"]), ("cwd", &["dir"])],
            None,
            stats,
        )?,
        OperationKind::Grep => apply_aliases(
            map,
            &[
                ("pattern", &["query", "regex"]),
                ("cwd", &["dir"]),
                ("glob", &["include"]),
            ],
            None,
            stats,
        )?,
        OperationKind::Shell => {
            if map.contains_key("timeout") && map.contains_key("wait_seconds") {
                return Err(Failure::invalid(
                    "Conflicting arguments: both `wait_seconds` and its alias `timeout` were provided",
                ));
            }
            if map.get("timeout").is_some_and(|v| is_number_gt(v, 300)) {
                return Err(Failure::invalid(
                    "`wait_seconds` (and its `timeout` alias) is in seconds with a maximum of 300 (not milliseconds). For a longer command execution timeout, use `timeout_seconds`.",
                ));
            }
            if map
                .get("timeout_seconds")
                .is_some_and(|v| is_number_gt(v, 86_400))
            {
                return Err(Failure::invalid(
                    "`timeout_seconds` is in seconds with a maximum of 86400 (not milliseconds).",
                ));
            }
            apply_aliases(
                map,
                &[("command", &["cmd"]), ("wait_seconds", &["timeout"])],
                None,
                stats,
            )?;
        }
        OperationKind::Edit => {
            apply_aliases(
                map,
                &[
                    ("path", &["file_path", "file"]),
                    ("old_string", &["old_text", "old"]),
                    ("new_string", &["new_text", "new"]),
                    ("expected_sha256", &["sha256"]),
                ],
                None,
                stats,
            )?;
            if let Some(Value::Array(edits)) = map.get_mut("edits") {
                for (idx, item) in edits.iter_mut().enumerate() {
                    let Some(obj) = item.as_object_mut() else {
                        continue;
                    };
                    let ctx = format!("edits[{idx}]");
                    apply_aliases(
                        obj,
                        &[
                            ("old_string", &["old_text", "old"]),
                            ("new_string", &["new_text", "new"]),
                        ],
                        Some(&ctx),
                        stats,
                    )?;
                }
            }
        }
        OperationKind::Write => apply_aliases(
            map,
            &[
                ("path", &["file_path", "file"]),
                ("content", &["text"]),
                ("expected_sha256", &["sha256"]),
            ],
            None,
            stats,
        )?,
        OperationKind::Delete => apply_aliases(
            map,
            &[
                ("path", &["file_path", "file"]),
                ("expected_sha256", &["sha256"]),
            ],
            None,
            stats,
        )?,
        OperationKind::Rename => apply_aliases(
            map,
            &[
                ("from", &["src", "source", "old_path"]),
                ("to", &["dst", "dest", "destination", "new_path"]),
                ("expected_sha256", &["sha256"]),
            ],
            None,
            stats,
        )?,
        OperationKind::Tasks
        | OperationKind::Cancel
        | OperationKind::Poll
        | OperationKind::Input
        | OperationKind::Info
        | OperationKind::TerminalOpen
        | OperationKind::TerminalRead
        | OperationKind::TerminalInput
        | OperationKind::TerminalResize
        | OperationKind::TerminalClose
        | OperationKind::Terminals
        | OperationKind::Recover
        | OperationKind::ApplyPatch => {}
    }
    Ok(())
}

fn apply_aliases(
    map: &mut Map<String, Value>,
    groups: &[(&str, &[&str])],
    context: Option<&str>,
    stats: &mut NormalizeStats,
) -> Result<()> {
    for &(canonical, aliases) in groups {
        let has_canonical = map.contains_key(canonical);
        let present: Vec<&str> = aliases
            .iter()
            .copied()
            .filter(|alias| map.contains_key(*alias))
            .collect();

        if present.is_empty() {
            continue;
        }
        if has_canonical {
            let prefix = context.map_or_else(String::new, |c| format!("{c}: "));
            return Err(Failure::invalid(format!(
                "{prefix}Conflicting arguments: both `{canonical}` and its alias `{}` were provided",
                present[0]
            )));
        }
        if present.len() > 1 {
            let prefix = context.map_or_else(String::new, |c| format!("{c}: "));
            return Err(Failure::invalid(format!(
                "{prefix}Conflicting arguments: multiple aliases for `{canonical}` were provided (`{}` and `{}`)",
                present[0], present[1]
            )));
        }

        let alias = present[0];
        if let Some(val) = map.remove(alias) {
            map.insert(canonical.to_string(), val);
            stats.alias_rewrites += 1;
        }
    }
    Ok(())
}

/// Convert an optional `end_line` into `limit = end_line - start + 1` for `Read`/`ReadMany`.
/// Must run after `apply_aliases` so `start_line` is already `offset` and `max_lines`/`lines`
/// are already `limit`.
fn normalize_end_line(map: &mut Map<String, Value>, stats: &mut NormalizeStats) -> Result<()> {
    let Some(end_val) = map.get("end_line") else {
        return Ok(());
    };
    if map.contains_key("limit") {
        return Err(Failure::invalid(
            "Conflicting arguments: provide either limit or end_line, not both",
        ));
    }
    let Some(end_line) = end_val.as_u64().filter(|&n| n >= 1) else {
        return Err(Failure::invalid(
            "`end_line` must be a positive integer (>= 1)",
        ));
    };
    let start = match map.get("offset") {
        None => 1,
        Some(v) => match v.as_u64().filter(|&n| n >= 1) {
            Some(n) => n,
            None => {
                return Err(Failure::invalid(
                    "`offset` must be a positive integer (>= 1) when used with `end_line`",
                ));
            }
        },
    };
    if end_line < start {
        return Err(Failure::invalid(format!(
            "end_line ({end_line}) must be >= offset/start_line ({start})"
        )));
    }
    map.remove("end_line");
    let limit = end_line.saturating_sub(start).saturating_add(1);
    map.insert("limit".to_string(), Value::from(limit));
    stats.alias_rewrites += 1;
    Ok(())
}

fn is_number_gt(v: &Value, max: u64) -> bool {
    match v {
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                u > max
            } else if let Some(i) = n.as_i64() {
                i > max as i64
            } else if let Some(f) = n.as_f64() {
                f > max as f64
            } else {
                false
            }
        }
        _ => false,
    }
}

fn clamp_upper_bounds(
    kind: OperationKind,
    map: &mut Map<String, Value>,
    stats: &mut NormalizeStats,
) {
    match kind {
        OperationKind::Read | OperationKind::ReadMany => {
            clamp_upper_positive_u64(map, "limit", 2000, stats);
            clamp_upper_positive_u64(map, "depth", 4, stats);
        }
        OperationKind::Grep => {
            clamp_upper_positive_u64(map, "context", 25, stats);
        }
        OperationKind::Shell | OperationKind::Poll | OperationKind::TerminalRead => {
            clamp_upper_positive_u64(map, "wait_seconds", 300, stats);
        }
        OperationKind::Glob
        | OperationKind::Tasks
        | OperationKind::Cancel
        | OperationKind::Input
        | OperationKind::Info
        | OperationKind::TerminalOpen
        | OperationKind::TerminalInput
        | OperationKind::TerminalResize
        | OperationKind::TerminalClose
        | OperationKind::Terminals
        | OperationKind::Recover
        | OperationKind::Write
        | OperationKind::Edit
        | OperationKind::ApplyPatch
        | OperationKind::Delete
        | OperationKind::Rename => {}
    }
}

fn clamp_upper_positive_u64(
    map: &mut Map<String, Value>,
    key: &str,
    max: u64,
    stats: &mut NormalizeStats,
) {
    let Some(val) = map.get_mut(key) else {
        return;
    };
    if val.as_u64().is_some_and(|n| n > max) {
        *val = Value::from(max);
        stats.bound_clamps += 1;
    }
}

fn clean_paths(kind: OperationKind, map: &mut Map<String, Value>) {
    match kind {
        OperationKind::Read
        | OperationKind::Glob
        | OperationKind::Grep
        | OperationKind::Write
        | OperationKind::Edit
        | OperationKind::Delete => {
            clean_path_field(map, "path");
            clean_path_field(map, "cwd");
        }
        OperationKind::ReadMany => {
            clean_path_array_field(map, "paths");
            clean_path_field(map, "cwd");
        }
        OperationKind::Rename => {
            clean_path_field(map, "from");
            clean_path_field(map, "to");
            clean_path_field(map, "cwd");
        }
        OperationKind::ApplyPatch
        | OperationKind::Shell
        | OperationKind::Tasks
        | OperationKind::TerminalOpen
        | OperationKind::Recover => {
            clean_path_field(map, "cwd");
        }
        OperationKind::Cancel
        | OperationKind::Poll
        | OperationKind::Input
        | OperationKind::Info
        | OperationKind::TerminalRead
        | OperationKind::TerminalInput
        | OperationKind::TerminalResize
        | OperationKind::TerminalClose
        | OperationKind::Terminals => {}
    }
}

fn clean_path_field(map: &mut Map<String, Value>, key: &str) {
    if let Some(Value::String(s)) = map.get_mut(key) {
        let cleaned = clean_path(s);
        if cleaned != *s {
            *s = cleaned;
        }
    }
}

fn clean_path_array_field(map: &mut Map<String, Value>, key: &str) {
    if let Some(Value::Array(items)) = map.get_mut(key) {
        for item in items.iter_mut() {
            if let Value::String(s) = item {
                let cleaned = clean_path(s);
                if cleaned != *s {
                    *s = cleaned;
                }
            }
        }
    }
}

/// Deterministically pre-clean a user-supplied path string while preserving `:LINE`,
/// `:START-END`, and `#Symbol` suffixes:
/// - Trim leading/trailing whitespace
/// - Strip `file://` / `file:///` URI prefixes (with safe UTF-8 percent-decoding,
///   Windows drive-letter normalization, and UNC `//server/share` preservation)
/// - Expand leading `~`, `~/`, or `~\` to the current OS user's home directory
pub fn clean_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    let after_uri: Cow<'_, str> = if let Some(rest) = strip_file_scheme(trimmed) {
        decode_file_uri_body(rest)
    } else {
        Cow::Borrowed(trimmed)
    };

    expand_tilde(&after_uri)
}

fn strip_file_scheme(s: &str) -> Option<&str> {
    if s.as_bytes()
        .get(..7)
        .is_some_and(|b| b.eq_ignore_ascii_case(b"file://"))
    {
        Some(&s[7..])
    } else {
        None
    }
}

fn decode_file_uri_body(rest: &str) -> Cow<'_, str> {
    // Handle `file://localhost/...` identically to `file:///...`.
    let rest = if rest
        .as_bytes()
        .get(..10)
        .is_some_and(|b| b[..9].eq_ignore_ascii_case(b"localhost") && b[9] == b'/')
    {
        &rest[9..]
    } else {
        rest
    };

    if rest.starts_with('/') {
        let decoded = percent_decode_utf8(rest);
        match decoded {
            Cow::Borrowed(b) => Cow::Borrowed(strip_leading_slash_before_drive(b)),
            Cow::Owned(o) => {
                let stripped = strip_leading_slash_before_drive(&o);
                if stripped.len() == o.len() {
                    Cow::Owned(o)
                } else {
                    Cow::Owned(stripped.to_string())
                }
            }
        }
    } else {
        let decoded = percent_decode_utf8(rest);
        if starts_with_windows_drive(&decoded) {
            decoded
        } else {
            // Preserve UNC path structure (`file://server/share` -> `//server/share`).
            Cow::Owned(format!("//{decoded}"))
        }
    }
}

fn starts_with_windows_drive(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 2
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && (b.len() == 2 || b[2] == b'/' || b[2] == b'\\')
}

fn strip_leading_slash_before_drive(s: &str) -> &str {
    match s.strip_prefix('/') {
        Some(after_slash) if starts_with_windows_drive(after_slash) => after_slash,
        _ => s,
    }
}

fn percent_decode_utf8(input: &str) -> Cow<'_, str> {
    if !input.contains('%') {
        return Cow::Borrowed(input);
    }

    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let decoded = hex_val(bytes[i + 1]).zip(hex_val(bytes[i + 2]));
            if let Some((hi, lo)) = decoded {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }

    match String::from_utf8(out) {
        Ok(decoded) => Cow::Owned(decoded),
        Err(_) => Cow::Borrowed(input),
    }
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn expand_tilde(s: &str) -> String {
    if s == "~" {
        return home_dir().unwrap_or_else(|| "~".to_string());
    }
    let (sep, rest) = if let Some(rest) = s.strip_prefix("~/") {
        ('/', rest)
    } else if let Some(rest) = s.strip_prefix("~\\") {
        ('\\', rest)
    } else {
        return s.to_string();
    };
    let Some(home) = home_dir() else {
        return s.to_string();
    };
    let base = home.trim_end_matches(['/', '\\']);
    format!("{base}{sep}{rest}")
}

fn non_empty_env(name: &str) -> Option<std::ffi::OsString> {
    std::env::var_os(name).filter(|s| !s.is_empty())
}

fn home_dir() -> Option<String> {
    #[cfg(windows)]
    {
        non_empty_env("USERPROFILE")
            .or_else(|| non_empty_env("HOME"))
            .or_else(|| {
                let mut combined = non_empty_env("HOMEDRIVE")?;
                let path = non_empty_env("HOMEPATH")?;
                combined.push(path);
                Some(combined)
            })
            .map(|s| s.to_string_lossy().into_owned())
    }
    #[cfg(not(windows))]
    {
        non_empty_env("HOME")
            .or_else(|| non_empty_env("USERPROFILE"))
            .map(|s| s.to_string_lossy().into_owned())
    }
}

/// Enrich a serde `unknown field` decode failure with a deterministic `Did you mean '<nearest>'?`
/// suggestion (Levenshtein distance <= 2) and the operation's full TypeScript signature.
/// Only computes schemas/signatures on the cold error path.
pub fn enrich_decode_failure(op_name: &str, mut failure: Failure) -> Failure {
    if OperationKind::from_name(op_name) == Some(OperationKind::Info) {
        failure.recovery = "tools.info() takes no arguments (returns runtime/env metadata). To inspect a tool's TypeScript signature, call help(\"<name>\") in JS (e.g. help(\"write\")).".to_string();
        return failure;
    }
    let Some((bad, candidates)) = parse_unknown_field(&failure.message) else {
        return failure;
    };

    let bad_lower = bad.to_ascii_lowercase();
    let best = candidates
        .into_iter()
        .map(|cand| (cand, levenshtein(&bad_lower, &cand.to_ascii_lowercase())))
        .filter(|&(_, dist)| dist <= 2)
        .min_by_key(|&(_, dist)| dist);

    if let Some((nearest, _)) = best {
        if let Some(sig) = lookup_full_ts_signature(op_name) {
            failure.recovery = format!("Did you mean '{nearest}'? Signature: {sig}");
        } else {
            failure.recovery = format!("Did you mean '{nearest}'?");
        }
    }

    failure
}

fn parse_unknown_field(msg: &str) -> Option<(&str, Vec<&str>)> {
    const MARKER: &str = "unknown field `";
    let start = msg.find(MARKER)? + MARKER.len();
    let rest = &msg[start..];
    let end = rest.find('`')?;
    let bad = &rest[..end];
    let after = &rest[end + 1..];

    let mut candidates = Vec::new();
    let mut cursor = after;
    while let Some(open) = cursor.find('`') {
        let inner = &cursor[open + 1..];
        let Some(close) = inner.find('`') else {
            break;
        };
        candidates.push(&inner[..close]);
        cursor = &inner[close + 1..];
    }

    Some((bad, candidates))
}

fn levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    if a.is_empty() {
        return b.len();
    }
    if b.is_empty() {
        return a.len();
    }
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut curr = vec![0; b.len() + 1];
    for (i, &ca) in a.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &cb) in b.iter().enumerate() {
            let cost = usize::from(ca != cb);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b.len()]
}

fn lookup_full_ts_signature(op_name: &str) -> Option<String> {
    crate::catalog::spec_by_name(op_name).map(|spec| spec.full_ts_signature.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Code;
    use crate::operation::Operation;
    use serde_json::json;

    #[test]
    fn read_and_read_many_aliases_and_clamps() {
        let op = Operation::decode(
            "Read",
            json!({ "file_path": "  src/lib.rs:10-20  ", "start_line": 5, "max_lines": 9999, "depth": 9 }),
        )
        .unwrap();
        let Operation::Read(a) = op else {
            panic!("expected Read");
        };
        assert_eq!(a.path, "src/lib.rs:10-20");
        assert_eq!(a.offset.unwrap().get(), 5);
        assert_eq!(a.limit.unwrap().get(), 2000);
        assert_eq!(a.depth.unwrap().get(), 4);

        let op2 = Operation::decode(
            "ReadMany",
            json!({ "files": [" file:///home/user/a%20b.rs#Sym "], "lines": 5000, "depth": 12 }),
        )
        .unwrap();
        let Operation::ReadMany(a2) = op2 else {
            panic!("expected ReadMany");
        };
        assert_eq!(a2.paths.as_ref(), &["/home/user/a b.rs#Sym".to_string()]);
        assert_eq!(a2.limit.unwrap().get(), 2000);
        assert_eq!(a2.depth.unwrap().get(), 4);
    }

    #[test]
    fn glob_and_grep_preserve_path_and_map_aliases() {
        let op = Operation::decode(
            "Glob",
            json!({ "glob": "*.rs", "path": "src", "dir": " /tmp/work " }),
        )
        .unwrap();
        let Operation::Glob(g) = op else {
            panic!("expected Glob");
        };
        assert_eq!(g.pattern, "*.rs");
        assert_eq!(g.path.as_deref(), Some("src"));
        assert_eq!(g.cwd.as_deref(), Some(std::path::Path::new("/tmp/work")));

        let err = Operation::decode(
            "Glob",
            json!({ "pattern": "*.rs", "dir": "/a", "cwd": "/b" }),
        )
        .unwrap_err();
        assert_eq!(err.code, Code::InvalidArguments);

        let op2 = Operation::decode(
            "Grep",
            json!({ "query": "fn main", "path": "src", "dir": "/repo", "include": "*.rs", "context": 100 }),
        )
        .unwrap();
        let Operation::Grep(gr) = op2 else {
            panic!("expected Grep");
        };
        assert_eq!(gr.pattern, "fn main");
        assert_eq!(gr.path.as_deref(), Some("src"));
        assert_eq!(gr.cwd.as_deref(), Some(std::path::Path::new("/repo")));
        assert_eq!(gr.glob.as_deref(), Some("*.rs"));
        assert_eq!(gr.context.unwrap().get(), 25);
    }

    #[test]
    fn shell_timeout_red_line_and_wait_seconds_clamp() {
        let err_int =
            Operation::decode("Shell", json!({ "cmd": "echo hi", "timeout": 5000 })).unwrap_err();
        assert_eq!(err_int.code, Code::InvalidArguments);
        assert!(err_int.message.contains("timeout_seconds"));

        let err_float =
            Operation::decode("Shell", json!({ "cmd": "echo hi", "timeout": 300.5 })).unwrap_err();
        assert_eq!(err_float.code, Code::InvalidArguments);
        assert!(err_float.message.contains("timeout_seconds"));

        let ok_alias =
            Operation::decode("Shell", json!({ "cmd": "echo hi", "timeout": 300 })).unwrap();
        let Operation::Shell(s1) = ok_alias else {
            panic!("expected Shell");
        };
        assert_eq!(s1.command.as_deref(), Some("echo hi"));
        assert_eq!(s1.wait_seconds.unwrap().get(), 300);

        let ok_clamp = Operation::decode(
            "Shell",
            json!({ "command": "echo hi", "wait_seconds": 900 }),
        )
        .unwrap();
        let Operation::Shell(s2) = ok_clamp else {
            panic!("expected Shell");
        };
        assert_eq!(s2.wait_seconds.unwrap().get(), 300);
    }

    #[test]
    fn edit_write_delete_rename_aliases_and_optional_sha() {
        let edit = Operation::decode(
            "Edit",
            json!({
                "file": "a.rs",
                "edits": [{ "old": "foo", "new_text": "bar" }]
            }),
        )
        .unwrap();
        let Operation::Edit(e) = edit else {
            panic!("expected Edit");
        };
        assert_eq!(e.path, "a.rs");
        assert!(e.expected_sha256.is_none());
        let ops = e.edits.unwrap();
        assert_eq!(ops[0].old_string.as_deref(), Some("foo"));
        assert_eq!(ops[0].new_string, "bar");

        let edit_conflict = Operation::decode(
            "Edit",
            json!({
                "path": "a.rs",
                "edits": [{ "old": "a", "old_text": "b", "new": "c" }]
            }),
        )
        .unwrap_err();
        assert_eq!(edit_conflict.code, Code::InvalidArguments);

        let write = Operation::decode(
            "Write",
            json!({ "file_path": "b.rs", "text": "hi", "sha256": "deadbeef" }),
        )
        .unwrap();
        let Operation::Write(w) = write else {
            panic!("expected Write");
        };
        assert_eq!(w.path, "b.rs");
        assert_eq!(w.content, "hi");
        assert_eq!(w.expected_sha256.as_deref(), Some("deadbeef"));

        let del =
            Operation::decode("Delete", json!({ "file": "c.rs", "sha256": "12345678" })).unwrap();
        let Operation::Delete(d) = del else {
            panic!("expected Delete");
        };
        assert_eq!(d.path, "c.rs");
        assert_eq!(d.expected_sha256.as_deref(), Some("12345678"));

        let ren = Operation::decode(
            "Rename",
            json!({ "src": "file:///tmp/old.rs", "dest": "file:///tmp/new.rs", "sha256": "abcdef01" }),
        )
        .unwrap();
        let Operation::Rename(r) = ren else {
            panic!("expected Rename");
        };
        assert_eq!(r.from, "/tmp/old.rs");
        assert_eq!(r.to, "/tmp/new.rs");
        assert_eq!(r.expected_sha256.as_deref(), Some("abcdef01"));
    }

    #[test]
    fn lower_bound_and_type_errors_are_not_silently_fixed() {
        assert!(Operation::decode("Read", json!({ "path": "a.rs", "limit": 0 })).is_err());
        assert!(Operation::decode("Read", json!({ "path": "a.rs", "depth": 0 })).is_err());
        assert!(Operation::decode("Read", json!({ "path": "a.rs", "limit": -5 })).is_err());
        assert!(Operation::decode("Read", json!({ "path": "a.rs", "limit": 2500.5 })).is_err());
    }

    #[test]
    fn clean_path_handles_uris_windows_unc_and_suffixes() {
        assert_eq!(clean_path("  file:///C:/foo/bar.rs  "), "C:/foo/bar.rs");
        assert_eq!(
            clean_path("file:///C%3A/foo/bar.rs:10-20"),
            "C:/foo/bar.rs:10-20"
        );
        assert_eq!(
            clean_path("file:///home/user/a%20b.rs"),
            "/home/user/a b.rs"
        );
        assert_eq!(
            clean_path("file:///home/user/a%20b.rs#MySym"),
            "/home/user/a b.rs#MySym"
        );
        assert_eq!(
            clean_path("file://server/share/a.txt"),
            "//server/share/a.txt"
        );
        // Invalid UTF-8 percent sequence stays intact safely.
        assert_eq!(clean_path("file:///tmp/%FF%FE.txt"), "/tmp/%FF%FE.txt");
    }

    #[test]
    fn unknown_field_suggests_nearest_and_full_signature() {
        let err = Operation::decode("Read", json!({ "path": "a.rs", "limti": 10 })).unwrap_err();
        assert_eq!(err.code, Code::InvalidArguments);
        assert!(
            err.recovery.contains("Did you mean 'limit'?"),
            "unexpected recovery: {}",
            err.recovery
        );
        assert!(
            err.recovery.contains("read("),
            "expected full TS signature in recovery: {}",
            err.recovery
        );

        let upper = Operation::decode("Read", json!({ "path": "a.rs", "LIMIT": 10 })).unwrap_err();
        assert_eq!(upper.code, Code::InvalidArguments);
        assert!(
            upper.recovery.contains("Did you mean 'limit'?"),
            "unexpected recovery for uppercase field: {}",
            upper.recovery
        );

        let far = Operation::decode("Read", json!({ "path": "a.rs", "totally_bogus_xyz": 1 }))
            .unwrap_err();
        assert!(!far.recovery.contains("Did you mean"));
    }

    #[test]
    fn decode_str_normalizes_and_preserves_syntax_errors() {
        let op =
            Operation::decode_str("Read", r#"{"file": " src/lib.rs ", "lines": 5000}"#).unwrap();
        let Operation::Read(a) = op else {
            panic!("expected Read");
        };
        assert_eq!(a.path, "src/lib.rs");
        assert_eq!(a.limit.unwrap().get(), 2000);

        let syntax_err = Operation::decode_str("Read", r#"{"path": }"#).unwrap_err();
        assert_eq!(syntax_err.code, Code::InvalidArguments);
    }

    #[test]
    fn info_unexpected_arguments_points_to_help() {
        let err = Operation::decode("Info", json!({ "tool": "write" })).unwrap_err();
        assert_eq!(err.code, Code::InvalidArguments);
        assert!(
            err.recovery.contains("help(\"write\")")
                && err.recovery.contains("tools.info() takes no arguments"),
            "unexpected Info recovery: {}",
            err.recovery
        );

        let err2 = Operation::decode("Info", json!({ "name": "edit" })).unwrap_err();
        assert_eq!(err2.code, Code::InvalidArguments);
        assert!(err2.recovery.contains("help(\"write\")"));
    }

    #[test]
    fn read_and_read_many_end_line_normalization() {
        // { path, start_line: 10, end_line: 25 } -> offset=10, limit=16
        let op = Operation::decode(
            "Read",
            json!({ "path": "a.rs", "start_line": 10, "end_line": 25 }),
        )
        .unwrap();
        let Operation::Read(r1) = op else {
            panic!("expected Read");
        };
        assert_eq!(r1.offset.unwrap().get(), 10);
        assert_eq!(r1.limit.unwrap().get(), 16);

        // { path, end_line: 20 } -> offset=None (defaults to 1), limit=20
        let op = Operation::decode("Read", json!({ "path": "a.rs", "end_line": 20 })).unwrap();
        let Operation::Read(r2) = op else {
            panic!("expected Read");
        };
        assert!(r2.offset.is_none());
        assert_eq!(r2.limit.unwrap().get(), 20);

        // { path, offset: 5, end_line: 5 } -> offset=5, limit=1
        let op = Operation::decode(
            "Read",
            json!({ "path": "a.rs", "offset": 5, "end_line": 5 }),
        )
        .unwrap();
        let Operation::Read(r3) = op else {
            panic!("expected Read");
        };
        assert_eq!(r3.offset.unwrap().get(), 5);
        assert_eq!(r3.limit.unwrap().get(), 1);

        // Derived limit above 2000 is clamped by clamp_upper_bounds.
        let op = Operation::decode(
            "Read",
            json!({ "path": "a.rs", "offset": 1, "end_line": 5000 }),
        )
        .unwrap();
        let Operation::Read(r4) = op else {
            panic!("expected Read");
        };
        assert_eq!(r4.limit.unwrap().get(), 2000);

        // ReadMany works identically with top-level offset/start_line + end_line.
        let op = Operation::decode(
            "ReadMany",
            json!({ "files": ["a.rs", "b.rs"], "start_line": 3, "end_line": 7 }),
        )
        .unwrap();
        let Operation::ReadMany(rm) = op else {
            panic!("expected ReadMany");
        };
        assert_eq!(rm.offset.unwrap().get(), 3);
        assert_eq!(rm.limit.unwrap().get(), 5);

        // end_line < offset/start_line
        let err = Operation::decode(
            "Read",
            json!({ "path": "a.rs", "start_line": 10, "end_line": 9 }),
        )
        .unwrap_err();
        assert_eq!(err.code, Code::InvalidArguments);
        assert_eq!(
            err.message,
            "end_line (9) must be >= offset/start_line (10)"
        );

        // Conflicts with limit, max_lines, lines
        for limit_key in ["limit", "max_lines", "lines"] {
            let mut body = json!({ "path": "a.rs", "end_line": 20 });
            body[limit_key] = json!(10);
            let err = Operation::decode("Read", body).unwrap_err();
            assert_eq!(err.code, Code::InvalidArguments, "key={limit_key}");
            assert_eq!(
                err.message, "Conflicting arguments: provide either limit or end_line, not both",
                "key={limit_key}"
            );
        }
        let err = Operation::decode(
            "ReadMany",
            json!({ "paths": ["a.rs"], "lines": 10, "end_line": 20 }),
        )
        .unwrap_err();
        assert_eq!(err.code, Code::InvalidArguments);
        assert_eq!(
            err.message,
            "Conflicting arguments: provide either limit or end_line, not both"
        );

        // Invalid end_line values (0, negative, float, string, null, bool)
        for bad in [
            json!(0),
            json!(-5),
            json!(10.0),
            json!(10.5),
            json!("10"),
            json!(null),
            json!(true),
        ] {
            let err =
                Operation::decode("Read", json!({ "path": "a.rs", "end_line": bad })).unwrap_err();
            assert_eq!(err.code, Code::InvalidArguments, "bad end_line={bad}");
        }

        // u64::MAX does not overflow or panic and is clamped to limit 2000.
        let op =
            Operation::decode("Read", json!({ "path": "a.rs", "end_line": u64::MAX })).unwrap();
        let Operation::Read(r_max) = op else {
            panic!("expected Read");
        };
        assert_eq!(r_max.limit.unwrap().get(), 2000);

        // Invalid offset with end_line must error rather than silently defaulting to 1.
        for bad in [json!(0), json!(-1), json!("5"), json!(2.5), json!(null)] {
            let err = Operation::decode(
                "Read",
                json!({ "path": "a.rs", "offset": bad, "end_line": 10 }),
            )
            .unwrap_err();
            assert_eq!(err.code, Code::InvalidArguments, "bad offset={bad}");
        }
    }

    #[test]
    fn shell_timeout_seconds_over_86400_explains_seconds_not_ms() {
        for bad in [json!(120_000), json!(86_401), json!(120_000.0)] {
            let err = Operation::decode(
                "Shell",
                json!({ "command": "echo hi", "timeout_seconds": bad }),
            )
            .unwrap_err();
            assert_eq!(err.code, Code::InvalidArguments);
            assert!(
                err.message.contains("86400") && err.message.contains("not milliseconds"),
                "got: {}",
                err.message
            );
        }
        let ok = Operation::decode(
            "Shell",
            json!({ "command": "echo hi", "timeout_seconds": 86_400 }),
        )
        .unwrap();
        let Operation::Shell(s) = ok else {
            panic!("expected Shell");
        };
        assert_eq!(s.timeout_seconds.unwrap().get(), 86_400);
    }

    #[test]
    fn normalize_stats_counts_aliases_end_line_and_clamps() {
        // Read: file_path -> path, start_line -> offset, end_line -> limit (3 alias_rewrites),
        // derived limit > 2000 & depth > 4 (2 bound_clamps).
        let (op, stats) = Operation::decode_with_stats(
            "Read",
            json!({
                "file_path": "  src/lib.rs  ",
                "start_line": 1,
                "end_line": 5000,
                "depth": 9
            }),
        )
        .unwrap();
        let Operation::Read(r) = op else {
            panic!("expected Read");
        };
        assert_eq!(r.path, "src/lib.rs");
        assert_eq!(r.limit.unwrap().get(), 2000);
        assert_eq!(r.depth.unwrap().get(), 4);
        assert_eq!(
            stats,
            NormalizeStats {
                alias_rewrites: 3,
                bound_clamps: 2,
            }
        );

        // Edit: file -> path, edits[0] old -> old_string, new_text -> new_string.
        let (edit_op, edit_stats) = Operation::decode_str_with_stats(
            "Edit",
            r#"{"file":"a.rs","edits":[{"old":"foo","new_text":"bar"}]}"#,
        )
        .unwrap();
        assert!(matches!(edit_op, Operation::Edit(_)));
        assert_eq!(
            edit_stats,
            NormalizeStats {
                alias_rewrites: 3,
                bound_clamps: 0,
            }
        );

        // Canonical args emit zero stats.
        let (_, zero_stats) =
            normalize_args_with_stats(OperationKind::Grep, json!({ "pattern": "x", "context": 5 }))
                .unwrap();
        assert_eq!(zero_stats, NormalizeStats::default());
    }
}

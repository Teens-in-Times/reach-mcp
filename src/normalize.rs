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
            OperationKind::Glob => dec!(Glob),
            OperationKind::Grep => dec!(Grep),
            OperationKind::Shell => dec!(Shell),
            OperationKind::ProcOpen => dec!(ProcOpen),
            OperationKind::ProcRead => dec!(ProcRead),
            OperationKind::ProcSend => dec!(ProcSend),
            OperationKind::Recover => dec!(Recover),
            OperationKind::Info => dec!(Info),
            OperationKind::Write => dec!(Write),
            OperationKind::Edit => dec!(Edit),
            OperationKind::Delete => dec!(Delete),
            OperationKind::Rename => dec!(Rename),
            OperationKind::ApplyPatch => dec!(ApplyPatch),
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
            OperationKind::Glob => dec!(Glob),
            OperationKind::Grep => dec!(Grep),
            OperationKind::Shell => dec!(Shell),
            OperationKind::ProcOpen => dec!(ProcOpen),
            OperationKind::ProcRead => dec!(ProcRead),
            OperationKind::ProcSend => dec!(ProcSend),
            OperationKind::Recover => dec!(Recover),
            OperationKind::Info => dec!(Info),
            OperationKind::Write => dec!(Write),
            OperationKind::Edit => dec!(Edit),
            OperationKind::Delete => dec!(Delete),
            OperationKind::Rename => dec!(Rename),
            OperationKind::ApplyPatch => dec!(ApplyPatch),
        }
    }
}

/// Normalize raw JSON arguments for a known operation before strict serde deserialization.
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

fn normalize_edit_items(
    edits: &mut [Value],
    prefix: &str,
    stats: &mut NormalizeStats,
) -> Result<()> {
    for (idx, item) in edits.iter_mut().enumerate() {
        let Some(obj) = item.as_object_mut() else {
            continue;
        };
        let ctx = format!("{prefix}[{idx}]");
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
    Ok(())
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
            if map
                .get("timeout_s")
                .or_else(|| map.get("timeout_seconds"))
                .or_else(|| map.get("timeout"))
                .is_some_and(|v| is_number_gt(v, 86_400))
            {
                return Err(Failure::invalid(
                    "`timeout_s` is in seconds with a maximum of 86400 (not milliseconds).",
                ));
            }
            apply_aliases(
                map,
                &[
                    ("command", &["cmd"]),
                    ("timeout_s", &["timeout_seconds", "timeout"]),
                ],
                None,
                stats,
            )?;
        }
        OperationKind::ProcOpen => {
            apply_aliases(map, &[("command", &["cmd"])], None, stats)?;
        }
        OperationKind::ProcRead => {
            apply_aliases(map, &[("id", &["terminal_id", "proc_id"])], None, stats)?;
        }
        OperationKind::ProcSend => {
            apply_aliases(map, &[("id", &["terminal_id", "proc_id"])], None, stats)?;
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
                normalize_edit_items(edits, "edits", stats)?;
            }
            if let Some(Value::Array(files)) = map.get_mut("files") {
                for (fidx, item) in files.iter_mut().enumerate() {
                    let Some(obj) = item.as_object_mut() else {
                        continue;
                    };
                    let ctx = format!("files[{fidx}]");
                    apply_aliases(
                        obj,
                        &[
                            ("path", &["file_path", "file"]),
                            ("old_string", &["old_text", "old"]),
                            ("new_string", &["new_text", "new"]),
                            ("expected_sha256", &["sha256"]),
                        ],
                        Some(&ctx),
                        stats,
                    )?;
                    if let Some(Value::Array(edits)) = obj.get_mut("edits") {
                        let ectx = format!("files[{fidx}].edits");
                        normalize_edit_items(edits, &ectx, stats)?;
                    }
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
        OperationKind::Recover => {
            apply_aliases(map, &[("id", &["source_task_id", "task_id"])], None, stats)?;
        }
        OperationKind::Info | OperationKind::ApplyPatch => {}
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
        OperationKind::Read => {
            clamp_upper_positive_u64(map, "limit", 2000, stats);
            clamp_upper_positive_u64(map, "depth", 4, stats);
        }
        OperationKind::Grep => {
            clamp_upper_positive_u64(map, "context", 25, stats);
        }
        OperationKind::ProcRead | OperationKind::ProcSend => {
            clamp_upper_positive_u64(map, "wait_ms", 300_000, stats);
        }
        OperationKind::Glob
        | OperationKind::Shell
        | OperationKind::ProcOpen
        | OperationKind::Recover
        | OperationKind::Info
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
        | OperationKind::Delete => {
            clean_path_field(map, "path");
            clean_path_field(map, "cwd");
        }
        OperationKind::Edit => {
            clean_path_field(map, "path");
            clean_path_field(map, "cwd");
            if let Some(Value::Array(files)) = map.get_mut("files") {
                for item in files.iter_mut() {
                    if let Some(obj) = item.as_object_mut() {
                        clean_path_field(obj, "path");
                    }
                }
            }
        }
        OperationKind::Rename => {
            clean_path_field(map, "from");
            clean_path_field(map, "to");
            clean_path_field(map, "cwd");
        }
        OperationKind::ApplyPatch
        | OperationKind::Shell
        | OperationKind::ProcOpen
        | OperationKind::Recover => {
            clean_path_field(map, "cwd");
        }
        OperationKind::ProcRead | OperationKind::ProcSend | OperationKind::Info => {}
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

/// Deterministically pre-clean a user-supplied path string while preserving `:LINE`,
/// `:START-END`, and `#Symbol` suffixes.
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
/// suggestion (Levenshtein distance <= 2), falling back to `Expected fields: ...` when distance > 2, plus the full TypeScript signature.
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
        .iter()
        .copied()
        .map(|cand| (cand, levenshtein(&bad_lower, &cand.to_ascii_lowercase())))
        .filter(|&(_, dist)| dist <= 2)
        .min_by_key(|&(_, dist)| dist);

    if let Some((nearest, _)) = best {
        if let Some(sig) = lookup_full_ts_signature(op_name) {
            failure.recovery = format!("Did you mean '{nearest}'? Signature: {sig}");
        } else {
            failure.recovery = format!("Did you mean '{nearest}'?");
        }
    } else if !candidates.is_empty() {
        let expected = candidates.join(", ");
        if let Some(sig) = lookup_full_ts_signature(op_name) {
            failure.recovery = format!("Expected fields: {expected}. Signature: {sig}");
        } else {
            failure.recovery = format!("Expected fields: {expected}.");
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
    fn read_and_sh_aliases_and_clamps() {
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

        let (sh_op, stats) =
            Operation::decode_with_stats("Sh", json!({ "cmd": "echo hi", "timeout_seconds": 120 }))
                .unwrap();
        let Operation::Shell(s) = sh_op else {
            panic!("expected Sh");
        };
        assert_eq!(s.command.as_deref(), Some("echo hi"));
        assert_eq!(s.timeout_s.unwrap().get(), 120);
        assert_eq!(stats.alias_rewrites, 2);

        let err =
            Operation::decode("Sh", json!({ "command": "x", "timeout_s": 90000 })).unwrap_err();
        assert_eq!(err.code, Code::InvalidArguments);
    }

    #[test]
    fn edit_multi_file_aliases_and_path_cleaning() {
        let op = Operation::decode(
            "Edit",
            json!({
                "files": [
                    { "file_path": "  src/a.rs  ", "old_text": "foo", "new_text": "bar" }
                ]
            }),
        )
        .unwrap();
        let Operation::Edit(e) = op else {
            panic!("expected Edit");
        };
        let files = e.files.unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].path, "src/a.rs");
        assert_eq!(files[0].old_string.as_deref(), Some("foo"));
        assert_eq!(files[0].new_string.as_deref(), Some("bar"));
    }

    #[test]
    fn clean_path_handles_file_uris_and_percent_encoding() {
        assert_eq!(
            clean_path(" file:///tmp/hello%20world.rs "),
            "/tmp/hello world.rs"
        );
        assert_eq!(clean_path("file:///C:/Users/dev/a.rs"), "C:/Users/dev/a.rs");
    }

    #[test]
    fn enrich_decode_failure_lists_expected_fields_when_distance_gt_2() {
        let err = Operation::decode("Read", json!({ "completely_wrong_field": true })).unwrap_err();
        assert_eq!(err.code, Code::InvalidArguments);
        assert!(
            err.recovery.contains("Expected fields:"),
            "unexpected recovery hint: {}",
            err.recovery
        );
    }
}

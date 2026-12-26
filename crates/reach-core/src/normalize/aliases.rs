use super::NormalizeStats;
use crate::error::{Failure, Result};
use crate::operation::OperationKind;
use serde_json::{Map, Value};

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

pub(super) fn normalize_aliases(
    kind: OperationKind,
    map: &mut Map<String, Value>,
    stats: &mut NormalizeStats,
) -> Result<()> {
    match kind {
        OperationKind::Read => {
            if let Some(n) = map.get("tail").and_then(|v| v.as_u64())
                && n >= 1
            {
                map.insert("tail".to_owned(), Value::Bool(true));
                if !map.contains_key("limit") {
                    map.insert("limit".to_owned(), Value::Number(n.into()));
                }
            }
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
                ("glob", &["include", "file_glob", "file_pattern"]),
                ("fixed_strings", &["literal"]),
            ],
            None,
            stats,
        )?,
        OperationKind::Shell => {
            normalize_shell_timeout_ms(map, stats)?;
            if map
                .get("timeout_s")
                .or_else(|| map.get("timeout_seconds"))
                .or_else(|| map.get("timeout"))
                .or_else(|| map.get("wait_seconds"))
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
                    ("timeout_s", &["timeout_seconds", "timeout", "wait_seconds"]),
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
        OperationKind::Info
        | OperationKind::ApplyPatch
        | OperationKind::Transfer
        | OperationKind::Git => {}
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

fn normalize_shell_timeout_ms(
    map: &mut Map<String, Value>,
    stats: &mut NormalizeStats,
) -> Result<()> {
    let ms_keys: Vec<&str> = ["timeout_ms", "wait_ms"]
        .into_iter()
        .filter(|k| map.contains_key(*k))
        .collect();
    if ms_keys.is_empty() {
        return Ok(());
    }
    if ms_keys.len() > 1 {
        return Err(Failure::invalid(
            "Conflicting arguments: provide either `timeout_ms` or `wait_ms`, not both.",
        ));
    }
    let ms_key = ms_keys[0];
    for sec_key in ["timeout_s", "timeout_seconds", "timeout", "wait_seconds"] {
        if map.contains_key(sec_key) {
            return Err(Failure::invalid(format!(
                "Conflicting arguments: both `{sec_key}` and `{ms_key}` were provided."
            )));
        }
    }
    let Some(ms) = map.get(ms_key).and_then(Value::as_u64).filter(|&n| n >= 1) else {
        return Err(Failure::invalid(format!(
            "`{ms_key}` must be a positive integer in milliseconds (1..=86400000)."
        )));
    };
    if ms > 86_400_000 {
        return Err(Failure::invalid(format!(
            "`{ms_key}` exceeds the maximum of 86400000 ms (86400 seconds)."
        )));
    }
    map.remove(ms_key);
    let secs = ms.div_ceil(1000).clamp(1, 86_400);
    map.insert("timeout_s".to_owned(), Value::from(secs));
    stats.alias_rewrites += 1;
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

pub(super) fn clamp_upper_bounds(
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
        | OperationKind::Transfer
        | OperationKind::Git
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

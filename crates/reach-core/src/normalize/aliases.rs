use super::NormalizeStats;
use crate::error::{Failure, Result};
use crate::operation::{OperationKind, dialect::DialectKind};
use serde_json::{Map, Value};

fn camel_to_snake(key: &str) -> Option<String> {
    if !key.bytes().any(|b| b.is_ascii_uppercase()) || !key.bytes().any(|b| b.is_ascii_lowercase())
    {
        return None;
    }
    if !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return None;
    }
    let mut out = String::with_capacity(key.len() + 4);
    let bytes = key.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b.is_ascii_uppercase() {
            if i > 0 {
                let prev = bytes[i - 1];
                let next_is_lower = bytes.get(i + 1).is_some_and(|n| n.is_ascii_lowercase());
                if (prev.is_ascii_lowercase()
                    || prev.is_ascii_digit()
                    || (prev.is_ascii_uppercase() && next_is_lower))
                    && !out.ends_with('_')
                {
                    out.push('_');
                }
            }
            out.push(b.to_ascii_lowercase() as char);
        } else {
            out.push(b as char);
        }
    }
    (out != key).then_some(out)
}

fn normalize_camel_case_keys(
    map: &mut Map<String, Value>,
    context: Option<&str>,
    stats: &mut NormalizeStats,
) -> Result<std::collections::HashSet<String>> {
    let rewrites: Vec<(String, String)> = map
        .keys()
        .filter_map(|k| camel_to_snake(k).map(|snake| (k.clone(), snake)))
        .collect();
    let mut rewritten_targets = std::collections::HashSet::new();
    if rewrites.is_empty() {
        return Ok(rewritten_targets);
    }
    let prefix = context.map_or_else(String::new, |c| format!("{c}: "));
    // Prune null-valued camelCase shadow keys when a sibling snake_case or another camelCase key exists.
    let mut filtered_rewrites = Vec::with_capacity(rewrites.len());
    for (camel, snake) in rewrites {
        let camel_is_null = map.get(&camel).is_some_and(Value::is_null);
        let snake_exists = map.contains_key(&snake);
        let snake_is_null = map.get(&snake).is_some_and(Value::is_null);
        if camel_is_null && snake_exists {
            map.remove(&camel);
            continue;
        }
        if !camel_is_null && snake_is_null {
            map.remove(&snake);
        }
        filtered_rewrites.push((camel, snake));
    }
    let mut seen_targets: std::collections::HashMap<String, String> =
        std::collections::HashMap::with_capacity(filtered_rewrites.len());
    let mut active_rewrites = Vec::with_capacity(filtered_rewrites.len());
    for (camel, snake) in filtered_rewrites {
        if let Some(prev_camel) = seen_targets.get(&snake) {
            let prev_is_null = map.get(prev_camel).is_some_and(Value::is_null);
            let cur_is_null = map.get(&camel).is_some_and(Value::is_null);
            if cur_is_null {
                map.remove(&camel);
                continue;
            }
            if prev_is_null {
                map.remove(prev_camel);
                active_rewrites.retain(|(c, _)| c != prev_camel);
                seen_targets.insert(snake.clone(), camel.clone());
                active_rewrites.push((camel, snake));
                continue;
            }
            return Err(Failure::invalid(format!(
                "{prefix}Conflicting arguments: both `{prev_camel}` and `{camel}` normalize to `{snake}`"
            )));
        }
        if map.contains_key(&snake) {
            return Err(Failure::invalid(format!(
                "{prefix}Conflicting arguments: both `{snake}` and `{camel}` were provided"
            )));
        }
        seen_targets.insert(snake.clone(), camel.clone());
        active_rewrites.push((camel, snake));
    }
    for (camel, snake) in active_rewrites {
        if let Some(val) = map.remove(&camel) {
            map.insert(snake.clone(), val);
            rewritten_targets.insert(snake);
            stats.record_alias(&camel);
        }
    }
    Ok(rewritten_targets)
}

fn normalize_edit_items(
    edits: &mut [Value],
    prefix: &str,
    dialect: DialectKind,
    stats: &mut NormalizeStats,
) -> Result<()> {
    for (idx, item) in edits.iter_mut().enumerate() {
        let Some(obj) = item.as_object_mut() else {
            continue;
        };
        let ctx = format!("{prefix}[{idx}]");
        let cc = normalize_camel_case_keys(obj, Some(&ctx), stats)?;
        apply_aliases(
            OperationKind::Edit,
            dialect,
            obj,
            &[
                (
                    "old_string",
                    &["old_text", "old", "target", "search", "target_content"],
                ),
                (
                    "new_string",
                    &[
                        "new_text",
                        "new",
                        "replacement",
                        "replace",
                        "replacement_content",
                    ],
                ),
                ("replace_all", &["allow_multiple"]),
            ],
            Some(&ctx),
            &cc,
            stats,
        )?;
    }
    Ok(())
}

fn grep_type_to_glob(lang: &str) -> Option<&'static str> {
    match lang.trim().to_ascii_lowercase().as_str() {
        "rust" | "rs" => Some("*.rs"),
        "ts" | "typescript" => Some("*.{ts,tsx,mts,cts}"),
        "js" | "javascript" => Some("*.{js,jsx,mjs,cjs}"),
        "py" | "python" => Some("*.py"),
        "go" => Some("*.go"),
        "java" => Some("*.java"),
        "kt" | "kotlin" => Some("*.{kt,kts}"),
        "c" => Some("*.{c,h}"),
        "cpp" | "cxx" | "cc" => Some("*.{cpp,cc,cxx,hpp,hh,hxx,h}"),
        "cs" | "csharp" => Some("*.cs"),
        "rb" | "ruby" => Some("*.rb"),
        "php" => Some("*.php"),
        "swift" => Some("*.swift"),
        "sh" | "shell" | "bash" => Some("*.{sh,bash,zsh}"),
        "ps" | "ps1" | "powershell" | "pwsh" => Some("*.{ps1,psm1,psd1}"),
        "json" => Some("*.json"),
        "yaml" | "yml" => Some("*.{yml,yaml}"),
        "toml" => Some("*.toml"),
        "md" | "markdown" => Some("*.{md,mdx}"),
        "html" | "htm" => Some("*.{html,htm}"),
        "css" => Some("*.css"),
        "scss" => Some("*.scss"),
        "sql" => Some("*.sql"),
        "xml" => Some("*.xml"),
        "proto" | "protobuf" => Some("*.proto"),
        "zig" => Some("*.zig"),
        "lua" => Some("*.lua"),
        "dart" => Some("*.dart"),
        "vue" => Some("*.vue"),
        "svelte" => Some("*.svelte"),
        _ => None,
    }
}

fn normalize_grep_type(
    map: &mut Map<String, Value>,
    camel_rewritten: &std::collections::HashSet<String>,
    stats: &mut NormalizeStats,
) -> Result<()> {
    let Some(raw) = map.get("type") else {
        return Ok(());
    };
    if raw.is_null() {
        map.remove("type");
        return Ok(());
    }
    if map.get("glob").is_some_and(|v| !v.is_null()) {
        return Err(Failure::invalid(
            "Conflicting arguments: both `glob` and `type` were provided",
        ));
    }
    let Some(lang) = raw.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
        return Err(Failure::invalid(
            "`type` must be a non-empty language shorthand string (e.g. `\"rust\"`, `\"ts\"`, `\"py\"`)",
        ));
    };
    let Some(glob) = grep_type_to_glob(lang) else {
        return Err(Failure::invalid(format!(
            "Unknown grep `type` `{lang}`; pass `glob` directly (e.g. `\"*.rs\"`) or use a known type (rust, ts, js, py, go, java, cpp, json, yaml, toml, md)"
        )));
    };
    map.remove("type");
    map.insert("glob".to_owned(), Value::String(glob.to_owned()));
    if !camel_rewritten.contains("type") {
        stats.record_alias("type");
    }
    Ok(())
}

fn normalize_grep_head_limit(
    map: &mut Map<String, Value>,
    camel_rewritten: &std::collections::HashSet<String>,
    stats: &mut NormalizeStats,
) -> Result<()> {
    let Some(raw) = map.get("head_limit") else {
        return Ok(());
    };
    if raw.is_null() {
        map.remove("head_limit");
        return Ok(());
    }
    if map.get("limit").is_some_and(|v| !v.is_null()) {
        return Err(Failure::invalid(
            "Conflicting arguments: both `limit` and `head_limit` were provided",
        ));
    }
    let Some(n) = raw.as_u64() else {
        return Err(Failure::invalid(
            "`head_limit` must be a non-negative integer (0 for max 1000, or 1..=1000)",
        ));
    };
    let mapped = if n == 0 || n > 1000 {
        if n > 1000 {
            stats.record_clamp("limit");
        }
        1000
    } else {
        n
    };
    map.remove("head_limit");
    map.insert("limit".to_owned(), Value::from(mapped));
    if !camel_rewritten.contains("head_limit") {
        stats.record_alias("head_limit");
    }
    Ok(())
}

fn normalize_grep_output_mode(
    map: &mut Map<String, Value>,
    camel_rewritten: &std::collections::HashSet<String>,
    stats: &mut NormalizeStats,
) -> Result<()> {
    let Some(raw) = map.get("output_mode") else {
        return Ok(());
    };
    if raw.is_null() {
        map.remove("output_mode");
        return Ok(());
    }
    if map.get("files_only").is_some_and(|v| !v.is_null()) {
        return Err(Failure::invalid(
            "Conflicting arguments: both `files_only` and `output_mode` were provided",
        ));
    }
    let files_only = match raw.as_str().map(str::trim) {
        Some("files_with_matches") => true,
        Some("content") => false,
        Some("count") => {
            return Err(Failure::invalid(
                "tools.grep does not support `output_mode: \"count\"`; omit `output_mode` (or use `files_only: true`) and read `.matches.length` in JS",
            ));
        }
        _ => {
            return Err(Failure::invalid(
                "invalid grep `output_mode`; expected `\"content\"` or `\"files_with_matches\"` (or pass `files_only: true`/`false`)",
            ));
        }
    };
    map.remove("output_mode");
    map.insert("files_only".to_owned(), Value::Bool(files_only));
    if !camel_rewritten.contains("output_mode") {
        stats.record_alias("output_mode");
    }
    Ok(())
}

fn normalize_grep_line_numbers_flag(
    map: &mut Map<String, Value>,
    stats: &mut NormalizeStats,
) -> Result<()> {
    let Some(raw) = map.get("-n") else {
        return Ok(());
    };
    if raw.is_null() {
        map.remove("-n");
        return Ok(());
    }
    if !raw.is_boolean() {
        return Err(Failure::invalid("`-n` in grep must be a boolean"));
    }
    map.remove("-n");
    stats.record_alias("-n");
    Ok(())
}

#[cfg(test)]
pub(super) fn normalize_aliases(
    kind: OperationKind,
    map: &mut Map<String, Value>,
    stats: &mut NormalizeStats,
) -> Result<()> {
    normalize_aliases_for_dialect(kind, DialectKind::Canonical, map, stats)
}

pub(super) fn normalize_aliases_for_dialect(
    kind: OperationKind,
    dialect: DialectKind,
    map: &mut Map<String, Value>,
    stats: &mut NormalizeStats,
) -> Result<()> {
    let cc = normalize_camel_case_keys(map, None, stats)?;
    match kind {
        OperationKind::Read => {
            if !map.get("start_line").is_some_and(|v| !v.is_null())
                && map.get("offset").and_then(Value::as_u64) == Some(0)
            {
                map.insert("offset".to_owned(), Value::from(1u64));
                stats.record_clamp("offset");
            }
            apply_aliases(
                kind,
                dialect,
                map,
                &[
                    (
                        "path",
                        &["file_path", "file", "target_file", "absolute_path"],
                    ),
                    ("cwd", &["workdir"]),
                    ("offset", &["start_line"]),
                    ("limit", &["max_lines", "lines", "num_lines", "count"]),
                    ("pattern", &["match", "symbol_match"]),
                    ("byte_offset", &["content_offset"]),
                ],
                None,
                &cc,
                stats,
            )?;
            if let Some(n) = map.get("tail").and_then(|v| v.as_u64())
                && n >= 1
            {
                if map.get("limit").is_some_and(|v| !v.is_null())
                    || map.get("end_line").is_some_and(|v| !v.is_null())
                {
                    return Err(Failure::invalid(
                        "Conflicting arguments: provide either numeric `tail` or `limit`/`end_line` (or an alias), not both",
                    ));
                }
                map.remove("end_line");
                map.insert("tail".to_owned(), Value::Bool(true));
                map.insert("limit".to_owned(), Value::Number(n.into()));
            }
            normalize_end_line(dialect, map, &cc, stats)?;
            normalize_read_encoding(map, &cc, stats)?;
        }
        OperationKind::Glob => apply_aliases(
            kind,
            dialect,
            map,
            &[
                ("pattern", &["glob"]),
                (
                    "path",
                    &[
                        "dir",
                        "directory",
                        "root",
                        "search_directory",
                        "search_path",
                        "directory_path",
                    ],
                ),
                ("cwd", &["workdir"]),
            ],
            None,
            &cc,
            stats,
        )?,
        OperationKind::Grep => {
            apply_aliases(
                kind,
                dialect,
                map,
                &[
                    ("pattern", &["query", "regex"]),
                    (
                        "path",
                        &[
                            "dir",
                            "directory",
                            "root",
                            "search_path",
                            "search_directory",
                            "directory_path",
                        ],
                    ),
                    ("cwd", &["workdir"]),
                    ("glob", &["include", "file_glob", "file_pattern"]),
                    ("fixed_strings", &["literal"]),
                    ("case_insensitive", &["ignore_case", "-i"]),
                    ("context", &["context_lines", "-C"]),
                ],
                None,
                &cc,
                stats,
            )?;
            normalize_grep_type(map, &cc, stats)?;
            normalize_grep_head_limit(map, &cc, stats)?;
            if map.get("limit").and_then(Value::as_u64) == Some(0) {
                // Mirror Claude Code `head_limit: 0` ("unlimited") when the model uses `limit: 0`.
                map.insert("limit".to_owned(), Value::from(1000u64));
                stats.record_clamp("limit");
            }
            normalize_grep_output_mode(map, &cc, stats)?;
            normalize_grep_line_numbers_flag(map, stats)?;
        }
        OperationKind::Shell => {
            let command_was_explicit =
                map.get("command").is_some_and(Value::is_array) && !cc.contains("command");
            apply_aliases(
                kind,
                dialect,
                map,
                &[("command", &["cmd", "command_line"]), ("cwd", &["workdir"])],
                None,
                &cc,
                stats,
            )?;
            promote_command_array_to_argv(map, command_was_explicit, stats)?;
            normalize_shell_timeout(dialect, map, &cc, stats)?;
            normalize_shell_compact(map, &cc, stats)?;
        }
        OperationKind::ProcOpen => {
            let command_was_explicit =
                map.get("command").is_some_and(Value::is_array) && !cc.contains("command");
            apply_aliases(
                kind,
                dialect,
                map,
                &[("command", &["cmd", "command_line"]), ("cwd", &["workdir"])],
                None,
                &cc,
                stats,
            )?;
            promote_command_array_to_argv(map, command_was_explicit, stats)?;
            normalize_proc_open_program(map, &cc, stats)?;
        }
        OperationKind::ProcRead => {
            apply_aliases(
                kind,
                dialect,
                map,
                &[
                    (
                        "id",
                        &[
                            "terminal_id",
                            "proc_id",
                            "session_id",
                            "command_id",
                            "task_id",
                        ],
                    ),
                    ("wait_ms", &["yield_time_ms", "timeout_ms"]),
                ],
                None,
                &cc,
                stats,
            )?;
            normalize_shell_compact(map, &cc, stats)?;
        }
        OperationKind::ProcSend => {
            apply_aliases(
                kind,
                dialect,
                map,
                &[
                    (
                        "id",
                        &[
                            "terminal_id",
                            "proc_id",
                            "session_id",
                            "command_id",
                            "task_id",
                        ],
                    ),
                    ("text", &["input", "content", "chars"]),
                    ("wait_ms", &["yield_time_ms", "timeout_ms"]),
                ],
                None,
                &cc,
                stats,
            )?;
        }
        OperationKind::Edit => {
            apply_aliases(
                kind,
                dialect,
                map,
                &[
                    (
                        "path",
                        &["file_path", "file", "target_file", "absolute_path"],
                    ),
                    ("cwd", &["workdir"]),
                    (
                        "old_string",
                        &["old_text", "old", "target", "search", "target_content"],
                    ),
                    (
                        "new_string",
                        &[
                            "new_text",
                            "new",
                            "replacement",
                            "replace",
                            "replacement_content",
                        ],
                    ),
                    ("replace_all", &["allow_multiple"]),
                    ("edits", &["replacement_chunks"]),
                    ("expected_sha256", &["sha256"]),
                ],
                None,
                &cc,
                stats,
            )?;
            if let Some(Value::Array(edits)) = map.get_mut("edits") {
                normalize_edit_items(edits, "edits", dialect, stats)?;
            }
            if let Some(Value::Array(files)) = map.get_mut("files") {
                for (fidx, item) in files.iter_mut().enumerate() {
                    let Some(obj) = item.as_object_mut() else {
                        continue;
                    };
                    let ctx = format!("files[{fidx}]");
                    let fcc = normalize_camel_case_keys(obj, Some(&ctx), stats)?;
                    apply_aliases(
                        kind,
                        dialect,
                        obj,
                        &[
                            (
                                "path",
                                &["file_path", "file", "target_file", "absolute_path"],
                            ),
                            (
                                "old_string",
                                &["old_text", "old", "target", "search", "target_content"],
                            ),
                            (
                                "new_string",
                                &[
                                    "new_text",
                                    "new",
                                    "replacement",
                                    "replace",
                                    "replacement_content",
                                ],
                            ),
                            ("replace_all", &["allow_multiple"]),
                            ("edits", &["replacement_chunks"]),
                            ("expected_sha256", &["sha256"]),
                        ],
                        Some(&ctx),
                        &fcc,
                        stats,
                    )?;
                    if let Some(Value::Array(edits)) = obj.get_mut("edits") {
                        let ectx = format!("files[{fidx}].edits");
                        normalize_edit_items(edits, &ectx, dialect, stats)?;
                    }
                }
            }
        }
        OperationKind::Write => {
            apply_aliases(
                kind,
                dialect,
                map,
                &[
                    (
                        "path",
                        &["file_path", "file", "target_file", "absolute_path"],
                    ),
                    ("cwd", &["workdir"]),
                    ("content", &["text", "code_content"]),
                    ("expected_sha256", &["sha256"]),
                ],
                None,
                &cc,
                stats,
            )?;
            normalize_write_overwrite(map, &cc, stats)?;
        }
        OperationKind::Delete => apply_aliases(
            kind,
            dialect,
            map,
            &[
                (
                    "path",
                    &["file_path", "file", "target_file", "absolute_path"],
                ),
                ("cwd", &["workdir"]),
                ("expected_sha256", &["sha256"]),
            ],
            None,
            &cc,
            stats,
        )?,
        OperationKind::Recover => {
            apply_aliases(
                kind,
                dialect,
                map,
                &[
                    ("id", &["source_task_id", "task_id"]),
                    ("cwd", &["workdir"]),
                ],
                None,
                &cc,
                stats,
            )?;
        }
        OperationKind::Transfer => apply_aliases(
            kind,
            dialect,
            map,
            &[
                (
                    "path",
                    &["file_path", "file", "target_file", "absolute_path"],
                ),
                ("cwd", &["workdir"]),
            ],
            None,
            &cc,
            stats,
        )?,
        OperationKind::Info => {}
    }
    Ok(())
}

fn normalize_write_overwrite(
    map: &mut Map<String, Value>,
    camel_rewritten: &std::collections::HashSet<String>,
    stats: &mut NormalizeStats,
) -> Result<()> {
    let Some(raw) = map.get("overwrite") else {
        return Ok(());
    };
    match raw {
        Value::Null => {
            map.remove("overwrite");
            Ok(())
        }
        Value::Bool(true) => {
            // Silently accept harmless `overwrite: true` (models routinely pass it from other
            // file tools) while keeping strict OCC enforcement completely intact downstream.
            map.remove("overwrite");
            if !camel_rewritten.contains("overwrite") {
                stats.record_alias("overwrite");
            }
            Ok(())
        }
        Value::Bool(false) => Err(Failure::new(
            crate::error::Code::InvalidArguments,
            "tools.write does not support `overwrite: false`",
            "Existing files are already OCC-protected (unread files fail with Conflict); omit `overwrite` or check existence via tools.read first.",
        )),
        _ => Err(Failure::new(
            crate::error::Code::InvalidArguments,
            "tools.write `overwrite` must be a boolean",
            "tools.write uses OCC instead of `overwrite`: read the file first (auto-caches SHA-256) or pass `expected_sha256` from the conflict error.",
        )),
    }
}

fn apply_aliases(
    kind: OperationKind,
    dialect: DialectKind,
    map: &mut Map<String, Value>,
    groups: &[(&str, &[&str])],
    context: Option<&str>,
    camel_rewritten: &std::collections::HashSet<String>,
    stats: &mut NormalizeStats,
) -> Result<()> {
    for &(canonical, aliases) in groups {
        let has_non_null_canonical = map.get(canonical).is_some_and(|v| !v.is_null());
        let non_null_aliases: Vec<&str> = aliases
            .iter()
            .copied()
            .filter(|alias| map.get(*alias).is_some_and(|v| !v.is_null()))
            .collect();
        if has_non_null_canonical || !non_null_aliases.is_empty() {
            for &alias in aliases {
                if map.get(alias).is_some_and(Value::is_null) {
                    map.remove(alias);
                }
            }
            if !non_null_aliases.is_empty() && map.get(canonical).is_some_and(Value::is_null) {
                map.remove(canonical);
            }
        } else {
            // All present keys in this group are `Value::Null`. If multiple synonymous keys are
            // `null`, collapse duplicate null aliases so outer/inner behavior is symmetric while
            // preserving a single `canonical: null` (or single alias -> canonical: null) for serde.
            let canonical_present = map.contains_key(canonical);
            let mut kept_one = canonical_present;
            for &alias in aliases {
                if map.contains_key(alias) {
                    if kept_one {
                        map.remove(alias);
                    } else {
                        kept_one = true;
                    }
                }
            }
        }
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
            if !camel_rewritten.contains(alias) {
                stats.record_key_for_dialect(kind, dialect, alias);
            }
        }
    }
    Ok(())
}

fn promote_command_array_to_argv(
    map: &mut Map<String, Value>,
    command_was_explicit: bool,
    stats: &mut NormalizeStats,
) -> Result<()> {
    let Some(raw) = map.get("command") else {
        return Ok(());
    };
    if !raw.is_array() {
        return Ok(());
    }
    if map.get("argv").is_some_and(|v| !v.is_null()) {
        return Err(Failure::invalid(
            "Conflicting arguments: both `command` and `argv` were provided",
        ));
    }
    if let Some(arr) = map.remove("command") {
        map.insert("argv".to_owned(), arr);
        if command_was_explicit {
            stats.record_alias("command");
        }
    }
    Ok(())
}

fn normalize_shell_timeout(
    dialect: DialectKind,
    map: &mut Map<String, Value>,
    camel_rewritten: &std::collections::HashSet<String>,
    stats: &mut NormalizeStats,
) -> Result<()> {
    // Strip explicit JSON `null` timeout keys (matching `Option<Number>` nullability).
    for key in [
        "timeout_ms",
        "wait_ms",
        "timeout_s",
        "timeout_seconds",
        "timeout",
        "wait_seconds",
    ] {
        if map.get(key).is_some_and(Value::is_null) {
            map.remove(key);
        }
    }
    let ms_keys: Vec<&str> = ["timeout_ms", "wait_ms", "timeout"]
        .into_iter()
        .filter(|k| map.contains_key(*k))
        .collect();
    let sec_keys: Vec<&str> = ["timeout_s", "timeout_seconds", "wait_seconds"]
        .into_iter()
        .filter(|k| map.contains_key(*k))
        .collect();
    if ms_keys.len() > 1 {
        return Err(Failure::invalid(format!(
            "Conflicting arguments: multiple millisecond timeout keys were provided (`{}` and `{}`)",
            ms_keys[0], ms_keys[1]
        )));
    }
    if sec_keys.len() > 1 {
        return Err(Failure::invalid(format!(
            "Conflicting arguments: multiple aliases for `timeout_ms` were provided (`{}` and `{}`)",
            sec_keys[0], sec_keys[1]
        )));
    }
    if let (Some(&ms_key), Some(&sec_key)) = (ms_keys.first(), sec_keys.first()) {
        return Err(Failure::invalid(format!(
            "Conflicting arguments: both `{sec_key}` and `{ms_key}` were provided."
        )));
    }
    if let Some(&ms_key) = ms_keys.first() {
        let Some(ms) = map.get(ms_key).and_then(Value::as_u64).filter(|&n| n >= 1) else {
            return Err(Failure::invalid(format!(
                "`{ms_key}` must be a positive integer in milliseconds (1..=86400000)."
            )));
        };
        if ms_key == "timeout" && ms < 100 {
            let ms_hint = if dialect
                .overlay()
                .inner_param(OperationKind::Shell, "timeout_ms")
                == "timeout"
            {
                format!(
                    "pass milliseconds via `timeout` (e.g. {})",
                    ms.saturating_mul(1_000)
                )
            } else {
                format!(
                    "pass `timeout_ms` (e.g. {}) for milliseconds",
                    ms.saturating_mul(1_000)
                )
            };
            return Err(Failure::invalid(format!(
                "`timeout` is in milliseconds (>= 100 ms, got {ms}); {ms_hint} or `timeout_s` (e.g. {ms}) for seconds."
            )));
        }
        if ms > 86_400_000 {
            return Err(Failure::invalid(format!(
                "`{ms_key}` exceeds the maximum of 86400000 ms (86400 seconds)."
            )));
        }
        if ms_key != "timeout_ms" {
            map.remove(ms_key);
            map.insert("timeout_ms".to_owned(), Value::from(ms));
            if !camel_rewritten.contains(ms_key) {
                stats.record_key_for_dialect(OperationKind::Shell, dialect, ms_key);
            }
        }
        return Ok(());
    }
    if let Some(&sec_key) = sec_keys.first() {
        if map.get(sec_key).is_some_and(|v| is_number_gt(v, 86_400)) {
            return Err(Failure::invalid(format!(
                "`{sec_key}` is in seconds with a maximum of 86400 (pass milliseconds via `timeout_ms`)."
            )));
        }
        let Some(secs) = map.get(sec_key).and_then(Value::as_u64).filter(|&n| n >= 1) else {
            return Err(Failure::invalid(format!(
                "`{sec_key}` must be a positive integer in seconds (1..=86400)."
            )));
        };
        map.remove(sec_key);
        map.insert(
            "timeout_ms".to_owned(),
            Value::from(secs.saturating_mul(1_000)),
        );
        if !camel_rewritten.contains(sec_key) {
            stats.record_alias(sec_key);
        }
    }
    Ok(())
}

fn normalize_shell_compact(
    map: &mut Map<String, Value>,
    camel_rewritten: &std::collections::HashSet<String>,
    stats: &mut NormalizeStats,
) -> Result<()> {
    let Some(raw) = map.get("compact") else {
        return Ok(());
    };
    if raw.is_null() || raw.is_boolean() {
        return Ok(());
    }
    let Some(s) = raw.as_str() else {
        return Err(Failure::invalid(
            "invalid sh `compact` value; expected boolean (`true`/`false`) or `'auto'`/`'off'`",
        ));
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        map.remove("compact");
    } else if trimmed.eq_ignore_ascii_case("auto") {
        map.insert("compact".to_owned(), Value::Bool(true));
        if !camel_rewritten.contains("compact") {
            stats.record_alias("compact");
        }
    } else if trimmed.eq_ignore_ascii_case("off") {
        map.insert("compact".to_owned(), Value::Bool(false));
        if !camel_rewritten.contains("compact") {
            stats.record_alias("compact");
        }
    } else {
        return Err(Failure::invalid(format!(
            "invalid sh `compact` value '{trimmed}'; expected boolean (`true`/`false`) or `'auto'`/`'off'`"
        )));
    }
    Ok(())
}

fn normalize_end_line(
    dialect: DialectKind,
    map: &mut Map<String, Value>,
    camel_rewritten: &std::collections::HashSet<String>,
    stats: &mut NormalizeStats,
) -> Result<()> {
    let Some(end_val) = map.get("end_line") else {
        return Ok(());
    };
    if end_val.is_null() {
        map.remove("end_line");
        return Ok(());
    }
    if map.get("limit").is_some_and(|v| !v.is_null()) {
        return Err(Failure::invalid(
            "Conflicting arguments: provide either limit or end_line, not both",
        ));
    }
    let Some(end_line) = end_val.as_u64().filter(|&n| n >= 1) else {
        return Err(Failure::invalid(
            "`end_line` must be a positive integer (>= 1)",
        ));
    };
    if map.get("offset").is_some_and(Value::is_null) {
        map.remove("offset");
    }
    let start_key = dialect.overlay().inner_param(OperationKind::Read, "offset");
    let start = match map.get("offset") {
        None => 1,
        Some(v) => match v.as_u64().filter(|&n| n >= 1) {
            Some(n) => n,
            None => {
                return Err(Failure::invalid(format!(
                    "`{start_key}` must be a positive integer (>= 1) when used with `end_line`"
                )));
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
    if !camel_rewritten.contains("end_line") {
        stats.record_key_for_dialect(OperationKind::Read, dialect, "end_line");
    }
    Ok(())
}

fn normalize_read_encoding(
    map: &mut Map<String, Value>,
    camel_rewritten: &std::collections::HashSet<String>,
    stats: &mut NormalizeStats,
) -> Result<()> {
    let Some(raw) = map.get("encoding") else {
        return Ok(());
    };
    if raw.is_null() {
        map.remove("encoding");
        return Ok(());
    }
    let Some(s) = raw.as_str() else {
        return Err(Failure::invalid("`encoding` must be 'utf-8' or 'base64'"));
    };
    let enc = s.trim();
    if enc.is_empty() || enc.eq_ignore_ascii_case("utf-8") || enc.eq_ignore_ascii_case("utf8") {
        map.remove("encoding");
        if !camel_rewritten.contains("encoding") {
            stats.record_alias("encoding");
        }
        return Ok(());
    }
    if enc.eq_ignore_ascii_case("base64") {
        map.remove("encoding");
        map.insert("binary".to_owned(), Value::Bool(true));
        if !camel_rewritten.contains("encoding") {
            stats.record_alias("encoding");
        }
        return Ok(());
    }
    Err(Failure::invalid(format!(
        "unsupported encoding '{enc}'; expected 'utf-8' or 'base64'"
    )))
}

fn normalize_proc_open_program(
    map: &mut Map<String, Value>,
    camel_rewritten: &std::collections::HashSet<String>,
    stats: &mut NormalizeStats,
) -> Result<()> {
    if let Some(args_val) = map.get("args")
        && !args_val.is_null()
        && !args_val.is_array()
    {
        return Err(Failure::invalid(
            "`args` in proc_open must be an array of strings",
        ));
    }
    let has_non_empty_args = map
        .get("args")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty());
    let has_program = map.get("program").is_some_and(|v| !v.is_null());
    if has_non_empty_args && !has_program {
        return Err(Failure::invalid("`args` requires `program` in proc_open"));
    }
    if !has_program {
        map.remove("program");
        map.remove("args");
        return Ok(());
    }
    if map.get("command").is_some_and(|v| !v.is_null())
        || map.get("argv").is_some_and(|v| !v.is_null())
    {
        return Err(Failure::invalid(
            "Provide only one of `command`, `argv`, or `program`",
        ));
    }
    let Some(Value::String(prog)) = map.remove("program") else {
        return Err(Failure::invalid("`program` in proc_open must be a string"));
    };
    let mut argv = Vec::new();
    argv.push(Value::String(prog));
    if let Some(args_val) = map.remove("args")
        && let Value::Array(items) = args_val
    {
        for item in items {
            if !item.is_string() {
                return Err(Failure::invalid(
                    "`args` in proc_open must be an array of strings",
                ));
            }
            argv.push(item);
        }
    }
    map.insert("argv".to_owned(), Value::Array(argv));
    if !camel_rewritten.contains("program") {
        stats.record_alias("program");
    }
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
        OperationKind::Glob => {
            clamp_upper_positive_u64(map, "limit", 2000, stats);
        }
        OperationKind::Grep => {
            clamp_upper_positive_u64(map, "context", 25, stats);
            clamp_upper_positive_u64(map, "max_per_file", 500, stats);
            clamp_upper_positive_u64(map, "limit", 1000, stats);
        }
        OperationKind::Transfer => {
            clamp_upper_positive_u64(map, "ttl_s", 900, stats);
        }
        OperationKind::ProcRead | OperationKind::ProcSend => {
            clamp_upper_positive_u64(map, "wait_ms", 300_000, stats);
        }
        OperationKind::Shell
        | OperationKind::ProcOpen
        | OperationKind::Recover
        | OperationKind::Info
        | OperationKind::Write
        | OperationKind::Edit
        | OperationKind::Delete => {}
    }
}

fn clamp_upper_positive_u64(
    map: &mut Map<String, Value>,
    key: &'static str,
    max: u64,
    stats: &mut NormalizeStats,
) {
    let Some(val) = map.get_mut(key) else {
        return;
    };
    if val.as_u64().is_some_and(|n| n > max) {
        *val = Value::from(max);
        stats.record_clamp(key);
    }
}

#[cfg(test)]
mod r3_fix_e_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn read_numeric_tail_conflicts_clearly_with_end_line() {
        let mut map = json!({ "path": "a.rs", "tail": 10, "end_line": 20 })
            .as_object()
            .cloned()
            .expect("object");
        let mut stats = NormalizeStats::default();
        let err = normalize_aliases(OperationKind::Read, &mut map, &mut stats)
            .expect_err("should reject tail + end_line");
        assert!(err.message.contains("tail"), "{}", err.message);
        assert!(err.message.contains("end_line"), "{}", err.message);
    }

    #[test]
    fn grep_dir_maps_to_path_and_legacy_read_proc_open_aliases_normalize() {
        let mut grep_map = json!({ "pattern": "main", "dir": "src" })
            .as_object()
            .cloned()
            .expect("object");
        let mut stats = NormalizeStats::default();
        normalize_aliases(OperationKind::Grep, &mut grep_map, &mut stats).expect("grep dir");
        assert_eq!(grep_map.get("path"), Some(&json!("src")));
        assert!(!grep_map.contains_key("cwd"));

        let mut read_map = json!({ "path": "a.bin", "encoding": "base64" })
            .as_object()
            .cloned()
            .expect("object");
        normalize_aliases(OperationKind::Read, &mut read_map, &mut stats).expect("read encoding");
        assert_eq!(read_map.get("binary"), Some(&json!(true)));
        assert!(!read_map.contains_key("encoding"));

        let mut open_map = json!({ "program": "python", "args": ["-i"] })
            .as_object()
            .cloned()
            .expect("object");
        normalize_aliases(OperationKind::ProcOpen, &mut open_map, &mut stats).expect("proc_open");
        assert_eq!(open_map.get("argv"), Some(&json!(["python", "-i"])));
        assert!(!open_map.contains_key("program"));
        assert!(!open_map.contains_key("args"));
    }
}

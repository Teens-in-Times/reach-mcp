// Adapted in part from QwinkleTee/fastsh (MIT License)
//! Draft resume patch decoding, single-file multi-hunk precheck, and recovery error formatting.

use super::super::{
    apply::{apply_line_range_edit, merge_matched_by, parse_op_line_range, validate_symbol_arg},
    batch::{combine_edit_diagnostics, push_or_fail, tag_err},
    matching::{apply_scoped_single_edit, apply_single_edit},
};
use crate::{
    changes,
    error::{Code, Failure, Result},
    operation::EditOp,
};
use std::{
    collections::{HashMap, HashSet},
    path::Path,
};

fn draft_camel_to_snake(key: &str) -> Option<String> {
    if !key.bytes().any(|b| b.is_ascii_uppercase())
        || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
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

fn normalize_draft_patch_op(val: &serde_json::Value, label: &str) -> Result<serde_json::Value> {
    let Some(obj) = val.as_object() else {
        return Ok(val.clone());
    };
    let mut map = obj.clone();
    let camel_rewrites: Vec<(String, String)> = map
        .keys()
        .filter_map(|k| draft_camel_to_snake(k).map(|s| (k.clone(), s)))
        .collect();
    let mut seen_targets: HashMap<String, String> = HashMap::with_capacity(camel_rewrites.len());
    for (camel, snake) in &camel_rewrites {
        if let Some(prev_camel) = seen_targets.get(snake) {
            return Err(Failure::invalid(format!(
                "{label}: Conflicting arguments: both `{prev_camel}` and `{camel}` normalize to `{snake}`"
            )));
        }
        if map.contains_key(snake) {
            return Err(Failure::invalid(format!(
                "{label}: Conflicting arguments: both `{snake}` and `{camel}` were provided"
            )));
        }
        seen_targets.insert(snake.clone(), camel.clone());
    }
    for (camel, snake) in camel_rewrites {
        if let Some(v) = map.remove(&camel) {
            map.insert(snake, v);
        }
    }
    for &(canonical, aliases) in &[
        ("old_string", &["old_text", "old", "target", "search"][..]),
        (
            "new_string",
            &["new_text", "new", "replacement", "replace"][..],
        ),
    ] {
        let has_canonical = map.contains_key(canonical);
        let present: Vec<&str> = aliases
            .iter()
            .copied()
            .filter(|a| map.contains_key(*a))
            .collect();
        if present.is_empty() {
            continue;
        }
        if has_canonical {
            return Err(Failure::invalid(format!(
                "{label}: Conflicting arguments: both `{canonical}` and its alias `{}` were provided",
                present[0]
            )));
        }
        if present.len() > 1 {
            return Err(Failure::invalid(format!(
                "{label}: Conflicting arguments: multiple aliases for `{canonical}` were provided (`{}` and `{}`)",
                present[0], present[1]
            )));
        }
        if let Some(v) = map.remove(present[0]) {
            map.insert(canonical.to_owned(), v);
        }
    }
    Ok(serde_json::Value::Object(map))
}

/// Parse `patch` for draft resume: accepts either an object map `{ "16": EditOp }`
/// or an array `[{ "index": 16, ...EditOp }]`.
pub fn parse_draft_patch(
    raw: &serde_json::Value,
    edits_len: usize,
) -> Result<Vec<(usize, EditOp)>> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    match raw {
        serde_json::Value::Object(map) => {
            if map.is_empty() {
                return Err(Failure::invalid("`patch` object must not be empty"));
            }
            for (k, v) in map {
                let idx: usize = k.parse().map_err(|_| {
                    Failure::invalid(format!(
                        "Invalid patch index key `{k}` (expected 0-based integer)"
                    ))
                })?;
                if idx >= edits_len {
                    return Err(Failure::invalid(format!(
                        "Patch index {idx} out of bounds (draft has {edits_len} edits)"
                    )));
                }
                if !seen.insert(idx) {
                    return Err(Failure::invalid(format!("Duplicate patch index {idx}")));
                }
                let normalized = normalize_draft_patch_op(v, &format!("patch[{idx}]"))?;
                let op: EditOp = serde_json::from_value(normalized).map_err(|e| {
                    Failure::invalid(format!("Invalid edit op at patch[{idx}]: {e}"))
                })?;
                out.push((idx, op));
            }
        }
        serde_json::Value::Array(items) => {
            if items.is_empty() {
                return Err(Failure::invalid("`patch` array must not be empty"));
            }
            for (pos, item) in items.iter().enumerate() {
                let Some(obj) = item.as_object() else {
                    return Err(Failure::invalid(format!(
                        "patch[{pos}] must be an object with `index` and EditOp fields"
                    )));
                };
                let idx_val = obj.get("index").and_then(|v| v.as_u64()).ok_or_else(|| {
                    Failure::invalid(format!("patch[{pos}] requires integer `index`"))
                })?;
                let idx = usize::try_from(idx_val)
                    .map_err(|_| Failure::invalid(format!("patch[{pos}] index out of range")))?;
                if idx >= edits_len {
                    return Err(Failure::invalid(format!(
                        "Patch index {idx} out of bounds (draft has {edits_len} edits)"
                    )));
                }
                if !seen.insert(idx) {
                    return Err(Failure::invalid(format!("Duplicate patch index {idx}")));
                }
                let mut op_obj = obj.clone();
                op_obj.remove("index");
                let normalized = normalize_draft_patch_op(
                    &serde_json::Value::Object(op_obj),
                    &format!("patch[{pos}] (index {idx})"),
                )?;
                let op: EditOp = serde_json::from_value(normalized).map_err(|e| {
                    Failure::invalid(format!(
                        "Invalid edit op at patch[{pos}] (index {idx}): {e}"
                    ))
                })?;
                out.push((idx, op));
            }
        }
        _ => {
            return Err(Failure::invalid(
                "`patch` must be an object map `{ \"<idx>\": EditOp }` or array `[{ index, ...EditOp }]`",
            ));
        }
    }
    out.sort_by_key(|(idx, _)| *idx);
    Ok(out)
}

pub enum StagedPrecheck {
    Ready {
        after_bytes: Vec<u8>,
        matched_by: Option<String>,
    },
    Partial {
        succeeded: Vec<usize>,
        failed: Vec<(usize, Failure)>,
    },
}

/// Precheck a single-file multi-hunk edit list, reporting either ready bytes or exact
/// succeeded vs failed hunk indices with closest-line context snippets for every failed hunk.
pub fn precheck_single_file_edits(
    path: &Path,
    display_label: &str,
    before_bytes: &[u8],
    edits: &[EditOp],
    default_replace_all: bool,
) -> Result<StagedPrecheck> {
    let (body_cow, detected_enc) =
        super::super::apply::decode_editable_source(display_label, before_bytes)?;
    let mut current = body_cow.into_owned();
    let mut matched_by: Option<&'static str> = None;
    let mut succeeded = Vec::new();
    let mut failed = Vec::new();
    let mut diagnostics = Vec::new();

    for (idx, op) in edits.iter().enumerate() {
        let op_range = op.start_line.is_some() || op.end_line.is_some();
        let step: Result<(String, Option<&'static str>)> = match (
            &op.old_string,
            op_range,
            op.symbol.as_deref(),
        ) {
            (Some(old), false, None) => apply_single_edit(
                path,
                &current,
                old,
                &op.new_string,
                op.replace_all || default_replace_all,
                before_bytes,
            )
            .map_err(|err| tag_err(display_label, err, Some(idx))),
            (Some(old), true, None) => {
                parse_op_line_range(op, display_label, idx).and_then(|(s, e)| {
                    apply_scoped_single_edit(
                        path,
                        &current,
                        old,
                        &op.new_string,
                        s,
                        e,
                        op.replace_all || default_replace_all,
                        before_bytes,
                    )
                    .map_err(|err| tag_err(display_label, err, Some(idx)))
                })
            }
            (None, true, None) => parse_op_line_range(op, display_label, idx).and_then(|(s, e)| {
                apply_line_range_edit(&current, s, e, &op.new_string)
                    .map(|next| (next, None))
                    .map_err(|err| tag_err(display_label, err, Some(idx)))
            }),
            (None, false, Some(sym)) => (|| {
                let query =
                    validate_symbol_arg(sym, false, false, op.replace_all || default_replace_all)
                        .map_err(|err| tag_err(display_label, err, Some(idx)))?;
                let parsed = crate::outline::extract(path, &current)
                    .map_err(|err| tag_err(display_label, err, Some(idx)))?;
                let (s, e) = crate::outline::resolve_symbol_in(path, &current, &parsed, query)
                    .map_err(|err| tag_err(display_label, err, Some(idx)))?;
                apply_line_range_edit(&current, s, e, &op.new_string)
                    .map(|next| (next, None))
                    .map_err(|err| tag_err(display_label, err, Some(idx)))
            })(),
            _ => Err(tag_err(
                display_label,
                Failure::invalid(
                    "Each edit op requires exactly one of `old_string`, `start_line`, or `symbol`",
                ),
                Some(idx),
            )),
        };
        match step {
            Ok((next, mb)) => {
                if next.len() > changes::MAX_FILE {
                    let err = tag_err(
                        display_label,
                        Failure::invalid("Result exceeds 16 MiB"),
                        Some(idx),
                    );
                    push_or_fail(&mut diagnostics, err.clone())?;
                    failed.push((idx, err));
                    continue;
                }
                if !detected_enc.source.is_utf8_family()
                    && let Err(enc_err) =
                        crate::util::encoding::encode_text_with(&next, detected_enc)
                {
                    let err = tag_err(
                        display_label,
                        super::super::apply::encoding_failure(enc_err),
                        Some(idx),
                    );
                    push_or_fail(&mut diagnostics, err.clone())?;
                    failed.push((idx, err));
                    continue;
                }
                matched_by = merge_matched_by(matched_by, mb);
                current = next;
                succeeded.push(idx);
            }
            Err(err) => {
                push_or_fail(&mut diagnostics, err.clone())?;
                failed.push((idx, err));
            }
        }
    }

    if failed.is_empty() {
        let out = super::super::apply::encode_edited_body(display_label, &current, detected_enc)?;
        Ok(StagedPrecheck::Ready {
            after_bytes: out,
            matched_by: matched_by.map(str::to_owned),
        })
    } else if !succeeded.is_empty() && edits.len() >= 2 {
        Ok(StagedPrecheck::Partial { succeeded, failed })
    } else {
        Err(combine_edit_diagnostics(diagnostics))
    }
}

fn format_index_ranges(indices: &[usize]) -> String {
    if indices.is_empty() {
        return String::new();
    }
    let mut parts = Vec::new();
    let mut start = indices[0];
    let mut prev = indices[0];
    for &idx in &indices[1..] {
        if idx == prev + 1 {
            prev = idx;
        } else {
            parts.push(if start == prev {
                format!("{start}")
            } else {
                format!("{start}..{prev}")
            });
            start = idx;
            prev = idx;
        }
    }
    parts.push(if start == prev {
        format!("{start}")
    } else {
        format!("{start}..{prev}")
    });
    format!("edits[{}]", parts.join(", "))
}

pub fn format_staged_draft_error(
    draft_id: &str,
    base_sha256: &str,
    total_edits: usize,
    succeeded: &[usize],
    failed: &[(usize, Failure)],
) -> Failure {
    let primary_code = failed
        .iter()
        .find(|(_, e)| e.code == Code::Conflict)
        .or_else(|| failed.iter().find(|(_, e)| e.code == Code::AmbiguousMatch))
        .or_else(|| failed.first())
        .map_or(Code::Conflict, |(_, e)| e.code);
    let short_sha = changes::short_hash(base_sha256);
    let mut msg = format!(
        "Partial multi-hunk edit staged as draft_id=\"{draft_id}\" (TTL 5m, base_sha256={short_sha}; no files were modified):\nStaged ({}/{total_edits}): {}\nFailed ({}/{total_edits}):",
        succeeded.len(),
        format_index_ranges(succeeded),
        failed.len(),
    );
    for (idx, err) in failed.iter().take(8) {
        msg.push_str(&format!(
            "\n  - edits[{idx}] [{}]: {}",
            err.code.as_str(),
            err.message
        ));
        if !err.recovery.is_empty() && !err.message.contains(&err.recovery) {
            msg.push_str(&format!("\n    {}", err.recovery));
        }
    }
    let first_failed = failed.first().map_or(0, |(idx, _)| *idx);
    let recovery = format!(
        "Resume without resending matched hunks: tools.edit({{ draft_id: \"{draft_id}\", patch: {{ {first_failed}: {{ old_string: \"...\", new_string: \"...\" }} }} }})"
    );
    Failure::new(primary_code, msg, recovery)
}

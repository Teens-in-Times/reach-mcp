//! 5-minute TTL multi-hunk `edit` draft staging, patch decoding, and recovery formatting.
use super::batch::{
    apply_line_range_edit, combine_edit_diagnostics, parse_op_line_range, push_or_fail, tag_err,
    validate_symbol_arg,
};
use super::matching::apply_single_edit;
use crate::{
    changes,
    error::{Code, Failure, Result},
    operation::EditOp,
};
use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant},
};
use uuid::Uuid;

pub const MAX_EDIT_DRAFTS: usize = 32;
pub const MAX_EDIT_DRAFT_BYTES: usize = 2 * 1024 * 1024;
pub const EDIT_DRAFT_TTL: Duration = Duration::from_secs(300);

#[derive(Clone, Debug)]
pub struct StagedEditDraft {
    pub owner: String,
    pub path: PathBuf,
    pub display_path: String,
    pub base_sha256: String,
    pub edits: Vec<EditOp>,
    pub replace_all: bool,
    pub expires_at: Instant,
    pub last_used: Instant,
    pub mem_bytes: usize,
}

#[derive(Default)]
pub struct EditDraftStore {
    inner: Mutex<HashMap<String, StagedEditDraft>>,
}

fn estimate_edits_bytes(path: &Path, display_path: &str, edits: &[EditOp]) -> usize {
    let mut total = path.as_os_str().len() + display_path.len() + 128;
    for op in edits {
        total = total
            .saturating_add(op.old_string.as_ref().map_or(0, String::len))
            .saturating_add(op.new_string.len())
            .saturating_add(op.symbol.as_ref().map_or(0, String::len))
            .saturating_add(64);
    }
    total
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpdateDraftOutcome {
    Updated,
    Missing,
    TooLarge,
}

impl EditDraftStore {
    fn prune_expired(map: &mut HashMap<String, StagedEditDraft>, now: Instant) {
        map.retain(|_, d| d.expires_at > now);
    }

    pub fn stage(
        &self,
        owner: &str,
        path: PathBuf,
        display_path: String,
        base_sha256: String,
        edits: Vec<EditOp>,
        replace_all: bool,
    ) -> Option<String> {
        let mem_bytes = estimate_edits_bytes(&path, &display_path, &edits);
        if mem_bytes > MAX_EDIT_DRAFT_BYTES {
            return None;
        }
        let now = Instant::now();
        let draft = StagedEditDraft {
            owner: owner.to_owned(),
            path,
            display_path,
            base_sha256,
            edits,
            replace_all,
            expires_at: now + EDIT_DRAFT_TTL,
            last_used: now,
            mem_bytes,
        };
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::prune_expired(&mut map, now);
        while map.len() >= MAX_EDIT_DRAFTS {
            let Some(victim) = map
                .iter()
                .min_by_key(|(_, d)| d.last_used)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            map.remove(&victim);
        }
        let mut draft_id = format!("ed_{}", &Uuid::new_v4().simple().to_string()[..6]);
        for _ in 0..64 {
            if !map.contains_key(&draft_id) {
                break;
            }
            draft_id = format!("ed_{}", &Uuid::new_v4().simple().to_string()[..6]);
        }
        if map.contains_key(&draft_id) {
            draft_id = format!("ed_{}", &Uuid::new_v4().simple().to_string()[..12]);
        }
        map.insert(draft_id.clone(), draft);
        Some(draft_id)
    }

    pub fn resolve_draft_id(&self, owner: &str, requested: Option<&str>) -> Result<String> {
        let trimmed = requested.map(str::trim).unwrap_or("");
        if !trimmed.is_empty() && trimmed != "last" {
            return Ok(trimmed.to_owned());
        }
        let now = Instant::now();
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::prune_expired(&mut map, now);
        let mut owned: Vec<String> = map
            .iter()
            .filter(|(_, d)| d.owner == owner)
            .map(|(k, _)| k.clone())
            .collect();
        owned.sort();
        match owned.len() {
            1 => Ok(owned.remove(0)),
            0 => Err(Failure::new(
                Code::NotFound,
                "No active edit draft found for this principal (TTL 5m)",
                "Send a complete `tools.edit` call with `path` and `edits`.",
            )),
            _ => Err(Failure::invalid(format!(
                "Multiple active edit drafts exist ({}); pass `draft_id` explicitly",
                owned.join(", ")
            ))),
        }
    }

    pub fn get_owned(&self, owner: &str, draft_id: &str, touch: bool) -> Result<StagedEditDraft> {
        let now = Instant::now();
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::prune_expired(&mut map, now);
        let Some(draft) = map.get_mut(draft_id) else {
            return Err(draft_missing_err(draft_id));
        };
        if draft.owner != owner {
            return Err(draft_missing_err(draft_id));
        }
        if touch {
            draft.last_used = now;
        }
        Ok(draft.clone())
    }

    pub fn update_owned_outcome(
        &self,
        owner: &str,
        draft_id: &str,
        edits: Vec<EditOp>,
    ) -> UpdateDraftOutcome {
        let now = Instant::now();
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::prune_expired(&mut map, now);
        let Some(draft) = map.get_mut(draft_id) else {
            return UpdateDraftOutcome::Missing;
        };
        if draft.owner != owner {
            return UpdateDraftOutcome::Missing;
        }
        let mem_bytes = estimate_edits_bytes(&draft.path, &draft.display_path, &edits);
        if mem_bytes > MAX_EDIT_DRAFT_BYTES {
            return UpdateDraftOutcome::TooLarge;
        }
        draft.edits = edits;
        draft.mem_bytes = mem_bytes;
        draft.last_used = now;
        draft.expires_at = now + EDIT_DRAFT_TTL;
        UpdateDraftOutcome::Updated
    }

    pub fn update_owned(&self, owner: &str, draft_id: &str, edits: Vec<EditOp>) -> Result<()> {
        match self.update_owned_outcome(owner, draft_id, edits) {
            UpdateDraftOutcome::Updated => Ok(()),
            UpdateDraftOutcome::Missing => Err(draft_missing_err(draft_id)),
            UpdateDraftOutcome::TooLarge => Err(Failure::new(
                Code::InvalidArguments,
                format!(
                    "Updated edit draft `{draft_id}` exceeded the 2 MiB staging limit and was not saved"
                ),
                "Resend the full `tools.edit` call with all hunks.",
            )),
        }
    }

    pub fn remove_owned(&self, owner: &str, draft_id: &str) {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if map.get(draft_id).is_some_and(|d| d.owner == owner) {
            map.remove(draft_id);
        }
    }
}

fn draft_missing_err(draft_id: &str) -> Failure {
    Failure::new(
        Code::NotFound,
        format!("Edit draft `{draft_id}` not found or expired (TTL 5m)"),
        "Resend the full `tools.edit` call.",
    )
}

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
    let before_str =
        changes::text(before_bytes).map_err(|err| tag_err(display_label, err, None))?;
    let (bom, body_str) = match before_str.strip_prefix('\u{feff}') {
        Some(rest) => ("\u{feff}", rest),
        None => ("", before_str),
    };
    let mut current = body_str.to_owned();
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
                matched_by = match (matched_by, mb) {
                    (Some("dedent"), _) | (_, Some("dedent")) => Some("dedent"),
                    (_, Some(m)) | (Some(m), None) => Some(m),
                    (None, None) => None,
                };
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
        let mut out = Vec::with_capacity(bom.len() + current.len());
        out.extend_from_slice(bom.as_bytes());
        out.extend_from_slice(current.as_bytes());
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

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_op(new_string: &str) -> EditOp {
        EditOp {
            old_string: Some("a".to_owned()),
            new_string: new_string.to_owned(),
            replace_all: false,
            start_line: None,
            end_line: None,
            symbol: None,
        }
    }

    #[test]
    fn update_owned_distinguishes_missing_too_large_and_updated() {
        let store = EditDraftStore::default();
        let id = store
            .stage(
                "alice",
                PathBuf::from("/tmp/a.txt"),
                "a.txt".to_owned(),
                "0".repeat(64),
                vec![dummy_op("b")],
                false,
            )
            .expect("stage should succeed");

        assert_eq!(
            store.update_owned_outcome("alice", "ed_missing", vec![dummy_op("c")]),
            UpdateDraftOutcome::Missing
        );
        assert_eq!(
            store.update_owned_outcome("bob", &id, vec![dummy_op("c")]),
            UpdateDraftOutcome::Missing
        );
        let missing_err = store
            .update_owned("alice", "ed_missing", vec![dummy_op("c")])
            .expect_err("missing draft must fail");
        assert_eq!(missing_err.code, Code::NotFound);

        let oversized = vec![dummy_op(&"x".repeat(MAX_EDIT_DRAFT_BYTES + 1))];
        assert_eq!(
            store.update_owned_outcome("alice", &id, oversized.clone()),
            UpdateDraftOutcome::TooLarge
        );
        let large_err = store
            .update_owned("alice", &id, oversized)
            .expect_err("oversized update must fail");
        assert_eq!(large_err.code, Code::InvalidArguments);
        assert!(large_err.message.contains("2 MiB"));

        assert_eq!(
            store.update_owned_outcome("alice", &id, vec![dummy_op("ok")]),
            UpdateDraftOutcome::Updated
        );
        store
            .update_owned("alice", &id, vec![dummy_op("ok2")])
            .expect("valid update should succeed");
    }

    #[test]
    fn get_owned_without_touch_preserves_last_used() {
        let store = EditDraftStore::default();
        let id = store
            .stage(
                "alice",
                PathBuf::from("/tmp/b.txt"),
                "b.txt".to_owned(),
                "0".repeat(64),
                vec![dummy_op("b")],
                false,
            )
            .expect("stage should succeed");

        let before = store
            .get_owned("alice", &id, false)
            .expect("non-touching get should succeed")
            .last_used;
        std::thread::sleep(Duration::from_millis(5));
        let preview = store
            .get_owned("alice", &id, false)
            .expect("second non-touching get should succeed")
            .last_used;
        assert_eq!(before, preview);

        let touched = store
            .get_owned("alice", &id, true)
            .expect("touching get should succeed")
            .last_used;
        assert!(touched > before);
    }
}

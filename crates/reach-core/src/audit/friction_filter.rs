//! Three-tier zero-PII unknown-field classifier and 128-slot flood-resistant friction buckets.

use crate::types::CodingAgentKind;
use serde::{Deserialize, Serialize};

pub(crate) const MAX_FRICTION_KEY_BUCKETS: usize = 128;
pub(crate) const TOP_FRICTION_LIMIT: usize = 10;
pub(crate) const MICRO_DELTA_MIN_REWRITES: u64 = 5;
const MAX_FIELD_KEY_LEN: usize = 48;

/// Static cross-harness probe fields allowed through Tier-3 unknown-field retention.
pub(crate) const KNOWN_HARNESS_PROBE_FIELDS: &[&str] = &[
    "run_in_background",
    "description",
    "explanation",
    "dangerouslyDisableSandbox",
    "sandbox_permissions",
    "bypass_sandbox",
    "show_line_numbers",
    "view_range",
    "insert_line",
    "multi_line",
    "max_results",
    "recursive",
    "ignore",
    "before_context",
    "after_context",
    "head_limit",
    "output_mode",
    "multiline",
    "type",
    "terminate",
    "tty",
    "login",
    "justification",
    "prefix_rule",
    "wait_ms_before_async",
    "instruction",
    "pages",
    "match_per_line",
    "is_regex",
    "excludes",
    "extensions",
    "max_depth",
];

/// Case-insensitive sensitive substrings unconditionally blocked at Tier-2.
const SENSITIVE_KEY_SUBSTRINGS: &[&str] = &[
    "key", "secret", "token", "pass", "pwd", "auth", "cred", "dsn", "sig", "cookie", "bearer",
    "private", "ssn",
];

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct FrictionKeyCount {
    pub agent: CodingAgentKind,
    pub op: String,
    pub field: String,
    pub count: u64,
}

/// Bounded 128-slot flood-resistant friction counter map (`(agent, op, field) -> count`).
///
/// When full (`128` entries), a new key evicts ONLY the oldest slot with `count == 1`.
/// If all 128 slots have `count >= 2`, high-frequency truth is preserved and `false` is returned
/// so `friction_bucket_overflow_count` increments instead.
#[derive(Clone, Debug, Default)]
pub(crate) struct BoundedFrictionBuckets {
    entries: Vec<FrictionKeyCount>,
}

impl BoundedFrictionBuckets {
    pub(crate) fn from_persisted(items: Vec<FrictionKeyCount>, sanitize_unknown: bool) -> Self {
        let mut out = Self {
            entries: Vec::with_capacity(items.len().min(MAX_FRICTION_KEY_BUCKETS)),
        };
        for item in items {
            if item.count == 0 || !is_valid_ident_shape(&item.op) || item.op.len() > 32 {
                continue;
            }
            let valid_field = if sanitize_unknown {
                item.field == "_other"
                    || classify_unknown_field_key(&item.op, &item.field, &[]).as_deref()
                        == Some(item.field.as_str())
            } else {
                is_safe_alias_bucket_key(&item.field)
            };
            if !valid_field {
                continue;
            }
            if let Some(existing) = out
                .entries
                .iter_mut()
                .find(|e| e.agent == item.agent && e.op == item.op && e.field == item.field)
            {
                existing.count = existing.count.saturating_add(item.count);
                continue;
            }
            if out.entries.len() < MAX_FRICTION_KEY_BUCKETS {
                out.entries.push(item);
            }
        }
        out
    }

    pub(crate) fn record(&mut self, agent: CodingAgentKind, op: &str, field: &str) -> bool {
        if let Some(existing) = self
            .entries
            .iter_mut()
            .find(|e| e.agent == agent && e.op == op && e.field == field)
        {
            existing.count = existing.count.saturating_add(1);
            return true;
        }
        if self.entries.len() < MAX_FRICTION_KEY_BUCKETS {
            self.entries.push(FrictionKeyCount {
                agent,
                op: op.to_owned(),
                field: field.to_owned(),
                count: 1,
            });
            return true;
        }
        if let Some(victim_idx) = self.entries.iter().position(|e| e.count == 1) {
            self.entries.remove(victim_idx);
            self.entries.push(FrictionKeyCount {
                agent,
                op: op.to_owned(),
                field: field.to_owned(),
                count: 1,
            });
            return true;
        }
        false
    }

    pub(crate) fn top_n(&self, limit: usize) -> Vec<FrictionKeyCount> {
        let mut sorted = self.entries.clone();
        sorted.sort_by(|a, b| {
            b.count
                .cmp(&a.count)
                .then_with(|| a.agent.cmp(&b.agent))
                .then_with(|| a.op.cmp(&b.op))
                .then_with(|| a.field.cmp(&b.field))
        });
        sorted.truncate(limit);
        sorted
    }

    pub(crate) fn micro_delta_candidates(&self, limit: usize) -> Vec<FrictionKeyCount> {
        let mut cands: Vec<FrictionKeyCount> = self
            .entries
            .iter()
            .filter(|e| e.count >= MICRO_DELTA_MIN_REWRITES)
            .cloned()
            .collect();
        cands.sort_by(|a, b| {
            b.count
                .cmp(&a.count)
                .then_with(|| a.agent.cmp(&b.agent))
                .then_with(|| a.op.cmp(&b.op))
                .then_with(|| a.field.cmp(&b.field))
        });
        cands.truncate(limit);
        cands
    }

    pub(crate) fn entries(&self) -> &[FrictionKeyCount] {
        &self.entries
    }
}

fn is_valid_ident_shape(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_FIELD_KEY_LEN
        && bytes[0].is_ascii_alphabetic()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

fn is_all_caps_env_like(raw: &str) -> bool {
    let has_upper = raw.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = raw.bytes().any(|b| b.is_ascii_lowercase());
    has_upper && !has_lower
}

fn contains_sensitive_substring(lower: &str) -> bool {
    SENSITIVE_KEY_SUBSTRINGS
        .iter()
        .any(|sub| lower.contains(sub))
}

fn eq_ascii_alnum_ignore_case(a: &str, b: &str) -> bool {
    let mut ia = a.bytes().filter(|c| *c != b'_');
    let mut ib = b.bytes().filter(|c| *c != b'_');
    loop {
        match (ia.next(), ib.next()) {
            (Some(ca), Some(cb)) if ca.eq_ignore_ascii_case(&cb) => {}
            (None, None) => return true,
            _ => return false,
        }
    }
}

fn is_safe_grep_short_flag(raw: &str) -> bool {
    matches!(raw, "-i" | "-C" | "-n" | "-A" | "-B")
}

pub(crate) fn is_safe_alias_bucket_key(raw: &str) -> bool {
    is_safe_grep_short_flag(raw)
        || (is_valid_ident_shape(raw)
            && !is_all_caps_env_like(raw)
            && !contains_sensitive_substring(&raw.to_ascii_lowercase()))
}

fn levenshtein_ascii_lower(a_lower: &str, b: &str) -> usize {
    let a = a_lower.as_bytes();
    let b_lower = b.to_ascii_lowercase();
    let b = b_lower.as_bytes();
    if a.is_empty() {
        return b.len();
    }
    if b.is_empty() {
        return a.len();
    }
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut curr = vec![0usize; b.len() + 1];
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

fn known_fields_and_aliases_for_op(op_name: &str) -> &'static [&'static str] {
    match op_name {
        "Read" | "read" => &[
            "path",
            "file_path",
            "file",
            "target_file",
            "absolute_path",
            "offset",
            "start_line",
            "limit",
            "end_line",
            "max_lines",
            "lines",
            "num_lines",
            "count",
            "tail",
            "outline",
            "depth",
            "pattern",
            "match",
            "symbol_match",
            "diff",
            "since_sha256",
            "raw",
            "encoding",
            "byte_offset",
            "content_offset",
            "cwd",
            "workdir",
        ],
        "Glob" | "glob" => &[
            "pattern",
            "glob",
            "path",
            "dir",
            "directory",
            "root",
            "search_directory",
            "search_path",
            "directory_path",
            "limit",
            "include_ignored",
            "include_hidden",
            "cwd",
            "workdir",
        ],
        "Grep" | "grep" => &[
            "pattern",
            "query",
            "regex",
            "path",
            "dir",
            "directory",
            "root",
            "search_path",
            "search_directory",
            "directory_path",
            "glob",
            "type",
            "limit",
            "head_limit",
            "output_mode",
            "fixed_strings",
            "case_insensitive",
            "ignore_case",
            "files_only",
            "context",
            "context_lines",
            "include_ignored",
            "include_hidden",
            "cwd",
            "workdir",
        ],
        "Shell" | "shell" | "Sh" | "sh" => &[
            "command",
            "cmd",
            "command_line",
            "argv",
            "shell",
            "cwd",
            "workdir",
            "env",
            "stdin",
            "timeout_ms",
            "wait_ms",
            "timeout",
            "timeout_s",
            "timeout_seconds",
            "wait_seconds",
            "compact",
        ],
        "ProcOpen" | "proc_open" => &[
            "pty",
            "command",
            "cmd",
            "command_line",
            "program",
            "args",
            "argv",
            "cwd",
            "workdir",
            "env",
            "shell",
            "rows",
            "cols",
            "operation_id",
        ],
        "ProcRead" | "proc_read" => &[
            "id",
            "proc_id",
            "terminal_id",
            "session_id",
            "command_id",
            "task_id",
            "wait_ms",
            "yield_time_ms",
            "timeout_ms",
            "view",
            "cursor",
            "since_screen",
            "expected_screen",
            "start_row",
            "rows",
            "scrollback",
            "limit",
            "encoding",
            "settle_ms",
            "wait_for",
        ],
        "ProcSend" | "proc_send" => &[
            "id",
            "proc_id",
            "terminal_id",
            "session_id",
            "command_id",
            "task_id",
            "text",
            "input",
            "content",
            "chars",
            "paste",
            "key",
            "ctrl",
            "alt",
            "eof",
            "close",
            "resize",
            "wait_ms",
            "yield_time_ms",
            "timeout_ms",
            "view",
            "encoding",
            "input_id",
            "settle_ms",
            "wait_for",
        ],
        "Write" | "write" => &[
            "path",
            "file_path",
            "file",
            "target_file",
            "absolute_path",
            "content",
            "text",
            "code_content",
            "append",
            "overwrite",
            "expected_sha256",
            "sha256",
            "preview",
            "cwd",
            "workdir",
            "operation_id",
        ],
        "Edit" | "edit" => &[
            "path",
            "file_path",
            "file",
            "target_file",
            "absolute_path",
            "old_string",
            "old_text",
            "old",
            "target",
            "search",
            "target_content",
            "new_string",
            "new_text",
            "new",
            "replacement",
            "replace",
            "replacement_content",
            "start_line",
            "end_line",
            "replace_all",
            "allow_multiple",
            "edits",
            "replacement_chunks",
            "files",
            "expected_sha256",
            "sha256",
            "preview",
            "cwd",
            "workdir",
            "operation_id",
        ],
        "Delete" | "delete" => &[
            "path",
            "file_path",
            "file",
            "target_file",
            "absolute_path",
            "expected_sha256",
            "sha256",
            "empty_dir",
            "if_exists",
            "preview",
            "cwd",
            "workdir",
            "operation_id",
        ],
        "Recover" | "recover" => &[
            "id",
            "source_task_id",
            "task_id",
            "last",
            "preview",
            "cwd",
            "workdir",
            "operation_id",
        ],
        "Transfer" | "transfer" => &[
            "action",
            "path",
            "file_path",
            "file",
            "target_file",
            "absolute_path",
            "ticket",
            "ttl_secs",
            "cwd",
            "workdir",
        ],
        "Explore" | "Exec" => &[
            "code",
            "inputs",
            "cwd",
            "workdir",
            "yield_ms",
            "yield_time_ms",
            "timeout_ms",
            "timeout_s",
            "max_output_tokens",
        ],
        "Wait" => &[
            "id",
            "cell_id",
            "proc_id",
            "session_id",
            "wait_ms",
            "yield_time_ms",
            "timeout_ms",
            "timeout_s",
            "max_output_tokens",
            "include_closed",
            "wait_for",
        ],
        "Cancel" => &["id", "cell_id", "proc_id", "session_id"],
        _ => &[],
    }
}

/// 3-tier zero-PII classifier for serde `unknown field` names:
/// - Tier 2: Drops (`None`) invalid identifiers (`!1..=48` `[A-Za-z][A-Za-z0-9_]*`),
///   `ALL_CAPS` env-like keys (`OPENAI_API_KEY`, `AWS_REGION`), and keys containing
///   sensitive substrings (`key`, `secret`, `token`, `pass`, `pwd`, `auth`, `cred`, `dsn`,
///   `sig`, `cookie`, `bearer`, `private`, `ssn`).
/// - Tier 3: Retains literal `<bad>` ONLY if it matches `KNOWN_HARNESS_PROBE_FIELDS` or is
///   within `Levenshtein <= 3` of a known field/alias for `op_name`; otherwise maps to `"_other"`.
pub(crate) fn classify_unknown_field_key(
    op_name: &str,
    bad: &str,
    serde_candidates: &[&str],
) -> Option<String> {
    if is_safe_grep_short_flag(bad) {
        return Some(bad.to_owned());
    }
    if !is_valid_ident_shape(bad) || is_all_caps_env_like(bad) {
        return None;
    }
    let lower = bad.to_ascii_lowercase();
    if contains_sensitive_substring(&lower) {
        return None;
    }
    if let Some(&probe) = KNOWN_HARNESS_PROBE_FIELDS
        .iter()
        .find(|probe| probe.eq_ignore_ascii_case(bad) || eq_ascii_alnum_ignore_case(bad, probe))
    {
        return Some(probe.to_owned());
    }
    let near_known = serde_candidates
        .iter()
        .chain(known_fields_and_aliases_for_op(op_name).iter())
        .any(|cand| {
            let max_dist = match cand.len() {
                0..=3 => 1,
                4..=5 => 2,
                _ => 3,
            };
            levenshtein_ascii_lower(&lower, cand) <= max_dist
        });
    if near_known {
        Some(bad.to_owned())
    } else {
        Some("_other".to_owned())
    }
}

/// Extract `(bad_field, expected_candidates)` from a serde `unknown field \`<bad>\`` error message,
/// ignoring `invalid value:` / `invalid type:` messages where user string values might be quoted.
pub(crate) fn parse_serde_unknown_field(msg: &str) -> Option<(&str, Vec<&str>)> {
    const MARKER: &str = "unknown field `";
    let marker_pos = msg.find(MARKER)?;
    let prefix = &msg[..marker_pos];
    if prefix.contains("invalid value:") || prefix.contains("invalid type:") {
        return None;
    }
    let rest = &msg[marker_pos + MARKER.len()..];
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

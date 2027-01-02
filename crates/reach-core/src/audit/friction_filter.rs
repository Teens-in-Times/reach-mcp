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
    "max_tokens",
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
    "allow_large",
];

/// Case-insensitive sensitive substrings unconditionally blocked at Tier-2 (never appear in benign tool args).
const UNCONDITIONAL_SENSITIVE_SUBSTRINGS: &[&str] = &[
    "secret",
    "password",
    "passwd",
    "passphrase",
    "cred",
    "dsn",
    "cookie",
    "bearer",
    "private",
    "ssn",
    "oauth",
    "apikey",
    "authtoken",
    "accesstoken",
    "idtoken",
    "refreshtoken",
    "csrf",
    "hmac",
    "jwt",
    "cvv",
    "cvc",
    "totp",
];

const BENIGN_TOKEN_BUDGET_WORDS: &[&str] = &[
    "max", "min", "num", "output", "input", "total", "limit", "budget", "count", "token", "tokens",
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
            let normalized_field = if sanitize_unknown {
                if item.field == "_other" {
                    Some("_other".to_owned())
                } else {
                    classify_unknown_field_key(&item.op, &item.field, &[])
                }
            } else {
                is_safe_alias_bucket_key(&item.field).then(|| item.field.clone())
            };
            let Some(target_field) = normalized_field else {
                continue;
            };
            if let Some(existing) = out
                .entries
                .iter_mut()
                .find(|e| e.agent == item.agent && e.op == item.op && e.field == target_field)
            {
                existing.count = existing.count.saturating_add(item.count);
                continue;
            }
            if out.entries.len() < MAX_FRICTION_KEY_BUCKETS {
                out.entries.push(FrictionKeyCount {
                    agent: item.agent,
                    op: item.op,
                    field: target_field,
                    count: item.count,
                });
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

    /// Active-dialect native hits are routed directly to `dialect_hits` at ingestion (`outer_op`
    /// and `normalize::aliases`) and never enter `alias_rewrites`; filtering by
    /// `DialectKind::from_agent(e.agent)` here additionally excludes pre-M1 persisted snapshots.
    pub(crate) fn micro_delta_candidates(&self, limit: usize) -> Vec<FrictionKeyCount> {
        let mut cands: Vec<FrictionKeyCount> = self
            .entries
            .iter()
            .filter(|e| {
                e.count >= MICRO_DELTA_MIN_REWRITES
                    && !crate::operation::dialect::DialectKind::from_agent(e.agent)
                        .overlay()
                        .is_native_for_op_name(&e.op, &e.field)
            })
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

fn split_ident_words_lower(raw: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let bytes = raw.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'_' {
            if !cur.is_empty() {
                words.push(std::mem::take(&mut cur));
            }
            continue;
        }
        let is_boundary = i > 0
            && b.is_ascii_uppercase()
            && (bytes[i - 1].is_ascii_lowercase()
                || (i + 1 < bytes.len() && bytes[i + 1].is_ascii_lowercase()));
        if is_boundary && !cur.is_empty() {
            words.push(std::mem::take(&mut cur));
        }
        cur.push(b.to_ascii_lowercase() as char);
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    words
}

fn is_sensitive_ident(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    if UNCONDITIONAL_SENSITIVE_SUBSTRINGS
        .iter()
        .any(|sub| lower.contains(sub))
    {
        return true;
    }
    let words = split_ident_words_lower(raw);
    if words.iter().any(|w| matches!(w.as_str(), "otp" | "pin")) {
        return true;
    }
    if lower.contains("key") && !matches!(lower.as_str(), "key" | "keys") {
        return true;
    }
    if lower.contains("pwd") && lower != "pwd" {
        return true;
    }
    if lower.contains("token") {
        let benign_token_budget = words.len() >= 2
            && words
                .iter()
                .any(|w| matches!(w.as_str(), "token" | "tokens"))
            && words
                .iter()
                .all(|w| BENIGN_TOKEN_BUDGET_WORDS.contains(&w.as_str()));
        if !benign_token_budget {
            return true;
        }
    }
    if lower.contains("pass")
        && lower
            .replace("bypass", "")
            .replace("passthrough", "")
            .contains("pass")
    {
        return true;
    }
    if lower.contains("auth") && lower.replace("author", "").contains("auth") {
        return true;
    }
    if lower.contains("sig")
        && lower
            .replace("signal", "")
            .replace("assign", "")
            .replace("signature", "")
            .replace("design", "")
            .replace("unsigned", "")
            .contains("sig")
    {
        return true;
    }
    false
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
        || (is_valid_ident_shape(raw) && !is_all_caps_env_like(raw) && !is_sensitive_ident(raw))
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
            "symbol",
            "max_image_dim",
            "original_image",
            "metadata_only",
            "diff",
            "since_sha256",
            "raw",
            "binary",
            "encoding",
            "byte_offset",
            "content_offset",
            "max_bytes",
            "emit_blob",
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
            "include",
            "file_glob",
            "file_pattern",
            "type",
            "limit",
            "head_limit",
            "max_per_file",
            "output_mode",
            "fixed_strings",
            "literal",
            "case_insensitive",
            "ignore_case",
            "files_only",
            "include_symbols",
            "kind",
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
            "quiet",
            "raw_ansi",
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
            "compact",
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
            "symbol",
            "replace_all",
            "allow_multiple",
            "edits",
            "replacement_chunks",
            "files",
            "draft_id",
            "patch",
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
            "restore",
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
            "ttl_s",
            "ttl_secs",
            "cwd",
            "workdir",
        ],
        "Info" | "info" => &[],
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
    if let Some(&probe) = KNOWN_HARNESS_PROBE_FIELDS
        .iter()
        .find(|probe| eq_ascii_alnum_ignore_case(bad, probe))
    {
        return Some(probe.to_owned());
    }
    if is_sensitive_ident(bad) {
        return None;
    }
    let lower = bad.to_ascii_lowercase();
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
    if let Some(exp_pos) = after.find("expected ") {
        let mut cursor = &after[exp_pos..];
        while let Some(open) = cursor.find('`') {
            let inner = &cursor[open + 1..];
            let Some(close) = inner.find('`') else {
                break;
            };
            candidates.push(&inner[..close]);
            cursor = &inner[close + 1..];
        }
    }
    Some((bad, candidates))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::operation::Operation;

    #[test]
    fn known_fields_cover_every_canonical_operation_schema_property() {
        for tool in Operation::definitions() {
            let op_name = tool.name.as_ref();
            let Some(props) = tool
                .input_schema
                .get("properties")
                .and_then(|v| v.as_object())
            else {
                continue;
            };
            let listed = known_fields_and_aliases_for_op(op_name);
            for prop_key in props.keys() {
                assert!(
                    listed.contains(&prop_key.as_str()),
                    "Operation `{op_name}` canonical schema property `{prop_key}` is missing from `known_fields_and_aliases_for_op`"
                );
            }
        }
    }

    #[test]
    fn token_aware_filter_allows_benign_reach_and_probe_fields_while_blocking_secrets() {
        let benign = [
            ("Shell", "bypass_sandbox", "bypass_sandbox"),
            ("Read", "allow_large", "allow_large"),
            ("Read", "allowLarge", "allow_large"),
            ("Shell", "pwd", "pwd"),
            ("Explore", "max_tokens", "max_tokens"),
            ("Exec", "maxOutputTokens", "maxOutputTokens"),
            ("Wait", "max_output_token", "max_output_token"),
            ("ProcSend", "keys", "keys"),
            ("Read", "metadata_onli", "metadata_onli"),
            ("Transfer", "ttl_sec", "ttl_sec"),
            ("Shell", "quiets", "quiets"),
            ("Read", "author", "_other"),
            ("Shell", "signal", "_other"),
            ("Edit", "assign", "_other"),
            ("Read", "passthrough", "_other"),
        ];
        for (op, field, expected) in benign {
            assert_eq!(
                classify_unknown_field_key(op, field, &[]).as_deref(),
                Some(expected),
                "expected `{field}` on `{op}` -> Some(\"{expected}\")"
            );
        }
        for safe_alias in [
            "key",
            "max_output_tokens",
            "maxOutputTokens",
            "StartLine",
            "Workdir",
        ] {
            assert!(
                is_safe_alias_bucket_key(safe_alias),
                "expected `{safe_alias}` to pass is_safe_alias_bucket_key"
            );
        }

        let blocked = [
            "api_key",
            "openAiApiKey",
            "openaiapikey",
            "stripe_secret",
            "stripesecret",
            "access_token",
            "accesstoken",
            "github_token",
            "token",
            "db_password",
            "dbpassword",
            "user_pwd",
            "userpwd",
            "user_pass",
            "dbpass",
            "oauth_header",
            "basic_auth",
            "auth",
            "webhook_sig",
            "webhooksig",
            "client_cred",
            "pg_dsn",
            "session_cookie",
            "bearer_jwt",
            "private_key",
            "holder_ssn",
            "cvv",
            "otp",
            "user_pin",
        ];
        for secret_key in blocked {
            assert_eq!(
                classify_unknown_field_key("Read", secret_key, &[]),
                None,
                "secret-like key `{secret_key}` must be dropped (None)"
            );
            assert!(
                !is_safe_alias_bucket_key(secret_key),
                "secret-like alias `{secret_key}` must fail is_safe_alias_bucket_key"
            );
        }
    }

    #[test]
    fn from_persisted_preserves_near_misses_and_folds_unrecognized_into_other() {
        let persisted = vec![
            FrictionKeyCount {
                agent: CodingAgentKind::ClaudeCode,
                op: "Transfer".into(),
                field: "ttl_sec".into(),
                count: 4,
            },
            FrictionKeyCount {
                agent: CodingAgentKind::ClaudeCode,
                op: "Read".into(),
                field: "metadata_onli".into(),
                count: 3,
            },
            FrictionKeyCount {
                agent: CodingAgentKind::ClaudeCode,
                op: "Read".into(),
                field: "legacy_removed_widget".into(),
                count: 5,
            },
            FrictionKeyCount {
                agent: CodingAgentKind::ClaudeCode,
                op: "Read".into(),
                field: "_other".into(),
                count: 2,
            },
            FrictionKeyCount {
                agent: CodingAgentKind::ClaudeCode,
                op: "Read".into(),
                field: "openAiApiKey".into(),
                count: 99,
            },
        ];
        let reloaded = BoundedFrictionBuckets::from_persisted(persisted, true);
        let top = reloaded.top_n(10);
        assert!(
            top.iter()
                .any(|e| e.op == "Transfer" && e.field == "ttl_sec" && e.count == 4)
        );
        assert!(
            top.iter()
                .any(|e| e.op == "Read" && e.field == "metadata_onli" && e.count == 3)
        );
        assert!(
            top.iter()
                .any(|e| e.op == "Read" && e.field == "_other" && e.count == 7)
        );
        assert!(!top.iter().any(|e| e.field == "openAiApiKey"));
    }

    #[test]
    fn parse_serde_unknown_field_anchors_candidates_after_expected() {
        let msg = "in `edits[0]`: unknown field `bad_k` (context `not_a_candidate`), expected one of `old_string`, `new_string`";
        let (bad, cands) = parse_serde_unknown_field(msg).expect("parsed");
        assert_eq!(bad, "bad_k");
        assert_eq!(cands, vec!["old_string", "new_string"]);
    }
}

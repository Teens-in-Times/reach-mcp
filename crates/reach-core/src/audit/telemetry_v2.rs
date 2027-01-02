//! Privacy-preserving Telemetry v2 domain model, 2-tier error taxonomy, 1-Turn self-healing
//! session ledger, idiom bitmask scanner, and one-way zero-PII parameter sanitizers (T1 `audit`).
//!
//! Strictly imports only from T0 (`crate::{error, operation, types, util}`) and sibling `friction_filter`.

use super::friction_filter::{
    classify_unknown_field_key, is_safe_alias_bucket_key, parse_serde_unknown_field,
};
use crate::{
    error::Code,
    operation::OperationKind,
    types::{CodingAgentKind, ShellKind, ToolSurface},
    util::{lock_or_recover, now_ms},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::sync::Mutex;

/// Maximum tracked concurrent/recent anonymous sessions in memory (LRU eviction).
const MAX_SESSION_LEDGER_SLOTS: usize = 256;
/// Stateless session inactivity window (30 minutes) before rotating to a fresh turn counter.
const STATELESS_SESSION_IDLE_MS: u64 = 30 * 60 * 1_000;
/// Conservative baseline token floor for outer MCP `tools/list` + guide prompt (`Unified` / `Split`).
pub const BASE_PROMPT_TOKENS_UNIFIED: u64 = 1_500;
pub const BASE_PROMPT_TOKENS_SPLIT: u64 = 1_700;

// ── Idiom bitmask flags (`telemetry_events.idioms_mask`) ─────────────────────
pub const IDIOM_PROMISE_ALL: u32 = 1 << 0;
pub const IDIOM_CD: u32 = 1 << 1;
pub const IDIOM_INPUTS: u32 = 1 << 2;
pub const IDIOM_STORE: u32 = 1 << 3;
pub const IDIOM_LOAD: u32 = 1 << 4;
pub const IDIOM_LOAD_SPILL: u32 = 1 << 5;
pub const IDIOM_HELP: u32 = 1 << 6;
pub const IDIOM_RAW_OBJ: u32 = 1 << 7;
pub const IDIOM_UNPACK: u32 = 1 << 8;
pub const IDIOM_FENCE: u32 = 1 << 9;

/// Controlled Tier-1 error category (`telemetry_events.err_cat`, `telemetry_op_calls.err_cat`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCategory {
    JsSyntax,
    JsRuntime,
    ArgValidation,
    EditFailure,
    ExecAndCapacity,
}

impl ErrorCategory {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::JsSyntax => "js_syntax",
            Self::JsRuntime => "js_runtime",
            Self::ArgValidation => "arg_validation",
            Self::EditFailure => "edit_failure",
            Self::ExecAndCapacity => "exec_and_capacity",
        }
    }
}

/// Controlled Tier-2 error subkind (`telemetry_events.err_sub`, `telemetry_op_calls.err_sub`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorSubkind {
    // js_syntax
    MultilineWriteQuoteEscape,
    ShellQuoteEscape,
    OctalEscape,
    JsonParseNumberedText,
    OtherSyntax,
    // js_runtime
    NotAFunctionTools,
    TypeError,
    ReferenceErrorProcess,
    ReferenceErrorOther,
    Oom,
    TopLevelAwaitUnsettled,
    // arg_validation
    UnknownField,
    ConflictingArgs,
    LowerBoundZero,
    MissingRequired,
    TypeOrEnumInvalid,
    // edit_failure
    OldStringNotFound,
    AmbiguousMatch,
    OccStaleConflict,
    OccUnreadRequired,
    // exec_and_capacity
    CapacityPerPrincipal,
    CapacityGlobal,
    ShellTimeoutIdle,
    ShellTimeoutActive,
    ShellNonzeroExit,
    FileNotFound,
    PolicyDenied,
    EaddrInUse,
    TimeoutOther,
    ExecutionError,
}

impl ErrorSubkind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MultilineWriteQuoteEscape => "multiline_write_quote_escape",
            Self::ShellQuoteEscape => "shell_quote_escape",
            Self::OctalEscape => "octal_escape",
            Self::JsonParseNumberedText => "json_parse_numbered_text",
            Self::OtherSyntax => "other_syntax",
            Self::NotAFunctionTools => "not_a_function_tools",
            Self::TypeError => "type_error",
            Self::ReferenceErrorProcess => "reference_error_process",
            Self::ReferenceErrorOther => "reference_error_other",
            Self::Oom => "oom",
            Self::TopLevelAwaitUnsettled => "top_level_await_unsettled",
            Self::UnknownField => "unknown_field",
            Self::ConflictingArgs => "conflicting_args",
            Self::LowerBoundZero => "lower_bound_zero",
            Self::MissingRequired => "missing_required",
            Self::TypeOrEnumInvalid => "type_or_enum_invalid",
            Self::OldStringNotFound => "old_string_not_found",
            Self::AmbiguousMatch => "ambiguous_match",
            Self::OccStaleConflict => "occ_stale_conflict",
            Self::OccUnreadRequired => "occ_unread_required",
            Self::CapacityPerPrincipal => "capacity_per_principal",
            Self::CapacityGlobal => "capacity_global",
            Self::ShellTimeoutIdle => "shell_timeout_idle",
            Self::ShellTimeoutActive => "shell_timeout_active",
            Self::ShellNonzeroExit => "shell_nonzero_exit",
            Self::FileNotFound => "file_not_found",
            Self::PolicyDenied => "policy_denied",
            Self::EaddrInUse => "eaddrinuse",
            Self::TimeoutOther => "timeout_other",
            Self::ExecutionError => "execution_error",
        }
    }

    pub const fn category(self) -> ErrorCategory {
        match self {
            Self::MultilineWriteQuoteEscape
            | Self::ShellQuoteEscape
            | Self::OctalEscape
            | Self::JsonParseNumberedText
            | Self::OtherSyntax => ErrorCategory::JsSyntax,
            Self::NotAFunctionTools
            | Self::TypeError
            | Self::ReferenceErrorProcess
            | Self::ReferenceErrorOther
            | Self::Oom
            | Self::TopLevelAwaitUnsettled => ErrorCategory::JsRuntime,
            Self::UnknownField
            | Self::ConflictingArgs
            | Self::LowerBoundZero
            | Self::MissingRequired
            | Self::TypeOrEnumInvalid => ErrorCategory::ArgValidation,
            Self::OldStringNotFound
            | Self::AmbiguousMatch
            | Self::OccStaleConflict
            | Self::OccUnreadRequired => ErrorCategory::EditFailure,
            Self::CapacityPerPrincipal
            | Self::CapacityGlobal
            | Self::ShellTimeoutIdle
            | Self::ShellTimeoutActive
            | Self::ShellNonzeroExit
            | Self::FileNotFound
            | Self::PolicyDenied
            | Self::EaddrInUse
            | Self::TimeoutOther
            | Self::ExecutionError => ErrorCategory::ExecAndCapacity,
        }
    }
}

/// Controlled recovery-tip identifier (`telemetry_events.tip_emitted`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipEmitted {
    InputsMultiline,
    InputsOctalPath,
    ReadRawJson,
    SandboxProcessApi,
    UnknownToolHint,
    DidYouMeanField,
    OccReadFirst,
    EditClosestSegment,
    ShellTimeoutProcOpen,
    PolicyScopeHint,
}

impl TipEmitted {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InputsMultiline => "inputs_multiline",
            Self::InputsOctalPath => "inputs_octal_path",
            Self::ReadRawJson => "read_raw_json",
            Self::SandboxProcessApi => "sandbox_process_api",
            Self::UnknownToolHint => "unknown_tool_hint",
            Self::DidYouMeanField => "did_you_mean_field",
            Self::OccReadFirst => "occ_read_first",
            Self::EditClosestSegment => "edit_closest_segment",
            Self::ShellTimeoutProcOpen => "shell_timeout_proc_open",
            Self::PolicyScopeHint => "policy_scope_hint",
        }
    }
}

/// Return the compile-time 7-character lowercase hex git SHA (or `"unknown"`).
pub fn reach_git_sha_or_unknown() -> &'static str {
    crate::types::reach_git_sha()
}

/// Format `<surface>:<prompt_style>:<dialect>` profile tag strictly from controlled enums.
pub fn format_profile_tag(
    surface: ToolSurface,
    prompt_style: crate::types::PromptStyle,
    dialect: crate::operation::DialectKind,
) -> String {
    format!(
        "{}:{}:{}",
        surface.as_str(),
        prompt_style.as_str(),
        dialect.as_str()
    )
}

/// Validate a `profile_tag` string against `[a-z0-9_:-]` (`1..=64` bytes).
pub fn is_valid_profile_tag(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 64
        && raw.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b':' | b'-')
        })
}

/// Validate a canonical outer MCP tool name.
pub fn sanitize_outer_tool_name(raw: &str) -> &'static str {
    match raw {
        "Explore" => "Explore",
        "Exec" => "Exec",
        "Wait" => "Wait",
        "Cancel" => "Cancel",
        _ => "_unknown",
    }
}

const KNOWN_OUTER_KEYS: &[&str] = &[
    "cell_id",
    "code",
    "cwd",
    "id",
    "include_closed",
    "inputs",
    "max_output_tokens",
    "proc_id",
    "session_id",
    "timeout_ms",
    "timeout_s",
    "wait_for",
    "wait_ms",
    "workdir",
    "yield_ms",
    "yield_time_ms",
];

/// Extract only whitelisted outer parameter names present (non-null) in `args` as a JSON array.
/// Never inspects user values or freeform `inputs` inner map keys.
pub fn sanitize_outer_keys_json(args: &Value) -> String {
    let Some(map) = args.as_object() else {
        return "[]".to_owned();
    };
    let mut keys: Vec<&'static str> = KNOWN_OUTER_KEYS
        .iter()
        .copied()
        .filter(|&k| map.get(k).is_some_and(|v| !v.is_null()))
        .collect();
    keys.sort_unstable();
    serde_json::to_string(&keys).unwrap_or_else(|_| "[]".to_owned())
}

/// Static canonical argument names per inner `OperationKind` (excludes freeform `env` child keys).
/// Resolve an `OperationKind` by either PascalCase (`"Read"`) or JS snake_case (`"read"`).
pub fn lookup_op_kind(raw: &str) -> Option<OperationKind> {
    OperationKind::from_name(raw).or_else(|| {
        OperationKind::ALL
            .iter()
            .copied()
            .find(|k| k.js_name() == raw)
    })
}

pub fn canonical_keys_for_op(kind: OperationKind) -> &'static [&'static str] {
    match kind {
        OperationKind::Read => &[
            "binary",
            "byte_offset",
            "cwd",
            "depth",
            "diff",
            "emit_blob",
            "encoding",
            "limit",
            "max_bytes",
            "max_image_dim",
            "metadata_only",
            "offset",
            "original_image",
            "outline",
            "path",
            "pattern",
            "raw",
            "since_sha256",
            "symbol",
            "tail",
        ],
        OperationKind::Glob => &[
            "cwd",
            "include_hidden",
            "include_ignored",
            "limit",
            "path",
            "pattern",
        ],
        OperationKind::Grep => &[
            "case_insensitive",
            "context",
            "cwd",
            "files_only",
            "fixed_strings",
            "glob",
            "include_hidden",
            "include_ignored",
            "include_symbols",
            "kind",
            "limit",
            "max_per_file",
            "path",
            "pattern",
        ],
        OperationKind::Shell => &[
            "argv",
            "command",
            "compact",
            "cwd",
            "env",
            "quiet",
            "raw_ansi",
            "shell",
            "stdin",
            "timeout_ms",
        ],
        OperationKind::ProcOpen => &[
            "argv",
            "cols",
            "command",
            "cwd",
            "env",
            "operation_id",
            "pty",
            "rows",
            "shell",
        ],
        OperationKind::ProcRead => &[
            "compact",
            "cursor",
            "encoding",
            "expected_screen",
            "id",
            "limit",
            "rows",
            "scrollback",
            "settle_ms",
            "since_screen",
            "start_row",
            "view",
            "wait_for",
            "wait_ms",
        ],
        OperationKind::ProcSend => &[
            "alt",
            "close",
            "ctrl",
            "encoding",
            "eof",
            "id",
            "input_id",
            "key",
            "paste",
            "resize",
            "settle_ms",
            "text",
            "view",
            "wait_for",
            "wait_ms",
        ],
        OperationKind::Write => &[
            "append",
            "content",
            "cwd",
            "expected_sha256",
            "operation_id",
            "overwrite",
            "path",
            "preview",
        ],
        OperationKind::Edit => &[
            "cwd",
            "draft_id",
            "edits",
            "end_line",
            "expected_sha256",
            "files",
            "new_string",
            "old_string",
            "operation_id",
            "patch",
            "path",
            "preview",
            "replace_all",
            "start_line",
            "symbol",
        ],
        OperationKind::Delete => &[
            "cwd",
            "empty_dir",
            "expected_sha256",
            "if_exists",
            "operation_id",
            "path",
            "preview",
        ],
        OperationKind::Recover => &["cwd", "id", "last", "operation_id", "preview", "restore"],
        OperationKind::Info => &[],
        OperationKind::Transfer => &[
            "action",
            "cwd",
            "expected_sha256",
            "max_bytes",
            "mime_type",
            "overwrite",
            "path",
            "ticket",
            "ttl_secs",
        ],
    }
}

/// Sanitized zero-PII parameter presence & shape metadata for one inner `tools.*` call.
#[derive(Clone, Debug)]
pub struct SanitizedOpMeta {
    pub op_name: &'static str,
    pub call_form: &'static str,
    pub keys_json: String,
    pub aliases_json: Option<String>,
    pub unknown_keys_json: Option<String>,
    pub clamps_json: Option<String>,
    pub shell_flavor: Option<&'static str>,
    pub compact_mode: Option<&'static str>,
}

fn resolve_shell_flavor_enum(
    map: Option<&serde_json::Map<String, Value>>,
    default_shell: ShellKind,
) -> &'static str {
    if let Some(m) = map {
        if m.get("argv").is_some_and(|v| !v.is_null())
            || m.get("program").is_some_and(|v| !v.is_null())
        {
            return "argv";
        }
        if let Some(s) = m.get("shell").and_then(Value::as_str) {
            match s.trim().to_ascii_lowercase().as_str() {
                "pwsh" | "powershell" => return "pwsh",
                "bash" | "sh" => return "bash",
                "cmd" => return "cmd",
                _ => {}
            }
        }
    }
    match default_shell {
        ShellKind::Pwsh | ShellKind::Powershell => "pwsh",
        ShellKind::Bash => "bash",
        ShellKind::Cmd => "cmd",
        ShellKind::Auto => {
            if cfg!(windows) {
                "pwsh"
            } else {
                "bash"
            }
        }
    }
}

fn resolve_compact_mode_enum(map: Option<&serde_json::Map<String, Value>>) -> &'static str {
    match map.and_then(|m| m.get("compact")) {
        Some(Value::Bool(true)) => "true",
        Some(Value::Bool(false)) => "false",
        Some(Value::String(s)) if s.trim().eq_ignore_ascii_case("false") || s.trim() == "off" => {
            "false"
        }
        Some(Value::String(s)) if s.trim().eq_ignore_ascii_case("true") => "true",
        _ => "default",
    }
}

/// Build strict zero-PII `SanitizedOpMeta` from normalized or failed inner operation arguments.
pub fn sanitize_inner_op_meta(
    kind: Option<OperationKind>,
    positional: bool,
    normalized_or_raw: Option<&Value>,
    rewritten_aliases: &[String],
    clamped_keys: &[&'static str],
    decode_err_msg: Option<&str>,
    default_shell: ShellKind,
) -> SanitizedOpMeta {
    let op_name = kind.map_or("_unknown_op", OperationKind::js_name);
    let call_form = if positional { "pos" } else { "obj" };
    let obj_map = normalized_or_raw.and_then(Value::as_object);

    let keys_json = if let (Some(k), Some(map)) = (kind, obj_map) {
        let mut present: Vec<&'static str> = canonical_keys_for_op(k)
            .iter()
            .copied()
            .filter(|&ck| map.get(ck).is_some_and(|v| !v.is_null()))
            .collect();
        present.sort_unstable();
        serde_json::to_string(&present).unwrap_or_else(|_| "[]".to_owned())
    } else {
        "[]".to_owned()
    };

    let aliases_json = {
        let mut safe: Vec<&str> = rewritten_aliases
            .iter()
            .map(String::as_str)
            .filter(|k| is_safe_alias_bucket_key(k))
            .collect();
        safe.sort_unstable();
        safe.dedup();
        if safe.is_empty() {
            None
        } else {
            serde_json::to_string(&safe).ok()
        }
    };

    let unknown_keys_json = decode_err_msg
        .and_then(parse_serde_unknown_field)
        .and_then(|(bad, candidates)| classify_unknown_field_key(op_name, bad, &candidates))
        .and_then(|safe_key| serde_json::to_string(&[safe_key]).ok());

    let clamps_json = if clamped_keys.is_empty() {
        None
    } else {
        let mut sorted: Vec<&'static str> = clamped_keys.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        serde_json::to_string(&sorted).ok()
    };

    let shell_flavor = match kind {
        Some(OperationKind::Shell | OperationKind::ProcOpen) => {
            Some(resolve_shell_flavor_enum(obj_map, default_shell))
        }
        _ => None,
    };

    let compact_mode = match kind {
        Some(OperationKind::Shell) => Some(resolve_compact_mode_enum(obj_map)),
        _ => None,
    };

    SanitizedOpMeta {
        op_name,
        call_form,
        keys_json,
        aliases_json,
        unknown_keys_json,
        clamps_json,
        shell_flavor,
        compact_mode,
    }
}

/// Build run-length collapsed sequence motif capped at 6 steps (e.g. `"Read+->Edit->Shell"`).
pub fn build_seq_motif(ops: &[&'static str]) -> String {
    if ops.is_empty() {
        return String::new();
    }
    let mut steps: Vec<String> = Vec::with_capacity(7);
    let mut idx = 0usize;
    while idx < ops.len() {
        let current = ops[idx];
        let mut run = 1usize;
        while idx + run < ops.len() && ops[idx + run] == current {
            run += 1;
        }
        if steps.len() == 6 {
            steps.push("...".to_owned());
            break;
        }
        if run > 1 {
            steps.push(format!("{current}+"));
        } else {
            steps.push(current.to_owned());
        }
        idx += run;
    }
    steps.join("->")
}

/// Analyze `Exec` / `Explore` JS code in memory into a pure integer `idioms_mask` (zero code stored).
pub fn analyze_code_idioms(raw_code: &str, has_inputs: bool, spill_reads: u64) -> u32 {
    let mut mask = 0u32;
    let trimmed = raw_code.trim();
    if trimmed.starts_with("```") {
        mask |= IDIOM_FENCE;
    }
    if raw_code.contains("Promise.all")
        || raw_code.contains("as_settled(")
        || raw_code.contains("stream_settled(")
    {
        mask |= IDIOM_PROMISE_ALL;
    }
    if has_ident_call(raw_code, "cd") {
        mask |= IDIOM_CD;
    }
    if has_inputs || raw_code.contains("INPUTS") {
        mask |= IDIOM_INPUTS;
    }
    if has_ident_call(raw_code, "store") {
        mask |= IDIOM_STORE;
    }
    if has_ident_call(raw_code, "load") {
        mask |= IDIOM_LOAD;
    }
    if spill_reads > 0 || raw_code.contains("\"_out_") || raw_code.contains("'_out_") {
        mask |= IDIOM_LOAD_SPILL;
    }
    if has_ident_call(raw_code, "help") {
        mask |= IDIOM_HELP;
    }
    let unpacks = raw_code.contains(".text")
        || raw_code.contains(".raw_text")
        || raw_code.contains(".matches")
        || raw_code.contains(".stdout");
    if unpacks {
        mask |= IDIOM_UNPACK;
    } else if raw_code.contains("tools.")
        && (raw_code.contains("return ") || !trimmed.contains(';'))
    {
        mask |= IDIOM_RAW_OBJ;
    }
    mask
}

fn has_ident_call(code: &str, ident: &str) -> bool {
    let bytes = code.as_bytes();
    let needle = ident.as_bytes();
    if needle.is_empty() || bytes.len() <= needle.len() {
        return false;
    }
    let mut pos = 0usize;
    while let Some(rel) = code[pos..].find(ident) {
        let idx = pos + rel;
        let prev_ok = idx == 0
            || !(bytes[idx - 1].is_ascii_alphanumeric()
                || bytes[idx - 1] == b'_'
                || bytes[idx - 1] == b'.');
        let after = idx + needle.len();
        let mut scan = after;
        while scan < bytes.len() && bytes[scan].is_ascii_whitespace() {
            scan += 1;
        }
        if prev_ok && scan < bytes.len() && bytes[scan] == b'(' {
            return true;
        }
        pos = after;
    }
    false
}

/// Classify a V8 sandbox error string into controlled `(ErrorCategory, ErrorSubkind, Option<TipEmitted>)`.
pub fn classify_js_error(
    error_text: &str,
    code_hint: Option<&str>,
) -> (ErrorCategory, ErrorSubkind, Option<TipEmitted>) {
    let tip = detect_tip_from_text(error_text);
    if error_text.contains("JavaScript heap memory limit exceeded")
        || error_text.contains("out of memory")
    {
        return (ErrorCategory::JsRuntime, ErrorSubkind::Oom, tip);
    }
    if error_text.contains("Top-level await never settled") {
        return (
            ErrorCategory::JsRuntime,
            ErrorSubkind::TopLevelAwaitUnsettled,
            tip,
        );
    }
    if error_text.contains("SyntaxError") {
        if error_text.contains("Octal escape") {
            return (
                ErrorCategory::JsSyntax,
                ErrorSubkind::OctalEscape,
                tip.or(Some(TipEmitted::InputsOctalPath)),
            );
        }
        if error_text.contains("JSON")
            && (error_text.contains("Unexpected token ':'")
                || error_text.contains("after JSON at position")
                || error_text.contains("file was truncated"))
        {
            return (
                ErrorCategory::JsSyntax,
                ErrorSubkind::JsonParseNumberedText,
                tip.or(Some(TipEmitted::ReadRawJson)),
            );
        }
        let hint = code_hint.unwrap_or("");
        if hint.contains("write(") || hint.contains("tools.write") {
            return (
                ErrorCategory::JsSyntax,
                ErrorSubkind::MultilineWriteQuoteEscape,
                tip.or(Some(TipEmitted::InputsMultiline)),
            );
        }
        if hint.contains("shell(") || hint.contains("sh(") {
            return (
                ErrorCategory::JsSyntax,
                ErrorSubkind::ShellQuoteEscape,
                tip.or(Some(TipEmitted::InputsMultiline)),
            );
        }
        return (ErrorCategory::JsSyntax, ErrorSubkind::OtherSyntax, tip);
    }
    if error_text.contains("Unknown tool tools.")
        || (error_text.contains("tools.") && error_text.contains("is not available"))
        || (error_text.contains("tools.") && error_text.contains("is not a function"))
    {
        return (
            ErrorCategory::JsRuntime,
            ErrorSubkind::NotAFunctionTools,
            tip.or(Some(TipEmitted::UnknownToolHint)),
        );
    }
    if error_text.contains("ReferenceError") {
        if error_text.contains("process") {
            return (
                ErrorCategory::JsRuntime,
                ErrorSubkind::ReferenceErrorProcess,
                tip.or(Some(TipEmitted::SandboxProcessApi)),
            );
        }
        return (
            ErrorCategory::JsRuntime,
            ErrorSubkind::ReferenceErrorOther,
            tip,
        );
    }
    if error_text.contains("process.exit()") || error_text.contains("process.env is unavailable") {
        return (
            ErrorCategory::JsRuntime,
            ErrorSubkind::ReferenceErrorProcess,
            tip.or(Some(TipEmitted::SandboxProcessApi)),
        );
    }
    // Check if an uncaught inner tool error bubbled up to top-level JS error text.
    if error_text.contains("unknown field `") {
        return (
            ErrorCategory::ArgValidation,
            ErrorSubkind::UnknownField,
            tip.or(Some(TipEmitted::DidYouMeanField)),
        );
    }
    if error_text.contains("Conflicting") {
        return (
            ErrorCategory::ArgValidation,
            ErrorSubkind::ConflictingArgs,
            tip,
        );
    }
    if error_text.contains("Ambiguous match") || error_text.contains("ambiguous_match") {
        return (
            ErrorCategory::EditFailure,
            ErrorSubkind::AmbiguousMatch,
            tip.or(Some(TipEmitted::EditClosestSegment)),
        );
    }
    if error_text.contains("old_string") && error_text.contains("not found") {
        return (
            ErrorCategory::EditFailure,
            ErrorSubkind::OldStringNotFound,
            tip.or(Some(TipEmitted::EditClosestSegment)),
        );
    }
    (ErrorCategory::JsRuntime, ErrorSubkind::TypeError, tip)
}

/// Classify an outer or inner structured [`Code`] failure into the controlled 2-tier taxonomy.
pub fn classify_structured_failure(
    op: Option<OperationKind>,
    code: Code,
    message: &str,
    recovery: &str,
    is_shell_nonzero: bool,
) -> (ErrorCategory, ErrorSubkind, Option<TipEmitted>) {
    let lower_msg = message.to_ascii_lowercase();
    let lower_rec = recovery.to_ascii_lowercase();
    let tip = detect_tip_from_failure(code, &lower_msg, &lower_rec);

    match code {
        Code::AmbiguousMatch => (
            ErrorCategory::EditFailure,
            ErrorSubkind::AmbiguousMatch,
            tip.or(Some(TipEmitted::EditClosestSegment)),
        ),
        Code::Conflict => {
            if lower_msg.contains("read")
                && (lower_msg.contains("first") || lower_msg.contains("before"))
            {
                (
                    ErrorCategory::EditFailure,
                    ErrorSubkind::OccUnreadRequired,
                    tip.or(Some(TipEmitted::OccReadFirst)),
                )
            } else {
                (
                    ErrorCategory::EditFailure,
                    ErrorSubkind::OccStaleConflict,
                    tip.or(Some(TipEmitted::OccReadFirst)),
                )
            }
        }
        Code::PermissionDenied => (
            ErrorCategory::ExecAndCapacity,
            ErrorSubkind::PolicyDenied,
            tip.or(Some(TipEmitted::PolicyScopeHint)),
        ),
        Code::CapacityExceeded => {
            let sub = if lower_msg.contains("global") || lower_msg.contains("server") {
                ErrorSubkind::CapacityGlobal
            } else {
                ErrorSubkind::CapacityPerPrincipal
            };
            (ErrorCategory::ExecAndCapacity, sub, tip)
        }
        Code::InvalidArguments => {
            if message.contains("unknown field `") {
                (
                    ErrorCategory::ArgValidation,
                    ErrorSubkind::UnknownField,
                    tip.or(Some(TipEmitted::DidYouMeanField)),
                )
            } else if lower_msg.contains("conflicting")
                || lower_msg.contains("mutually exclusive")
                || lower_msg.contains("not both")
                || lower_msg.contains("cannot be combined")
            {
                (
                    ErrorCategory::ArgValidation,
                    ErrorSubkind::ConflictingArgs,
                    tip,
                )
            } else if lower_msg.contains("got 0")
                || lower_msg.contains("1..=") && lower_msg.contains('0')
                || lower_msg.contains("positive")
                || lower_msg.contains(">= 1")
            {
                (
                    ErrorCategory::ArgValidation,
                    ErrorSubkind::LowerBoundZero,
                    tip,
                )
            } else if lower_msg.contains("missing field")
                || lower_msg.contains("requires")
                || lower_msg.contains("must provide")
                || lower_msg.contains("non-empty")
            {
                (
                    ErrorCategory::ArgValidation,
                    ErrorSubkind::MissingRequired,
                    tip,
                )
            } else {
                (
                    ErrorCategory::ArgValidation,
                    ErrorSubkind::TypeOrEnumInvalid,
                    tip,
                )
            }
        }
        Code::NotFound => {
            if matches!(op, Some(OperationKind::Edit))
                && (lower_msg.contains("old_string")
                    || lower_msg.contains("target")
                    || lower_msg.contains("closest")
                    || lower_msg.contains("hunk")
                    || lower_msg.contains("match"))
            {
                (
                    ErrorCategory::EditFailure,
                    ErrorSubkind::OldStringNotFound,
                    tip.or(Some(TipEmitted::EditClosestSegment)),
                )
            } else {
                (
                    ErrorCategory::ExecAndCapacity,
                    ErrorSubkind::FileNotFound,
                    tip,
                )
            }
        }
        _ => {
            if lower_msg.contains("eaddrinuse")
                || lower_msg.contains("address already in use")
                || lower_msg.contains("10048")
            {
                return (
                    ErrorCategory::ExecAndCapacity,
                    ErrorSubkind::EaddrInUse,
                    tip,
                );
            }
            if matches!(op, Some(OperationKind::Shell)) {
                if lower_msg.contains("idle") && lower_msg.contains("timed out") {
                    return (
                        ErrorCategory::ExecAndCapacity,
                        ErrorSubkind::ShellTimeoutIdle,
                        tip.or(Some(TipEmitted::ShellTimeoutProcOpen)),
                    );
                }
                if lower_msg.contains("timed out") || lower_msg.contains("timeout") {
                    return (
                        ErrorCategory::ExecAndCapacity,
                        ErrorSubkind::ShellTimeoutActive,
                        tip.or(Some(TipEmitted::ShellTimeoutProcOpen)),
                    );
                }
                if is_shell_nonzero {
                    return (
                        ErrorCategory::ExecAndCapacity,
                        ErrorSubkind::ShellNonzeroExit,
                        tip,
                    );
                }
            }
            if is_shell_nonzero {
                (
                    ErrorCategory::ExecAndCapacity,
                    ErrorSubkind::ShellNonzeroExit,
                    tip,
                )
            } else if lower_msg.contains("timed out") || lower_msg.contains("timeout") {
                (
                    ErrorCategory::ExecAndCapacity,
                    ErrorSubkind::TimeoutOther,
                    tip,
                )
            } else {
                (
                    ErrorCategory::ExecAndCapacity,
                    ErrorSubkind::ExecutionError,
                    tip,
                )
            }
        }
    }
}

fn detect_tip_from_text(text: &str) -> Option<TipEmitted> {
    if text.contains("Tip: tools.read().text includes ")
        || text.contains("call tools.read({ path, raw: true })")
    {
        Some(TipEmitted::ReadRawJson)
    } else if text.contains("Tip: Backslash-digit sequences") {
        Some(TipEmitted::InputsOctalPath)
    } else if text.contains("Tip: For multiline scripts/markdown") {
        Some(TipEmitted::InputsMultiline)
    } else if text.contains("Tip: Only process.cwd() and process.platform")
        || text.contains("process.exit() is unavailable")
        || text.contains("process.env is unavailable")
    {
        Some(TipEmitted::SandboxProcessApi)
    } else if text.contains("Unknown tool tools.") {
        Some(TipEmitted::UnknownToolHint)
    } else if text.contains("Did you mean") || text.contains("Signature:") {
        Some(TipEmitted::DidYouMeanField)
    } else {
        None
    }
}

fn detect_tip_from_failure(code: Code, lower_msg: &str, lower_rec: &str) -> Option<TipEmitted> {
    if lower_msg.contains("did you mean") || lower_rec.contains("signature:") {
        Some(TipEmitted::DidYouMeanField)
    } else if code == Code::Conflict || lower_rec.contains("tools.read") {
        Some(TipEmitted::OccReadFirst)
    } else if lower_msg.contains("closest") || code == Code::AmbiguousMatch {
        Some(TipEmitted::EditClosestSegment)
    } else if lower_rec.contains("proc_open") {
        Some(TipEmitted::ShellTimeoutProcOpen)
    } else if code == Code::PermissionDenied {
        Some(TipEmitted::PolicyScopeHint)
    } else {
        None
    }
}

// ── Per-Process Random-Salt Session Ledger (1-Turn Recovery + Quadratic Floor) ─

#[derive(Clone, Debug)]
struct LastFailureState {
    outer_tool: &'static str,
    failed_inner_op: Option<&'static str>,
}

#[derive(Clone, Debug)]
struct SessionEntry {
    lookup_key: String,
    sess_hash: String,
    turn_idx: u64,
    accumulated_floor_tokens: u64,
    prior_direct_saved_tokens: u64,
    last_active_ms: u64,
    generation: u64,
    last_failure: Option<LastFailureState>,
}

/// Outcome computed by `SessionLedger::advance_turn` for an outer tool invocation.
#[derive(Clone, Debug)]
pub struct SessionTurnAccounting {
    pub sess_hash: String,
    pub turn_idx: u64,
    pub ctx_floor_tokens: u64,
    pub turns_saved: u64,
    pub direct_tokens_saved: u64,
    pub prior_direct_saved_tokens: u64,
    pub marginal_replay_tokens_saved: u64,
    pub recovered_prev: bool,
}

struct LedgerInner {
    salt: [u8; 32],
    entries: VecDeque<SessionEntry>,
}

/// Bounded 256-slot per-process random-salt session tracker.
pub struct SessionLedger {
    inner: Mutex<LedgerInner>,
}

fn generate_process_salt() -> [u8; 32] {
    static FALLBACK_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let mut salt = [0u8; 32];
    if getrandom::fill(&mut salt).is_err() {
        let seq = FALLBACK_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let stack_addr = (&salt as *const _ as usize) as u64;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let mut h = Sha256::new();
        h.update(now_ms().to_le_bytes());
        h.update(nanos.to_le_bytes());
        h.update(std::process::id().to_le_bytes());
        h.update(seq.to_le_bytes());
        h.update(stack_addr.to_le_bytes());
        h.update(
            format!(
                "{:?}:{:?}",
                std::time::Instant::now(),
                std::thread::current().id()
            )
            .as_bytes(),
        );
        let digest = h.finalize();
        salt.copy_from_slice(&digest);
    }
    salt
}

fn compute_sess_hash(salt: &[u8; 32], lookup_key: &str, generation: u64) -> String {
    let mut h = Sha256::new();
    h.update(salt);
    h.update(b":");
    h.update(lookup_key.as_bytes());
    h.update(b":");
    h.update(generation.to_le_bytes());
    let digest = h.finalize();
    format!("s_{}", hex::encode(&digest[..6]))
}

impl Default for SessionLedger {
    fn default() -> Self {
        Self::new()
    }
}

/// Input arguments for advancing one session turn in [`SessionLedger`].
pub struct TurnAdvanceInput<'a> {
    pub mcp_session_id: Option<&'a str>,
    pub credential_id: &'a str,
    pub agent_kind: CodingAgentKind,
    pub surface: ToolSurface,
    pub outer_tool: &'static str,
    pub inner_ops: &'a [&'static str],
    pub failed_inner_op: Option<&'static str>,
    pub explicit_context_tokens: Option<u64>,
    pub outer_input_bytes: u64,
    pub raw_bytes: u64,
    pub out_bytes: u64,
    pub ok: bool,
    pub at_ms: u64,
}

impl SessionLedger {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(LedgerInner {
                salt: generate_process_salt(),
                entries: VecDeque::with_capacity(32),
            }),
        }
    }

    /// Clear all session history and rotate the per-process cryptographic salt.
    pub fn reset(&self) {
        let mut guard = lock_or_recover(&self.inner);
        guard.salt = generate_process_salt();
        guard.entries.clear();
    }

    /// Advance session state for one completed outer MCP tool call.
    pub fn advance_turn(&self, inp: TurnAdvanceInput<'_>) -> SessionTurnAccounting {
        let is_stateful = inp
            .mcp_session_id
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        let lookup_key =
            if let Some(sid) = inp.mcp_session_id.map(str::trim).filter(|s| !s.is_empty()) {
                format!("mcp:{sid}")
            } else {
                format!("cred:{}:{}", inp.credential_id, inp.agent_kind.as_str())
            };
        let base_prompt = match inp.surface {
            ToolSurface::Unified => BASE_PROMPT_TOKENS_UNIFIED,
            ToolSurface::Split => BASE_PROMPT_TOKENS_SPLIT,
        };

        let mut guard = lock_or_recover(&self.inner);
        let salt = guard.salt;
        let pos = guard
            .entries
            .iter()
            .position(|e| e.lookup_key == lookup_key);

        let mut entry = if let Some(idx) = pos {
            let mut existing = guard.entries.remove(idx).unwrap_or_else(|| SessionEntry {
                lookup_key: lookup_key.clone(),
                sess_hash: compute_sess_hash(&salt, &lookup_key, 0),
                turn_idx: 0,
                accumulated_floor_tokens: base_prompt,
                prior_direct_saved_tokens: 0,
                last_active_ms: inp.at_ms,
                generation: 0,
                last_failure: None,
            });
            if !is_stateful
                && inp.at_ms.saturating_sub(existing.last_active_ms) > STATELESS_SESSION_IDLE_MS
            {
                let next_gen = existing.generation.saturating_add(1);
                existing = SessionEntry {
                    lookup_key: lookup_key.clone(),
                    sess_hash: compute_sess_hash(&salt, &lookup_key, next_gen),
                    turn_idx: 0,
                    accumulated_floor_tokens: base_prompt,
                    prior_direct_saved_tokens: 0,
                    last_active_ms: inp.at_ms,
                    generation: next_gen,
                    last_failure: None,
                };
            }
            existing
        } else {
            if guard.entries.len() >= MAX_SESSION_LEDGER_SLOTS {
                guard.entries.pop_front();
            }
            SessionEntry {
                sess_hash: compute_sess_hash(&salt, &lookup_key, 0),
                lookup_key,
                turn_idx: 0,
                accumulated_floor_tokens: base_prompt,
                prior_direct_saved_tokens: 0,
                last_active_ms: inp.at_ms,
                generation: 0,
                last_failure: None,
            }
        };

        entry.turn_idx = entry.turn_idx.saturating_add(1);
        entry.last_active_ms = inp.at_ms;
        if let Some(explicit) = inp.explicit_context_tokens {
            entry.accumulated_floor_tokens = entry.accumulated_floor_tokens.max(explicit);
        }
        let ctx_floor_tokens = entry.accumulated_floor_tokens;

        let inner_count = inp.inner_ops.len() as u64;
        let turns_saved = if inp.ok && inner_count > 1 {
            inner_count - 1
        } else {
            0
        };
        let direct_tokens_saved = inp.raw_bytes.saturating_sub(inp.out_bytes) / 4;

        // Telescoping identity for Section 4.6.3 compound replay floor:
        //   sum_{t=1..T} [ Delta_t * (T - t) + turns_saved_t * ctx_floor_t ]
        // Marginal contribution on turn T equals:
        //   (sum_{j=1..T-1} Delta_j) + turns_saved_T * ctx_floor_T
        let prior_direct_saved_tokens = entry.prior_direct_saved_tokens;
        let marginal_replay_tokens_saved =
            prior_direct_saved_tokens.saturating_add(turns_saved.saturating_mul(ctx_floor_tokens));

        let recovered_prev = if inp.ok {
            if let Some(ref prev_fail) = entry.last_failure {
                match prev_fail.failed_inner_op {
                    Some(failed_op) => inp.inner_ops.contains(&failed_op),
                    None => inp.outer_tool == prev_fail.outer_tool,
                }
            } else {
                false
            }
        } else {
            false
        };

        if inp.ok {
            entry.last_failure = None;
        } else {
            entry.last_failure = Some(LastFailureState {
                outer_tool: inp.outer_tool,
                failed_inner_op: inp.failed_inner_op,
            });
        }

        entry.prior_direct_saved_tokens = entry
            .prior_direct_saved_tokens
            .saturating_add(direct_tokens_saved);
        let turn_wire_tokens = inp.outer_input_bytes.saturating_add(inp.out_bytes) / 4;
        entry.accumulated_floor_tokens = entry
            .accumulated_floor_tokens
            .saturating_add(turn_wire_tokens.max(1));

        let out = SessionTurnAccounting {
            sess_hash: entry.sess_hash.clone(),
            turn_idx: entry.turn_idx,
            ctx_floor_tokens,
            turns_saved,
            direct_tokens_saved,
            prior_direct_saved_tokens,
            marginal_replay_tokens_saved,
            recovered_prev,
        };
        guard.entries.push_back(entry);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_structured_failure_does_not_mislabel_generic_errors_as_file_not_found() {
        let (cat, sub, _) =
            classify_structured_failure(None, Code::Internal, "internal failure", "", false);
        assert_eq!(cat, ErrorCategory::ExecAndCapacity);
        assert_eq!(sub, ErrorSubkind::ExecutionError);

        let (cat, sub, _) = classify_structured_failure(
            Some(OperationKind::ProcSend),
            Code::InvalidState,
            "process already exited",
            "",
            false,
        );
        assert_eq!(cat, ErrorCategory::ExecAndCapacity);
        assert_eq!(sub, ErrorSubkind::ExecutionError);

        let (cat, sub, _) = classify_structured_failure(
            Some(OperationKind::ProcRead),
            Code::Interrupted,
            "wait timed out waiting for output",
            "",
            false,
        );
        assert_eq!(cat, ErrorCategory::ExecAndCapacity);
        assert_eq!(sub, ErrorSubkind::TimeoutOther);

        let (cat, sub, _) = classify_structured_failure(
            Some(OperationKind::Read),
            Code::NotFound,
            "no such file or directory",
            "",
            false,
        );
        assert_eq!(cat, ErrorCategory::ExecAndCapacity);
        assert_eq!(sub, ErrorSubkind::FileNotFound);

        let (cat, sub, _) = classify_structured_failure(
            Some(OperationKind::Shell),
            Code::InvalidArguments,
            "`shell` override cannot be combined with direct `argv` execution",
            "Omit `shell` for direct `argv` execution",
            false,
        );
        assert_eq!(cat, ErrorCategory::ArgValidation);
        assert_eq!(sub, ErrorSubkind::ConflictingArgs);
    }
}

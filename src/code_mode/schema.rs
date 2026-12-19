//! Snake_case tool naming, logical TypeScript declaration rendering, and Code Mode prompts.
use crate::operation::OperationKind;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use std::fmt::Write;
use std::path::Path;

pub const DEFAULT_YIELD_TIME_MS: u64 = 10_000;
pub const MAX_YIELD_TIME_MS: u64 = 300_000;
pub use crate::types::{DEFAULT_MAX_OUTPUT_TOKENS, MAX_MAX_OUTPUT_TOKENS, MIN_MAX_OUTPUT_TOKENS};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ToolSpecEntry {
    /// Original Reach operation name (e.g. `ApplyPatch`).
    pub op_name: String,
    /// Normalized JS identifier on `globalThis.tools` (e.g. `apply_patch`).
    pub js_name: String,
    pub description: String,
    pub read_only: bool,
    /// Cold-tier tools appear as a 1-line index in `Explore`/`Exec` and full docs via `help(name)`.
    #[serde(default)]
    pub cold: bool,
    /// Compact TS signature (hoisted common params omitted) used in `Explore`/`Exec` prompts.
    pub ts_signature: String,
    /// Full TS signature (including `cwd`, `preview`, `operation_id`) used by `help(name)` and `ALL_TOOLS`.
    #[serde(default)]
    pub full_ts_signature: String,
    /// Logically ordered `(field_name, doc)` parameter descriptions for `help(name)` and `ALL_TOOLS`.
    #[serde(default)]
    pub params: Vec<(String, String)>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ParsedSource {
    pub code: String,
    pub yield_time_ms: u64,
    pub max_output_tokens: usize,
}

/// Convert PascalCase Reach operation names to snake_case JS identifiers.
pub fn to_js_name(op_name: &str) -> String {
    let mut out = String::with_capacity(op_name.len() + 4);
    for (i, ch) in op_name.chars().enumerate() {
        if ch.is_ascii_uppercase() {
            if i > 0 {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
        } else if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    out
}

/// Validate JavaScript source text and clamp explicit `yield_time_ms` / `max_output_tokens`.
pub fn parse_exec_source(
    input: &str,
    explicit_yield_ms: Option<u64>,
    explicit_max_tokens: Option<usize>,
) -> Result<ParsedSource, String> {
    parse_exec_source_with_default(
        input,
        explicit_yield_ms,
        explicit_max_tokens,
        DEFAULT_MAX_OUTPUT_TOKENS,
    )
}

pub fn parse_exec_source_with_default(
    input: &str,
    explicit_yield_ms: Option<u64>,
    explicit_max_tokens: Option<usize>,
    default_max_tokens: usize,
) -> Result<ParsedSource, String> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    if input.trim().is_empty() {
        return Err("code must be non-empty JavaScript source.".to_string());
    }

    let yield_time_ms = explicit_yield_ms
        .unwrap_or(DEFAULT_YIELD_TIME_MS)
        .clamp(1, MAX_YIELD_TIME_MS);
    let max_output_tokens = explicit_max_tokens
        .unwrap_or(default_max_tokens)
        .clamp(MIN_MAX_OUTPUT_TOKENS, MAX_MAX_OUTPUT_TOKENS);

    Ok(ParsedSource {
        code: input.to_string(),
        yield_time_ms,
        max_output_tokens,
    })
}

fn is_cold_op(op_name: &str) -> bool {
    OperationKind::from_name(op_name).is_some_and(OperationKind::is_cold)
}

fn cold_summary(op_name: &str) -> Option<&'static str> {
    let kind = OperationKind::from_name(op_name)?;
    match kind {
        OperationKind::Info => Some("info (runtime/scopes/PTY)"),
        OperationKind::Input => Some("input (pipe stdin)"),
        OperationKind::Recover => Some("recover (inspect/restore file task)"),
        OperationKind::Read
        | OperationKind::ReadMany
        | OperationKind::Glob
        | OperationKind::Grep
        | OperationKind::Shell
        | OperationKind::Tasks
        | OperationKind::Cancel
        | OperationKind::Poll
        | OperationKind::TerminalOpen
        | OperationKind::TerminalRead
        | OperationKind::TerminalInput
        | OperationKind::TerminalResize
        | OperationKind::TerminalClose
        | OperationKind::Terminals
        | OperationKind::Write
        | OperationKind::Edit
        | OperationKind::ApplyPatch
        | OperationKind::Delete
        | OperationKind::Rename => None,
    }
}

/// Compact TypeScript return shape for each Reach operation, aligned 1-to-1 with Stage 1 wire JSON.
fn return_ts_type(kind: OperationKind) -> &'static str {
    match kind {
        OperationKind::Read => "FileEntry",
        OperationKind::ReadMany => "{files:FileEntry[]}",
        OperationKind::Glob => {
            "{root:string;matches:{path:string}[];truncated?:boolean;skipped:number}"
        }
        OperationKind::Grep => {
            "{root:string;matches:{path:string;line?:number;text?:string;line_truncated?:boolean;snippet?:string}[];file_hashes?:Record<string,string>;truncated?:boolean;skipped:number}"
        }
        OperationKind::Shell => "ShellRes",
        OperationKind::Cancel => {
            "{task_id:string;tool:string;status:string;not_started?:boolean;exit_code?:number;error?:Err}"
        }
        OperationKind::Tasks => {
            "{tasks:{task_id:string;tool:string;cwd:string;status:string}[];total:number;cwd?:string}"
        }
        OperationKind::Poll => {
            "{task_id:string;tool:string;status:string;exit_code?:number;output:{stdout:Page;stderr:Page};error_context?:ErrCtx[];hint?:string;error?:Err}"
        }
        OperationKind::Input => "{task_id:string;accepted_bytes:number;stdin_closed:boolean}",
        OperationKind::Info => {
            "{server:string;version:string;os:string;shell:string;available_shells:string[];default_cwd:string;path_mode:\"all\"|\"allow\"|\"deny\";roots:string[];denied_paths?:string[];prompt_mode:\"code\"|\"remote\";tool_surface:\"split\"|\"unified\";host_label?:string;principal:string;scopes:string[];js_engine:string;stateless_http:boolean;pty:boolean;terminal_backend:{available:boolean;implementation:string;alternate_screen:boolean;process_tree_owned_before_start:boolean;error?:string}}"
        }
        OperationKind::Write
        | OperationKind::Edit
        | OperationKind::ApplyPatch
        | OperationKind::Delete
        | OperationKind::Rename => "MutRes",
        OperationKind::Recover => {
            "MutRes|{source_task_id:string;files:{path:string;before:any;proposed:any;current:any;matches_before:boolean;matches_proposed:boolean}[];recorded_receipt?:any}"
        }
        OperationKind::TerminalOpen
        | OperationKind::TerminalResize
        | OperationKind::TerminalClose => "TermRec",
        OperationKind::TerminalRead => "{terminal:TermRec;screen?:any;stream?:any}",
        OperationKind::TerminalInput => {
            "{terminal_id:string;input_id:string;delivery:\"queued\"|\"written\"|\"unknown\";error?:Err}"
        }
        OperationKind::Terminals => "{terminals:TermRec[]}",
    }
}

/// Build the TypeScript-annotated tool specs for the given permitted tool definitions.
pub fn build_specs(tools: &[rmcp::model::Tool]) -> Vec<ToolSpecEntry> {
    tools
        .iter()
        .map(|t| {
            let op_name = t.name.to_string();
            let kind = OperationKind::from_name(&op_name);
            let js_name = to_js_name(&op_name);
            let description = t.description.as_deref().unwrap_or_default().to_string();
            let read_only = t
                .annotations
                .as_ref()
                .and_then(|a| a.read_only_hint)
                .unwrap_or(false);
            let cold = is_cold_op(&op_name);
            let schema = Value::Object((*t.input_schema).clone());
            let ts_ret = kind.map_or("any", return_ts_type);
            let ts_signature = format_signature(kind, &js_name, &schema, ts_ret, true);
            let full_ts_signature = format_signature(kind, &js_name, &schema, ts_ret, false);
            let params = extract_param_docs(&schema);
            ToolSpecEntry {
                op_name,
                js_name,
                description,
                read_only,
                cold,
                ts_signature,
                full_ts_signature,
                params,
            }
        })
        .collect()
}

fn format_signature(
    kind: Option<OperationKind>,
    js_name: &str,
    schema: &Value,
    ts_ret: &str,
    hoist_common: bool,
) -> String {
    let omit: &[&str] = if hoist_common {
        &["cwd", "preview", "operation_id"]
    } else {
        &[]
    };
    let has_required = schema
        .get("required")
        .and_then(Value::as_array)
        .is_some_and(|r| {
            r.iter()
                .filter_map(Value::as_str)
                .any(|name| !omit.contains(&name))
        });
    if hoist_common && kind == Some(OperationKind::Read) {
        return format!("{js_name}(a:{{path:string}}&ReadOpts):Promise<{ts_ret}>");
    }
    if hoist_common && kind == Some(OperationKind::ReadMany) {
        return format!("{js_name}(a:{{paths:string[]}}&ReadOpts):Promise<{ts_ret}>");
    }
    let ts_param = render_ts_object(
        schema,
        schema,
        0,
        &mut BTreeSet::new(),
        kind,
        omit,
        hoist_common,
    );
    if ts_param == "{}" {
        format!("{js_name}():Promise<{ts_ret}>")
    } else if !has_required {
        format!("{js_name}(a?:{ts_param}):Promise<{ts_ret}>")
    } else {
        format!("{js_name}(a:{ts_param}):Promise<{ts_ret}>")
    }
}

fn sorted_object_props<'a>(
    schema: &'a Value,
    omit_fields: &[&str],
) -> Vec<(&'a String, &'a Value, bool)> {
    let required = schema.get("required").and_then(Value::as_array);
    let Some(props) = schema.get("properties").and_then(Value::as_object) else {
        return Vec::new();
    };
    let mut entries: Vec<(&String, &Value, bool)> = props
        .iter()
        .filter(|(name, _)| !omit_fields.contains(&name.as_str()))
        .map(|(name, prop_schema)| {
            let is_req = required.is_some_and(|r| r.iter().any(|v| v == name));
            (name, prop_schema, is_req)
        })
        .collect();
    entries.sort_by(|(a, _, a_req), (b, _, b_req)| {
        field_sort_key(a, *a_req).cmp(&field_sort_key(b, *b_req))
    });
    entries
}

fn extract_param_docs(schema: &Value) -> Vec<(String, String)> {
    sorted_object_props(schema, &[])
        .into_iter()
        .filter_map(|(name, prop_schema, _)| {
            let desc = prop_schema
                .get("description")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|d| !d.is_empty())
                .map(str::to_owned)?;
            Some((name.clone(), desc))
        })
        .collect()
}

fn rank_in(name: &str, list: &[&str]) -> Option<usize> {
    list.iter().position(|&item| item == name)
}

fn field_sort_key(name: &str, is_required: bool) -> (u8, usize, &str) {
    const PRIMARY_LOCATORS: &[&str] = &[
        "path",
        "paths",
        "from",
        "to",
        "pattern",
        "patch",
        "argv",
        "command",
        "terminal_id",
        "task_id",
        "source_task_id",
        "content",
        "expected_sha256",
        "old_string",
        "start_line",
        "end_line",
        "new_string",
        "edits",
        "mode",
        "glob",
        "text",
        "key",
        "recovery",
        "rows",
        "cols",
    ];
    const COMMON_FLAGS: &[&str] = &[
        "offset",
        "limit",
        "tail",
        "depth",
        "outline",
        "symbol",
        "since_sha256",
        "metadata_only",
        "raw",
        "fixed_strings",
        "case_insensitive",
        "files_only",
        "context",
        "max_per_file",
        "include_ignored",
        "replace_all",
        "empty_dir",
        "stdin",
        "keep_stdin",
        "wait_seconds",
        "timeout_seconds",
        "shell",
        "env",
        "stdout_offset",
        "stderr_offset",
        "encoding",
        "eof",
        "paste",
        "view",
        "cursor",
        "since_screen",
        "expected_screen",
        "start_row",
        "scrollback",
        "program",
        "args",
        "input_id",
    ];
    if is_required {
        let idx = rank_in(name, PRIMARY_LOCATORS).unwrap_or(usize::MAX);
        (0, idx, name)
    } else if let Some(idx) = rank_in(name, PRIMARY_LOCATORS) {
        (1, idx, name)
    } else if let Some(idx) = rank_in(name, COMMON_FLAGS) {
        (2, idx, name)
    } else {
        (3, 0, name)
    }
}

#[derive(Default, Clone, Copy)]
struct AliasNeeds {
    err: bool,
    read_opts: bool,
    file_entry: bool,
    edit_op: bool,
    err_ctx: bool,
    file_res: bool,
    live_preview: bool,
    shell_res: bool,
    mut_res: bool,
    page: bool,
    term: bool,
}

impl AliasNeeds {
    fn for_specs(specs: &[ToolSpecEntry]) -> Self {
        let has_sig = |needle: &str| {
            specs
                .iter()
                .filter(|s| !s.cold)
                .any(|s| s.ts_signature.contains(needle))
        };
        let read_opts = has_sig("ReadOpts");
        let file_entry = has_sig("FileEntry");
        let edit_op = has_sig("EditOp");
        let shell_res = has_sig("ShellRes");
        let mut_res = has_sig("MutRes");
        let err_ctx = shell_res || has_sig("ErrCtx");
        let file_res = mut_res || has_sig("FileRes");
        let live_preview = shell_res || has_sig("LivePreview");
        let page = has_sig("Page");
        let term = has_sig("TermRec");
        let err = file_entry || file_res || shell_res || mut_res || term || has_sig("Err");
        Self {
            err,
            read_opts,
            file_entry,
            edit_op,
            err_ctx,
            file_res,
            live_preview,
            shell_res,
            mut_res,
            page,
            term,
        }
    }

    fn emit_into(&self, out: &mut String, already_emitted: Option<&AliasNeeds>) {
        let skip = already_emitted.copied().unwrap_or_default();
        if self.err && !skip.err {
            out.push_str("type Err={code:string;message:string;recovery:string};\n");
        }
        if self.read_opts && !skip.read_opts {
            out.push_str("type ReadOpts={offset?:number/*1-based*/;limit?:number;tail?:boolean;depth?:number/*1..=4 dir tree*/;outline?:boolean;symbol?:string;since_sha256?:string/*diff-read*/;metadata_only?:boolean;raw?:boolean/*strip \"N: \"*/;max_image_dim?:number;original_image?:boolean};\n");
        }
        if self.file_entry && !skip.file_entry {
            out.push_str("type FileEntry={path:string;sha256?:string/*16-hex*/;from_sha256?:string;bytes?:number;total_lines?:number;text?:string;next_offset?:number;unchanged?:boolean;metadata_only?:boolean;diff?:string;encoding?:\"utf8_bom\";line_endings?:\"crlf\"|\"mixed\"|\"lone_cr\";language?:string;symbols?:{kind:string;name:string;start_line:number;end_line:number;signature?:string;depth?:number}[];entries?:{name:string;directory:boolean;bytes?:number}[];data?:string;mime_type?:string;width?:number;height?:number;data_omitted?:boolean;truncated?:boolean;long_lines_truncated?:boolean;error?:Err};\n");
        }
        if self.edit_op && !skip.edit_op {
            out.push_str("type EditOp={old_string?:string;start_line?:number/*1-based incl*/;end_line?:number;new_string:string;replace_all?:boolean};\n");
        }
        if self.err_ctx && !skip.err_ctx {
            out.push_str("type ErrCtx={path:string;sha256:string;line:number;start_line:number;snippet:string};\n");
        }
        if self.file_res && !skip.file_res {
            out.push_str("type FileRes={path:string;sha256?:string;outcome:string;diff?:string;diff_truncated?:boolean;error?:Err};\n");
        }
        if self.live_preview && !skip.live_preview {
            out.push_str("type LivePreview={elapsed_ms:number;stdout_bytes:number;stderr_bytes:number;stdout_tail?:string;stderr_tail?:string};\n");
        }
        if self.shell_res && !skip.shell_res {
            out.push_str("type ShellRes={task_id:string;status:\"queued\"|\"running\"|\"exited\";exit_code?:number;stdout:string;stderr:string;stdout_tail?:string;stderr_tail?:string;stdout_bytes:number;stderr_bytes:number;stdout_next_offset:number;stderr_next_offset:number;output_truncated?:boolean;error_context?:ErrCtx[];hint?:string;live?:LivePreview;error?:Err};\n");
        }
        if self.mut_res && !skip.mut_res {
            out.push_str("type MutRes={status:\"preview\"|\"queued\"|\"running\"|\"completed\";task_id?:string;success?:boolean;sha256?:string/*16-hex*/;outcome?:string;recovery_available?:boolean;files?:FileRes[];error?:Err};\n");
        }
        if self.page && !skip.page {
            out.push_str("type Page={text?:string;data_base64?:string;next_offset:number;available_bytes:number;total_bytes?:number;has_more?:boolean;truncated?:boolean};\n");
        }
        if self.term && !skip.term {
            out.push_str("type TermRec={terminal_id:string;cwd:string;program:string;state:string;rows:number;cols:number;exit_code?:number;error?:Err};\n");
        }
    }
}

fn render_specs_block(out: &mut String, specs: &[ToolSpecEntry]) {
    for s in specs.iter().filter(|s| !s.cold) {
        let _ = writeln!(out, " {};", s.ts_signature);
    }
}

fn render_cold_index(out: &mut String, specs: &[ToolSpecEntry]) {
    let cold_items: Vec<String> = specs
        .iter()
        .filter(|s| s.cold)
        .map(|s| {
            cold_summary(&s.op_name)
                .map(str::to_owned)
                .unwrap_or_else(|| s.js_name.clone())
        })
        .collect();
    if !cold_items.is_empty() {
        let _ = writeln!(out, "// Cold (help(name)): {}.", cold_items.join(", "));
    }
}

const SHELL_TIP: &str = "- shell: prefer argv; omit wait_seconds for yield_time_ms. status:\"exited\": check r.exit_code!==0 & r.error_context; \"running\": emit r.task_id & r.live?.stdout_tail. Child trees die on exit (use terminal_open for daemons).\n";
const MUTATION_TIP: &str = "- Mutations: 8+ hex sha256; return 16-hex r.sha256 & files[i].sha256. Pass multi-line text via outer inputs:[{key,value}] (INPUTS.<k>) to avoid backtick/${} escaping; write/edit/delete reuse cached sha256 (incl. append).\n";
const APPLY_PATCH_TIP: &str = "- apply_patch: *** Begin Patch (*** Add|Update|Delete File: <rel> [@<8+hex>], @@ [anchor], *** End Patch) or Unified Diff (needs expected_sha256 map).\n";

pub fn render_tool_description(
    tool_name: &str,
    specs: &[ToolSpecEntry],
    read_only: bool,
) -> String {
    render_tool_description_with_env(tool_name, specs, read_only, None, crate::ShellKind::Auto)
}

fn capability_tips(specs: &[ToolSpecEntry], allow_rw: bool) -> (String, bool) {
    if !allow_rw {
        return (String::new(), false);
    }
    let has_shell = specs
        .iter()
        .any(|s| s.js_name == OperationKind::Shell.js_name());
    let has_mut = specs.iter().any(|s| {
        s.js_name == OperationKind::Write.js_name()
            || s.js_name == OperationKind::Edit.js_name()
            || s.js_name == OperationKind::ApplyPatch.js_name()
    });
    let has_patch = specs
        .iter()
        .any(|s| s.js_name == OperationKind::ApplyPatch.js_name());
    let mut tips = String::new();
    if has_shell {
        tips.push_str(SHELL_TIP);
    }
    if has_mut {
        tips.push_str(MUTATION_TIP);
    }
    if has_patch {
        tips.push_str(APPLY_PATCH_TIP);
    }
    (tips, has_mut)
}

fn render_tools_ts_tail(
    out: &mut String,
    specs: &[ToolSpecEntry],
    has_mut: bool,
    declare_inputs: bool,
    already_emitted: Option<&AliasNeeds>,
) {
    let needs = AliasNeeds::for_specs(specs);
    needs.emit_into(out, already_emitted);
    let hoist_comment = if has_mut {
        "// All tools accept optional cwd; file mutations also accept preview, operation_id.\n"
    } else {
        "// All tools accept optional cwd.\n"
    };
    out.push_str(hoist_comment);
    if declare_inputs {
        out.push_str("declare const INPUTS: Readonly<Record<string, string>>;\n");
    }
    if specs.iter().any(|s| !s.cold) {
        out.push_str("declare const tools: {\n");
        render_specs_block(out, specs);
        out.push_str("};\n");
    }
    render_cold_index(out, specs);
    out.push_str("```");
}

pub fn render_tool_description_with_env(
    tool_name: &str,
    specs: &[ToolSpecEntry],
    read_only: bool,
    default_cwd: Option<&Path>,
    shell: crate::ShellKind,
) -> String {
    render_tool_description_with_env_and_mode(
        tool_name,
        specs,
        read_only,
        default_cwd,
        shell,
        crate::config::PromptMode::Code,
        None,
    )
}

pub fn render_tool_description_with_env_and_mode(
    tool_name: &str,
    specs: &[ToolSpecEntry],
    read_only: bool,
    default_cwd: Option<&Path>,
    shell: crate::ShellKind,
    mode: crate::config::PromptMode,
    host_label: Option<&str>,
) -> String {
    let resolved_shell = shell.resolve().as_str();
    let mode_tag = crate::types::format_mode_tag(mode, host_label, "NOT client");
    let env_line = if read_only {
        match default_cwd {
            Some(cwd) => format!(
                "Read-only (no write/shell). Env ({mode_tag}): {}, cwd={}.\n",
                std::env::consts::OS,
                cwd.display()
            ),
            None => format!(
                "Read-only (no write/shell). Env ({mode_tag}): {}.\n",
                std::env::consts::OS,
            ),
        }
    } else {
        match default_cwd {
            Some(cwd) => format!(
                "Env ({mode_tag}): {}, shell={}, cwd={}.\n",
                std::env::consts::OS,
                resolved_shell,
                cwd.display()
            ),
            None => format!(
                "Env ({mode_tag}): {}, shell={}.\n",
                std::env::consts::OS,
                resolved_shell
            ),
        }
    };
    let scope_line = "ES module JS sandbox (top-level await, Promise.all; no Node/fs/net/import).";
    let has_read = specs
        .iter()
        .any(|s| s.js_name == OperationKind::Read.js_name());
    let has_read_many = specs
        .iter()
        .any(|s| s.js_name == OperationKind::ReadMany.js_name());
    let has_grep = specs
        .iter()
        .any(|s| s.js_name == OperationKind::Grep.js_name());

    let mut read_tips = String::new();
    if has_read || has_read_many || has_grep {
        let mut parts = Vec::new();
        if has_read {
            parts.push("read: path:start-end, #Symbol, outline, raw");
        }
        if has_read_many {
            parts.push(
                "read_many: shared 48KiB (20 paths, 100 metadata_only), per-file files[i].error",
            );
        }
        if has_grep {
            parts.push("grep(context): m.snippet & 8-char file_hashes");
        }
        let _ = writeln!(read_tips, "- {}.", parts.join("; "));
    }
    let (rw_tips, has_mut) = capability_tips(specs, !read_only);

    let store_scope = if tool_name == "Explore" {
        "Explore/Exec"
    } else {
        "cells"
    };
    let mut out = format!(
        concat!(
            "{env_line}{scope_line} Call tools.*; cwd is stateless & must exist. Rejects Error(.code,.recovery).\n",
            "- Helpers: INPUTS (missing throws ReferenceError, max 64/256B/8MiB); store(k,v)/load(k)/store_keys() shared across {store_scope}; text(...args)/console.log; image({{data,mime_type}}|data: URI); help(name?).\n",
            "{read_tips}{rw_tips}\n",
            "```ts\n",
        ),
        env_line = env_line,
        scope_line = scope_line,
        store_scope = store_scope,
        read_tips = read_tips,
        rw_tips = rw_tips,
    );
    render_tools_ts_tail(&mut out, specs, has_mut, true, None);
    out
}

/// Incremental `Exec` description when `Explore` is also exposed,
/// avoiding duplicating the full sandbox preamble and read-only tool signatures.
pub fn render_exec_incremental_description(
    rw_only_specs: &[ToolSpecEntry],
    ro_specs: &[ToolSpecEntry],
    shell: crate::ShellKind,
) -> String {
    let resolved_shell = shell.resolve().as_str();
    let ro_names = ro_specs
        .iter()
        .map(|s| s.js_name.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let (rw_tips, has_mut) = capability_tips(rw_only_specs, true);
    let mut out = format!(
        "Write/exec/terminal JS sandbox (shell={resolved_shell}); shares helpers/INPUTS/store & read-only tools.* declared in Explore ({ro_names}).\n\
{rw_tips}\n\
```ts\n"
    );
    let ro_needs = AliasNeeds::for_specs(ro_specs);
    render_tools_ts_tail(&mut out, rw_only_specs, has_mut, false, Some(&ro_needs));
    out
}

pub fn render_wait_description() -> String {
    render_wait_description_for_surface(crate::types::ToolSurface::Split)
}

pub fn render_wait_description_for_surface(surface: crate::types::ToolSurface) -> String {
    match surface {
        crate::types::ToolSurface::Split => "Wait on a yielded `Explore`/`Exec` cell for new output or final result. Call `Cancel({ cell_id })` to stop.".to_string(),
        crate::types::ToolSurface::Unified => "Wait on a yielded `Exec` cell for new output or final result. Call `Cancel({ cell_id })` to stop.".to_string(),
    }
}

fn semantic_field_type(
    kind: Option<OperationKind>,
    field_name: &str,
    base_ty: String,
    use_aliases: bool,
) -> String {
    if use_aliases && kind == Some(OperationKind::Edit) && field_name == "edits" {
        return "EditOp[]/*1..=50*/".to_string();
    }
    match (kind, field_name) {
        (Some(OperationKind::Shell), "argv") => {
            return format!("{base_ty}/*direct exec, no shell quoting*/");
        }
        (Some(OperationKind::TerminalInput), "key") => {
            return format!("{base_ty}/*enter|esc|shift+tab|up|f1..f12|ctrl+c|alt+b*/");
        }
        (Some(OperationKind::Write), "mode") => {
            return format!("{base_ty}/*default:create/replace;auto-mkdir*/");
        }
        (Some(OperationKind::TerminalRead), "wait_seconds") => {
            return format!("{base_ty}/*wait if since_screen matches/cursor at end*/");
        }
        _ => {}
    }
    match field_name {
        "offset" => "number/*1-based*/".to_string(),
        "start_line" => "number/*1-based incl*/".to_string(),
        "depth" => "number/*1..=4 dir tree*/".to_string(),
        "context" => "number/*0..=25*/".to_string(),
        "raw" => "boolean/*strip \"N: \"*/".to_string(),
        "since_sha256" => "string/*diff-read*/".to_string(),
        "stdin" => "string/*one-shot EOF*/".to_string(),
        "keep_stdin" => "boolean/*pipe via tools.input*/".to_string(),
        _ => base_ty,
    }
}

fn render_ts_object(
    schema: &Value,
    root: &Value,
    depth: usize,
    visiting: &mut BTreeSet<String>,
    kind: Option<OperationKind>,
    omit_fields: &[&str],
    use_aliases: bool,
) -> String {
    if schema
        .get("properties")
        .and_then(Value::as_object)
        .is_some_and(|props| !props.is_empty())
    {
        let entries = sorted_object_props(schema, omit_fields);
        if entries.is_empty() {
            return "{}".to_string();
        }
        let mut fields = Vec::with_capacity(entries.len());
        for (name, prop_schema, is_req) in entries {
            let opt = if is_req { "" } else { "?" };
            let key = if name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
                && !name.as_bytes().first().is_some_and(u8::is_ascii_digit)
            {
                name.clone()
            } else {
                serde_json::to_string(name).unwrap_or_else(|_| name.clone())
            };
            let base_ty = render_ts_type(prop_schema, root, depth + 1, visiting, use_aliases);
            let ty = semantic_field_type(kind, name, base_ty, use_aliases);
            fields.push(format!("{key}{opt}:{ty}"));
        }
        return format!("{{{}}}", fields.join(";"));
    }
    if let Some(add) = schema.get("additionalProperties")
        && add != false
    {
        let v = if add == true {
            "any".to_string()
        } else {
            render_ts_type(add, root, depth + 1, visiting, use_aliases)
        };
        return format!("Record<string,{v}>");
    }
    "{}".to_string()
}

fn render_ts_type(
    schema: &Value,
    root: &Value,
    depth: usize,
    visiting: &mut BTreeSet<String>,
    use_aliases: bool,
) -> String {
    if depth > 6 {
        return "any".to_string();
    }
    if let Some(reference) = schema.get("$ref").and_then(Value::as_str) {
        if let Some(ptr) = reference.strip_prefix('#') {
            if !visiting.insert(reference.to_string()) {
                return "any".to_string();
            }
            let rendered = root
                .pointer(ptr)
                .map(|target| render_ts_type(target, root, depth, visiting, use_aliases))
                .unwrap_or_else(|| "any".to_string());
            visiting.remove(reference);
            return rendered;
        }
        return "any".to_string();
    }
    if let Some(c) = schema.get("const") {
        return c.to_string();
    }
    if let Some(values) = schema.get("enum").and_then(Value::as_array) {
        return values
            .iter()
            .map(Value::to_string)
            .collect::<Vec<_>>()
            .join("|");
    }
    if let Some(variants) = schema
        .get("oneOf")
        .or_else(|| schema.get("anyOf"))
        .and_then(Value::as_array)
    {
        let mut parts: Vec<String> = Vec::new();
        for v in variants {
            if v.get("type").and_then(Value::as_str) == Some("null") {
                continue;
            }
            let p = render_ts_type(v, root, depth + 1, visiting, use_aliases);
            if !parts.contains(&p) {
                parts.push(p);
            }
        }
        return if parts.is_empty() {
            "any".to_string()
        } else {
            parts.join("|")
        };
    }

    let kind = schema
        .get("type")
        .and_then(Value::as_str)
        .or_else(|| {
            schema
                .get("type")
                .and_then(Value::as_array)
                .and_then(|arr| arr.iter().filter_map(Value::as_str).find(|s| *s != "null"))
        })
        .unwrap_or("any");

    match kind {
        "string" => "string".to_string(),
        "boolean" => "boolean".to_string(),
        "integer" => match (schema.get("minimum"), schema.get("maximum")) {
            (Some(lo), Some(hi)) if hi.as_u64().is_some_and(|v| v < 100) => {
                format!("number/*{lo}..={hi}*/")
            }
            _ => "number".to_string(),
        },
        "number" => "number".to_string(),
        "null" => "null".to_string(),
        "array" => {
            let item = schema
                .get("items")
                .map(|i| render_ts_type(i, root, depth + 1, visiting, use_aliases))
                .unwrap_or_else(|| "any".to_string());
            let base = if item.contains('|') {
                format!("({item})[]")
            } else {
                format!("{item}[]")
            };
            match (schema.get("minItems"), schema.get("maxItems")) {
                (Some(lo), Some(hi)) if hi.as_u64().is_some_and(|v| v < 100) => {
                    format!("{base}/*{lo}..={hi}*/")
                }
                (None, Some(hi)) if hi.as_u64().is_some_and(|v| v < 100) => {
                    format!("{base}/*max {hi}*/")
                }
                _ => base,
            }
        }
        "object" => render_ts_object(schema, root, depth, visiting, None, &[], use_aliases),
        _ => "any".to_string(),
    }
}

#[cfg(test)]
#[path = "wire_ts_contract_tests.rs"]
mod wire_ts_contract_tests;

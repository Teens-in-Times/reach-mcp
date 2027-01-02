//! Snake_case tool naming, dialect-projected TypeScript declarations, and `Guided`/`Lean` Code Mode prompts.
mod ts_render;

use ts_render::{AliasNeeds, extract_param_docs, format_signature};

use crate::{
    operation::{
        OperationKind,
        dialect::{DialectKind, HarnessDeltaOverlay, OuterToolKind},
    },
    types::PromptStyle,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt::Write;
use std::path::Path;

pub const DEFAULT_YIELD_TIME_MS: u64 = 60_000;
pub const MAX_YIELD_TIME_MS: u64 = 300_000;
pub const DISPLAY_CWD_MAX_BYTES: usize = 48;
pub use crate::types::{DEFAULT_MAX_OUTPUT_TOKENS, MAX_MAX_OUTPUT_TOKENS, MIN_MAX_OUTPUT_TOKENS};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ToolSpecEntry {
    pub op_name: String,
    pub js_name: String,
    pub description: String,
    pub read_only: bool,
    #[serde(default)]
    pub cold: bool,
    pub ts_signature: String,
    #[serde(default)]
    pub full_ts_signature: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub example: Option<String>,
    #[serde(default)]
    pub params: Vec<(String, String)>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ParsedSource {
    pub code: String,
    pub yield_time_ms: u64,
    pub max_output_tokens: usize,
}

/// Normalize display `cwd` for outer `guide` and `Env (...)` prompts:
/// converts `\` to `/` (eliminating JSON `\\` byte doubling) and tail-abbreviates
/// paths longer than `max_bytes` along UTF-8 character boundaries as `.../<parent>/<leaf>`.
pub fn format_display_cwd(cwd: &Path, max_bytes: usize) -> String {
    let raw = cwd.to_string_lossy().replace('\\', "/");
    let posix = if let Some(rest) = raw.strip_prefix("//?/UNC/") {
        format!("//{rest}")
    } else if let Some(rest) = raw.strip_prefix("//?/") {
        rest.to_owned()
    } else {
        raw
    };
    if posix.len() <= max_bytes {
        return posix;
    }
    if max_bytes <= 3 {
        let mut end = max_bytes.min(posix.len());
        while end > 0 && !posix.is_char_boundary(end) {
            end -= 1;
        }
        return posix[..end].to_owned();
    }
    let trimmed = if posix.len() > 1 {
        posix.trim_end_matches('/')
    } else {
        posix.as_str()
    };
    let segments: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();
    if segments.len() >= 2 {
        let cand = format!(
            ".../{}/{}",
            segments[segments.len() - 2],
            segments[segments.len() - 1]
        );
        if cand.len() <= max_bytes {
            return cand;
        }
    }
    if let Some(leaf) = segments.last() {
        let cand = format!(".../{leaf}");
        if cand.len() <= max_bytes {
            return cand;
        }
    }
    let tail_budget = max_bytes - 3;
    let mut idx = trimmed.len().saturating_sub(tail_budget);
    while idx < trimmed.len() && !trimmed.is_char_boundary(idx) {
        idx += 1;
    }
    format!("...{}", &trimmed[idx..])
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

/// Validate JavaScript source text and clamp explicit `yield_ms` / `max_output_tokens`.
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

/// Strip an accidental outer Markdown code fence (e.g. ```` ```js\n...\n``` ````) so a
/// model that wraps `code` in fenced markdown doesn't waste a turn on `SyntaxError`.
fn strip_outer_markdown_fence(src: &str) -> &str {
    let trimmed = src.trim();
    let Some(after_open) = trimmed.strip_prefix("```") else {
        return src;
    };
    let Some(nl) = after_open.find('\n') else {
        return src;
    };
    let lang = after_open[..nl].trim();
    if !lang.is_empty()
        && !matches!(
            lang.to_ascii_lowercase().as_str(),
            "js" | "javascript" | "ts" | "typescript" | "mjs" | "cjs" | "jsx" | "tsx"
        )
    {
        return src;
    }
    let body = &after_open[nl + 1..];
    let body_trimmed = body.trim_end();
    if let Some(before_close) = body_trimmed.strip_suffix("```") {
        let inner = before_close.trim_end_matches([' ', '\t']);
        if inner.is_empty() || inner.ends_with('\n') || inner.ends_with('\r') {
            return inner;
        }
    }
    src
}

pub fn parse_exec_source_with_default(
    input: &str,
    explicit_yield_ms: Option<u64>,
    explicit_max_tokens: Option<usize>,
    default_max_tokens: usize,
) -> Result<ParsedSource, String> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    let input = strip_outer_markdown_fence(input);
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
        OperationKind::Recover => Some("recover"),
        OperationKind::Info => Some("info"),
        OperationKind::Transfer => Some("transfer"),
        _ => None,
    }
}

/// Full wire TypeScript return shape for each Reach v2.0 operation (used by `full_ts_signature` / `help(name)`).
fn return_ts_type(kind: OperationKind) -> &'static str {
    match kind {
        OperationKind::Read => "FileEntry",
        OperationKind::Glob => {
            "{root:string;matches:{path:string}[];truncated?:boolean;skipped:number}"
        }
        OperationKind::Grep => {
            "{root:string;matches:{path:string;line?:number;text?:string;snippet?:string;enclosing_symbol?:string}[];file_hashes?:Record<string,string>;truncated?:boolean;skipped:number}"
        }
        OperationKind::Shell => "ShellRes",
        OperationKind::ProcOpen => "ProcRec",
        OperationKind::ProcRead => "ProcReadRes",
        OperationKind::ProcSend => "ProcReadRes&{delivery?:string}",
        OperationKind::Write | OperationKind::Edit | OperationKind::Delete => "MutRes",
        OperationKind::Recover => {
            "MutRes|{source_task_id:string;files:{path:string;before:object;proposed:object;current:object;matches_before:boolean;matches_proposed:boolean}[];recorded_receipt?:object}"
        }
        OperationKind::Info => {
            "{server:string;version:string;os:string;shell:string;available_shells:string[];default_cwd:string;path_mode:string;roots:string[];denied_paths?:string[];prompt_mode:string;tool_surface:string;host_label?:string;principal:string;scopes:string[];js_engine:string;stateless_http:boolean;pty:boolean;terminal_backend:{available:boolean;implementation:string;alternate_screen:boolean;process_tree_owned_before_start:boolean;error?:string}}"
        }
        OperationKind::Transfer => {
            "{action:string;ticket?:string;download_path?:string;url_path?:string;expires_in_s?:number;mime_type?:string;bytes?:number;revoked?:boolean}"
        }
    }
}

/// Lean hot-signature return shape for `declare const tools` (folds verbose read-only fields).
fn hot_return_ts_type(kind: OperationKind) -> &'static str {
    match kind {
        OperationKind::Glob => "{matches:{path:string}[]}",
        OperationKind::Grep => "{matches:{path:string;line?:number}[]}",
        _ => return_ts_type(kind),
    }
}

fn rename_schema_object_fields(obj: &mut Value, renames: &[(&str, &str)]) {
    let Some(map) = obj.as_object_mut() else {
        return;
    };
    if let Some(Value::Object(props)) = map.get_mut("properties") {
        let mut next = serde_json::Map::with_capacity(props.len());
        for (k, v) in std::mem::take(props) {
            let mapped = renames
                .iter()
                .find_map(|&(from, to)| (k == from && from != to).then_some(to))
                .map(str::to_owned)
                .unwrap_or(k);
            next.insert(mapped, v);
        }
        *props = next;
    }
    if let Some(Value::Array(req)) = map.get_mut("required") {
        for item in req.iter_mut() {
            if let Value::String(s) = item
                && let Some(to) = renames
                    .iter()
                    .find_map(|&(from, to)| (s == from && from != to).then_some(to))
            {
                *s = to.to_owned();
            }
        }
    }
}

fn project_inner_schema(
    raw: &Value,
    kind: Option<OperationKind>,
    overlay: HarnessDeltaOverlay,
) -> Value {
    let mut schema = raw.clone();
    let Some(op) = kind else {
        return schema;
    };
    if overlay.rules.is_empty() {
        return schema;
    }
    let Some(props_snapshot) = schema
        .get("properties")
        .and_then(Value::as_object)
        .map(|m| m.keys().cloned().collect::<Vec<_>>())
    else {
        return schema;
    };
    let mut top_renames: Vec<(String, &'static str)> = Vec::new();
    for k in &props_snapshot {
        if let Some(native) = overlay.inner_native_for(op, k)
            && native != k
        {
            top_renames.push((k.clone(), native));
        }
    }
    if !top_renames.is_empty() {
        let pairs: Vec<(&str, &str)> = top_renames
            .iter()
            .map(|(from, to)| (from.as_str(), *to))
            .collect();
        rename_schema_object_fields(&mut schema, &pairs);
    }

    if op == OperationKind::Read
        && overlay.has_read_line_range()
        && let Some(Value::Object(props)) = schema.get_mut("properties")
    {
        if let Some(Value::Object(sl)) = props.get_mut("start_line") {
            sl.insert(
                "description".to_owned(),
                Value::String("1-based inclusive start line.".to_owned()),
            );
        }
        if let Some(Value::Object(el)) = props.get_mut("end_line") {
            el.remove("maximum");
            el.insert(
                "description".to_owned(),
                Value::String(
                    "1-based inclusive end line (>= start_line; >2000-line windows clamp to 2000)."
                        .to_owned(),
                ),
            );
        }
    }

    if op == OperationKind::Edit {
        let p_key = overlay.inner_param(OperationKind::Edit, "path");
        let old_key = overlay.inner_param(OperationKind::Edit, "old_string");
        let new_key = overlay.inner_param(OperationKind::Edit, "new_string");
        let cwd_key = overlay.inner_param(OperationKind::Edit, "cwd");
        let file_renames = [
            ("path", p_key),
            ("old_string", old_key),
            ("new_string", new_key),
            ("cwd", cwd_key),
        ];
        rename_schema_tree(&mut schema, &file_renames, 0);
    }
    schema
}

fn rename_schema_tree(node: &mut Value, renames: &[(&str, &str)], depth: usize) {
    if depth > 12 {
        return;
    }
    rename_schema_object_fields(node, renames);
    let Some(map) = node.as_object_mut() else {
        return;
    };
    if let Some(Value::Object(defs)) = map.get_mut("$defs") {
        for def_val in defs.values_mut() {
            rename_schema_tree(def_val, renames, depth + 1);
        }
    }
    if let Some(Value::Object(props)) = map.get_mut("properties") {
        for prop_val in props.values_mut() {
            rename_schema_tree(prop_val, renames, depth + 1);
        }
    }
    if let Some(items) = map.get_mut("items") {
        rename_schema_tree(items, renames, depth + 1);
    }
    if let Some(addl) = map.get_mut("additionalProperties") {
        rename_schema_tree(addl, renames, depth + 1);
    }
    for kw in ["anyOf", "oneOf", "allOf"] {
        if let Some(Value::Array(arr)) = map.get_mut(kw) {
            for elem in arr {
                rename_schema_tree(elem, renames, depth + 1);
            }
        }
    }
}

fn project_op_prose(
    kind: Option<OperationKind>,
    overlay: HarnessDeltaOverlay,
    raw: &str,
) -> String {
    let Some(op) = kind else {
        return raw.to_owned();
    };
    if overlay.rules.is_empty() {
        return raw.to_owned();
    }
    let mut out = raw.to_owned();
    if op == OperationKind::Read && overlay.inner_param(OperationKind::Read, "limit") == "end_line"
    {
        out = out.replace(
            "no offset/range is given, read the last `limit` lines",
            "no `start_line`/`end_line` range is given, read the trailing lines",
        );
    }
    for canonical in [
        "path",
        "cwd",
        "command",
        "timeout_ms",
        "old_string",
        "new_string",
        "offset",
        "limit",
        "id",
        "wait_ms",
    ] {
        let native = overlay.inner_param(op, canonical);
        if native != canonical {
            out = out.replace(&format!("`{canonical}`"), &format!("`{native}`"));
            if canonical == "old_string" {
                out = out.replace("(old_string,", &format!("({native},"));
            }
        }
    }
    out
}

fn dialect_tool_example(kind: OperationKind, overlay: HarnessDeltaOverlay) -> String {
    let p_read = overlay.inner_param(OperationKind::Read, "path");
    let p_write = overlay.inner_param(OperationKind::Write, "path");
    let p_edit = overlay.inner_param(OperationKind::Edit, "path");
    let p_del = overlay.inner_param(OperationKind::Delete, "path");
    let old_k = overlay.inner_param(OperationKind::Edit, "old_string");
    let new_k = overlay.inner_param(OperationKind::Edit, "new_string");
    let cmd_k = overlay.inner_param(OperationKind::ProcOpen, "command");
    match kind {
        OperationKind::Read => format!(
            "await tools.read(\"src/main.rs:1-40,120-160\") // or tools.read({{ {p_read}: \"src\", outline: true, pattern: \"fn run_\" }}) / {{ {p_read}, diff: true }}"
        ),
        OperationKind::Glob => {
            "await tools.glob(\"src/**/*.rs\") // m.path is directly passable to tools.read(m.path)"
                .to_owned()
        }
        OperationKind::Grep => {
            "await tools.grep({ pattern: \"fn main\", path: \"src\", fixed_strings: true, context: 2 }) // m.path is directly passable to tools.read(m.path)"
                .to_owned()
        }
        OperationKind::Write => format!(
            "await tools.write({{ {p_write}: \"dir/file.txt\", content: \"hello\\n\" }}) // auto-creates parent dirs"
        ),
        OperationKind::Edit => format!(
            "await tools.edit({{ {p_edit}: \"a.rs\", {old_k}: \"old\", {new_k}: \"new\" }}) // or {{ files: [{{ {p_edit}, edits: [{{ {old_k}, {new_k} }}] }}] }}"
        ),
        OperationKind::Delete => format!(
            "await tools.delete(\"tmp/old.txt\") // or {{ {p_del}: \"tmp/old.txt\", if_exists: true }} / {{ {p_del}: \"tmp/empty\", empty_dir: true }}"
        ),
        OperationKind::Shell => "await tools.shell(\"cargo test\") // or [\"git\", \"status\"]".to_owned(),
        OperationKind::ProcOpen => format!(
            "await tools.proc_open({{ {cmd_k}: \"python -i\", pty: false }}) // pty:true only for TUI"
        ),
        OperationKind::ProcRead => {
            "await tools.proc_read({ id, wait_ms: 2000, wait_for: \">>>\", view: \"stream\" })"
                .to_owned()
        }
        OperationKind::ProcSend => {
            "await tools.proc_send({ id, text: \"help\\n\", wait_ms: 2000, wait_for: \">>>\" }) // or { id, close: true }"
                .to_owned()
        }
        OperationKind::Transfer => {
            "await tools.transfer(\"download_ticket\", \"out.zip\") // or tools.transfer(\"revoke\", \"rt_...\") / { action: \"upload_hint\", path: \"in.bin\" }"
                .to_owned()
        }
        OperationKind::Recover => {
            "await tools.recover({ last: true }) // inspect first; add restore: true to revert"
                .to_owned()
        }
        OperationKind::Info => "await tools.info()".to_owned(),
    }
}

/// Build Canonical TypeScript-annotated tool specs (zero-change wrapper over [`build_specs_for_dialect`]).
pub fn build_specs(tools: &[rmcp::model::Tool]) -> Vec<ToolSpecEntry> {
    build_specs_for_dialect(tools, DialectKind::Canonical)
}

/// Build dialect-projected TypeScript-annotated tool specs for `tools` from `dialect.overlay()`.
pub fn build_specs_for_dialect(
    tools: &[rmcp::model::Tool],
    dialect: DialectKind,
) -> Vec<ToolSpecEntry> {
    let overlay = dialect.overlay();
    tools
        .iter()
        .map(|t| {
            let op_name = t.name.to_string();
            let kind = OperationKind::from_name(&op_name);
            let js_name = to_js_name(&op_name);
            let description =
                project_op_prose(kind, overlay, t.description.as_deref().unwrap_or_default());
            let read_only = t
                .annotations
                .as_ref()
                .and_then(|a| a.read_only_hint)
                .unwrap_or(false);
            let cold = is_cold_op(&op_name);
            let raw_schema = Value::Object((*t.input_schema).clone());
            let schema = project_inner_schema(&raw_schema, kind, overlay);
            let hot_ret = kind.map_or("any", hot_return_ts_type);
            let full_ret = kind.map_or("any", return_ts_type);
            let ts_signature = format_signature(kind, &js_name, &schema, hot_ret, true, dialect);
            let mut full_ts_signature =
                format_signature(kind, &js_name, &schema, full_ret, false, dialect);
            if matches!(kind, Some(OperationKind::Glob | OperationKind::Grep)) {
                full_ts_signature.push_str(" // m.path is directly passable to tools.read(m.path)");
            }
            let example = kind.map(|k| dialect_tool_example(k, overlay));
            let params = extract_param_docs(&schema)
                .into_iter()
                .map(|(k, d)| (k, project_op_prose(kind, overlay, &d)))
                .collect();
            ToolSpecEntry {
                op_name,
                js_name,
                description,
                read_only,
                cold,
                ts_signature,
                full_ts_signature,
                example,
                params,
            }
        })
        .collect()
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

const SHELL_TIP: &str = "- shell(300s, verbose>=2KiB auto-compacts w/ raw in load(\"_out_N\"); compact:false disables); proc_open(pty?:true for TUI); proc_send(wait_ms, wait_for?) (Wait/Cancel c_*/p_*).\n";

fn format_mutation_tip(dialect: DialectKind) -> String {
    let edit_path = dialect.overlay().inner_param(OperationKind::Edit, "path");
    format!("- Auto-OCC; write auto-mkdir; edit {edit_path}|files[]; inputs->INPUTS[k].\n")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GuidedSlice {
    None,
    UnifiedAll,
    ReadOnly,
    WriteExec,
}

fn render_guided_examples(
    out: &mut String,
    specs: &[ToolSpecEntry],
    dialect: DialectKind,
    slice: GuidedSlice,
) {
    if slice == GuidedSlice::None {
        return;
    }
    let overlay = dialect.overlay();
    let p_read = overlay.inner_param(OperationKind::Read, "path");
    let p_edit = overlay.inner_param(OperationKind::Edit, "path");
    let old_k = overlay.inner_param(OperationKind::Edit, "old_string");
    let new_k = overlay.inner_param(OperationKind::Edit, "new_string");
    let cmd_k = overlay.inner_param(OperationKind::Shell, "command");

    let has = |op: OperationKind| specs.iter().any(|s| s.js_name == op.js_name());
    let has_read = has(OperationKind::Read);
    let has_grep = has(OperationKind::Grep);
    let has_write = has(OperationKind::Write);
    let has_edit = has(OperationKind::Edit);
    let has_shell = has(OperationKind::Shell);
    let has_proc = has(OperationKind::ProcOpen);

    let want_ro = matches!(slice, GuidedSlice::UnifiedAll | GuidedSlice::ReadOnly);
    let want_rw = matches!(slice, GuidedSlice::UnifiedAll | GuidedSlice::WriteExec);

    if want_ro && has_read {
        if has_grep {
            let _ = writeln!(
                out,
                "// 1) Fan-out (3-10 ops; return raw objects, not .text):\nconst [m,f,s,h]=await Promise.all([tools.read({{{p_read}:'src',outline:true,pattern:'Auth'}}),tools.read('src/auth.rs#verify_token'),tools.read('src/main.rs:1-40,180-220'),tools.grep({{pattern:'verify_token',glob:'*.rs'}})]); return {{m,f,s,h}};"
            );
        } else {
            let _ = writeln!(
                out,
                "// 1) Fan-out (3-10 reads; return raw objects, not .text):\nconst [m,f,s]=await Promise.all([tools.read({{{p_read}:'src',outline:true,pattern:'Auth'}}),tools.read('src/auth.rs#verify_token'),tools.read('src/main.rs:1-40,180-220')]); return {{m,f,s}};"
            );
        }
    }
    if want_rw && has_write && has_shell {
        let _ = writeln!(
            out,
            "// 2) Multiline w/ zero JS quoting via Exec.inputs:\n// Exec({{inputs:{{py:'import os\\n...'}},code:\"await tools.write('tmp/c.py',INPUTS.py);return await tools.shell('python tmp/c.py')\"}})"
        );
    }
    if want_rw && has_edit && has_shell {
        let _ = writeln!(
            out,
            "// 3) Multi-file edit + cd() + verify in 1 cell:\nawait tools.edit({{files:[{{{p_edit}:'src/a.rs',{old_k}:'f(x)',{new_k}:'f(x,1)'}},{{{p_edit}:'src/b.rs',{old_k}:'f(0)',{new_k}:'f(0,1)'}}]}});\ncd('crates/core'); return await tools.shell({{{cmd_k}:'cargo test -q'}}); // compact:false for raw"
        );
    }
    if want_ro && has_read {
        let _ = writeln!(
            out,
            "// 4) Spill slice (jq/BM25 query) & diff re-read:\nconst e=load('_out_1',{{jq:'.errors[0:5]'}}); // or {{query:'timeout auth',limit:20}}\nconst d=await tools.read({{{p_read}:'src/a.rs',diff:true}});"
        );
    }
    if want_rw && has_proc && has_shell {
        let _ = writeln!(
            out,
            "// 5) Event-driven proc (no blind sleep):\nconst p=await tools.proc_open('npm run dev'); await tools.proc_read({{id:p.id,wait_for:'port:3000',wait_ms:15000}});\nconst r=await tools.shell('curl -s http://127.0.0.1:3000/health'); await tools.proc_send({{id:p.id,close:true}}); return r;"
        );
    }
}

pub fn render_tool_description(
    tool_name: &str,
    specs: &[ToolSpecEntry],
    read_only: bool,
) -> String {
    render_tool_description_with_env(tool_name, specs, read_only, None, crate::ShellKind::Auto)
}

fn capability_tips(
    specs: &[ToolSpecEntry],
    allow_rw: bool,
    dialect: DialectKind,
) -> (String, bool) {
    if !allow_rw {
        return (String::new(), false);
    }
    let has_shell = specs
        .iter()
        .any(|s| s.js_name == OperationKind::Shell.js_name());
    let has_mut = specs.iter().any(|s| {
        s.js_name == OperationKind::Write.js_name() || s.js_name == OperationKind::Edit.js_name()
    });
    let mut tips = String::new();
    if has_shell {
        tips.push_str(SHELL_TIP);
    }
    if has_mut {
        tips.push_str(&format_mutation_tip(dialect));
    }
    (tips, has_mut)
}

fn render_tools_ts_tail(
    out: &mut String,
    specs: &[ToolSpecEntry],
    declare_inputs: bool,
    already_emitted: Option<&AliasNeeds>,
    dialect: DialectKind,
    guided_slice: GuidedSlice,
) {
    let needs = AliasNeeds::for_specs(specs);
    needs.emit_lean_into(out, already_emitted, dialect);
    let cwd_param = dialect.overlay().inner_param(OperationKind::Read, "cwd");
    let _ = writeln!(out, "// All: {cwd_param}?.");
    if declare_inputs {
        out.push_str("declare const INPUTS:Readonly<Record<string,string>>;\n");
    }
    if specs.iter().any(|s| !s.cold) {
        out.push_str("declare const tools: {\n");
        render_specs_block(out, specs);
        out.push_str("};\n");
    }
    render_cold_index(out, specs);
    render_guided_examples(out, specs, dialect, guided_slice);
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
    render_tool_description_with_options(
        tool_name,
        specs,
        read_only,
        default_cwd,
        shell,
        mode,
        host_label,
        DialectKind::Canonical,
        PromptStyle::Guided,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn render_tool_description_with_options(
    tool_name: &str,
    specs: &[ToolSpecEntry],
    read_only: bool,
    default_cwd: Option<&Path>,
    shell: crate::ShellKind,
    mode: crate::config::PromptMode,
    host_label: Option<&str>,
    dialect: DialectKind,
    style: PromptStyle,
    split_surface: bool,
) -> String {
    let resolved_shell = shell.resolve().as_str();
    let mode_tag = crate::types::format_mode_tag(mode, host_label, "NOT client");
    let display_cwd = default_cwd
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| format_display_cwd(p, DISPLAY_CWD_MAX_BYTES));
    let env_line = if read_only {
        match display_cwd {
            Some(cwd) => format!(
                "Read-only. Env ({mode_tag}): {}, cwd={cwd}.\n",
                std::env::consts::OS
            ),
            None => format!("Read-only. Env ({mode_tag}): {}.\n", std::env::consts::OS),
        }
    } else {
        match display_cwd {
            Some(cwd) => format!(
                "Env ({mode_tag}): {}, shell={resolved_shell}, cwd={cwd}.\n",
                std::env::consts::OS
            ),
            None => format!(
                "Env ({mode_tag}): {}, shell={resolved_shell}.\n",
                std::env::consts::OS
            ),
        }
    };
    let has_read = specs
        .iter()
        .any(|s| s.js_name == OperationKind::Read.js_name());
    let has_grep = specs
        .iter()
        .any(|s| s.js_name == OperationKind::Grep.js_name());

    let mut read_tips = String::new();
    if has_read || has_grep {
        let mut parts = Vec::new();
        if has_read {
            parts.push("read: path:L1-L2,L3-L4/-N, #Sym, outline, diff:true, .raw_text/.json()");
        }
        if has_grep {
            parts.push("grep: snippet(<=25)+OCC");
        }
        let _ = writeln!(read_tips, "- {}.", parts.join("; "));
    }
    let (rw_tips, _) = capability_tips(specs, !read_only, dialect);
    let store_scope = if tool_name == "Explore" {
        "Explore/Exec"
    } else {
        "cells"
    };
    let mut out = format!(
        concat!(
            "{env_line}Params match native tools; Reach extensions below. Async JS (top-level await/return, Promise.all, Buffer/TextEncoder; no fs/import; process.env/exit unavailable). tools.* return typed objects—return raw/{{k:res}} (not .text/.matches). cd(dir); store/load(k,{{jq?,query?,section?,grep?}})/store_keys across {store_scope}; help(name?).\n",
            "{read_tips}{rw_tips}```ts\n",
        ),
        env_line = env_line,
        store_scope = store_scope,
        read_tips = read_tips,
        rw_tips = rw_tips,
    );
    let guided_slice = match style {
        PromptStyle::Lean => GuidedSlice::None,
        PromptStyle::Guided => {
            if read_only {
                GuidedSlice::ReadOnly
            } else if split_surface {
                GuidedSlice::WriteExec
            } else {
                GuidedSlice::UnifiedAll
            }
        }
    };
    render_tools_ts_tail(&mut out, specs, true, None, dialect, guided_slice);
    out
}

/// Incremental `Exec` description when `Explore` is also exposed.
pub fn render_exec_incremental_description(
    rw_only_specs: &[ToolSpecEntry],
    ro_specs: &[ToolSpecEntry],
    shell: crate::ShellKind,
) -> String {
    render_exec_incremental_description_with_style(
        rw_only_specs,
        ro_specs,
        shell,
        DialectKind::Canonical,
        PromptStyle::Guided,
    )
}

pub fn render_exec_incremental_description_with_style(
    rw_only_specs: &[ToolSpecEntry],
    ro_specs: &[ToolSpecEntry],
    shell: crate::ShellKind,
    dialect: DialectKind,
    style: PromptStyle,
) -> String {
    let resolved_shell = shell.resolve().as_str();
    let ro_names = ro_specs
        .iter()
        .map(|s| s.js_name.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let (rw_tips, _) = capability_tips(rw_only_specs, true, dialect);
    let mut out = format!(
        "Write/exec (shell={resolved_shell}); shares helpers/cd(dir)/INPUTS/store & Explore ({ro_names}).\n\
{rw_tips}```ts\n"
    );
    let ro_needs = AliasNeeds::for_specs(ro_specs);
    let slice = match style {
        PromptStyle::Guided => GuidedSlice::WriteExec,
        PromptStyle::Lean => GuidedSlice::None,
    };
    render_tools_ts_tail(
        &mut out,
        rw_only_specs,
        false,
        Some(&ro_needs),
        dialect,
        slice,
    );
    out
}

pub fn render_wait_description() -> String {
    render_wait_description_for_surface(crate::types::ToolSurface::Split)
}

pub fn render_wait_description_for_surface(_surface: crate::types::ToolSurface) -> String {
    render_wait_description_for_dialect(DialectKind::Canonical)
}

pub fn render_wait_description_for_dialect(dialect: DialectKind) -> String {
    let id_param = dialect.overlay().outer_param(OuterToolKind::Wait, "id");
    format!("List active c_*/p_* (omit {id_param}) or wait/read by {id_param}.")
}

#[cfg(test)]
#[path = "../wire_ts_contract_tests.rs"]
mod wire_ts_contract_tests;

#[cfg(test)]
pub(crate) fn format_signature_for_test(
    js_name: &str,
    schema: &serde_json::Value,
    hoist_common: bool,
) -> String {
    ts_render::format_signature(
        None,
        js_name,
        schema,
        "any",
        hoist_common,
        DialectKind::Canonical,
    )
}

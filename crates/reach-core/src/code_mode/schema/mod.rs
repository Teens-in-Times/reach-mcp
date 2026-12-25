//! Snake_case tool naming, logical TypeScript declaration rendering, and Code Mode prompts.
mod ts_render;

use ts_render::{AliasNeeds, extract_param_docs, format_signature};

use crate::operation::OperationKind;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt::Write;
use std::path::Path;

pub const DEFAULT_YIELD_TIME_MS: u64 = 15_000;
pub const MAX_YIELD_TIME_MS: u64 = 300_000;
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
        OperationKind::ApplyPatch => Some("apply_patch"),
        OperationKind::Recover => Some("recover (undo commit)"),
        OperationKind::Info => Some("info (env/scopes/PTY)"),
        OperationKind::Transfer => Some("transfer"),
        OperationKind::Git => Some("git"),
        _ => None,
    }
}

/// Compact TypeScript return shape for each Reach v2.0 operation.
fn return_ts_type(kind: OperationKind) -> &'static str {
    match kind {
        OperationKind::Read => "FileEntry",
        OperationKind::Glob => {
            "{root:string;matches:{path:string}[];truncated?:boolean;skipped:number}"
        }
        OperationKind::Grep => {
            "{root:string;matches:{path:string;line?:number;text?:string;snippet?:string;line_truncated?:boolean;enclosing_symbol?:string}[];file_hashes?:Record<string,string>;truncated?:boolean;skipped:number}"
        }
        OperationKind::Shell => "ShellRes",
        OperationKind::ProcOpen => "ProcRec",
        OperationKind::ProcRead => "ProcReadRes",
        OperationKind::ProcSend => {
            "{id:string;delivery?:string;resized?:boolean;eof_sent?:boolean;state?:string;exit_code?:number;screen?:ProcScreen;stream?:ProcStream;error?:Err}"
        }
        OperationKind::Write
        | OperationKind::Edit
        | OperationKind::ApplyPatch
        | OperationKind::Delete
        | OperationKind::Rename => "MutRes",
        OperationKind::Recover => {
            "MutRes|{source_task_id:string;files:{path:string;before:object;proposed:object;current:object;matches_before:boolean;matches_proposed:boolean}[];recorded_receipt?:object}"
        }
        OperationKind::Info => {
            "{server:string;version:string;os:string;shell:string;available_shells:string[];default_cwd:string;path_mode:string;roots:string[];denied_paths?:string[];prompt_mode:string;tool_surface:string;host_label?:string;principal:string;scopes:string[];js_engine:string;stateless_http:boolean;pty:boolean;terminal_backend:{available:boolean;implementation:string;alternate_screen:boolean;process_tree_owned_before_start:boolean;error?:string}}"
        }
        OperationKind::Transfer => {
            "{action:string;ticket?:string;download_path?:string;url_path?:string;expires_in_s?:number;mime_type?:string;bytes?:number;revoked?:boolean}"
        }
        OperationKind::Git => {
            "{action:string;repo:string;branch?:string;clean?:boolean;staged?:{status:string;path:string}[]|boolean;unstaged?:{status:string;path:string}[];untracked?:string[];unmerged?:{status:string;path:string}[];unified?:number;diff?:string;commits?:{hash:string;author:string;date:string;subject:string}[];spans?:{start_line:number;end_line:number;hash:string;author:string;date:string}[];truncated?:boolean}"
        }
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
            let mut full_ts_signature = format_signature(kind, &js_name, &schema, ts_ret, false);
            if matches!(kind, Some(OperationKind::Glob | OperationKind::Grep)) {
                full_ts_signature.push_str(" // m.path is directly passable to tools.read(m.path)");
            }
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

const SHELL_TIP: &str = "- shell awaits exit (300s, cell<=600s, str|argv[], >64KiB/quiet->load(\"_out_N\")); proc_open: pty:false CLI/REPL, pty:true TUI; proc_send(wait_ms, wait_for?) consumes reply (Wait/Cancel c_*/p_*).\n";
const MUTATION_TIP: &str = "- Mutate: cached sha256; write auto-mkdir; edit path|files[]; multiline/backtick/${}: raw text via inputs->INPUTS[k].\n";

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
    let mut tips = String::new();
    if has_shell {
        tips.push_str(SHELL_TIP);
    }
    if has_mut {
        tips.push_str(MUTATION_TIP);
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
        "// All: cwd?; mutations: preview?, operation_id?.\n"
    } else {
        "// All: cwd?.\n"
    };
    out.push_str(hoist_comment);
    if declare_inputs {
        out.push_str("declare const INPUTS:Readonly<Record<string,string>>;\n");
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
                "Read-only. Env ({mode_tag}): {}, cwd={}.\n",
                std::env::consts::OS,
                cwd.display()
            ),
            None => format!("Read-only. Env ({mode_tag}): {}.\n", std::env::consts::OS),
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
            parts.push("read: path:L1-L2/-N, #Sym, dir/file outline, diff:true, Promise.all batch");
        }
        if has_grep {
            parts.push("grep(context): snippet+file_hashes");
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
            "{env_line}Async JS (top-level await & return, Promise.all; no Node/fs/Buffer/process/import). tools.* return typed objects; top-level return auto-renders text/media (or text()/image()/console.log); store/load/store_keys across {store_scope}; help(name?).\n",
            "{read_tips}{rw_tips}```ts\n",
        ),
        env_line = env_line,
        store_scope = store_scope,
        read_tips = read_tips,
        rw_tips = rw_tips,
    );
    render_tools_ts_tail(&mut out, specs, has_mut, true, None);
    out
}

/// Incremental `Exec` description when `Explore` is also exposed.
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
        "Write/exec (shell={resolved_shell}); shares helpers/INPUTS/store & Explore ({ro_names}).\n\
{rw_tips}```ts\n"
    );
    let ro_needs = AliasNeeds::for_specs(ro_specs);
    render_tools_ts_tail(&mut out, rw_only_specs, has_mut, false, Some(&ro_needs));
    out
}

pub fn render_wait_description() -> String {
    render_wait_description_for_surface(crate::types::ToolSurface::Split)
}

pub fn render_wait_description_for_surface(_surface: crate::types::ToolSurface) -> String {
    "Omit id to list active c_*/p_* (include_closed:true for history); pass id to wait/read."
        .to_string()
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
    ts_render::format_signature(None, js_name, schema, "any", hoist_common)
}

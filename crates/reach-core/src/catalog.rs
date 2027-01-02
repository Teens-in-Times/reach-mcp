//! Dual-surface Code Mode MCP catalog: `Unified` 3-tool (`Exec`, `Wait`, `Cancel`) and `Split` 4-tool (`Explore`, `Exec`, `Wait`, `Cancel`).

const CANCEL_DESCRIPTION: &str = "Stop running cell (c_*) or close proc/PTY (p_*).";

pub use crate::code_mode::format_display_cwd;
pub use crate::operation::{outer_typed_tool, typed_tool};
pub use crate::types::format_mode_tag;
use crate::{
    auth::Principal,
    code_mode::{self, DISPLAY_CWD_MAX_BYTES, ExecArgs, ToolSpecEntry, WaitArgs},
    operation::{
        CancelArgs, Operation, OperationKind,
        dialect::{DialectKind, OuterToolKind},
    },
    types::{PromptStyle, ToolSurface},
};
use rmcp::model::Tool;
use serde_json::Value;
use std::{fmt::Write, sync::LazyLock};

pub const UNIFIED_PROMPT_BYTE_BUDGET: usize = 7_000;
pub const SPLIT_PROMPT_BYTE_BUDGET: usize = 8_000;

pub const fn prompt_byte_budget(surface: ToolSurface) -> usize {
    match surface {
        ToolSurface::Unified => UNIFIED_PROMPT_BYTE_BUDGET,
        ToolSurface::Split => SPLIT_PROMPT_BYTE_BUDGET,
    }
}

/// Rendered outer tool catalog along with the effective [`PromptStyle`] (after runtime budget guard).
pub struct ExposedCatalog {
    pub tools: Vec<Tool>,
    pub effective_style: PromptStyle,
    pub downgraded_to_lean: bool,
}

const fn dialect_index(dialect: DialectKind) -> usize {
    match dialect {
        DialectKind::Canonical => 0,
        DialectKind::ClaudeCode => 1,
        DialectKind::Codex => 2,
        DialectKind::Antigravity => 3,
    }
}

static TOOLS: LazyLock<Vec<Tool>> = LazyLock::new(Operation::definitions);
static SPECS_BY_DIALECT: LazyLock<[Vec<ToolSpecEntry>; 4]> = LazyLock::new(|| {
    [
        code_mode::schema::build_specs_for_dialect(&TOOLS, DialectKind::Canonical),
        code_mode::schema::build_specs_for_dialect(&TOOLS, DialectKind::ClaudeCode),
        code_mode::schema::build_specs_for_dialect(&TOOLS, DialectKind::Codex),
        code_mode::schema::build_specs_for_dialect(&TOOLS, DialectKind::Antigravity),
    ]
});

pub fn tools() -> Vec<Tool> {
    TOOLS.clone()
}

pub(crate) fn spec_by_name_for_dialect(
    name: &str,
    dialect: DialectKind,
) -> Option<&'static ToolSpecEntry> {
    SPECS_BY_DIALECT[dialect_index(dialect)]
        .iter()
        .find(|s| s.op_name == name)
}

pub(crate) fn has_mutating_scope(p: &Principal) -> bool {
    SPECS_BY_DIALECT[0]
        .iter()
        .any(|s| !s.read_only && p.allows(&s.op_name))
}

fn specs_for(p: &Principal, read_only: bool) -> Vec<ToolSpecEntry> {
    SPECS_BY_DIALECT[dialect_index(p.dialect)]
        .iter()
        .filter(|s| p.allows(&s.op_name) && (!read_only || s.read_only))
        .cloned()
        .collect()
}

pub fn project_outer_tool_schema(tool: &mut Tool, dialect: DialectKind) {
    let Some(outer_kind) = OuterToolKind::from_name(&tool.name) else {
        return;
    };
    let overlay = dialect.overlay();
    if overlay.rules.is_empty() {
        return;
    }
    let schema_map = std::sync::Arc::make_mut(&mut tool.input_schema);
    if let Some(Value::Object(props)) = schema_map.get_mut("properties") {
        let mut next = serde_json::Map::with_capacity(props.len());
        for (k, v) in std::mem::take(props) {
            let mapped = overlay
                .outer_native_for(outer_kind, &k)
                .map(str::to_owned)
                .unwrap_or(k);
            next.insert(mapped, v);
        }
        *props = next;
    }
    if let Some(Value::Array(req)) = schema_map.get_mut("required") {
        for item in req.iter_mut() {
            if let Value::String(s) = item
                && let Some(native) = overlay.outer_native_for(outer_kind, s)
            {
                *s = native.to_owned();
            }
        }
    }
}

static CODE_MODE_PLACEHOLDERS: LazyLock<Vec<Tool>> = LazyLock::new(|| {
    vec![
        outer_typed_tool::<ExecArgs>(
            "Explore",
            "Read-only JavaScript Code Mode orchestrator.",
            true,
            false,
        ),
        outer_typed_tool::<ExecArgs>("Exec", "JavaScript Code Mode orchestrator.", false, true),
        outer_typed_tool::<WaitArgs>("Wait", &code_mode::render_wait_description(), true, false),
        outer_typed_tool::<CancelArgs>("Cancel", CANCEL_DESCRIPTION, false, false),
    ]
});

/// Static outer tool definitions for `ServerHandler::get_tool` and signature lookup.
pub fn code_mode_placeholders() -> Vec<Tool> {
    CODE_MODE_PLACEHOLDERS.clone()
}

pub fn code_mode_placeholders_for_dialect(dialect: DialectKind) -> Vec<Tool> {
    let mut list = CODE_MODE_PLACEHOLDERS.clone();
    for t in &mut list {
        if t.name == "Wait" {
            t.description = Some(code_mode::render_wait_description_for_dialect(dialect).into());
        }
        project_outer_tool_schema(t, dialect);
    }
    list
}

fn has_readonly_scope(p: &Principal) -> bool {
    SPECS_BY_DIALECT[0]
        .iter()
        .any(|s| s.read_only && p.allows(&s.op_name))
}

pub fn exposed(p: &Principal) -> Vec<Tool> {
    exposed_with_env(p, None, crate::ShellKind::Auto)
}

pub fn exposed_with_env(
    p: &Principal,
    default_cwd: Option<&std::path::Path>,
    shell: crate::ShellKind,
) -> Vec<Tool> {
    exposed_with_env_and_mode(p, default_cwd, shell, crate::config::PromptMode::Code, None)
}

pub fn exposed_with_env_and_mode(
    p: &Principal,
    default_cwd: Option<&std::path::Path>,
    shell: crate::ShellKind,
    mode: crate::config::PromptMode,
    host_label: Option<&str>,
) -> Vec<Tool> {
    exposed_with_env_mode_and_surface(p, default_cwd, shell, mode, host_label, ToolSurface::Split)
}

fn annotate_max_output_tokens_schema(tool: &mut Tool, p: &Principal, server_default: usize) {
    let default_tok = p.effective_max_output_tokens(server_default);
    let desc = match p.effective_max_output_tokens_cap(server_default) {
        Some(cap) => format!("Max tokens (default {default_tok}; >{cap} clamped)."),
        None => format!("Max tokens (default {default_tok}; >host cap clamped)."),
    };
    let schema_map = std::sync::Arc::make_mut(&mut tool.input_schema);
    if let Some(Value::Object(props)) = schema_map.get_mut("properties")
        && let Some(Value::Object(mot)) = props.get_mut("max_output_tokens")
    {
        mot.insert("description".to_string(), Value::String(desc));
    }
}

pub fn exposed_with_env_mode_and_surface(
    p: &Principal,
    default_cwd: Option<&std::path::Path>,
    shell: crate::ShellKind,
    mode: crate::config::PromptMode,
    host_label: Option<&str>,
    surface: ToolSurface,
) -> Vec<Tool> {
    exposed_with_env_mode_surface_and_default_tokens(
        p,
        default_cwd,
        shell,
        mode,
        host_label,
        surface,
        crate::types::DEFAULT_MAX_OUTPUT_TOKENS,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_exposed_for_style(
    p: &Principal,
    default_cwd: Option<&std::path::Path>,
    shell: crate::ShellKind,
    mode: crate::config::PromptMode,
    host_label: Option<&str>,
    surface: ToolSurface,
    default_max_output_tokens: usize,
    style: PromptStyle,
) -> Vec<Tool> {
    let mut out = Vec::new();
    let has_code_mode = match surface {
        ToolSurface::Split => {
            let ro_specs = specs_for(p, true);
            let has_explore = !ro_specs.is_empty();
            let has_exec = has_mutating_scope(p);
            if has_explore {
                out.push(outer_typed_tool::<ExecArgs>(
                    "Explore",
                    &code_mode::render_tool_description_with_options(
                        "Explore",
                        &ro_specs,
                        true,
                        default_cwd,
                        shell,
                        mode,
                        host_label,
                        p.dialect,
                        style,
                        true,
                    ),
                    true,
                    false,
                ));
            }
            if has_exec {
                let rw_specs = specs_for(p, false);
                let open_world = p.allows(OperationKind::Shell.as_str())
                    || p.allows(OperationKind::ProcOpen.as_str());
                let exec_desc = if ro_specs.is_empty() {
                    code_mode::render_tool_description_with_options(
                        "Exec",
                        &rw_specs,
                        false,
                        default_cwd,
                        shell,
                        mode,
                        host_label,
                        p.dialect,
                        style,
                        true,
                    )
                } else {
                    let rw_only: Vec<_> = rw_specs.into_iter().filter(|s| !s.read_only).collect();
                    code_mode::render_exec_incremental_description_with_style(
                        &rw_only, &ro_specs, shell, p.dialect, style,
                    )
                };
                out.push(outer_typed_tool::<ExecArgs>(
                    "Exec", &exec_desc, false, open_world,
                ));
            }
            has_explore || has_exec
        }
        ToolSurface::Unified => {
            let all_specs = specs_for(p, false);
            let has_any = !all_specs.is_empty();
            if has_any {
                let has_rw = has_mutating_scope(p);
                let read_only = !has_rw;
                let open_world = has_rw
                    && (p.allows(OperationKind::Shell.as_str())
                        || p.allows(OperationKind::ProcOpen.as_str()));
                let exec_desc = code_mode::render_tool_description_with_options(
                    "Exec",
                    &all_specs,
                    read_only,
                    default_cwd,
                    shell,
                    mode,
                    host_label,
                    p.dialect,
                    style,
                    false,
                );
                out.push(outer_typed_tool::<ExecArgs>(
                    "Exec", &exec_desc, read_only, open_world,
                ));
            }
            has_any
        }
    };

    if has_code_mode {
        out.push(outer_typed_tool::<WaitArgs>(
            "Wait",
            &code_mode::render_wait_description_for_dialect(p.dialect),
            true,
            false,
        ));
        out.push(outer_typed_tool::<CancelArgs>(
            "Cancel",
            CANCEL_DESCRIPTION,
            false,
            false,
        ));
    }
    for tool in &mut out {
        annotate_max_output_tokens_schema(tool, p, default_max_output_tokens);
        project_outer_tool_schema(tool, p.dialect);
    }
    out
}

/// Build the outer MCP catalog for `p`, automatically downgrading `PromptStyle::Guided`
/// to `PromptStyle::Lean` if total serialized bytes (`guide + tools`) exceed the surface budget.
pub fn exposed_catalog(
    p: &Principal,
    default_cwd: Option<&std::path::Path>,
    shell: crate::ShellKind,
    mode: crate::config::PromptMode,
    host_label: Option<&str>,
    surface: ToolSurface,
    default_max_output_tokens: usize,
) -> ExposedCatalog {
    exposed_catalog_with_budget(
        p,
        default_cwd,
        shell,
        mode,
        host_label,
        surface,
        default_max_output_tokens,
        prompt_byte_budget(surface),
    )
}

/// Same as [`exposed_catalog`] with an explicit byte ceiling `budget` (used by runtime budget
/// enforcement and deterministic downgrade tests).
#[allow(clippy::too_many_arguments)]
pub fn exposed_catalog_with_budget(
    p: &Principal,
    default_cwd: Option<&std::path::Path>,
    shell: crate::ShellKind,
    mode: crate::config::PromptMode,
    host_label: Option<&str>,
    surface: ToolSurface,
    default_max_output_tokens: usize,
    budget: usize,
) -> ExposedCatalog {
    let tools = build_exposed_for_style(
        p,
        default_cwd,
        shell,
        mode,
        host_label,
        surface,
        default_max_output_tokens,
        p.prompt_style,
    );
    if p.prompt_style == PromptStyle::Guided {
        let guide_cwd = default_cwd.unwrap_or_else(|| std::path::Path::new(""));
        let guide_len =
            guide_with_mode_and_surface(p, guide_cwd, shell, mode, host_label, surface).len();
        let tools_len = serde_json::to_string(&tools).map_or(0, |s| s.len());
        if guide_len.saturating_add(tools_len) > budget {
            let lean_tools = build_exposed_for_style(
                p,
                default_cwd,
                shell,
                mode,
                host_label,
                surface,
                default_max_output_tokens,
                PromptStyle::Lean,
            );
            return ExposedCatalog {
                tools: lean_tools,
                effective_style: PromptStyle::Lean,
                downgraded_to_lean: true,
            };
        }
    }
    ExposedCatalog {
        tools,
        effective_style: p.prompt_style,
        downgraded_to_lean: false,
    }
}

pub fn exposed_with_env_mode_surface_and_default_tokens(
    p: &Principal,
    default_cwd: Option<&std::path::Path>,
    shell: crate::ShellKind,
    mode: crate::config::PromptMode,
    host_label: Option<&str>,
    surface: ToolSurface,
    default_max_output_tokens: usize,
) -> Vec<Tool> {
    exposed_catalog(
        p,
        default_cwd,
        shell,
        mode,
        host_label,
        surface,
        default_max_output_tokens,
    )
    .tools
}

/// Hot-path membership test that mirrors `exposed()` without materializing tool descriptions.
pub fn exposes(p: &Principal, name: &str) -> bool {
    exposes_with_surface(p, ToolSurface::Split, name)
}

/// Hot-path membership test that mirrors `exposed_with_env_mode_and_surface()` without materializing descriptions.
pub fn exposes_with_surface(p: &Principal, surface: ToolSurface, name: &str) -> bool {
    let any_code = has_readonly_scope(p) || has_mutating_scope(p);
    match surface {
        ToolSurface::Split => match name {
            "Explore" => has_readonly_scope(p),
            "Exec" => has_mutating_scope(p),
            "Wait" | "Cancel" => any_code,
            _ => false,
        },
        ToolSurface::Unified => match name {
            "Explore" => false,
            "Exec" | "Wait" | "Cancel" => any_code,
            _ => false,
        },
    }
}

pub fn signature_for_tool(tool: &Tool) -> String {
    let schema = Value::Object((*tool.input_schema).clone());
    let f = fields(
        &schema,
        &schema,
        0,
        &mut std::collections::BTreeSet::new(),
        &mut 32,
    );
    let body = if f.is_empty() && (schema.get("oneOf").is_some() || schema.get("anyOf").is_some()) {
        syntax(
            &schema,
            &schema,
            0,
            &mut std::collections::BTreeSet::new(),
            &mut 32,
        )
    } else {
        f
    };
    format!(
        "{}({body}): {}",
        tool.name,
        tool.description.as_deref().unwrap_or_default()
    )
}

pub fn signature(name: &str) -> Option<String> {
    signature_for_dialect(name, DialectKind::Canonical)
}

pub fn signature_for_dialect(name: &str, dialect: DialectKind) -> Option<String> {
    code_mode_placeholders_for_dialect(dialect)
        .into_iter()
        .find(|t| t.name == name)
        .map(|t| signature_for_tool(&t))
}

pub fn guide(p: &Principal, cwd: &std::path::Path, shell: crate::ShellKind) -> String {
    guide_with_mode(p, cwd, shell, crate::config::PromptMode::Code, None)
}

pub fn guide_with_mode(
    p: &Principal,
    cwd: &std::path::Path,
    shell: crate::ShellKind,
    mode: crate::config::PromptMode,
    host_label: Option<&str>,
) -> String {
    guide_with_mode_and_surface(p, cwd, shell, mode, host_label, ToolSurface::Split)
}

pub fn guide_with_mode_and_surface(
    p: &Principal,
    cwd: &std::path::Path,
    shell: crate::ShellKind,
    mode: crate::config::PromptMode,
    host_label: Option<&str>,
    surface: ToolSurface,
) -> String {
    let resolved = shell.resolve();
    let header_tag = format_mode_tag(mode, host_label, "NOT the client machine");
    let cwd_note = if cwd.as_os_str().is_empty() {
        String::new()
    } else {
        format!(", cwd={}", format_display_cwd(cwd, DISPLAY_CWD_MAX_BYTES))
    };
    let mut out = format!(
        "Reach {} ({header_tag}): {}, shell={}{}, id={}.\n",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        resolved.as_str(),
        cwd_note,
        p.id
    );
    let has_rw = has_mutating_scope(p);
    let entry = match (surface, mode, has_rw) {
        (crate::types::ToolSurface::Split, crate::config::PromptMode::Code, true) => {
            "Use `Explore` (read-only), `Exec` (writes/shell/proc), `Wait` (list/wait c_* & p_*), `Cancel`."
        }
        (crate::types::ToolSurface::Split, crate::config::PromptMode::Code, false) => {
            "Use `Explore` (read-only), `Wait`, `Cancel`."
        }
        (crate::types::ToolSurface::Split, crate::config::PromptMode::Remote, true) => {
            "Remote Host Operation: all paths/commands run on this remote host via `Explore`, `Exec`, `Wait`, `Cancel`."
        }
        (crate::types::ToolSurface::Split, crate::config::PromptMode::Remote, false) => {
            "Remote Host Operation (read-only): all reads run on this remote host via `Explore`, `Wait`, `Cancel`."
        }
        (crate::types::ToolSurface::Unified, crate::config::PromptMode::Code, true) => {
            "Use `Exec` (JS workflows), `Wait` (list/wait c_* & p_*), `Cancel`."
        }
        (crate::types::ToolSurface::Unified, crate::config::PromptMode::Code, false) => {
            "Use `Exec` (read-only JS), `Wait`, `Cancel`."
        }
        (crate::types::ToolSurface::Unified, crate::config::PromptMode::Remote, true) => {
            "Remote Host Operation: all paths/commands run on this remote host via `Exec`, `Wait`, `Cancel`."
        }
        (crate::types::ToolSurface::Unified, crate::config::PromptMode::Remote, false) => {
            "Remote Host Operation (read-only): all reads run on this remote host via `Exec`, `Wait`, `Cancel`."
        }
    };
    let _ = writeln!(out, "{entry} shell awaits exit; proc_open persists.");
    out
}

fn percent_decode_fragment(input: &str) -> String {
    percent_encoding::percent_decode_str(input)
        .decode_utf8()
        .map_or_else(|_| input.to_owned(), std::borrow::Cow::into_owned)
}

fn fields(
    schema: &Value,
    root: &Value,
    depth: usize,
    visiting: &mut std::collections::BTreeSet<String>,
    remaining_refs: &mut usize,
) -> String {
    let required = schema.get("required").and_then(Value::as_array);
    schema
        .get("properties")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .map(|(name, s)| {
            let optional = !required.is_some_and(|r| r.iter().any(|v| v == name));
            format!(
                "{name}{}:{}",
                if optional { "?" } else { "" },
                syntax(s, root, depth + 1, visiting, remaining_refs)
            )
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn syntax(
    s: &Value,
    root: &Value,
    depth: usize,
    visiting: &mut std::collections::BTreeSet<String>,
    remaining_refs: &mut usize,
) -> String {
    if depth > 8 {
        return "value".into();
    }
    if let Some(raw_ref) = s.get("$ref").and_then(Value::as_str) {
        if let Some(ptr) = raw_ref.strip_prefix('#') {
            let decoded = percent_decode_fragment(ptr);
            if *remaining_refs > 0 && visiting.insert(decoded.clone()) {
                *remaining_refs -= 1;
                let target = if decoded.is_empty() {
                    Some(root)
                } else {
                    root.pointer(&decoded)
                };
                let out = target
                    .map(|r| syntax(r, root, depth + 1, visiting, remaining_refs))
                    .unwrap_or_else(|| "value".into());
                visiting.remove(&decoded);
                return out;
            }
        }
        return "value".into();
    }
    if let Some(v) = s.get("const") {
        return v.to_string();
    }
    if let Some(values) = s.get("enum").and_then(Value::as_array) {
        if values.is_empty() {
            return "never".into();
        }
        return values
            .iter()
            .map(Value::to_string)
            .collect::<Vec<_>>()
            .join("|");
    }
    if let Some(variants) = s
        .get("oneOf")
        .or_else(|| s.get("anyOf"))
        .and_then(Value::as_array)
    {
        let mut saw_null = false;
        let parts: Vec<String> = variants
            .iter()
            .filter(|v| {
                if v.get("type").and_then(Value::as_str) == Some("null") {
                    saw_null = true;
                    false
                } else {
                    true
                }
            })
            .map(|v| syntax(v, root, depth + 1, visiting, remaining_refs))
            .collect();
        if parts.is_empty() {
            return if saw_null { "null" } else { "value" }.into();
        }
        return parts.join("|");
    }
    let kind = s
        .get("type")
        .and_then(Value::as_str)
        .or_else(|| {
            s.get("type")
                .and_then(Value::as_array)
                .and_then(|v| v.iter().filter_map(Value::as_str).find(|s| *s != "null"))
        })
        .unwrap_or("value");
    match kind {
        "object" => {
            let fields = fields(s, root, depth, visiting, remaining_refs);
            if fields.is_empty()
                && let Some(props) = s.get("additionalProperties")
                && props != false
            {
                return format!(
                    "{{key:{}}}",
                    syntax(props, root, depth + 1, visiting, remaining_refs)
                );
            }
            format!("{{{fields}}}")
        }
        "array" => format!(
            "{}[]",
            s.get("items")
                .map(|v| syntax(v, root, depth + 1, visiting, remaining_refs))
                .unwrap_or_else(|| "value".into())
        ),
        "string" if s.get("format").and_then(Value::as_str) == Some("uuid") => "uuid".into(),
        "integer" if s.get("minimum").is_some() && s.get("maximum").is_some() => {
            format!("integer[{}..{}]", s["minimum"], s["maximum"])
        }
        _ => kind.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_principal(scopes: &[&str]) -> Principal {
        Principal {
            credential_id: "t".into(),
            id: "t".into(),
            scopes: scopes.iter().map(|s| (*s).to_string()).collect(),
            path_mode: crate::auth::PathMode::All,
            roots: vec![],
            denied_paths: vec![],
            prompt_mode: None,
            request_prompt_mode: None,
            tool_surface: None,
            request_tool_surface: None,
            max_output_tokens: None,
            request_max_output_tokens: None,
            client_default_max_output_tokens: None,
            client_max_output_tokens_cap: None,
            default_cwd: None,
            request_default_cwd: None,
            client_kind: crate::types::CodingAgentKind::Generic,
            ..Default::default()
        }
    }

    #[test]
    fn v2_outer_surfaces_and_prompt_byte_budgets() {
        let full = test_principal(&["*"]);

        // Unified: 3 tools (Exec, Wait, Cancel), total <= 7,000 B.
        let unified_tools = exposed_with_env_mode_and_surface(
            &full,
            Some(std::path::Path::new("/tmp")),
            crate::ShellKind::Auto,
            crate::config::PromptMode::Code,
            None,
            crate::types::ToolSurface::Unified,
        );
        let unified_names: Vec<&str> = unified_tools.iter().map(|t| &*t.name).collect();
        assert_eq!(unified_names, vec!["Exec", "Wait", "Cancel"]);
        let unified_guide = guide_with_mode_and_surface(
            &full,
            std::path::Path::new("/tmp"),
            crate::ShellKind::Auto,
            crate::config::PromptMode::Code,
            None,
            crate::types::ToolSurface::Unified,
        );
        let unified_bytes =
            unified_guide.len() + serde_json::to_string(&unified_tools).unwrap().len();
        eprintln!("=== v0.4.12 Unified (*) total bytes: {unified_bytes} B (budget <= 7000 B) ===");
        assert!(
            unified_bytes <= 7_000,
            "Unified (*) total {unified_bytes} B exceeds 7,000 B budget"
        );

        // Split: 4 tools (Explore, Exec, Wait, Cancel), total <= 8,000 B.
        let split_tools = exposed_with_env_mode_and_surface(
            &full,
            Some(std::path::Path::new("/tmp")),
            crate::ShellKind::Auto,
            crate::config::PromptMode::Code,
            None,
            crate::types::ToolSurface::Split,
        );
        let split_names: Vec<&str> = split_tools.iter().map(|t| &*t.name).collect();
        assert_eq!(split_names, vec!["Explore", "Exec", "Wait", "Cancel"]);
        let split_guide = guide_with_mode_and_surface(
            &full,
            std::path::Path::new("/tmp"),
            crate::ShellKind::Auto,
            crate::config::PromptMode::Code,
            None,
            crate::types::ToolSurface::Split,
        );
        let split_bytes = split_guide.len() + serde_json::to_string(&split_tools).unwrap().len();
        eprintln!("=== v0.4.12 Split (*) total bytes: {split_bytes} B (budget <= 8000 B) ===");
        assert!(
            split_bytes <= 8_000,
            "Split (*) total {split_bytes} B exceeds 8,000 B budget"
        );

        // Hot ReadOpts must omit max_image_dim/original_image/metadata_only.
        let explore_desc = split_tools[0].description.as_deref().unwrap();
        let read_opts_line = explore_desc
            .lines()
            .find(|l| l.starts_with("type ReadOpts="))
            .expect("ReadOpts line");
        assert!(
            !read_opts_line.contains("max_image_dim"),
            "{read_opts_line}"
        );
        assert!(
            !read_opts_line.contains("original_image"),
            "{read_opts_line}"
        );
        assert!(
            !read_opts_line.contains("metadata_only"),
            "{read_opts_line}"
        );
        // Read-only principal exposes Explore, Wait, Cancel (Split) or Exec (readOnly), Wait, Cancel (Unified).
        let ro = test_principal(&["read"]);
        let ro_names: Vec<String> = exposed(&ro)
            .into_iter()
            .map(|t| t.name.to_string())
            .collect();
        assert_eq!(ro_names, vec!["Explore", "Wait", "Cancel"]);
    }

    fn assert_no_banned_schema_constructs(node: &Value, path: &str) {
        match node {
            Value::Object(map) => {
                assert!(!map.contains_key("$defs"), "{path}: unexpected $defs");
                assert!(!map.contains_key("$ref"), "{path}: unexpected $ref");
                assert!(!map.contains_key("$schema"), "{path}: unexpected $schema");
                if let Some(arr) = map.get("type").and_then(Value::as_array) {
                    assert!(
                        !arr.iter().any(|v| v.as_str() == Some("null")),
                        "{path}: unexpected nullable type array {arr:?}"
                    );
                }
                for key in ["anyOf", "oneOf"] {
                    if let Some(arr) = map.get(key).and_then(Value::as_array) {
                        assert!(
                            !arr.iter().any(|v| {
                                v.as_object().is_some_and(|o| {
                                    o.get("type").and_then(Value::as_str) == Some("null")
                                })
                            }),
                            "{path}: unexpected nullable {key} {arr:?}"
                        );
                    }
                }
                if let Some(fmt) = map.get("format").and_then(Value::as_str) {
                    assert!(
                        !matches!(fmt, "uint" | "uint8" | "uint16" | "uint32" | "uint64"),
                        "{path}: unexpected uint format {fmt}"
                    );
                }
                for (k, v) in map {
                    assert_no_banned_schema_constructs(v, &format!("{path}.{k}"));
                }
            }
            Value::Array(arr) => {
                for (i, v) in arr.iter().enumerate() {
                    assert_no_banned_schema_constructs(v, &format!("{path}[{i}]"));
                }
            }
            _ => {}
        }
    }

    fn assert_outer_tool_invariants(tool: &Tool) {
        let val = serde_json::to_value(tool).unwrap();
        assert_eq!(
            val["_meta"]["anthropic/alwaysLoad"],
            serde_json::json!(true),
            "tool {} missing _meta[\"anthropic/alwaysLoad\"]=true: {val}",
            tool.name
        );
        let schema = &val["inputSchema"];
        assert!(
            schema.as_object().is_some_and(|o| !o.contains_key("title")),
            "tool {} top-level inputSchema must not contain title",
            tool.name
        );
        assert_no_banned_schema_constructs(schema, &format!("{}.inputSchema", tool.name));
    }

    #[test]
    fn p0_2_outer_tools_meta_and_flat_schema() {
        let full = test_principal(&["*"]);
        for surface in [
            crate::types::ToolSurface::Unified,
            crate::types::ToolSurface::Split,
        ] {
            let tools = exposed_with_env_mode_and_surface(
                &full,
                Some(std::path::Path::new("/tmp")),
                crate::ShellKind::Auto,
                crate::config::PromptMode::Code,
                None,
                surface,
            );
            for tool in &tools {
                assert_outer_tool_invariants(tool);
                if tool.name == "Exec" || tool.name == "Explore" {
                    let inputs_schema = &tool.input_schema["properties"]["inputs"];
                    assert_eq!(inputs_schema["type"], "array");
                    assert_eq!(inputs_schema["items"]["type"], "object");
                    assert!(inputs_schema["items"]["properties"].get("key").is_some());
                    assert!(inputs_schema["items"]["properties"].get("value").is_some());
                }
            }
        }
        for tool in code_mode_placeholders() {
            assert_outer_tool_invariants(&tool);
        }

        // Inner tool definitions must remain unaffected by outer _meta.
        for inner in tools() {
            let val = serde_json::to_value(&inner).unwrap();
            assert!(
                val.get("_meta").is_none(),
                "inner tool {} should not carry outer _meta",
                inner.name
            );
        }

        // Dual-form ExecArgs.inputs deserialization stays intact.
        let arr_args: ExecArgs =
            serde_json::from_str(r#"{"code":"1","inputs":[{"key":"k","value":"v"}]}"#).unwrap();
        assert!(!arr_args.inputs.from_object);
        assert_eq!(arr_args.inputs.entries.len(), 1);
        let obj_args: ExecArgs =
            serde_json::from_str(r#"{"code":"1","inputs":{"k":"v"}}"#).unwrap();
        assert!(obj_args.inputs.from_object);
        assert_eq!(obj_args.inputs.entries[0].key, "k");
        assert_eq!(obj_args.inputs.entries[0].value, "v");
    }

    #[test]
    fn cyclic_and_deep_ref_full_inline_has_no_dangling_refs() {
        let mut cyclic = serde_json::json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "Root",
            "type": "object",
            "properties": {
                "node": { "$ref": "#/$defs/Node", "description": "entry" }
            },
            "$defs": {
                "Node": {
                    "type": "object",
                    "properties": {
                        "next": { "$ref": "#/$defs/Node", "description": "self" }
                    }
                }
            }
        });
        crate::operation::clean_schema_with_mode(&mut cyclic, true);
        assert_no_banned_schema_constructs(&cyclic, "cyclic");
        assert_eq!(
            cyclic["properties"]["node"]["properties"]["next"]["type"],
            "object"
        );
        assert_eq!(
            cyclic["properties"]["node"]["properties"]["next"]["description"],
            "self"
        );

        let mut deep_defs = serde_json::Map::new();
        for i in 0..20 {
            let next = if i + 1 < 20 {
                serde_json::json!({
                    "type": "object",
                    "properties": {
                        "child": { "$ref": format!("#/$defs/L{}", i + 1) }
                    }
                })
            } else {
                serde_json::json!({ "type": "string" })
            };
            deep_defs.insert(format!("L{i}"), next);
        }
        let mut deep = serde_json::json!({
            "type": "object",
            "properties": { "root": { "$ref": "#/$defs/L0" } },
            "$defs": deep_defs
        });
        crate::operation::clean_schema_with_mode(&mut deep, true);
        assert_no_banned_schema_constructs(&deep, "deep");
    }

    #[test]
    fn simplify_nullable_union_handles_multibranch_and_annotated_null() {
        let mut schema = serde_json::json!({
            "type": "object",
            "properties": {
                "multi_type": { "type": ["string", "integer", "null"] },
                "annotated_any": {
                    "anyOf": [
                        { "type": "string" },
                        { "type": "null", "description": "optional" }
                    ]
                },
                "multi_one": {
                    "oneOf": [
                        { "type": "string" },
                        { "type": "integer" },
                        { "type": "null", "description": "optional" }
                    ]
                }
            },
            "required": ["multi_type", "annotated_any", "multi_one"]
        });
        crate::operation::clean_schema_with_mode(&mut schema, true);
        assert_no_banned_schema_constructs(&schema, "unions");
        assert_eq!(
            schema["properties"]["multi_type"]["type"],
            serde_json::json!(["string", "integer"])
        );
        assert_eq!(schema["properties"]["annotated_any"]["type"], "string");
        assert!(schema["properties"]["annotated_any"].get("anyOf").is_none());
        assert_eq!(
            schema["properties"]["multi_one"]["oneOf"],
            serde_json::json!([
                { "type": "string" },
                { "type": "integer" }
            ])
        );
    }
}

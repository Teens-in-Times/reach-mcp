//! Approval-friendly 5-tool Code Mode MCP catalog (`Explore`, `Exec`, `Wait`, `Tasks`, `Cancel`).

pub(crate) const CODE_MODE_RUNTIME: &str = "in a fresh isolated JS sandbox with top-level `await`, `Promise.all`, `INPUTS`, optional top-level `cwd`, and `tools.*` (use `Wait` to read output from a yielded `cell_id`, `Cancel` to stop a cell or task, and `Tasks` to list or poll durable tasks).";

const TASKS_DESCRIPTION: &str = "Read-only durable task observer. Omit `task_id` to list recent tasks; pass `task_id` to poll status, paginated stdout/stderr, and `error_context` without re-running.";
const CANCEL_DESCRIPTION: &str = "Stop a running `Explore`/`Exec` JS cell (`cell_id`) or cancel an owned durable task (`task_id`). Provide exactly one of `cell_id` or `task_id`.";

use crate::{
    auth::Principal,
    code_mode::{self, ExecArgs, ToolSpecEntry, WaitArgs},
    operation::{Operation, OuterCancelArgs, OuterTasksArgs},
};
use rmcp::model::Tool;
use schemars::JsonSchema;
use serde_json::{Value, json};
use std::{fmt::Write, sync::LazyLock};

pub fn typed_tool<T: JsonSchema>(
    name: &str,
    description: &str,
    read_only: bool,
    open_world: bool,
) -> Tool {
    let mut schema = serde_json::to_value(schemars::schema_for!(T)).expect("generated schema");
    schema.as_object_mut().unwrap().remove("$schema");
    schema.as_object_mut().unwrap().remove("title");
    serde_json::from_value(json!({
        "name": name,
        "description": description,
        "inputSchema": schema,
        "annotations": {
            "readOnlyHint": read_only,
            "destructiveHint": !read_only,
            "openWorldHint": open_world
        }
    }))
    .expect("generated tool")
}

static TOOLS: LazyLock<Vec<Tool>> = LazyLock::new(Operation::definitions);
static ALL_SPECS: LazyLock<Vec<ToolSpecEntry>> =
    LazyLock::new(|| code_mode::schema::build_specs(&TOOLS));

pub fn tools() -> Vec<Tool> {
    TOOLS.clone()
}

fn has_mutating_scope(p: &Principal) -> bool {
    ALL_SPECS
        .iter()
        .any(|s| !s.read_only && p.allows(&s.op_name))
}

fn specs_for(p: &Principal, read_only: bool) -> Vec<ToolSpecEntry> {
    ALL_SPECS
        .iter()
        .filter(|s| p.allows(&s.op_name) && (!read_only || s.read_only))
        .cloned()
        .collect()
}

/// Static outer tool definitions for `ServerHandler::get_tool` and signature lookup.
pub fn code_mode_placeholders() -> Vec<Tool> {
    vec![
        typed_tool::<ExecArgs>(
            "Explore",
            "Read-only JavaScript Code Mode orchestrator.",
            true,
            false,
        ),
        typed_tool::<ExecArgs>("Exec", "JavaScript Code Mode orchestrator.", false, true),
        typed_tool::<WaitArgs>("Wait", &code_mode::render_wait_description(), true, false),
        typed_tool::<OuterTasksArgs>("Tasks", TASKS_DESCRIPTION, true, false),
        typed_tool::<OuterCancelArgs>("Cancel", CANCEL_DESCRIPTION, false, false),
    ]
}

fn has_readonly_scope(p: &Principal) -> bool {
    ALL_SPECS
        .iter()
        .any(|s| s.read_only && p.allows(&s.op_name))
}

pub fn exposed(p: &Principal) -> Vec<Tool> {
    let mut out = Vec::new();
    let ro_specs = specs_for(p, true);
    let has_explore = !ro_specs.is_empty();
    let has_exec = has_mutating_scope(p);
    let has_code_mode = has_explore || has_exec;

    if has_explore {
        out.push(typed_tool::<ExecArgs>(
            "Explore",
            &code_mode::render_tool_description("Explore", &ro_specs, true),
            true,
            false,
        ));
    }
    if has_exec {
        let rw_specs = specs_for(p, false);
        let open_world = p.allows("Shell") || p.allows("TerminalOpen");
        let exec_desc = if ro_specs.is_empty() {
            code_mode::render_tool_description("Exec", &rw_specs, false)
        } else {
            let rw_only: Vec<_> = rw_specs.into_iter().filter(|s| !s.read_only).collect();
            code_mode::render_exec_incremental_description(&rw_only, &ro_specs)
        };
        out.push(typed_tool::<ExecArgs>(
            "Exec", &exec_desc, false, open_world,
        ));
    }
    if has_code_mode {
        out.push(typed_tool::<WaitArgs>(
            "Wait",
            &code_mode::render_wait_description(),
            true,
            false,
        ));
    }
    if p.allows("Tasks") || p.allows("Poll") {
        out.push(typed_tool::<OuterTasksArgs>(
            "Tasks",
            TASKS_DESCRIPTION,
            true,
            false,
        ));
    }
    if has_code_mode || p.allows("Cancel") {
        out.push(typed_tool::<OuterCancelArgs>(
            "Cancel",
            CANCEL_DESCRIPTION,
            false,
            false,
        ));
    }
    out
}

/// Hot-path membership test that mirrors `exposed()` without materializing tool descriptions.
pub fn exposes(p: &Principal, name: &str) -> bool {
    match name {
        "Explore" => has_readonly_scope(p),
        "Exec" => has_mutating_scope(p),
        "Wait" => has_readonly_scope(p) || has_mutating_scope(p),
        "Tasks" => p.allows("Tasks") || p.allows("Poll"),
        "Cancel" => has_readonly_scope(p) || has_mutating_scope(p) || p.allows("Cancel"),
        _ => false,
    }
}

pub fn signature_for_tool(tool: &Tool) -> String {
    let schema = Value::Object((*tool.input_schema).clone());
    let f = fields(&schema, &schema, 0);
    let body = if f.is_empty() && (schema.get("oneOf").is_some() || schema.get("anyOf").is_some()) {
        syntax(&schema, &schema, 0)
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
    code_mode_placeholders()
        .into_iter()
        .find(|t| t.name == name)
        .map(|t| signature_for_tool(&t))
}

pub fn guide(p: &Principal, cwd: &std::path::Path, shell: crate::ShellKind) -> String {
    let resolved = shell.resolve();
    let available = crate::config::detected_shells().names();
    let shells_note = if available.len() > 1 {
        format!(" (available: {})", available.join(","))
    } else {
        String::new()
    };
    let mut out = format!(
        "Reach {}: user's local {}, shell={}{}, default cwd={}, identity={}.\n",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        resolved.as_str(),
        shells_note,
        cwd.display(),
        p.id
    );
    let has_shell = p.allows("Shell");
    let has_terminal = p.allows("TerminalOpen");
    let exec_note = match (has_shell, has_terminal) {
        (true, true) => {
            "commands and terminals have the OS account's execution rights. cwd is per call. Shell is a fresh process with separate stdout/stderr; persistent terminals are separate resources."
        }
        (true, false) => {
            "commands have the OS account's execution rights. cwd is per call. Shell is a fresh process with separate stdout/stderr (persistent terminals require the `terminal` scope)."
        }
        (false, true) => {
            "terminals have the OS account's execution rights. cwd is per call. Persistent terminals are separate resources (one-shot Shell requires the `exec` scope)."
        }
        (false, false) => {
            "cwd is per call (Shell requires `exec` and persistent terminals require `terminal`)."
        }
    };
    let _ = writeln!(
        out,
        "The client owns approval. Accepted calls execute directly. Files enforce workspace roots; {exec_note}"
    );
    if exposes(p, "Exec") {
        let _ = writeln!(
            out,
            "Code Mode: use `Explore` for read-only JavaScript orchestration (auto-approvable) and `Exec` when editing files or running commands. Both run ES module JS {CODE_MODE_RUNTIME} Combine multiple searches/reads/edits/checks into a single script to minimize round-trips."
        );
    } else {
        let _ = writeln!(
            out,
            "Code Mode (read-only): use `Explore` for read-only JavaScript orchestration (auto-approvable). It runs ES module JS {CODE_MODE_RUNTIME} Combine multiple searches and reads into a single script to minimize round-trips."
        );
    }
    let has_write = has_mutating_scope(p) && (p.allows("Write") || p.allows("Edit"));
    let mut notes = Vec::new();
    if p.allows("ApplyPatch") {
        notes.push("ApplyPatch accepts `*** Begin Patch` (`*** Add/Update/Delete File: <rel> [@<12+hex>]`, `@@ [anchor]`, `*** End Patch`) or unified diff (`--- a/<rel>` / `+++ b/<rel>` / `@@ ... @@`).");
    }
    if has_write || p.allows("Read") {
        notes.push("Version guards accept the 12-char `v=...` prefix from Read/Grep/Edit or full 64-char SHA-256.");
    }
    if has_shell {
        notes.push("Non-zero Shell exits auto-attach `error_context` source snippets with short hashes when readable.");
    }
    if has_write {
        notes.push("Version conflicts attach a unified diff when the prior snapshot is cached.");
    }
    if !notes.is_empty() {
        out.push_str(&notes.join(" "));
        out.push('\n');
    }
    out
}

fn fields(schema: &Value, root: &Value, depth: usize) -> String {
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
                syntax(s, root, depth + 1)
            )
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn syntax(s: &Value, root: &Value, depth: usize) -> String {
    if depth > 8 {
        return "value".into();
    }
    if let Some(reference) = s
        .get("$ref")
        .and_then(Value::as_str)
        .and_then(|r| r.strip_prefix('#'))
        .and_then(|r| root.pointer(r))
    {
        return syntax(reference, root, depth + 1);
    }
    if let Some(v) = s.get("const") {
        return v.to_string();
    }
    if let Some(values) = s.get("enum").and_then(Value::as_array) {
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
        return variants
            .iter()
            .filter(|v| v.get("type").and_then(Value::as_str) != Some("null"))
            .map(|v| syntax(v, root, depth + 1))
            .collect::<Vec<_>>()
            .join("|");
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
            let fields = fields(s, root, depth);
            if fields.is_empty()
                && let Some(props) = s.get("additionalProperties")
                && props != false
            {
                return format!("{{key:{}}}", syntax(props, root, depth + 1));
            }
            format!("{{{fields}}}")
        }
        "array" => format!(
            "{}[]",
            s.get("items")
                .map(|v| syntax(v, root, depth + 1))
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

    #[test]
    fn exposes_matches_materialized_catalog_for_all_scope_combinations() {
        for scopes in [
            vec!["*".to_string()],
            vec!["read".to_string()],
            vec!["write".to_string()],
            vec!["read".to_string(), "tasks".to_string()],
            vec![
                "read".to_string(),
                "write".to_string(),
                "exec".to_string(),
                "tasks".to_string(),
            ],
        ] {
            let p = Principal {
                credential_id: "t".into(),
                id: "t".into(),
                scopes: scopes.clone(),
                roots: vec![],
            };
            let materialized = exposed(&p);
            let names: Vec<&str> = materialized.iter().map(|t| &*t.name).collect();
            for tool in tools().into_iter().chain(code_mode_placeholders()) {
                assert_eq!(
                    exposes(&p, &tool.name),
                    names.contains(&&*tool.name),
                    "{} with {scopes:?}",
                    tool.name
                );
            }
            assert!(!exposes(&p, "NoSuchTool"));
            // Native operations are never exposed on the outer MCP surface.
            for native in [
                "Read", "Write", "Edit", "Shell", "Poll", "Glob", "Grep", "Info",
            ] {
                assert!(
                    !exposes(&p, native) && !names.contains(&native),
                    "Native tool {native} must never be exposed ({scopes:?})"
                );
            }
        }
    }

    #[test]
    fn five_tool_surface_splits_read_only_and_sets_annotations() {
        let rw = Principal {
            credential_id: "c".into(),
            id: "c".into(),
            scopes: vec!["read".into(), "write".into(), "exec".into(), "tasks".into()],
            roots: vec![],
        };
        let list = exposed(&rw);
        let names: Vec<&str> = list.iter().map(|t| &*t.name).collect();
        assert_eq!(names, vec!["Explore", "Exec", "Wait", "Tasks", "Cancel"]);
        let by_name = |name: &str| list.iter().find(|t| t.name == name).unwrap();
        let ro_hint = |name: &str| by_name(name).annotations.as_ref().unwrap().read_only_hint;
        let dest_hint = |name: &str| by_name(name).annotations.as_ref().unwrap().destructive_hint;
        assert_eq!(ro_hint("Explore"), Some(true));
        assert_eq!(dest_hint("Explore"), Some(false));
        assert_eq!(ro_hint("Exec"), Some(false));
        assert_eq!(dest_hint("Exec"), Some(true));
        assert_eq!(ro_hint("Wait"), Some(true));
        assert_eq!(dest_hint("Wait"), Some(false));
        assert_eq!(ro_hint("Tasks"), Some(true));
        assert_eq!(dest_hint("Tasks"), Some(false));
        assert_eq!(ro_hint("Cancel"), Some(false));
        assert_eq!(dest_hint("Cancel"), Some(true));

        let explore_desc = by_name("Explore").description.as_deref().unwrap();
        let exec_desc = by_name("Exec").description.as_deref().unwrap();
        assert!(explore_desc.contains("read(") && !explore_desc.contains("edit("));
        assert!(
            exec_desc.contains("Explore")
                && !exec_desc.contains("read(")
                && exec_desc.contains("edit(")
                && exec_desc.contains("shell(")
        );
        assert!(!exec_desc.contains("terminal_open("));

        let ro = Principal {
            scopes: vec!["read".into()],
            ..rw
        };
        let ro_names: Vec<String> = exposed(&ro)
            .into_iter()
            .map(|t| t.name.to_string())
            .collect();
        assert_eq!(ro_names, vec!["Explore", "Wait", "Cancel"]);
    }

    #[test]
    fn all_tools_have_provider_compatible_object_schemas() {
        for tool in code_mode_placeholders().into_iter().chain(tools()) {
            let schema = &tool.input_schema;
            assert_eq!(
                schema.get("type").and_then(Value::as_str),
                Some("object"),
                "tool {} must have top-level type=object",
                tool.name
            );
            assert!(
                !schema.contains_key("oneOf")
                    && !schema.contains_key("anyOf")
                    && !schema.contains_key("allOf"),
                "tool {} must not use top-level oneOf/anyOf/allOf",
                tool.name
            );
        }
    }

    #[test]
    fn phase2_static_dedup_invariants_and_code_budget() {
        let full = Principal {
            credential_id: "c".into(),
            id: "c".into(),
            scopes: vec!["*".into()],
            roots: vec![],
        };
        let list = exposed(&full);
        let names: Vec<&str> = list.iter().map(|t| &*t.name).collect();
        assert_eq!(names, vec!["Explore", "Exec", "Wait", "Tasks", "Cancel"]);
        let explore_desc = list[0].description.as_deref().unwrap();
        let exec_desc = list[1].description.as_deref().unwrap();
        let wait_desc = list[2].description.as_deref().unwrap();

        // Incremental Exec references Explore and all authorized read-only methods without redeclaring read(
        assert!(exec_desc.contains("Explore"), "{exec_desc}");
        for ro_method in [
            "read",
            "glob",
            "grep",
            "tasks",
            "poll",
            "image",
            "info",
            "terminal_read",
            "terminals",
        ] {
            assert!(
                exec_desc.contains(ro_method),
                "expected {ro_method} listed in incremental Exec: {exec_desc}"
            );
        }
        assert!(!exec_desc.contains("read("), "{exec_desc}");
        assert!(explore_desc.contains("snippet?: string"), "{explore_desc}");
        assert!(explore_desc.contains("0..=25"), "{explore_desc}");
        assert!(exec_desc.contains("0..=300"), "{exec_desc}");
        assert!(!explore_desc.contains("4294967295"), "{explore_desc}");
        assert!(!exec_desc.contains("4294967295"), "{exec_desc}");
        assert!(
            !wait_desc.contains("- `cell_id`"),
            "Wait.description should not repeat inputSchema parameter bullets: {wait_desc}"
        );
        assert!(
            wait_desc.contains("Cancel"),
            "Wait.description should point callers to Cancel: {wait_desc}"
        );

        // Write-only principal still exposes Explore (for `info`), Exec, Wait, Cancel (no Tasks).
        let wo = Principal {
            scopes: vec!["write".into()],
            ..full.clone()
        };
        let wo_list = exposed(&wo);
        let wo_names: Vec<&str> = wo_list.iter().map(|t| &*t.name).collect();
        assert_eq!(wo_names, vec!["Explore", "Exec", "Wait", "Cancel"]);
        let wo_exec = wo_list[1].description.as_deref().unwrap();
        assert!(wo_exec.contains("declared in Explore (info)"), "{wo_exec}");

        // Total 5-tool (*) tools/list + instructions size must stay under 24 KB.
        let instructions = guide(&full, std::path::Path::new("/tmp"), crate::ShellKind::Auto);
        let tools_json = serde_json::to_string(&list).unwrap();
        let total_bytes = instructions.len() + tools_json.len();
        assert!(
            total_bytes < 24_000,
            "code (*) total size {total_bytes} B (instructions={} B, tools/list={} B) must be < 24,000 B",
            instructions.len(),
            tools_json.len()
        );
    }
}

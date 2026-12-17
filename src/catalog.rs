//! Tool catalog and initialization instructions across `code`, `code_only`, and `native` profiles.

pub(crate) const CODE_MODE_RUNTIME: &str = "in a fresh isolated JS sandbox with top-level `await`, `Promise.all`, `INPUTS`, optional top-level `cwd`, and `tools.*` (call `Wait` when a cell yields a `cell_id`).";

use crate::{
    auth::{Principal, Profile},
    code_mode::{self, ExecArgs, ToolSpecEntry, WaitArgs},
    operation::Operation,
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

/// Static placeholder tool definitions for `ServerHandler::get_tool` lookup.
pub fn code_mode_placeholders() -> Vec<Tool> {
    vec![
        typed_tool::<ExecArgs>(
            "Explore",
            "Read-only JavaScript Code Mode orchestrator.",
            true,
            false,
        ),
        typed_tool::<ExecArgs>("Exec", "JavaScript Code Mode orchestrator.", false, true),
        typed_tool::<WaitArgs>("Wait", &code_mode::render_wait_description(), false, false),
    ]
}

pub fn exposed(p: &Principal) -> Vec<Tool> {
    match p.profile {
        Profile::Code => {
            let mut out = Vec::new();
            let ro_specs = specs_for(p, true);
            if !ro_specs.is_empty() {
                out.push(typed_tool::<ExecArgs>(
                    "Explore",
                    &code_mode::render_tool_description("Explore", &ro_specs, true),
                    true,
                    false,
                ));
            }
            if has_mutating_scope(p) {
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
            out.push(typed_tool::<WaitArgs>(
                "Wait",
                &code_mode::render_wait_description(),
                false,
                false,
            ));
            out
        }
        Profile::CodeOnly => {
            let mut out = Vec::new();
            let all_specs = specs_for(p, false);
            let read_only = !has_mutating_scope(p);
            let open_world = p.allows("Shell") || p.allows("TerminalOpen");
            out.push(typed_tool::<ExecArgs>(
                "Exec",
                &code_mode::render_tool_description("Exec", &all_specs, read_only),
                read_only,
                open_world,
            ));
            out.push(typed_tool::<WaitArgs>(
                "Wait",
                &code_mode::render_wait_description(),
                false,
                false,
            ));
            out
        }
        Profile::Native => tools().into_iter().filter(|t| p.allows(&t.name)).collect(),
    }
}

/// Hot-path membership test that mirrors `exposed()` without materializing tool descriptions.
pub fn exposes(p: &Principal, name: &str) -> bool {
    match p.profile {
        Profile::Code => match name {
            "Explore" => ALL_SPECS
                .iter()
                .any(|s| s.read_only && p.allows(&s.op_name)),
            "Exec" => has_mutating_scope(p),
            "Wait" => true,
            _ => false,
        },
        Profile::CodeOnly => matches!(name, "Exec" | "Wait"),
        Profile::Native => p.allows(name),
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
    TOOLS
        .iter()
        .find(|t| t.name == name)
        .map(signature_for_tool)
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
    match p.profile {
        Profile::Code => {
            if exposes(p, "Exec") {
                let _ = writeln!(
                    out,
                    "Code Mode (read/write split): use `Explore` for read-only JavaScript orchestration (auto-approvable) and `Exec` when editing files or running commands. Both run ES module JS {CODE_MODE_RUNTIME} Combine multiple searches/reads/edits/checks into a single script to minimize round-trips."
                );
            } else {
                let _ = writeln!(
                    out,
                    "Code Mode (read-only): use `Explore` for read-only JavaScript orchestration (auto-approvable). It runs ES module JS {CODE_MODE_RUNTIME} Combine multiple searches and reads into a single script to minimize round-trips."
                );
            }
        }
        Profile::CodeOnly => {
            let _ = writeln!(
                out,
                "Code Mode (`code_only`): use `Exec` to run ES module JS {CODE_MODE_RUNTIME} Combine multiple searches/reads/edits/checks into a single script to minimize round-trips."
            );
        }
        Profile::Native => {
            for t in TOOLS.iter().filter(|t| p.allows(&t.name)) {
                out.push_str(&signature_for_tool(t));
                out.push('\n');
            }
        }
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
    fn exposes_matches_materialized_catalog_for_all_profiles() {
        for profile in [Profile::Code, Profile::CodeOnly, Profile::Native] {
            for scopes in [
                vec!["*".to_string()],
                vec!["read".to_string(), "tasks".to_string()],
            ] {
                let p = Principal {
                    credential_id: "t".into(),
                    id: "t".into(),
                    scopes: scopes.clone(),
                    roots: vec![],
                    profile,
                };
                let materialized = exposed(&p);
                let names: Vec<&str> = materialized.iter().map(|t| &*t.name).collect();
                for tool in tools().into_iter().chain(code_mode_placeholders()) {
                    assert_eq!(
                        exposes(&p, &tool.name),
                        names.contains(&&*tool.name),
                        "{} with {scopes:?} ({profile:?})",
                        tool.name
                    );
                }
                assert!(!exposes(&p, "NoSuchTool"));
            }
        }
    }

    #[test]
    fn code_profile_splits_read_only_and_emits_typescript_declarations() {
        let rw = Principal {
            credential_id: "c".into(),
            id: "c".into(),
            scopes: vec!["read".into(), "write".into(), "exec".into(), "tasks".into()],
            roots: vec![],
            profile: Profile::Code,
        };
        let list = exposed(&rw);
        let names: Vec<&str> = list.iter().map(|t| &*t.name).collect();
        assert_eq!(names, vec!["Explore", "Exec", "Wait"]);
        let explore_desc = list[0].description.as_deref().unwrap();
        let exec_desc = list[1].description.as_deref().unwrap();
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
            ..rw.clone()
        };
        let ro_names: Vec<String> = exposed(&ro)
            .into_iter()
            .map(|t| t.name.to_string())
            .collect();
        assert_eq!(ro_names, vec!["Explore", "Wait"]);

        let co = Principal {
            profile: Profile::CodeOnly,
            ..rw
        };
        let co_names: Vec<String> = exposed(&co)
            .into_iter()
            .map(|t| t.name.to_string())
            .collect();
        assert_eq!(co_names, vec!["Exec", "Wait"]);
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
            profile: Profile::Code,
        };
        let list = exposed(&full);
        let names: Vec<&str> = list.iter().map(|t| &*t.name).collect();
        assert_eq!(names, vec!["Explore", "Exec", "Wait"]);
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

        // Profile::CodeOnly Exec stays self-contained with read(
        let co = Principal {
            profile: Profile::CodeOnly,
            ..full.clone()
        };
        let co_list = exposed(&co);
        let co_exec = co_list[0].description.as_deref().unwrap();
        assert!(co_exec.contains("read("), "{co_exec}");
        assert!(co_exec.contains("declare const INPUTS"), "{co_exec}");

        // Write-only Profile::Code still exposes Explore (for `info`), so Exec references Explore (info)
        // while write-only Profile::CodeOnly (no Explore) keeps Exec fully self-contained.
        let wo = Principal {
            scopes: vec!["write".into()],
            ..full.clone()
        };
        let wo_list = exposed(&wo);
        let wo_names: Vec<&str> = wo_list.iter().map(|t| &*t.name).collect();
        assert_eq!(wo_names, vec!["Explore", "Exec", "Wait"]);
        let wo_exec = wo_list[1].description.as_deref().unwrap();
        assert!(wo_exec.contains("declared in Explore (info)"), "{wo_exec}");
        let wo_co = Principal {
            profile: Profile::CodeOnly,
            ..wo
        };
        let wo_co_list = exposed(&wo_co);
        assert_eq!(
            wo_co_list.iter().map(|t| &*t.name).collect::<Vec<_>>(),
            vec!["Exec", "Wait"]
        );
        let wo_co_exec = wo_co_list[0].description.as_deref().unwrap();
        assert!(!wo_co_exec.contains("declared in Explore"), "{wo_co_exec}");
        assert!(wo_co_exec.contains("declare const INPUTS"), "{wo_co_exec}");

        // Total code (*) tools/list + instructions size must be < 22 KB
        let instructions = guide(&full, std::path::Path::new("/tmp"), crate::ShellKind::Auto);
        let tools_json = serde_json::to_string(&list).unwrap();
        let total_bytes = instructions.len() + tools_json.len();
        assert!(
            total_bytes < 22_000,
            "code (*) total size {total_bytes} B (instructions={} B, tools/list={} B) must be < 22,000 B",
            instructions.len(),
            tools_json.len()
        );
    }
}

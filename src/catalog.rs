//! Approval-friendly 5-tool Code Mode MCP catalog (`Explore`, `Exec`, `Wait`, `Tasks`, `Cancel`).

const TASKS_DESCRIPTION: &str = "List recent tasks (omit `task_id`) or poll status, stdout/stderr, and `error_context` (pass `task_id`).";
const CANCEL_DESCRIPTION: &str =
    "Stop a running cell (`cell_id`) or durable task (`task_id`). Pass exactly one.";

use crate::{
    auth::Principal,
    code_mode::{self, ExecArgs, ToolSpecEntry, WaitArgs},
    operation::{Operation, OuterCancelArgs, OuterTasksArgs},
};
use rmcp::model::Tool;
use schemars::JsonSchema;
use serde_json::{Map, Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
    sync::LazyLock,
};

fn def_ref_name(map: &Map<String, Value>) -> Option<&str> {
    map.get("$ref")
        .and_then(Value::as_str)
        .and_then(|r| r.strip_prefix("#/$defs/"))
}

fn count_def_refs(node: &Value, counts: &mut BTreeMap<String, usize>) {
    match node {
        Value::Object(map) => {
            if let Some(def_name) = def_ref_name(map) {
                *counts.entry(def_name.to_owned()).or_insert(0) += 1;
            }
            for v in map.values() {
                count_def_refs(v, counts);
            }
        }
        Value::Array(arr) => {
            for v in arr {
                count_def_refs(v, counts);
            }
        }
        _ => {}
    }
}

struct DefInliner<'a> {
    defs: &'a Map<String, Value>,
    ref_counts: BTreeMap<String, usize>,
    visiting: BTreeSet<String>,
    kept_refs: BTreeSet<String>,
}

impl<'a> DefInliner<'a> {
    fn try_inline_ref(&mut self, node: &mut Value) -> bool {
        let Some(def_name) = node.as_object().and_then(def_ref_name).map(str::to_owned) else {
            return false;
        };
        let Some(target) = self.defs.get(&def_name) else {
            return false;
        };
        let single_use = self.ref_counts.get(&def_name).copied().unwrap_or(0) <= 1;
        if single_use && self.visiting.insert(def_name.clone()) {
            let mut resolved = target.clone();
            self.inline(&mut resolved);
            self.visiting.remove(&def_name);
            match (node, resolved) {
                (Value::Object(map), Value::Object(mut resolved_map)) => {
                    map.remove("$ref");
                    for (k, mut v) in std::mem::take(map) {
                        self.inline(&mut v);
                        resolved_map.insert(k, v);
                    }
                    *map = resolved_map;
                }
                (slot, resolved) => *slot = resolved,
            }
            true
        } else {
            self.kept_refs.insert(def_name);
            false
        }
    }

    fn inline(&mut self, node: &mut Value) {
        match node {
            Value::Object(_) => {
                if self.try_inline_ref(node) {
                    return;
                }
                if let Value::Object(map) = node {
                    for v in map.values_mut() {
                        self.inline(v);
                    }
                }
            }
            Value::Array(arr) => {
                for v in arr {
                    self.inline(v);
                }
            }
            _ => {}
        }
    }
}

fn inline_and_prune_defs(root: &mut Map<String, Value>, defs: Map<String, Value>) {
    let mut ref_counts = BTreeMap::new();
    for v in root.values() {
        count_def_refs(v, &mut ref_counts);
    }
    for v in defs.values() {
        count_def_refs(v, &mut ref_counts);
    }
    let mut inliner = DefInliner {
        defs: &defs,
        ref_counts,
        visiting: BTreeSet::new(),
        kept_refs: BTreeSet::new(),
    };
    for v in root.values_mut() {
        inliner.inline(v);
    }
    let mut remaining = Map::new();
    let mut processed = BTreeSet::new();
    while let Some(name) = inliner
        .kept_refs
        .iter()
        .find(|k| !processed.contains(*k))
        .cloned()
    {
        processed.insert(name.clone());
        if let Some(mut def_val) = defs.get(&name).cloned() {
            inliner.visiting.insert(name.clone());
            inliner.inline(&mut def_val);
            inliner.visiting.remove(&name);
            remaining.insert(name, def_val);
        }
    }
    if !remaining.is_empty() {
        root.insert("$defs".to_string(), Value::Object(remaining));
    }
}

fn simplify_optional_property(prop: &mut Value) {
    let Some(map) = prop.as_object_mut() else {
        return;
    };
    // Remove noisy `"default": false` and `"default": []` on optional properties.
    if let Some(def) = map.get("default") {
        let noisy = def.is_null()
            || def == &Value::Bool(false)
            || def.as_array().is_some_and(Vec::is_empty);
        if noisy {
            map.remove("default");
        }
    }
    // Fold `"type": ["T", "null"]` -> `"type": "T"`.
    if let Some(arr) = map.get("type").and_then(Value::as_array) {
        let non_null: Vec<Value> = arr
            .iter()
            .filter(|v| v.as_str() != Some("null"))
            .cloned()
            .collect();
        if non_null.len() == 1 && arr.len() == 2 {
            map.insert("type".to_string(), non_null.into_iter().next().unwrap());
        }
    }
    // Fold `"anyOf": [X, {"type": "null"}]` -> merge `X` into the property map.
    if let Some(arr) = map.get("anyOf").and_then(Value::as_array) {
        let non_null: Vec<&Value> = arr
            .iter()
            .filter(|v| {
                !(v.as_object().is_some_and(|o| {
                    o.len() == 1 && o.get("type").and_then(Value::as_str) == Some("null")
                }))
            })
            .collect();
        if non_null.len() == 1
            && arr.len() == 2
            && let Some(inner_obj) = non_null[0].as_object().cloned()
        {
            map.remove("anyOf");
            for (k, v) in inner_obj {
                map.entry(k).or_insert(v);
            }
        }
    }
}

fn strip_redundant_schema_fields(node: &mut Value) {
    match node {
        Value::Object(map) => {
            if map.get("default").is_some_and(Value::is_null) {
                map.remove("default");
            }
            if map
                .get("format")
                .and_then(Value::as_str)
                .is_some_and(|f| matches!(f, "uint" | "uint64" | "uint32" | "uint16" | "uint8"))
            {
                map.remove("format");
            }
            let required: BTreeSet<String> = map
                .get("required")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            if let Some(Value::Object(props)) = map.get_mut("properties") {
                for (name, prop_val) in props.iter_mut() {
                    if !required.contains(name) {
                        simplify_optional_property(prop_val);
                    }
                }
            }
            for v in map.values_mut() {
                strip_redundant_schema_fields(v);
            }
        }
        Value::Array(arr) => {
            for v in arr {
                strip_redundant_schema_fields(v);
            }
        }
        _ => {}
    }
}

fn clean_schema(schema: &mut Value) {
    if let Some(root) = schema.as_object_mut() {
        root.remove("$schema");
        root.remove("title");
        if let Some(Value::Object(defs)) = root.remove("$defs") {
            inline_and_prune_defs(root, defs);
        }
    }
    strip_redundant_schema_fields(schema);
}

pub fn typed_tool<T: JsonSchema>(
    name: &str,
    description: &str,
    read_only: bool,
    open_world: bool,
) -> Tool {
    let mut schema = serde_json::to_value(schemars::schema_for!(T)).expect("generated schema");
    clean_schema(&mut schema);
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

pub(crate) fn spec_by_name(name: &str) -> Option<&'static ToolSpecEntry> {
    ALL_SPECS.iter().find(|s| s.op_name == name)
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

static CODE_MODE_PLACEHOLDERS: LazyLock<Vec<Tool>> = LazyLock::new(|| {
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
});

/// Static outer tool definitions for `ServerHandler::get_tool` and signature lookup.
pub fn code_mode_placeholders() -> Vec<Tool> {
    CODE_MODE_PLACEHOLDERS.clone()
}

fn has_readonly_scope(p: &Principal) -> bool {
    ALL_SPECS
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
    let mut out = Vec::new();
    let ro_specs = specs_for(p, true);
    let has_explore = !ro_specs.is_empty();
    let has_exec = has_mutating_scope(p);
    let has_code_mode = has_explore || has_exec;

    if has_explore {
        out.push(typed_tool::<ExecArgs>(
            "Explore",
            &code_mode::render_tool_description_with_env_and_mode(
                "Explore",
                &ro_specs,
                true,
                default_cwd,
                shell,
                mode,
                host_label,
            ),
            true,
            false,
        ));
    }
    if has_exec {
        let rw_specs = specs_for(p, false);
        let open_world = p.allows("Shell") || p.allows("TerminalOpen");
        let exec_desc = if ro_specs.is_empty() {
            code_mode::render_tool_description_with_env_and_mode(
                "Exec",
                &rw_specs,
                false,
                default_cwd,
                shell,
                mode,
                host_label,
            )
        } else {
            let rw_only: Vec<_> = rw_specs.into_iter().filter(|s| !s.read_only).collect();
            code_mode::render_exec_incremental_description(&rw_only, &ro_specs, shell)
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
    CODE_MODE_PLACEHOLDERS
        .iter()
        .find(|t| t.name == name)
        .map(signature_for_tool)
}

pub(crate) fn format_mode_tag(
    mode: crate::config::PromptMode,
    host_label: Option<&str>,
    client_phrase: &str,
) -> String {
    match mode {
        crate::config::PromptMode::Code => "local Code Mode".to_owned(),
        crate::config::PromptMode::Remote => {
            match host_label
                .map(crate::util::sanitize_host_label)
                .filter(|s| !s.is_empty())
            {
                Some(label) => format!("remote host `{label}`, {client_phrase}"),
                None => format!("remote host, {client_phrase}"),
            }
        }
    }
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
    let resolved = shell.resolve();
    let available = crate::config::detected_shells().names();
    let shells_note = if available.len() > 1 {
        format!(" (available: {})", available.join(","))
    } else {
        String::new()
    };
    let header_tag = format_mode_tag(mode, host_label, "NOT the client machine");
    let cwd_note = if cwd.as_os_str().is_empty() {
        String::new()
    } else {
        format!(", default cwd={}", cwd.display())
    };
    let mut out = format!(
        "Reach {} ({header_tag}): {}, shell={}{}{}, identity={}.\n",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        resolved.as_str(),
        shells_note,
        cwd_note,
        p.id
    );
    let has_exec = exposes(p, "Exec");
    let has_tasks = exposes(p, "Tasks");
    let has_shell = p.allows("Shell");
    let has_terminal = p.allows("TerminalOpen");
    let tasks_suffix = if has_tasks { ", `Tasks`" } else { "" };
    let entry = match (mode, has_exec) {
        (crate::config::PromptMode::Code, true) => format!(
            "Batch multi-step JS workflows via `Explore` (read-only), `Exec` (writes/commands), `Wait`{tasks_suffix}, `Cancel`."
        ),
        (crate::config::PromptMode::Code, false) => {
            format!("Batch read-only JS workflows via `Explore`, `Wait`{tasks_suffix}, `Cancel`.")
        }
        (crate::config::PromptMode::Remote, true) => {
            let remote_scope = match (has_shell, has_terminal) {
                (true, true) => "paths/commands/PTYs",
                (true, false) => "paths/commands",
                (false, true) => "paths/PTYs",
                (false, false) => "paths",
            };
            format!(
                "Remote Host Operation + Code Mode: all {remote_scope} run on this remote host via `Explore` (read-only), `Exec` (writes/commands), `Wait`{tasks_suffix}, `Cancel`."
            )
        }
        (crate::config::PromptMode::Remote, false) => format!(
            "Remote Host Operation + Code Mode (read-only): all reads run on this remote host via `Explore`, `Wait`{tasks_suffix}, `Cancel`."
        ),
    };
    let exec_note = match (has_shell, has_terminal) {
        (true, true) => "OS account execution rights; Shell is one-shot, terminals persist.",
        (true, false) => {
            "OS account execution rights; Shell is one-shot (terminals require `terminal`)."
        }
        (false, true) => "OS account execution rights; terminals persist (Shell requires `exec`).",
        (false, false) => "Shell requires `exec`; terminals require `terminal`.",
    };
    let _ = writeln!(out, "{entry} {exec_note}");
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
        }
    }

    #[test]
    fn exposes_matches_materialized_catalog_for_all_scope_combinations() {
        for scopes in [
            &["*"][..],
            &["read"][..],
            &["write"][..],
            &["read", "tasks"][..],
            &["read", "write", "exec", "tasks"][..],
        ] {
            let p = test_principal(scopes);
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
        let rw = test_principal(&["read", "write", "exec", "tasks"]);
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

        let ro = test_principal(&["read"]);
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

    fn assert_incremental_dedup_descriptions(explore_desc: &str, exec_desc: &str, wait_desc: &str) {
        // Incremental Exec references Explore and all authorized read-only methods without redeclaring read(
        assert!(exec_desc.contains("Explore"), "{exec_desc}");
        for ro_method in [
            "read",
            "read_many",
            "glob",
            "grep",
            "tasks",
            "poll",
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
        assert!(explore_desc.contains("snippet?:string"), "{explore_desc}");
        assert!(explore_desc.contains("0..=25"), "{explore_desc}");
        assert!(
            !exec_desc.contains("0..=300"),
            "large numeric ranges (>=100) should be dropped: {exec_desc}"
        );
        assert!(!explore_desc.contains("4294967295"), "{explore_desc}");
        assert!(!exec_desc.contains("4294967295"), "{exec_desc}");
        assert!(!explore_desc.contains("rel_path"), "{explore_desc}");
        assert!(!explore_desc.contains("mimeType"), "{explore_desc}");
        assert!(
            explore_desc.contains("// All tools accept optional cwd."),
            "{explore_desc}"
        );
        assert!(
            exec_desc.contains("// All tools accept optional cwd; file mutations also accept preview, operation_id."),
            "{exec_desc}"
        );
        assert!(exec_desc.contains("type EditOp="), "{exec_desc}");
        assert!(exec_desc.contains("type ShellRes="), "{exec_desc}");
        assert!(exec_desc.contains("type MutRes="), "{exec_desc}");
        assert!(exec_desc.contains("// Cold (help(name)):"), "{exec_desc}");
        assert!(
            !wait_desc.contains("- `cell_id`"),
            "Wait.description should not repeat inputSchema parameter bullets: {wait_desc}"
        );
        assert!(
            wait_desc.contains("Cancel"),
            "Wait.description should point callers to Cancel: {wait_desc}"
        );
    }

    fn assert_write_only_and_env_anchor(full: &Principal) {
        // Write-only principal still exposes Explore (for `info`), Exec, Wait, Cancel (no Tasks).
        let wo = test_principal(&["write"]);
        let wo_list = exposed(&wo);
        let wo_names: Vec<String> = wo_list.iter().map(|t| t.name.to_string()).collect();
        assert_eq!(wo_names, vec!["Explore", "Exec", "Wait", "Cancel"]);
        let wo_exec = wo_list[1].description.as_deref().unwrap();
        assert!(wo_exec.contains("declared in Explore (info)"), "{wo_exec}");

        // Dynamic env anchor on Explore line 1 uses effective_default_cwd and prompt mode.
        let with_env = exposed_with_env(
            full,
            Some(std::path::Path::new("/workspace/demo")),
            crate::ShellKind::Bash,
        );
        let env_first_line = with_env[0]
            .description
            .as_deref()
            .unwrap()
            .lines()
            .next()
            .unwrap();
        assert!(
            env_first_line.starts_with("Read-only (no write/shell). Env (local Code Mode): ")
                && !env_first_line.contains("shell=")
                && env_first_line.contains("cwd=/workspace/demo"),
            "expected compact local Code Mode env anchor on Explore line 1, got: {env_first_line}"
        );
        let exec_first_line = with_env[1]
            .description
            .as_deref()
            .unwrap()
            .lines()
            .next()
            .unwrap();
        assert!(
            exec_first_line.contains("shell=bash"),
            "expected shell=bash on Exec line 1, got: {exec_first_line}"
        );

        let with_remote = exposed_with_env_and_mode(
            full,
            Some(std::path::Path::new("/workspace/demo")),
            crate::ShellKind::Bash,
            crate::PromptMode::Remote,
            Some("gpu-box"),
        );
        let remote_first_line = with_remote[0]
            .description
            .as_deref()
            .unwrap()
            .lines()
            .next()
            .unwrap();
        assert!(
            remote_first_line.starts_with(
                "Read-only (no write/shell). Env (remote host `gpu-box`, NOT client): "
            ) && !remote_first_line.contains("shell=")
                && remote_first_line.contains("cwd=/workspace/demo"),
            "expected remote host env anchor on Explore line 1, got: {remote_first_line}"
        );
    }

    fn assert_static_ts_wire_alignment(explore_desc: &str, exec_desc: &str) {
        // 1-to-1 static TS == dynamic wire JSON alignment assertions.
        assert!(
            !explore_desc.contains("result?:any"),
            "poll must not declare phantom result?:any: {explore_desc}"
        );
        let file_entry_line = explore_desc
            .lines()
            .find(|l| l.starts_with("type FileEntry="))
            .expect("type FileEntry= line");
        assert!(
            !file_entry_line.contains("line_truncated?:boolean"),
            "FileEntry must not declare phantom line_truncated: {file_entry_line}"
        );
        assert!(
            explore_desc.contains("total_bytes?:number"),
            "Page must include total_bytes?:number: {explore_desc}"
        );
        assert!(explore_desc.contains("type ErrCtx={path:string;sha256:string;line:number;start_line:number;snippet:string}"), "{explore_desc}");
        assert!(
            explore_desc.contains("from_sha256?:string")
                && explore_desc.contains("bytes?:number")
                && explore_desc.contains("language?:string")
                && explore_desc.contains("width?:number")
                && explore_desc.contains("height?:number")
                && explore_desc.contains("data_omitted?:boolean"),
            "{explore_desc}"
        );
        assert!(
            exec_desc.contains("status:\"queued\"|\"running\"|\"exited\""),
            "ShellRes status union must include queued: {exec_desc}"
        );

        // Standalone Exec (render_tool_description_with_env with read_only=false) still emits Env line.
        let exec_standalone = crate::code_mode::render_tool_description_with_env(
            "Exec",
            &[],
            false,
            Some(std::path::Path::new("/workspace/demo")),
            crate::ShellKind::Bash,
        );
        assert!(
            exec_standalone.starts_with("Env (local Code Mode): ")
                && exec_standalone.contains("shell=bash")
                && exec_standalone.contains("cwd=/workspace/demo"),
            "standalone Exec must emit Env anchor: {exec_standalone}"
        );
    }

    fn assert_byte_budget_and_patch_hint(full: &Principal, list: &[Tool], exec_desc: &str) {
        // Total 5-tool (*) tools/list + instructions size must stay under 10,800 B.
        let instructions = guide(full, std::path::Path::new("/tmp"), crate::ShellKind::Auto);
        let tools_json = serde_json::to_string(list).unwrap();
        let total_bytes = instructions.len() + tools_json.len();
        eprintln!(
            "=== BYTE BUDGET (*) ===\ninstructions: {} B\nExplore: {} B\nExec: {} B\nWait: {} B\nTasks: {} B\nCancel: {} B\ntools/list: {} B\nTotal (instructions + tools/list): {} B",
            instructions.len(),
            serde_json::to_string(&list[0]).unwrap().len(),
            serde_json::to_string(&list[1]).unwrap().len(),
            serde_json::to_string(&list[2]).unwrap().len(),
            serde_json::to_string(&list[3]).unwrap().len(),
            serde_json::to_string(&list[4]).unwrap().len(),
            tools_json.len(),
            total_bytes
        );
        assert!(
            total_bytes < 10_800,
            "code (*) total size {total_bytes} B (instructions={} B, tools/list={} B) must be < 10,800 B",
            instructions.len(),
            tools_json.len()
        );

        // Remote mode framing must also stay under 10,800 B and clearly identify the remote host.
        let remote_instructions = guide_with_mode(
            full,
            std::path::Path::new("/tmp"),
            crate::ShellKind::Auto,
            crate::PromptMode::Remote,
            Some("gpu-box"),
        );
        assert!(
            remote_instructions.contains("remote host `gpu-box`, NOT the client machine"),
            "{remote_instructions}"
        );
        assert!(
            !instructions.contains("NOT the client machine"),
            "Code Mode instructions must not claim remote host: {instructions}"
        );
        let remote_list = exposed_with_env_and_mode(
            full,
            Some(std::path::Path::new("/tmp")),
            crate::ShellKind::Auto,
            crate::PromptMode::Remote,
            Some("gpu-box"),
        );
        let remote_tools_json = serde_json::to_string(&remote_list).unwrap();
        let remote_total = remote_instructions.len() + remote_tools_json.len();
        eprintln!(
            "=== BYTE BUDGET (remote *) ===\ninstructions: {} B\ntools/list: {} B\nTotal: {} B",
            remote_instructions.len(),
            remote_tools_json.len(),
            remote_total
        );
        assert!(
            remote_total < 10_800,
            "remote (*) total size {remote_total} B (instructions={} B, tools/list={} B) must be < 10,800 B",
            remote_instructions.len(),
            remote_tools_json.len()
        );

        // ApplyPatch format hint lives in Exec description (not duplicated in instructions).
        assert!(exec_desc.contains("*** Begin Patch"), "{exec_desc}");
        assert!(exec_desc.contains("@<8+hex>"), "{exec_desc}");
    }

    fn assert_clean_schema(tool_name: &str, v: &Value) {
        match v {
            Value::Object(map) => {
                assert!(
                    !map.get("default").is_some_and(Value::is_null),
                    "{tool_name} schema must not contain default: null: {v}"
                );
                if let Some(fmt) = map.get("format").and_then(Value::as_str) {
                    assert!(
                        !matches!(fmt, "uint" | "uint64" | "uint32" | "uint16" | "uint8"),
                        "{tool_name} schema must not contain uint format '{fmt}': {v}"
                    );
                }
                for val in map.values() {
                    assert_clean_schema(tool_name, val);
                }
            }
            Value::Array(arr) => {
                for val in arr {
                    assert_clean_schema(tool_name, val);
                }
            }
            _ => {}
        }
    }

    fn assert_schema_cleanliness_and_def_inlining(list: &[Tool]) {
        // Schema cleanliness: no `"default": null`, no non-standard uint formats, and Tasks has no `$defs`.
        for tool in list {
            let schema_val = Value::Object((*tool.input_schema).clone());
            assert_clean_schema(&tool.name, &schema_val);
            if tool.name == "Tasks" {
                assert!(
                    schema_val.get("$defs").is_none(),
                    "Tasks schema must inline $defs: {schema_val}"
                );
            }
        }

        // Single-use $defs are inlined while multi-referenced $defs stay factored.
        let mut synthetic = json!({
            "type": "object",
            "$defs": {
                "Once": { "type": "string", "enum": ["a", "b"] },
                "Shared": { "type": "object", "properties": { "x": { "type": "integer", "format": "uint64" } } }
            },
            "properties": {
                "one": { "$ref": "#/$defs/Once" },
                "first": { "$ref": "#/$defs/Shared" },
                "second": { "$ref": "#/$defs/Shared" }
            }
        });
        clean_schema(&mut synthetic);
        assert!(synthetic["$defs"].get("Once").is_none(), "{synthetic}");
        assert!(synthetic["$defs"].get("Shared").is_some(), "{synthetic}");
        assert_eq!(synthetic["properties"]["one"]["enum"], json!(["a", "b"]));
        assert_eq!(synthetic["properties"]["first"]["$ref"], "#/$defs/Shared");
        assert!(
            synthetic["$defs"]["Shared"]["properties"]["x"]
                .get("format")
                .is_none()
        );
    }

    #[test]
    fn phase2_static_dedup_invariants_and_code_budget() {
        let full = test_principal(&["*"]);
        let list = exposed(&full);
        let names: Vec<&str> = list.iter().map(|t| &*t.name).collect();
        assert_eq!(names, vec!["Explore", "Exec", "Wait", "Tasks", "Cancel"]);
        let explore_desc = list[0].description.as_deref().unwrap();
        let exec_desc = list[1].description.as_deref().unwrap();
        let wait_desc = list[2].description.as_deref().unwrap();

        assert_incremental_dedup_descriptions(explore_desc, exec_desc, wait_desc);
        assert_write_only_and_env_anchor(&full);
        assert_static_ts_wire_alignment(explore_desc, exec_desc);
        assert_byte_budget_and_patch_hint(&full, &list, exec_desc);
        assert_schema_cleanliness_and_def_inlining(&list);
    }
}

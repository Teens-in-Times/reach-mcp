use crate::{
    auth::{Principal, Profile},
    operation::{
        BalancedEditArgs, BalancedSearchArgs, BalancedShellArgs, BalancedTerminalArgs,
        DiscoverArgs, Empty, Operation, ReadArgs, RunArgs,
    },
};
use rmcp::model::Tool;
use schemars::JsonSchema;
use serde_json::{Value, json};
use std::sync::LazyLock;

pub fn typed_tool<T: JsonSchema>(
    name: &str,
    description: &str,
    read_only: bool,
    open_world: bool,
) -> Tool {
    let mut schema = serde_json::to_value(schemars::schema_for!(T)).expect("generated schema");
    schema.as_object_mut().unwrap().remove("$schema");
    schema.as_object_mut().unwrap().remove("title");
    serde_json::from_value(json!({"name":name,"description":description,"inputSchema":schema,
        "annotations":{"readOnlyHint":read_only,"destructiveHint":!read_only,"openWorldHint":open_world}})).expect("generated tool")
}

/// Flatten an internally-tagged enum's top-level `oneOf` into a universal JSON Schema
/// (`{"type":"object","properties":...,"required":[tag,...]}`) compatible with Anthropic,
/// OpenAI, and Gemini tool APIs (which reject top-level `oneOf`/`anyOf`/`allOf`), while
/// keeping strict per-variant Rust deserialization at runtime.
fn flatten_tagged_schema(mut schema: Value, tag: &str) -> Value {
    let Some(variants) = schema
        .as_object_mut()
        .and_then(|o| o.remove("oneOf").or_else(|| o.remove("anyOf")))
        .and_then(|v| match v {
            Value::Array(arr) => Some(arr),
            _ => None,
        })
    else {
        return schema;
    };
    let defs = schema
        .as_object_mut()
        .and_then(|o| o.remove("$defs").or_else(|| o.remove("definitions")));
    let mut tag_values: Vec<Value> = Vec::new();
    let mut properties = serde_json::Map::new();
    let mut common_required: Option<Vec<String>> = None;

    for variant in &variants {
        let Some(vprops) = variant.get("properties").and_then(Value::as_object) else {
            continue;
        };
        if let Some(tag_schema) = vprops.get(tag) {
            if let Some(c) = tag_schema.get("const") {
                tag_values.push(c.clone());
            } else if let Some(arr) = tag_schema.get("enum").and_then(Value::as_array) {
                tag_values.extend(arr.iter().cloned());
            }
        }
        let vreq: Vec<String> = variant
            .get("required")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        common_required = Some(match common_required {
            None => vreq,
            Some(prev) => prev.into_iter().filter(|k| vreq.contains(k)).collect(),
        });
        for (prop_name, prop_schema) in vprops {
            if prop_name == tag {
                continue;
            }
            match properties.get_mut(prop_name) {
                None => {
                    properties.insert(prop_name.clone(), prop_schema.clone());
                }
                Some(existing) if *existing == *prop_schema => {}
                Some(existing) => {
                    *existing = merge_property_schema(existing.clone(), prop_schema.clone());
                }
            }
        }
    }

    properties.insert(
        tag.to_owned(),
        json!({"type": "string", "enum": tag_values}),
    );
    let mut required = vec![Value::String(tag.to_owned())];
    if let Some(common) = common_required {
        for r in common {
            if r != tag {
                required.push(Value::String(r));
            }
        }
    }
    let mut flat = serde_json::Map::new();
    flat.insert("type".into(), Value::String("object".into()));
    flat.insert("properties".into(), Value::Object(properties));
    flat.insert("required".into(), Value::Array(required));
    if let Some(d) = defs {
        flat.insert("$defs".into(), d);
    }
    Value::Object(flat)
}

fn merge_property_schema(a: Value, b: Value) -> Value {
    if a == b {
        return a;
    }
    // Widen compatible integer ranges (e.g. Glob limit 1..2000 vs Grep limit 1..500)
    if a.get("type") == Some(&Value::String("integer".into()))
        && b.get("type") == Some(&Value::String("integer".into()))
    {
        let mut merged = a.clone();
        if let Some(obj) = merged.as_object_mut() {
            let min = a
                .get("minimum")
                .and_then(Value::as_i64)
                .into_iter()
                .chain(b.get("minimum").and_then(Value::as_i64))
                .min();
            let max = a
                .get("maximum")
                .and_then(Value::as_i64)
                .into_iter()
                .chain(b.get("maximum").and_then(Value::as_i64))
                .max();
            if let Some(m) = min {
                obj.insert("minimum".into(), json!(m));
            }
            if let Some(m) = max {
                obj.insert("maximum".into(), json!(m));
            }
            return merged;
        }
    }
    // Prefer non-null concrete schema if one side is simply nullable version of the other
    let is_nullable_of = |nullable: &Value, concrete: &Value| {
        nullable
            .get("type")
            .and_then(Value::as_array)
            .is_some_and(|arr| {
                arr.iter().any(|t| t == "null")
                    && concrete
                        .get("type")
                        .and_then(Value::as_str)
                        .is_some_and(|ct| arr.iter().any(|t| t == ct))
            })
    };
    if is_nullable_of(&a, &b) {
        return b;
    }
    if is_nullable_of(&b, &a) {
        return a;
    }
    // Distinct types (e.g. Edit's string expected_sha256 vs Patch's map expected_sha256)
    let mut alts = match a {
        Value::Object(mut m) if m.contains_key("anyOf") => match m.remove("anyOf") {
            Some(Value::Array(arr)) => arr,
            _ => vec![Value::Object(m)],
        },
        other => vec![other],
    };
    if !alts.contains(&b) {
        alts.push(b);
    }
    json!({"anyOf": alts})
}

fn balanced_entry<T: JsonSchema>(
    name: &str,
    tag: Option<&str>,
    description: &str,
    read_only: bool,
    open_world: bool,
) -> (Tool, String) {
    let mut raw = serde_json::to_value(schemars::schema_for!(T)).expect("generated schema");
    raw.as_object_mut().unwrap().remove("$schema");
    raw.as_object_mut().unwrap().remove("title");
    let sig_body = {
        let f = fields(&raw, &raw, 0);
        if f.is_empty() {
            syntax(&raw, &raw, 0)
        } else {
            f
        }
    };
    let sig = format!("{name}({sig_body}): {description}");
    let schema = match tag {
        Some(t) => flatten_tagged_schema(raw, t),
        None => raw,
    };
    let tool = serde_json::from_value(json!({
        "name": name,
        "description": description,
        "inputSchema": schema,
        "annotations": {
            "readOnlyHint": read_only,
            "destructiveHint": !read_only,
            "openWorldHint": open_world
        }
    }))
    .expect("generated balanced tool");
    (tool, sig)
}

static TOOLS: LazyLock<Vec<Tool>> = LazyLock::new(Operation::definitions);
static COMPACT: LazyLock<Vec<Tool>> = LazyLock::new(|| {
    vec![
        typed_tool::<RunArgs>(
            "Run",
            "Execute an operation from the initial guide; inspect tool and arguments for approval.",
            false,
            true,
        ),
        typed_tool::<DiscoverArgs>(
            "Discover",
            "Get one exact operation schema, or a brief catalog. Initial instructions contain the signatures.",
            true,
            false,
        ),
    ]
});
static BALANCED: LazyLock<Vec<(Tool, String)>> = LazyLock::new(|| {
    vec![
        balanced_entry::<ReadArgs>(
            "Read",
            None,
            "Read UTF-8 text (`paths`/`path`, `:start-end`, `#Symbol`, `outline:true`, `tail`, `since_sha256` diff-read), directory trees (`depth: 1..4`), or auto-resized PNG/JPEG/GIF/WebP images.",
            true,
            false,
        ),
        balanced_entry::<BalancedSearchArgs>(
            "Search",
            Some("mode"),
            "Search workspace by filename (`mode:\"glob\"`) or regex/literal content with optional context (`mode:\"grep\"`).",
            true,
            false,
        ),
        balanced_entry::<BalancedEditArgs>(
            "Edit",
            Some("action"),
            "Modify files with version guards (12+ hex SHA-256): `action:\"edit\"` (old_string OR `start_line`/`end_line`, single/batch), `write`, `patch` (Begin Patch or Unified Diff, @hash), or `recover`.",
            false,
            false,
        ),
        balanced_entry::<BalancedShellArgs>(
            "Shell",
            Some("action"),
            "Run commands (`action:\"run\"` via `command` OR fast shell-less `argv`, optional `shell`/`env`/`stdin`, live tail & 300s SSE progress), `poll` output/tail, `input`, `cancel`, or `tasks`.",
            false,
            true,
        ),
        balanced_entry::<BalancedTerminalArgs>(
            "Terminal",
            Some("action"),
            "Manage persistent PTY shells: `action:\"open\"`, `read` (screen/scrollback/stream), `input` (text/keys/ctrl/alt), `resize`, `close`, or `list`.",
            false,
            true,
        ),
        balanced_entry::<Empty>(
            "Info",
            None,
            "Report runtime, detected shells, effective roots, permissions and ConPTY backend.",
            true,
            false,
        ),
    ]
});
pub fn tools() -> Vec<Tool> {
    TOOLS.clone()
}
pub fn compact() -> Vec<Tool> {
    COMPACT.clone()
}
pub fn balanced() -> Vec<Tool> {
    BALANCED.iter().map(|(t, _)| t.clone()).collect()
}
fn balanced_allows(p: &Principal, name: &str) -> bool {
    match name {
        "Info" => true,
        "Read" => p.allows("Read"),
        "Search" => p.allows("Glob") || p.allows("Grep"),
        "Edit" => {
            p.allows("Edit") || p.allows("Write") || p.allows("ApplyPatch") || p.allows("Recover")
        }
        "Shell" => {
            p.allows("Shell")
                || p.allows("Tasks")
                || p.allows("Poll")
                || p.allows("Cancel")
                || p.allows("Input")
        }
        "Terminal" => p.allows("TerminalOpen"),
        _ => false,
    }
}
pub fn exposed(p: &Principal) -> Vec<Tool> {
    match p.profile {
        Profile::Compact => compact(),
        Profile::Balanced => balanced()
            .into_iter()
            .filter(|t| balanced_allows(p, &t.name))
            .collect(),
        Profile::Native => tools().into_iter().filter(|t| p.allows(&t.name)).collect(),
    }
}
/// Hot-path membership test that mirrors exposed() without materializing the catalog.
pub fn exposes(p: &Principal, name: &str) -> bool {
    match p.profile {
        Profile::Compact => matches!(name, "Run" | "Discover"),
        Profile::Balanced => balanced_allows(p, name),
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
pub fn balanced_signature(name: &str) -> Option<String> {
    BALANCED
        .iter()
        .find(|(t, _)| t.name == name)
        .map(|(_, sig)| sig.clone())
}
pub fn suggest_operation(name: &str, p: &Principal) -> Option<&'static str> {
    let lower = name.trim().to_ascii_lowercase();
    let candidate = match lower.as_str() {
        "read" | "read_file" | "cat" | "view" | "ls" | "list" | "dir" => Some("Read"),
        "write" | "write_file" | "create" | "save" => Some("Write"),
        "edit" | "edit_file" | "replace" | "str_replace" => Some("Edit"),
        "patch" | "apply_patch" | "applypatch" | "diff" => Some("ApplyPatch"),
        "glob" | "find" | "find_files" | "files" => Some("Glob"),
        "grep" | "search" | "rg" | "ripgrep" => Some("Grep"),
        "shell" | "bash" | "exec" | "run_command" | "cmd" | "powershell" | "pwsh" => Some("Shell"),
        "tasks" | "task" | "status" => Some("Tasks"),
        "poll" | "output" | "logs" => Some("Poll"),
        "cancel" | "kill" | "stop" => Some("Cancel"),
        "input" | "stdin" => Some("Input"),
        "image" | "read_image" => Some("Image"),
        "info" | "whoami" => Some("Info"),
        "recover" | "rollback" | "undo" => Some("Recover"),
        "terminal" | "pty" | "terminal_open" | "open_terminal" => Some("TerminalOpen"),
        "terminal_read" | "pty_read" => Some("TerminalRead"),
        "terminal_input" | "pty_input" => Some("TerminalInput"),
        "terminal_resize" | "pty_resize" => Some("TerminalResize"),
        "terminal_close" | "pty_close" => Some("TerminalClose"),
        "terminals" | "list_terminals" => Some("Terminals"),
        _ => TOOLS
            .iter()
            .find(|t| t.name.eq_ignore_ascii_case(&lower))
            .map(|t| t.name.as_ref()),
    }?;
    p.allows(candidate)
        .then(|| {
            TOOLS
                .iter()
                .find(|t| t.name == candidate)
                .map(|t| -> &'static str {
                    // Tool names in TOOLS are &'static str from stringify!
                    match t.name.as_ref() {
                        "Read" => "Read",
                        "Write" => "Write",
                        "Edit" => "Edit",
                        "ApplyPatch" => "ApplyPatch",
                        "Glob" => "Glob",
                        "Grep" => "Grep",
                        "Shell" => "Shell",
                        "Tasks" => "Tasks",
                        "Poll" => "Poll",
                        "Cancel" => "Cancel",
                        "Input" => "Input",
                        "Image" => "Image",
                        "Info" => "Info",
                        "Recover" => "Recover",
                        "TerminalOpen" => "TerminalOpen",
                        "TerminalRead" => "TerminalRead",
                        "TerminalInput" => "TerminalInput",
                        "TerminalResize" => "TerminalResize",
                        "TerminalClose" => "TerminalClose",
                        "Terminals" => "Terminals",
                        _ => "",
                    }
                })
        })
        .flatten()
        .filter(|s| !s.is_empty())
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
    out.push_str("The client owns approval. Accepted calls execute directly. Files enforce workspace roots; commands and terminals have the OS account's execution rights. cwd is per call. Shell is a fresh process with separate stdout/stderr; persistent terminals are different resources. HTTP connections carry no session state.\n");
    if p.profile == Profile::Compact {
        out.push_str("Call Run({tool:NAME,arguments:{...}}). Discover({tool:NAME}) gives exact schema when needed.\n");
    }
    if p.profile == Profile::Balanced {
        for (t, sig) in BALANCED.iter().filter(|(t, _)| balanced_allows(p, &t.name)) {
            let _ = t;
            out.push_str(sig);
            out.push('\n');
        }
    } else {
        for t in TOOLS.iter().filter(|t| p.allows(&t.name)) {
            out.push_str(&signature_for_tool(t));
            out.push('\n');
        }
    }
    out.push_str("ApplyPatch accepts either `*** Begin Patch` (`*** Add/Update/Delete File: <rel> [@<12+hex>]`, `@@ [anchor]`, `*** End Patch`) OR standard unified diff (`--- a/<rel>` / `+++ b/<rel>` / `@@ ... @@`).\n");
    out.push_str("Version guards accept either the 12-char `v=...` prefix shown in Read/Edit output or full 64-char SHA-256. Shell accepts one-shot `stdin` (ideal for multiline `python -` / `node -` without quoting) and returns live output tails while running. Poll waits for new bytes or task completion; Tasks waits for terminal state. A caller-generated operation_id makes submission retries safe; without one, a lost submission response is ambiguous: inspect Tasks before resubmitting. Unfinished tasks become interrupted after restart and are never replayed. Ownership is principal identity, not HTTP connection.\n");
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
    fn exposes_matches_the_materialized_catalog_without_cloning_it() {
        for profile in [Profile::Compact, Profile::Balanced, Profile::Native] {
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
                for tool in tools().into_iter().chain(balanced()).chain(compact()) {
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
    fn generated_guide_resolves_nested_sum_types_from_the_actual_schema() {
        let p = Principal::full("test");
        let guide = guide(&p, std::path::Path::new("."), crate::ShellKind::Auto);
        assert!(guide.contains("mode:\"create\""));
        assert!(guide.contains("expected_sha256:string"));
        assert!(guide.contains("wait_seconds?:integer[0..300]"));
        assert!(guide.contains("key:\"enter\""));
        let missing = crate::operation::Operation::decode(
            "Write",
            json!({"path":"a","update":{"mode":"replace","content":"x"}}),
        );
        assert!(missing.is_err());
    }
    #[test]
    fn all_profiles_emit_provider_compatible_object_schemas_and_lean_balanced_footprint() {
        for tool in compact().into_iter().chain(balanced()).chain(tools()) {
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
                "tool {} must not use top-level oneOf/anyOf/allOf (rejected by Claude/OpenAI/Gemini)",
                tool.name
            );
        }
        let p = Principal {
            credential_id: "bal".into(),
            id: "bal".into(),
            scopes: vec!["*".into()],
            roots: vec![],
            profile: Profile::Balanced,
        };
        let bal_guide = guide(&p, std::path::Path::new("."), crate::ShellKind::Auto);
        assert!(bal_guide.contains("action:\"edit\""), "{bal_guide}");
        assert!(bal_guide.contains("action:\"patch\""), "{bal_guide}");
        assert!(bal_guide.contains("mode:\"grep\""), "{bal_guide}");
        let bal_bytes = serde_json::to_string(&balanced()).unwrap().len();
        let nat_bytes = serde_json::to_string(&tools()).unwrap().len();
        assert!(
            bal_bytes < nat_bytes,
            "balanced ({bal_bytes}) should be leaner than native ({nat_bytes})"
        );
    }
}

//! Pragma parsing, snake_case tool naming, and JSON Schema -> TypeScript declaration rendering.
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use std::fmt::Write;

pub const DEFAULT_YIELD_TIME_MS: u64 = 10_000;
pub const MAX_YIELD_TIME_MS: u64 = 300_000;
pub const DEFAULT_MAX_OUTPUT_TOKENS: usize = 10_000;
pub const MIN_MAX_OUTPUT_TOKENS: usize = 128;
pub const MAX_MAX_OUTPUT_TOKENS: usize = 50_000;
pub const PRAGMA_PREFIX: &str = "// @exec:";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ToolSpecEntry {
    /// Original Reach operation name (e.g. `ApplyPatch`).
    pub op_name: String,
    /// Normalized JS identifier on `globalThis.tools` (e.g. `apply_patch`).
    pub js_name: String,
    pub description: String,
    pub read_only: bool,
    pub ts_signature: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExecPragma {
    #[serde(default)]
    yield_time_ms: Option<u64>,
    #[serde(default)]
    max_output_tokens: Option<usize>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ParsedSource {
    pub code: String,
    pub yield_time_ms: u64,
    pub max_output_tokens: usize,
}

/// Convert PascalCase Reach operation names to OpenAI Codex-style snake_case JS identifiers.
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

/// Parse optional OpenAI Codex first-line pragma:
/// `// @exec: {"yield_time_ms": 10000, "max_output_tokens": 2000}`
/// Explicit tool arguments override pragma values when both are provided.
pub fn parse_exec_source(
    input: &str,
    explicit_yield_ms: Option<u64>,
    explicit_max_tokens: Option<usize>,
) -> Result<ParsedSource, String> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    if input.trim().is_empty() {
        return Err(
            "exec expects non-empty JavaScript source text, optionally preceded by `// @exec: {\"yield_time_ms\": 10000, \"max_output_tokens\": 10000}`."
                .to_string(),
        );
    }

    let mut pragma = ExecPragma::default();
    let mut code = input.to_string();

    let mut lines = input.splitn(2, '\n');
    let first_line = lines.next().unwrap_or_default();
    let rest = lines.next().unwrap_or_default();
    if let Some(raw_directive) = first_line.trim_start().strip_prefix(PRAGMA_PREFIX) {
        if rest.trim().is_empty() {
            return Err(
                "exec pragma must be followed by JavaScript source on subsequent lines".to_string(),
            );
        }
        let directive = raw_directive.trim();
        if directive.is_empty() {
            return Err(
                "exec pragma must be a JSON object with `yield_time_ms` and/or `max_output_tokens`"
                    .to_string(),
            );
        }
        pragma = serde_json::from_str(directive).map_err(|err| {
            format!(
                "exec pragma must be valid JSON with only `yield_time_ms` and `max_output_tokens`: {err}"
            )
        })?;
        code = rest.to_string();
    }

    let yield_time_ms = explicit_yield_ms
        .or(pragma.yield_time_ms)
        .unwrap_or(DEFAULT_YIELD_TIME_MS)
        .clamp(1, MAX_YIELD_TIME_MS);
    let max_output_tokens = explicit_max_tokens
        .or(pragma.max_output_tokens)
        .unwrap_or(DEFAULT_MAX_OUTPUT_TOKENS)
        .clamp(MIN_MAX_OUTPUT_TOKENS, MAX_MAX_OUTPUT_TOKENS);

    Ok(ParsedSource {
        code,
        yield_time_ms,
        max_output_tokens,
    })
}

/// Build the TypeScript-annotated tool specs for the given permitted tool definitions.
pub fn build_specs(tools: &[rmcp::model::Tool]) -> Vec<ToolSpecEntry> {
    tools
        .iter()
        .map(|t| {
            let op_name = t.name.to_string();
            let js_name = to_js_name(&op_name);
            let description = t.description.as_deref().unwrap_or_default().to_string();
            let read_only = t
                .annotations
                .as_ref()
                .and_then(|a| a.read_only_hint)
                .unwrap_or(false);
            let schema = Value::Object((*t.input_schema).clone());
            let has_required = schema
                .get("required")
                .and_then(Value::as_array)
                .is_some_and(|r| !r.is_empty());
            let ts_param = render_ts_type(&schema, &schema, 0, &mut BTreeSet::new());
            let ts_signature = if ts_param == "{}" {
                format!("{js_name}(): Promise<any>")
            } else if !has_required {
                format!("{js_name}(args?: {ts_param}): Promise<any>")
            } else {
                format!("{js_name}(args: {ts_param}): Promise<any>")
            };
            ToolSpecEntry {
                op_name,
                js_name,
                description,
                read_only,
                ts_signature,
            }
        })
        .collect()
}

pub fn render_tool_description(
    tool_name: &str,
    specs: &[ToolSpecEntry],
    read_only: bool,
) -> String {
    let scope_line = if read_only {
        "Read-only JavaScript orchestrator for exploring, searching, and inspecting the workspace (no mutations, no shell execution)."
    } else {
        "Run JavaScript code to orchestrate and compose local tool calls in one round-trip."
    };
    let has_shell = !read_only && specs.iter().any(|s| s.js_name == "shell");
    let has_write = !read_only && specs.iter().any(|s| s.js_name == "write");
    let inputs_hint = if read_only {
        "  - `INPUTS`: frozen `Record<string, string>` populated from the optional `inputs` argument (use it for multi-line text, regexes, or quotes to avoid JS string escaping; max 64 keys, key <= 256B, 8 MiB total)."
    } else if has_write {
        "  - `INPUTS`: frozen `Record<string, string>` populated from the optional `inputs` argument. Prefer putting multi-line file contents, patches, or strings with backslashes/quotes/backticks in `inputs` instead of JS string literals to avoid double-escaping (e.g. `tools.write({ path, update: { mode: \"create\", content: INPUTS[path] } })` or `tools.apply_patch({ patch: INPUTS.p })`; max 64 keys, key <= 256B, 8 MiB total)."
    } else {
        "  - `INPUTS`: frozen `Record<string, string>` populated from the optional `inputs` argument. Prefer putting multi-line text or strings with backslashes/quotes/backticks in `inputs` instead of JS string literals to avoid double-escaping (max 64 keys, key <= 256B, 8 MiB total)."
    };
    let shell_tip = if has_shell {
        "- For `tools.shell`, prefer `argv` over `command` when no shell syntax is needed (skips shell startup overhead), batch independent calls with `Promise.all`, and print `result.error_context` whenever `exit_code !== 0` to get source snippets + `sha256` without an extra `read`.\n"
    } else {
        ""
    };
    let mut out = format!(
        "{scope_line}\n\
- Evaluates raw ES module JavaScript in a fresh isolated V8 worker with top-level `await` and `Promise.all`.\n\
- No Node, no filesystem, no network, no `import`. All permitted tools are async methods on `tools` (e.g. `await tools.read({{ path: \"Cargo.toml\" }})`).\n\
- Tool methods resolve directly to their structured JSON result object and reject with an Error on failure (including failed `edit`/`write`/`apply_patch` mutations). Note: routine non-zero `shell` exits resolve normally with `result.exit_code` and `result.error_context`, and `read` reports per-file errors inside `files[i].error`.\n\
{shell_tip}\
- Optional first-line pragma: `// @exec: {{\"yield_time_ms\": 10000, \"max_output_tokens\": 10000}}` (or pass the matching fields).\n\
- Global helpers:\n\
{inputs_hint}\n\
  - `text(value)` (and `console.log`): emit text output; objects are JSON-stringified.\n\
  - `image(item)`: emit a native MCP image block (`data:` URI, `{{ image_url }}`, or `{{\"data\",\"mimeType\"}}` / `{{\"data\",\"mime_type\"}}` from `tools.read`/`tools.image`).\n\
  - `content(blockOrIterable)`: emit MCP text/image ContentBlock(s).\n\
  - `store(key, value)` / `load(key)`: persist JSON-serializable values across `Explore`/`Exec` calls for your principal/scope tier.\n\
  - `yield_control()`: immediately flush accumulated output and return a `cell_id` while the script keeps running.\n\
  - `exit()`: stop immediately as succeeded, preserving emitted output and prior `store()` writes.\n\
  - `setTimeout(cb, ms?)` / `clearTimeout(id?)`: async timers (auto-cancelled on exit).\n\
  - `as_settled(promises)` / `stream_settled(promises, fn)`: consume concurrent promises in completion order.\n\
  - `ALL_TOOLS`: array of `{{ name, description, signature }}` for every enabled tool.\n\
- If `{tool_name}` returns `Script running with cell ID <id>`, call `Wait` with that `cell_id`.\n\n\
```ts\ndeclare const INPUTS: Readonly<Record<string, string>>;\ndeclare const tools: {{\n"
    );
    for s in specs {
        let short_desc = s.description.replace("*/", "* /");
        let _ = writeln!(out, "  /** {short_desc} */");
        let _ = writeln!(out, "  {};", s.ts_signature);
    }
    out.push_str("};\n```");
    out
}

pub fn render_wait_description() -> String {
    "Waits on a yielded `Explore`/`Exec` cell and returns only new output since the last yield, or its final completion/termination result.\n\
- `cell_id`: identifier returned in `Script running with cell ID ...`.\n\
- `yield_time_ms`: how long to wait before yielding again (default 10000 ms, max 300000 ms).\n\
- `max_tokens`: output token budget for this wait response (default 10000).\n\
- `terminate`: when true, stops the running V8 worker and cancels pending operations."
        .to_string()
}

fn render_ts_type(
    schema: &Value,
    root: &Value,
    depth: usize,
    visiting: &mut BTreeSet<String>,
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
                .map(|target| render_ts_type(target, root, depth, visiting))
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
            .join(" | ");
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
            let p = render_ts_type(v, root, depth + 1, visiting);
            if !parts.contains(&p) {
                parts.push(p);
            }
        }
        return if parts.is_empty() {
            "any".to_string()
        } else {
            parts.join(" | ")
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
        "integer" | "number" => "number".to_string(),
        "null" => "null".to_string(),
        "array" => {
            let item = schema
                .get("items")
                .map(|i| render_ts_type(i, root, depth + 1, visiting))
                .unwrap_or_else(|| "any".to_string());
            if item.contains(" | ") {
                format!("({item})[]")
            } else {
                format!("{item}[]")
            }
        }
        "object" => {
            let required = schema.get("required").and_then(Value::as_array);
            let props = schema.get("properties").and_then(Value::as_object);
            if let Some(props) = props
                && !props.is_empty()
            {
                let mut fields = Vec::with_capacity(props.len());
                for (name, prop_schema) in props {
                    let is_req = required.is_some_and(|r| r.iter().any(|v| v == name));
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
                    let ty = render_ts_type(prop_schema, root, depth + 1, visiting);
                    fields.push(format!("{key}{opt}: {ty}"));
                }
                return format!("{{ {} }}", fields.join("; "));
            }
            if let Some(add) = schema.get("additionalProperties")
                && add != false
            {
                let v = if add == true {
                    "any".to_string()
                } else {
                    render_ts_type(add, root, depth + 1, visiting)
                };
                return format!("Record<string, {v}>");
            }
            "{}".to_string()
        }
        _ => "any".to_string(),
    }
}

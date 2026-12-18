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
        .unwrap_or(default_max_tokens)
        .clamp(MIN_MAX_OUTPUT_TOKENS, MAX_MAX_OUTPUT_TOKENS);

    Ok(ParsedSource {
        code,
        yield_time_ms,
        max_output_tokens,
    })
}

/// Compact TypeScript return shape for each Reach operation (reuses shared aliases emitted by
/// `render_tool_description` when referenced).
fn return_ts_type(op_name: &str) -> &'static str {
    match op_name {
        "Read" => {
            "{ files: Array<ImgMeta & { path: string; rel_path?: string; sha256?: string; bytes?: number; encoding?: \"utf8\" | \"utf8_bom\"; line_endings?: { lf: number; crlf: number; lone_cr: number }; total_lines?: number; text?: string; next_offset?: number; long_lines_truncated?: boolean; metadata_only?: boolean; unchanged?: boolean; from_sha256?: string; diff?: string; added_lines?: number; removed_lines?: number; language?: string; symbols?: Array<{ kind: string; name: string; start_line: number; end_line: number; signature?: string; depth?: number }>; entries?: Array<{ name: string; directory: boolean; bytes?: number }>; truncated?: boolean; error?: ReachErr }> }"
        }
        "Glob" => {
            "{ root: string; matches: Array<{ path: string }>; truncated?: boolean; skipped: number }"
        }
        "Grep" => {
            "{ root: string; matches: Array<{ path: string; line?: number; text?: string; line_truncated?: boolean; before?: string[]; after?: string[]; snippet?: string /* formatted context when context > 0 */ }>; file_hashes?: Record<string, string>; truncated?: boolean; skipped: number }"
        }
        "Shell" => "TaskRes",
        "Cancel" => "JobBase & { not_started?: boolean; result?: any }",
        "Tasks" => {
            "Partial<JobBase> & { result?: any; cwd?: string; tasks?: Array<{ task_id: string; owner: string; tool: string; cwd: string; status: string; submitted_ms: number; finished_ms?: number }>; total?: number }"
        }
        "Poll" => "JobBase & { output: { stdout: Page; stderr: Page }; result?: any }",
        "Input" => "{ task_id: string; accepted_bytes: number; stdin_closed: boolean }",
        "Image" => {
            "ImgMeta & { path: string; rel_path?: string; mime_type: string; bytes: number; sha256: string }"
        }
        "Info" => {
            "{ server: string; version: string; os: string; shell: string; available_shells: string[]; default_cwd: string; roots: string[]; principal: string; scopes: string[]; js_engine: string; stateless_http: boolean; pty: boolean; terminal_backend: { available: boolean; implementation: string; alternate_screen: boolean; process_tree_owned_before_start: boolean; error?: string } }"
        }
        "Write" | "Edit" | "ApplyPatch" | "Delete" | "Rename" => "MutationRes",
        "Recover" => {
            "Partial<JobBase> & { source_task_id?: string; preview?: boolean; success?: boolean; crash_atomic?: boolean; files?: FileReceipt[] | any[]; recorded_receipt?: any; result?: Receipt }"
        }
        "TerminalOpen" | "TerminalResize" | "TerminalClose" => "TermRec",
        "TerminalRead" => "{ terminal: TermRec; screen?: any; stream?: any }",
        "TerminalInput" => {
            "{ terminal_id: string; input_id: string; delivery: \"queued\" | \"written\" | \"unknown\"; error?: ReachErr }"
        }
        "Terminals" => "{ terminals: TermRec[] }",
        _ => "any",
    }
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
            let ts_ret = return_ts_type(&op_name);
            let ts_signature = if ts_param == "{}" {
                format!("{js_name}(): Promise<{ts_ret}>")
            } else if !has_required {
                format!("{js_name}(args?: {ts_param}): Promise<{ts_ret}>")
            } else {
                format!("{js_name}(args: {ts_param}): Promise<{ts_ret}>")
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

#[derive(Default)]
struct AliasNeeds {
    err: bool,
    job_base: bool,
    img_meta: bool,
    file_receipt: bool,
    receipt: bool,
    mutation: bool,
    task: bool,
    page: bool,
    term: bool,
}

impl AliasNeeds {
    fn for_specs(specs: &[ToolSpecEntry]) -> Self {
        let has_sig = |needle: &str| specs.iter().any(|s| s.ts_signature.contains(needle));
        let mutation = has_sig("MutationRes");
        let receipt = mutation || has_sig("Receipt");
        let file_receipt = receipt || has_sig("FileReceipt");
        let task = has_sig("TaskRes");
        let page = has_sig("Page");
        let term = has_sig("TermRec");
        let img_meta = has_sig("ImgMeta");
        let job_base = mutation || task || has_sig("JobBase");
        let err = job_base || receipt || file_receipt || term || has_sig("ReachErr");
        Self {
            err,
            job_base,
            img_meta,
            file_receipt,
            receipt,
            mutation,
            task,
            page,
            term,
        }
    }

    fn emit_into(&self, out: &mut String, already_emitted: Option<&AliasNeeds>) {
        let skip = already_emitted.copied().unwrap_or_default();
        if self.err && !skip.err {
            out.push_str("type ReachErr = { code: string; message: string; recovery: string };\n");
        }
        if self.job_base && !skip.job_base {
            out.push_str("type JobBase = { task_id: string; tool: string; cwd: string; status: string; submitted_ms: number; finished_ms?: number; recovery_available?: boolean; live?: any; error?: ReachErr };\n");
        }
        if self.img_meta && !skip.img_meta {
            out.push_str("type ImgMeta = { type?: \"image\"; mime_type?: string; mimeType?: string; width?: number; height?: number; original_width?: number; original_height?: number; resized?: boolean; data?: string; data_omitted?: boolean; data_omitted_reason?: string };\n");
        }
        if self.file_receipt && !skip.file_receipt {
            out.push_str("type FileReceipt = { path: string; before_sha256?: string; proposed_sha256?: string; /* new SHA-256 on success */ outcome: string; diff?: string; diff_truncated?: boolean; added_lines?: number; removed_lines?: number; error?: ReachErr };\n");
        }
        if self.receipt && !skip.receipt {
            out.push_str("type Receipt = { preview: boolean; success: boolean; crash_atomic?: boolean; files: FileReceipt[]; error?: ReachErr };\n");
        }
        if self.mutation && !skip.mutation {
            out.push_str("type MutationRes = Partial<JobBase> & { preview?: boolean; success?: boolean; crash_atomic?: boolean; files?: FileReceipt[]; result?: Receipt };\n");
        }
        if self.task && !skip.task {
            out.push_str("type TaskRes = JobBase & { not_started?: boolean; result?: { exit_code?: number; pid?: number; stdout: string; stderr: string; stdout_tail?: string; stderr_tail?: string; stdout_bytes: number; stderr_bytes: number; stdout_stored: number; stderr_stored: number; stdout_next_offset: number; stderr_next_offset: number; stdout_encoding_errors?: boolean; stderr_encoding_errors?: boolean; output_truncated?: boolean; logs_truncated?: boolean; error_context?: Array<{ path: string; sha256: string; line: number; start_line: number; snippet: string }> }; live?: { elapsed_ms: number; stdout_bytes: number; stderr_bytes: number; stdout_tail?: string; stderr_tail?: string } };\n");
        }
        if self.page && !skip.page {
            out.push_str("type Page = { text?: string; data_base64?: string; encoding_errors?: boolean; next_offset: number; available_bytes: number; total_bytes?: number; has_more?: boolean; truncated?: boolean };\n");
        }
        if self.term && !skip.term {
            out.push_str("type TermRec = { terminal_id: string; owner: string; cwd: string; program: string; pid?: number; state: string; rows: number; cols: number; exit_code?: number; created_ms: number; last_client_ms: number; ended_ms?: number; output_closed?: boolean; output_expired?: boolean; close_reason?: string; error?: ReachErr };\n");
        }
    }
}

impl Copy for AliasNeeds {}
impl Clone for AliasNeeds {
    fn clone(&self) -> Self {
        *self
    }
}

fn render_specs_block(out: &mut String, specs: &[ToolSpecEntry]) {
    for s in specs {
        let short_desc = s.description.replace("*/", "* /");
        let _ = writeln!(out, "  /** {short_desc} */");
        let _ = writeln!(out, "  {};", s.ts_signature);
    }
}

const SHELL_TIP: &str = "- For `tools.shell`, prefer `argv` over `command` when no shell syntax is needed, and batch with `Promise.all`. Omitting `wait_seconds` inherits the cell's remaining `yield_time_ms`. Non-zero exits resolve normally — check `res.result?.exit_code !== 0` and `res.result?.error_context`; if `res.status === \"running\"`, print `res.task_id` and `res.live?.stdout_tail`.\n";

pub fn render_tool_description(
    tool_name: &str,
    specs: &[ToolSpecEntry],
    read_only: bool,
) -> String {
    let scope_line = if read_only {
        "Read-only JavaScript orchestrator for exploring, searching, and inspecting the workspace (no file writes or shell execution)."
    } else {
        "Run JavaScript to orchestrate local tool calls in a single round-trip."
    };
    let has_read = specs.iter().any(|s| s.js_name == "read");
    let has_grep = specs.iter().any(|s| s.js_name == "grep");
    let has_shell = !read_only && specs.iter().any(|s| s.js_name == "shell");
    let has_write = !read_only && specs.iter().any(|s| s.js_name == "write");
    let has_edit = !read_only && specs.iter().any(|s| s.js_name == "edit");
    let inputs_hint = if read_only {
        "  - `INPUTS`: frozen strict `Record<string, string>` from the optional `inputs` array (`[{ key, value }]`); unknown keys throw `ReferenceError` listing available keys. Use it for multi-line text, regexes, or quotes to avoid JS escaping (max 64 entries, unique keys <= 256 bytes, 8 MiB total)."
    } else if has_write || has_edit {
        "  - `INPUTS`: frozen strict `Record<string, string>` from the optional `inputs` array (`[{ key, value }]`); unknown keys throw `ReferenceError` listing available keys. Prefer `inputs` for file contents, `edit`/`apply_patch` snippets, and strings with backslashes/quotes/backticks (any key such as `\"src/app.py\"` is safe; e.g. `Object.entries(INPUTS)` with `tools.write`, or `old_string: INPUTS.old` / `new_string: INPUTS.new`; max 64 entries, unique keys <= 256 bytes, 8 MiB total)."
    } else {
        "  - `INPUTS`: frozen strict `Record<string, string>` from the optional `inputs` array (`[{ key, value }]`); unknown keys throw `ReferenceError` listing available keys. Prefer `inputs` for multi-line text or strings with backslashes/quotes/backticks (max 64 entries, unique keys <= 256 bytes, 8 MiB total)."
    };
    let err_tail = if has_read {
        "; `read` reports per-file errors in `files[i].error`."
    } else {
        "."
    };
    let read_tip = match (has_read, has_grep) {
        (true, true) => {
            "- Prefer `outline: true` or `path#Symbol` (e.g. `src/engine.rs#run_work`) to locate symbols, batch reads via `paths` or `Promise.all`, print `v=${f.sha256.slice(0, 12)}` for files you plan to edit (skips extra `metadata_only` calls), and print `m.snippet` for `grep` with `context`.\n"
        }
        (true, false) => {
            "- Prefer `outline: true` or `path#Symbol` (e.g. `src/engine.rs#run_work`) to locate symbols, batch reads via `paths` or `Promise.all`, and print `v=${f.sha256.slice(0, 12)}` for files you plan to edit.\n"
        }
        (false, true) => "- For `grep` with `context`, print `m.snippet`.\n",
        (false, false) => "",
    };
    let shell_tip = if has_shell { SHELL_TIP } else { "" };
    let sha_tip = if has_write || has_edit {
        "- `write`/`edit`/`apply_patch`/`delete`/`rename` accept 12-char `sha256` prefixes and return new hashes at `res.result?.files[i]?.proposed_sha256`.\n"
    } else {
        ""
    };
    let mut out = format!(
        concat!(
            "{scope_line}\n",
            "- Runs raw ES module JS in a fresh isolated sandbox with top-level `await` and `Promise.all` (no Node, filesystem, network, or `import`).\n",
            "- Permitted tools are async methods on `tools` (e.g. `await tools.read({{ path: \"Cargo.toml\" }})`). Pass top-level `cwd` once instead of repeating it per call (must already exist; stateless per call).\n",
            "- Tool calls resolve to structured JSON and reject with `Error` (`.code`, `.recovery`) on failure{err_tail}\n",
            "{read_tip}",
            "{shell_tip}",
            "{sha_tip}",
            "- Optional first-line pragma: `// @exec: {{\"yield_time_ms\": 10000, \"max_output_tokens\": 10000}}` (or pass the matching fields).\n",
            "- Global helpers:\n",
            "{inputs_hint}\n",
            "  - `text(...args)` (and `console.log`): emit text output; objects are JSON-stringified and multiple args are space-joined.\n",
            "  - `image(item)` / `content(blockOrIterable)`: emit MCP text/image ContentBlock(s) (`data:` URI, `{{ image_url }}`, or `{{\"data\",\"mimeType\"}}` from `tools.read` item / `tools.image`).\n",
            "  - `store(key, value)` / `load(key)` / `store_keys()`: persist JSON values across calls (pass `undefined` to delete).\n",
            "  - `performance.now()`: monotonic elapsed milliseconds within this cell.\n",
            "  - `yield_control()` / `exit()` / `setTimeout(cb, ms?)` / `clearTimeout(id?)`: async flow control and timers (`yield_control()` flushes output and asks `{tool_name}` to return `cell_id`).\n",
            "  - `as_settled(promises)` / `stream_settled(promises, fn)` / `ALL_TOOLS`: concurrency combinators and enabled tool metadata.\n",
            "- When `{tool_name}` returns `Script running with cell ID <id>`, call `Wait` with that `cell_id` (or `Cancel({{ cell_id }})` to stop it).\n\n",
            "```ts\n",
        ),
        scope_line = scope_line,
        err_tail = err_tail,
        read_tip = read_tip,
        shell_tip = shell_tip,
        sha_tip = sha_tip,
        inputs_hint = inputs_hint,
        tool_name = tool_name,
    );
    let needs = AliasNeeds::for_specs(specs);
    needs.emit_into(&mut out, None);
    out.push_str(
        "declare const INPUTS: Readonly<Record<string, string>>;\ndeclare const tools: {\n",
    );
    render_specs_block(&mut out, specs);
    out.push_str("};\n```");
    out
}

/// Incremental `Exec` description when `Explore` is also exposed,
/// avoiding duplicating the full sandbox preamble and read-only tool signatures.
pub fn render_exec_incremental_description(
    rw_only_specs: &[ToolSpecEntry],
    ro_specs: &[ToolSpecEntry],
) -> String {
    let ro_names = ro_specs
        .iter()
        .map(|s| s.js_name.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let has_shell = rw_only_specs.iter().any(|s| s.js_name == "shell");
    let has_write = rw_only_specs.iter().any(|s| s.js_name == "write");
    let has_edit = rw_only_specs.iter().any(|s| s.js_name == "edit");
    let shell_tip = if has_shell { SHELL_TIP } else { "" };
    let sha_tip = if has_write || has_edit {
        "- `write`/`edit`/`apply_patch`/`delete`/`rename` accept 12-char `sha256` prefixes and return new hashes at `res.result?.files[i]?.proposed_sha256`. Prefer `inputs` (`INPUTS`) for file contents and edit/patch snippets.\n"
    } else {
        ""
    };
    let mut out = format!(
        "Run JS with write/exec/terminal tools. Shares the JS sandbox, helpers, `INPUTS`, and read-only `tools.*` declared in Explore ({ro_names}), plus:\n\
{shell_tip}\
{sha_tip}\n\
```ts\n"
    );
    let ro_needs = AliasNeeds::for_specs(ro_specs);
    let rw_needs = AliasNeeds::for_specs(rw_only_specs);
    rw_needs.emit_into(&mut out, Some(&ro_needs));
    out.push_str("declare const tools: {\n");
    render_specs_block(&mut out, rw_only_specs);
    out.push_str("};\n```");
    out
}

pub fn render_wait_description() -> String {
    "Read-only wait on a yielded `Explore`/`Exec` cell; returns only new output since the last yield or its final result. To stop a running cell, call `Cancel({ cell_id })`."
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
        "integer" => match (schema.get("minimum"), schema.get("maximum")) {
            (Some(lo), Some(hi)) if hi.as_u64().is_some_and(|v| v < 1_000_000) => {
                format!("number /* {lo}..={hi} */")
            }
            _ => "number".to_string(),
        },
        "number" => "number".to_string(),
        "null" => "null".to_string(),
        "array" => {
            let item = schema
                .get("items")
                .map(|i| render_ts_type(i, root, depth + 1, visiting))
                .unwrap_or_else(|| "any".to_string());
            let base = if item.contains(" | ") {
                format!("({item})[]")
            } else {
                format!("{item}[]")
            };
            match (schema.get("minItems"), schema.get("maxItems")) {
                (Some(lo), Some(hi)) => format!("{base} /* {lo}..={hi} */"),
                (None, Some(hi)) => format!("{base} /* max {hi} */"),
                _ => base,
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

//! Compact TypeScript declaration rendering for Code Mode tool schemas with bounded `$ref`
//! expansion and literal work budgets.
// Adapted in part from openai/codex (codex-rs/code-mode/src/json_schema_types.rs),
// Copyright 2025 OpenAI, licensed under Apache-2.0; modified for Reach.
use crate::operation::OperationKind;
use serde_json::Value;
use std::collections::BTreeSet;

use super::ToolSpecEntry;

pub(super) fn format_signature(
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
    if hoist_common {
        match kind {
            Some(OperationKind::Read) => {
                return format!("{js_name}(a:string|({{path:string}}&ReadOpts)):Promise<{ts_ret}>");
            }
            Some(OperationKind::Shell) => {
                return format!(
                    "{js_name}(a:string|string[]|{{command?:string;argv?:string[];stdin?:string;shell?:ShellKind;env?:Record<string,string>;timeout_s?:number;quiet?:boolean;raw_ansi?:boolean}}):Promise<{ts_ret}>"
                );
            }
            Some(OperationKind::Edit) => {
                return format!("{js_name}(a:FileEdit|{{files:FileEdit[]}}):Promise<{ts_ret}>");
            }
            Some(OperationKind::ProcOpen) => {
                return format!(
                    "{js_name}(a:{{command?:string;argv?:string[];pty?:boolean;rows?:number;cols?:number;shell?:ShellKind;env?:Record<string,string>}}):Promise<{ts_ret}>"
                );
            }
            Some(OperationKind::ProcRead) => {
                return format!(
                    "{js_name}(a:{{id:string;wait_ms?:number;wait_for?:string;view?:\"screen\"|\"stream\"|\"both\";cursor?:number;scrollback?:number/*more: help()*/}}):Promise<{ts_ret}>"
                );
            }
            Some(OperationKind::ProcSend) => {
                return format!(
                    "{js_name}(a:{{id:string;text?:string;key?:string;ctrl?:boolean;alt?:boolean;eof?:boolean;close?:boolean;resize?:{{cols:number;rows:number}};wait_ms?:number;wait_for?:string/*more: help()*/}}):Promise<{ts_ret}>"
                );
            }
            _ => {}
        }
    }
    let has_required = schema
        .get("required")
        .and_then(Value::as_array)
        .is_some_and(|r| {
            r.iter()
                .filter_map(Value::as_str)
                .any(|name| !omit.contains(&name))
        });
    let mut state = RenderState::default();
    let ts_param = render_ts_object(schema, schema, 0, &mut state, kind, omit, hoist_common);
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

pub(super) fn extract_param_docs(schema: &Value) -> Vec<(String, String)> {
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
        "id",
        "path",
        "files",
        "from",
        "to",
        "pattern",
        "patch",
        "command",
        "argv",
        "pty",
        "content",
        "append",
        "expected_sha256",
        "old_string",
        "start_line",
        "end_line",
        "new_string",
        "edits",
        "glob",
        "text",
        "key",
        "resize",
        "wait_ms",
        "wait_for",
        "last",
        "restore",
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
        "diff",
        "since_sha256",
        "metadata_only",
        "raw",
        "fixed_strings",
        "case_insensitive",
        "files_only",
        "context",
        "max_per_file",
        "include_ignored",
        "include_symbols",
        "replace_all",
        "empty_dir",
        "stdin",
        "timeout_s",
        "quiet",
        "raw_ansi",
        "shell",
        "env",
        "ctrl",
        "alt",
        "eof",
        "close",
        "paste",
        "view",
        "cursor",
        "since_screen",
        "expected_screen",
        "start_row",
        "scrollback",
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
pub(super) struct AliasNeeds {
    err: bool,
    shell_kind: bool,
    read_opts: bool,
    file_entry: bool,
    file_edit: bool,
    err_ctx: bool,
    file_res: bool,
    shell_res: bool,
    mut_res: bool,
    proc_io: bool,
    proc_rec: bool,
    proc_read: bool,
}

impl AliasNeeds {
    pub(super) fn for_specs(specs: &[ToolSpecEntry]) -> Self {
        let has_sig = |needle: &str| {
            specs
                .iter()
                .filter(|s| !s.cold)
                .any(|s| s.ts_signature.contains(needle))
        };
        let shell_kind = has_sig("ShellKind");
        let read_opts = has_sig("ReadOpts");
        let file_entry = has_sig("FileEntry");
        let file_edit = has_sig("FileEdit");
        let shell_res = has_sig("ShellRes");
        let mut_res = has_sig("MutRes");
        let err_ctx = shell_res || has_sig("ErrCtx");
        let file_res = mut_res || has_sig("FileRes");
        let proc_rec = has_sig("ProcRec");
        let proc_read = proc_rec || has_sig("ProcReadRes");
        let proc_io = proc_rec || proc_read || has_sig("ProcScreen") || has_sig("ProcStream");
        let err = file_entry
            || file_res
            || shell_res
            || mut_res
            || proc_rec
            || proc_read
            || has_sig("Err");
        Self {
            err,
            shell_kind,
            read_opts,
            file_entry,
            file_edit,
            err_ctx,
            file_res,
            shell_res,
            mut_res,
            proc_io,
            proc_rec,
            proc_read,
        }
    }

    pub(super) fn emit_into(&self, out: &mut String, already_emitted: Option<&AliasNeeds>) {
        let skip = already_emitted.copied().unwrap_or_default();
        if self.err && !skip.err {
            out.push_str("type Err={code:string;message:string;recovery:string};\n");
        }
        if self.shell_kind && !skip.shell_kind {
            out.push_str("type ShellKind=\"auto\"|\"pwsh\"|\"powershell\"|\"cmd\"|\"bash\";\n");
        }
        if self.read_opts && !skip.read_opts {
            out.push_str("type ReadOpts={offset?:number;limit?:number;tail?:boolean|number;outline?:boolean;symbol?:string;raw?:boolean};\n");
        }
        if self.file_entry && !skip.file_entry {
            out.push_str("type FileEntry={path:string;sha256?:string;bytes?:number;total_lines?:number;text?:string;next_offset?:number;eof?:boolean;next_symbols?:string[];encoding?:string;line_endings?:string;long_lines_truncated?:boolean;unchanged?:boolean;diff?:string;from_sha256?:string;language?:string;symbols?:any[];files?:any[];remaining_files?:string[];entries?:any[];metadata_only?:boolean;mime_type?:string;width?:number;height?:number;data?:string;data_omitted?:boolean;truncated?:boolean;error?:Err};\n");
        }
        if self.file_edit && !skip.file_edit {
            out.push_str("type EditOp={old_string?:string;start_line?:number;end_line?:number;symbol?:string;new_string:string;replace_all?:boolean};\n");
            out.push_str("type FileEdit=Partial<EditOp>&{path:string;edits?:EditOp[];expected_sha256?:string};\n");
        }
        if self.err_ctx && !skip.err_ctx {
            out.push_str("type ErrCtx={path:string;sha256:string;line:number;start_line:number;snippet:string};\n");
        }
        if self.file_res && !skip.file_res {
            out.push_str("type FileRes={path:string;sha256?:string;outcome:string;matched_by?:string;diff?:string;diff_truncated?:boolean;total_lines?:number;line_delta?:number;edit_spans?:{start_line:number;end_line:number;delta:number}[];error?:Err};\n");
        }
        if self.shell_res && !skip.shell_res {
            out.push_str("type ShellRes={exit_code?:number;stdout?:string;stderr?:string;spill_key?:string;truncated?:boolean;error_context?:ErrCtx[];hint?:string;error?:Err};\n");
        }
        if self.mut_res && !skip.mut_res {
            out.push_str("type MutRes={status:string;id?:string;sha256?:string;outcome?:string;success?:boolean;not_found?:boolean;recovery_available?:boolean;files?:FileRes[];error?:Err};\n");
        }
        if self.proc_io && !skip.proc_io {
            out.push_str("type ProcScreen={version:string;rows:number;cols:number;cursor:[number,number];cursor_visible:boolean;alternate_screen?:boolean;start_row:number;lines:string[];next_row?:number;scrollback?:string[]};\n");
            out.push_str("type ProcStream={text?:string;data_base64?:string;next_cursor:number;oldest_cursor:number;end_cursor:number;gap?:{from:number;to:number};has_more?:boolean};\n");
        }
        if self.proc_read && !skip.proc_read {
            out.push_str("type ProcReadRes={id:string;pty?:boolean;state:string;exit_code?:number;screen?:ProcScreen;stream?:ProcStream;idle_ms?:number;dropped_bytes?:number;error?:Err};\n");
        }
        if self.proc_rec && !skip.proc_rec {
            out.push_str("type ProcRec=ProcReadRes&{cwd:string;program:string;pid?:number;rows?:number;cols?:number};\n");
        }
    }
}

fn semantic_field_type(
    kind: Option<OperationKind>,
    field_name: &str,
    base_ty: String,
    use_aliases: bool,
) -> String {
    if use_aliases && kind == Some(OperationKind::Edit) && field_name == "edits" {
        return "EditOp[]".to_string();
    }
    if let (Some(OperationKind::ProcSend), "key") = (kind, field_name) {
        return format!("{base_ty}/*enter|esc|tab|up|f1..f12|ctrl+c*/");
    }
    base_ty
}

const MAX_REF_EXPANSIONS: usize = 32;
const MAX_RENDER_WORK_BYTES: usize = 64 * 1024;

struct RenderState {
    visiting: BTreeSet<String>,
    remaining_ref_expansions: usize,
    remaining_work_bytes: usize,
}

impl Default for RenderState {
    fn default() -> Self {
        Self {
            visiting: BTreeSet::new(),
            remaining_ref_expansions: MAX_REF_EXPANSIONS,
            remaining_work_bytes: MAX_RENDER_WORK_BYTES,
        }
    }
}

impl RenderState {
    fn consume_ref(&mut self) -> bool {
        if self.remaining_ref_expansions == 0 {
            return false;
        }
        self.remaining_ref_expansions -= 1;
        true
    }

    fn consume_work(&mut self, bytes: usize) -> bool {
        if bytes > self.remaining_work_bytes {
            self.remaining_work_bytes = 0;
            return false;
        }
        self.remaining_work_bytes -= bytes;
        true
    }
}

/// Conservative upper bound on `Value::to_string()` byte length so adversarial `const`/`enum`
/// literals never allocate beyond the remaining work state.
fn json_literal_upper_bound(value: &Value, remaining: usize, depth: usize) -> Option<usize> {
    if depth > 32 {
        return None;
    }
    match value {
        Value::Null => (4 <= remaining).then_some(4),
        Value::Bool(b) => {
            let n = if *b { 4 } else { 5 };
            (n <= remaining).then_some(n)
        }
        Value::Number(n) => {
            let len = n.to_string().len();
            (len <= remaining).then_some(len)
        }
        Value::String(s) => {
            // Control bytes (0x00..=0x1F) escape to `\u00xx` (6 bytes each in JSON).
            let bound = s.len().saturating_mul(6).saturating_add(2);
            (bound <= remaining).then_some(bound)
        }
        Value::Array(items) => {
            let mut total = 2usize;
            if total > remaining {
                return None;
            }
            for item in items {
                let n = json_literal_upper_bound(item, remaining.saturating_sub(total), depth + 1)?;
                total = total.saturating_add(n).saturating_add(1);
                if total > remaining {
                    return None;
                }
            }
            Some(total)
        }
        Value::Object(map) => {
            let mut total = 2usize;
            if total > remaining {
                return None;
            }
            for (k, v) in map {
                let kb = k.len().saturating_mul(6).saturating_add(4);
                total = total.saturating_add(kb);
                if total > remaining {
                    return None;
                }
                let vb = json_literal_upper_bound(v, remaining.saturating_sub(total), depth + 1)?;
                total = total.saturating_add(vb).saturating_add(1);
                if total > remaining {
                    return None;
                }
            }
            Some(total)
        }
    }
}

fn percent_decode_uri_fragment(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| input.to_owned())
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn format_numeric_bounds(schema: &Value, state: &mut RenderState, use_aliases: bool) -> String {
    if use_aliases {
        return "number".to_string();
    }
    let min = schema.get("minimum").and_then(Value::as_number);
    let max = schema.get("maximum").and_then(Value::as_number);
    let rendered = match (min, max) {
        (Some(lo), Some(hi)) => format!("number/*{lo}..{hi}*/"),
        (Some(lo), None) => format!("number/*>={lo}*/"),
        (None, Some(hi)) => format!("number/*<={hi}*/"),
        (None, None) => return "number".to_string(),
    };
    if state.consume_work(rendered.len()) {
        rendered
    } else {
        "number".to_string()
    }
}

fn render_ts_object(
    schema: &Value,
    root: &Value,
    depth: usize,
    state: &mut RenderState,
    kind: Option<OperationKind>,
    omit_fields: &[&str],
    use_aliases: bool,
) -> String {
    if !state.consume_work(2) {
        return "any".to_string();
    }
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
            if !state.consume_work(name.len() + 3) {
                return "any".to_string();
            }
            let opt = if is_req { "" } else { "?" };
            let key = if !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
                && !name.as_bytes().first().is_some_and(u8::is_ascii_digit)
            {
                name.clone()
            } else {
                serde_json::to_string(name).unwrap_or_else(|_| name.clone())
            };
            let base_ty = render_ts_type(prop_schema, root, depth + 1, state, use_aliases);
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
            render_ts_type(add, root, depth + 1, state, use_aliases)
        };
        return format!("Record<string,{v}>");
    }
    "{}".to_string()
}

fn render_ts_type(
    schema: &Value,
    root: &Value,
    depth: usize,
    state: &mut RenderState,
    use_aliases: bool,
) -> String {
    if depth > 6 || !state.consume_work(4) {
        return "any".to_string();
    }
    if let Some(b) = schema.as_bool() {
        return if b { "any" } else { "never" }.to_string();
    }
    if let Some(reference) = schema.get("$ref").and_then(Value::as_str) {
        if let Some(raw_ptr) = reference.strip_prefix('#') {
            let decoded = percent_decode_uri_fragment(raw_ptr);
            if !state.consume_ref() || !state.visiting.insert(decoded.clone()) {
                return "any".to_string();
            }
            let target = if decoded.is_empty() {
                Some(root)
            } else {
                root.pointer(&decoded)
            };
            let rendered = target
                .map(|t| render_ts_type(t, root, depth, state, use_aliases))
                .unwrap_or_else(|| "any".to_string());
            state.visiting.remove(&decoded);
            return rendered;
        }
        return "any".to_string();
    }
    if let Some(c) = schema.get("const") {
        let Some(bound) = json_literal_upper_bound(c, state.remaining_work_bytes, 0) else {
            return "any".to_string();
        };
        if !state.consume_work(bound) {
            return "any".to_string();
        }
        return c.to_string();
    }
    if let Some(values) = schema.get("enum").and_then(Value::as_array) {
        if values.is_empty() {
            return "never".to_string();
        }
        let mut parts = Vec::with_capacity(values.len());
        for v in values {
            let Some(bound) = json_literal_upper_bound(v, state.remaining_work_bytes, 0) else {
                return "any".to_string();
            };
            if !state.consume_work(bound + 1) {
                return "any".to_string();
            }
            parts.push(v.to_string());
        }
        return parts.join("|");
    }
    if let Some(variants) = schema.get("allOf").and_then(Value::as_array) {
        let mut parts: Vec<String> = Vec::new();
        for v in variants {
            let p = render_ts_type(v, root, depth + 1, state, use_aliases);
            let wrapped = if p.contains('|') { format!("({p})") } else { p };
            if !parts.contains(&wrapped) {
                parts.push(wrapped);
            }
        }
        return if parts.is_empty() {
            "any".to_string()
        } else {
            parts.join("&")
        };
    }
    if let Some(variants) = schema
        .get("oneOf")
        .or_else(|| schema.get("anyOf"))
        .and_then(Value::as_array)
    {
        let mut parts: Vec<String> = Vec::new();
        let mut saw_null = false;
        for v in variants {
            if v.get("type").and_then(Value::as_str) == Some("null") {
                saw_null = true;
                continue;
            }
            let p = render_ts_type(v, root, depth + 1, state, use_aliases);
            if !parts.contains(&p) {
                parts.push(p);
            }
        }
        return if parts.is_empty() {
            if saw_null { "null" } else { "any" }.to_string()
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
        "integer" | "number" => format_numeric_bounds(schema, state, use_aliases),
        "null" => "null".to_string(),
        "array" => {
            if let Some(prefix) = schema.get("prefixItems").and_then(Value::as_array) {
                let mut elems = Vec::with_capacity(prefix.len());
                for p in prefix {
                    if !state.consume_work(4) {
                        return "any[]".to_string();
                    }
                    elems.push(render_ts_type(p, root, depth + 1, state, use_aliases));
                }
                if let Some(rest) = schema.get("items")
                    && rest != false
                {
                    let rest_ty = render_ts_type(rest, root, depth + 1, state, use_aliases);
                    let rest_elem = if rest_ty.contains('|') || rest_ty.contains('&') {
                        format!("...({rest_ty})[]")
                    } else {
                        format!("...{rest_ty}[]")
                    };
                    elems.push(rest_elem);
                }
                return format!("[{}]", elems.join(","));
            }
            let item = schema
                .get("items")
                .map(|i| render_ts_type(i, root, depth + 1, state, use_aliases))
                .unwrap_or_else(|| "any".to_string());
            if item.contains('|') || item.contains('&') {
                format!("({item})[]")
            } else {
                format!("{item}[]")
            }
        }
        "object" => render_ts_object(schema, root, depth, state, None, &[], use_aliases),
        _ => "any".to_string(),
    }
}

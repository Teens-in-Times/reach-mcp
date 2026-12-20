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
    let has_required = schema
        .get("required")
        .and_then(Value::as_array)
        .is_some_and(|r| {
            r.iter()
                .filter_map(Value::as_str)
                .any(|name| !omit.contains(&name))
        });
    if hoist_common && kind == Some(OperationKind::Read) {
        return format!("{js_name}(a:{{path:string}}&ReadOpts):Promise<{ts_ret}>");
    }
    if hoist_common && kind == Some(OperationKind::ReadMany) {
        return format!("{js_name}(a:{{paths:string[]}}&ReadOpts):Promise<{ts_ret}>");
    }
    let ts_param = render_ts_object(
        schema,
        schema,
        0,
        &mut BTreeSet::new(),
        kind,
        omit,
        hoist_common,
    );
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
        "path",
        "paths",
        "from",
        "to",
        "pattern",
        "patch",
        "argv",
        "command",
        "terminal_id",
        "task_id",
        "source_task_id",
        "content",
        "expected_sha256",
        "old_string",
        "start_line",
        "end_line",
        "new_string",
        "edits",
        "mode",
        "glob",
        "text",
        "key",
        "recovery",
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
        "keep_stdin",
        "wait_seconds",
        "timeout_seconds",
        "shell",
        "env",
        "stdout_offset",
        "stderr_offset",
        "encoding",
        "eof",
        "paste",
        "view",
        "cursor",
        "since_screen",
        "expected_screen",
        "start_row",
        "scrollback",
        "program",
        "args",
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
    read_opts: bool,
    file_entry: bool,
    edit_op: bool,
    err_ctx: bool,
    file_res: bool,
    live_preview: bool,
    shell_res: bool,
    mut_res: bool,
    page: bool,
    term: bool,
}

impl AliasNeeds {
    pub(super) fn for_specs(specs: &[ToolSpecEntry]) -> Self {
        let has_sig = |needle: &str| {
            specs
                .iter()
                .filter(|s| !s.cold)
                .any(|s| s.ts_signature.contains(needle))
        };
        let read_opts = has_sig("ReadOpts");
        let file_entry = has_sig("FileEntry");
        let edit_op = has_sig("EditOp");
        let shell_res = has_sig("ShellRes");
        let mut_res = has_sig("MutRes");
        let err_ctx = shell_res || has_sig("ErrCtx");
        let file_res = mut_res || has_sig("FileRes");
        let live_preview = shell_res || has_sig("LivePreview");
        let page = has_sig("Page");
        let term = has_sig("TermRec");
        let err = file_entry || file_res || shell_res || mut_res || term || has_sig("Err");
        Self {
            err,
            read_opts,
            file_entry,
            edit_op,
            err_ctx,
            file_res,
            live_preview,
            shell_res,
            mut_res,
            page,
            term,
        }
    }

    pub(super) fn emit_into(&self, out: &mut String, already_emitted: Option<&AliasNeeds>) {
        let skip = already_emitted.copied().unwrap_or_default();
        if self.err && !skip.err {
            out.push_str("type Err={code:string;message:string;recovery:string};\n");
        }
        if self.read_opts && !skip.read_opts {
            out.push_str("type ReadOpts={offset?:number/*1-based*/;limit?:number;tail?:boolean;depth?:number/*1..=4*/;outline?:boolean;symbol?:string;since_sha256?:string/*diff-read*/;metadata_only?:boolean;raw?:boolean/*no \"N: \"*/;max_image_dim?:number;original_image?:boolean};\n");
        }
        if self.file_entry && !skip.file_entry {
            out.push_str("type FileEntry={path:string;sha256?:string/*16-hex*/;from_sha256?:string;bytes?:number;total_lines?:number;text?:string;next_offset?:number;unchanged?:boolean;metadata_only?:boolean;diff?:string;encoding?:\"utf8_bom\";line_endings?:\"crlf\"|\"mixed\"|\"lone_cr\";language?:string;symbols?:{kind:string;name:string;start_line:number;end_line:number;signature?:string;depth?:number}[];entries?:{name:string;directory:boolean;bytes?:number}[];data?:string;mime_type?:string;width?:number;height?:number;data_omitted?:boolean;truncated?:boolean;long_lines_truncated?:boolean;error?:Err};\n");
        }
        if self.edit_op && !skip.edit_op {
            out.push_str("type EditOp={old_string?:string;start_line?:number/*1-based*/;end_line?:number;symbol?:string;new_string:string;replace_all?:boolean};\n");
        }
        if self.err_ctx && !skip.err_ctx {
            out.push_str("type ErrCtx={path:string;sha256:string;line:number;start_line:number;snippet:string};\n");
        }
        if self.file_res && !skip.file_res {
            out.push_str("type FileRes={path:string;sha256?:string;outcome:string;diff?:string;diff_truncated?:boolean;error?:Err};\n");
        }
        if self.live_preview && !skip.live_preview {
            out.push_str("type LivePreview={elapsed_ms:number;stdout_bytes:number;stderr_bytes:number;stdout_tail?:string;stderr_tail?:string};\n");
        }
        if self.shell_res && !skip.shell_res {
            out.push_str("type ShellRes={task_id:string;status:\"queued\"|\"running\"|\"exited\";exit_code?:number;stdout:string;stderr:string;stdout_tail?:string;stderr_tail?:string;stdout_bytes:number;stderr_bytes:number;stdout_next_offset:number;stderr_next_offset:number;output_truncated?:boolean;error_context?:ErrCtx[];hint?:string;live?:LivePreview;error?:Err};\n");
        }
        if self.mut_res && !skip.mut_res {
            out.push_str("type MutRes={status:\"preview\"|\"queued\"|\"running\"|\"completed\";task_id?:string;success?:boolean;sha256?:string/*16-hex*/;outcome?:string;recovery_available?:boolean;files?:FileRes[];error?:Err};\n");
        }
        if self.page && !skip.page {
            out.push_str("type Page={text?:string;data_base64?:string;next_offset:number;available_bytes:number;total_bytes?:number;has_more?:boolean;truncated?:boolean};\n");
        }
        if self.term && !skip.term {
            out.push_str("type TermRec={terminal_id:string;cwd:string;program:string;state:string;rows:number;cols:number;exit_code?:number;error?:Err};\n");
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
        return "EditOp[]/*1..=50*/".to_string();
    }
    match (kind, field_name) {
        (Some(OperationKind::Shell), "argv") => {
            return format!("{base_ty}/*direct exec, no shell quoting*/");
        }
        (Some(OperationKind::TerminalInput), "key") => {
            return format!("{base_ty}/*enter|esc|shift+tab|up|f1..f12|ctrl+c|alt+b*/");
        }
        (Some(OperationKind::Write), "mode") => {
            return format!("{base_ty}/*default:create/replace;auto-mkdir*/");
        }
        (Some(OperationKind::TerminalRead), "wait_seconds") => {
            return format!("{base_ty}/*wait if since_screen matches/cursor at end*/");
        }
        _ => {}
    }
    match field_name {
        "offset" => "number/*1-based*/".to_string(),
        "start_line" => "number/*1-based*/".to_string(),
        "depth" => "number/*1..=4*/".to_string(),
        "context" => "number/*0..=25*/".to_string(),
        "raw" => "boolean/*no \"N: \"*/".to_string(),
        "since_sha256" => "string/*diff-read*/".to_string(),
        "stdin" => "string/*one-shot EOF*/".to_string(),
        "keep_stdin" => "boolean/*pipe via tools.input*/".to_string(),
        _ => base_ty,
    }
}

fn render_ts_object(
    schema: &Value,
    root: &Value,
    depth: usize,
    visiting: &mut BTreeSet<String>,
    kind: Option<OperationKind>,
    omit_fields: &[&str],
    use_aliases: bool,
) -> String {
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
            let base_ty = render_ts_type(prop_schema, root, depth + 1, visiting, use_aliases);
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
            render_ts_type(add, root, depth + 1, visiting, use_aliases)
        };
        return format!("Record<string,{v}>");
    }
    "{}".to_string()
}

fn render_ts_type(
    schema: &Value,
    root: &Value,
    depth: usize,
    visiting: &mut BTreeSet<String>,
    use_aliases: bool,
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
                .map(|target| render_ts_type(target, root, depth, visiting, use_aliases))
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
            .join("|");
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
            let p = render_ts_type(v, root, depth + 1, visiting, use_aliases);
            if !parts.contains(&p) {
                parts.push(p);
            }
        }
        return if parts.is_empty() {
            "any".to_string()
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
        "integer" => match (schema.get("minimum"), schema.get("maximum")) {
            (Some(lo), Some(hi)) if hi.as_u64().is_some_and(|v| v < 100) => {
                format!("number/*{lo}..={hi}*/")
            }
            _ => "number".to_string(),
        },
        "number" => "number".to_string(),
        "null" => "null".to_string(),
        "array" => {
            let item = schema
                .get("items")
                .map(|i| render_ts_type(i, root, depth + 1, visiting, use_aliases))
                .unwrap_or_else(|| "any".to_string());
            let base = if item.contains('|') {
                format!("({item})[]")
            } else {
                format!("{item}[]")
            };
            match (schema.get("minItems"), schema.get("maxItems")) {
                (Some(lo), Some(hi)) if hi.as_u64().is_some_and(|v| v < 100) => {
                    format!("{base}/*{lo}..={hi}*/")
                }
                (None, Some(hi)) if hi.as_u64().is_some_and(|v| v < 100) => {
                    format!("{base}/*max {hi}*/")
                }
                _ => base,
            }
        }
        "object" => render_ts_object(schema, root, depth, visiting, None, &[], use_aliases),
        _ => "any".to_string(),
    }
}

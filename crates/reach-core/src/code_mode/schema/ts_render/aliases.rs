//! Canonical field ordering, parameter doc extraction, hoisted TypeScript type aliases, and
//! operation-specific field type overrides for Code Mode tool declarations.

use crate::operation::{OperationKind, dialect::DialectKind};
use serde_json::Value;
use std::fmt::Write;

use super::super::ToolSpecEntry;

pub(super) fn sorted_object_props<'a>(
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

pub(in crate::code_mode::schema) fn extract_param_docs(schema: &Value) -> Vec<(String, String)> {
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
        "cell_id",
        "path",
        "file_path",
        "files",
        "from",
        "to",
        "pattern",
        "patch",
        "command",
        "cmd",
        "argv",
        "pty",
        "content",
        "append",
        "expected_sha256",
        "old_string",
        "target",
        "start_line",
        "end_line",
        "new_string",
        "replacement",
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
        "pattern",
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
        "timeout_ms",
        "timeout",
        "compact",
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
pub(in crate::code_mode::schema) struct AliasNeeds {
    err: bool,
    shell_kind: bool,
    cmd: bool,
    proc_wait: bool,
    read_opts: bool,
    file_entry: bool,
    file_edit: bool,
    #[cfg_attr(not(test), allow(dead_code))]
    err_ctx: bool,
    #[cfg_attr(not(test), allow(dead_code))]
    file_res: bool,
    shell_res: bool,
    mut_res: bool,
    #[cfg_attr(not(test), allow(dead_code))]
    proc_io: bool,
    proc_rec: bool,
    proc_read: bool,
}

impl AliasNeeds {
    pub(in crate::code_mode::schema) fn for_specs(specs: &[ToolSpecEntry]) -> Self {
        let has_sig = |needle: &str| {
            specs
                .iter()
                .filter(|s| !s.cold)
                .any(|s| s.ts_signature.contains(needle))
        };
        let cmd = has_sig("Cmd");
        let shell_kind = cmd || has_sig("ShellKind");
        let proc_wait = has_sig("ProcWait");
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
            cmd,
            proc_wait,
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

    /// Full wire TypeScript declarations (used for wire-vs-TS contract tests).
    #[cfg(test)]
    pub(in crate::code_mode::schema) fn emit_into(
        &self,
        out: &mut String,
        already_emitted: Option<&AliasNeeds>,
    ) {
        self.emit_full_into_for_dialect(out, already_emitted, DialectKind::Canonical);
    }

    /// Full wire TypeScript declarations projected for `dialect`.
    #[cfg(test)]
    pub(in crate::code_mode::schema) fn emit_full_into_for_dialect(
        &self,
        out: &mut String,
        already_emitted: Option<&AliasNeeds>,
        dialect: DialectKind,
    ) {
        let overlay = dialect.overlay();
        let cmd_key = overlay.inner_param(OperationKind::Shell, "command");
        let off_key = overlay.inner_param(OperationKind::Read, "offset");
        let lim_key = overlay.inner_param(OperationKind::Read, "limit");
        let old_key = overlay.inner_param(OperationKind::Edit, "old_string");
        let new_key = overlay.inner_param(OperationKind::Edit, "new_string");
        let edit_path = overlay.inner_param(OperationKind::Edit, "path");
        let skip = already_emitted.copied().unwrap_or_default();
        if self.err && !skip.err {
            out.push_str("type Err={code:string;message:string;recovery:string};\n");
        }
        if self.shell_kind && !skip.shell_kind {
            out.push_str("type ShellKind=\"auto\"|\"pwsh\"|\"powershell\"|\"cmd\"|\"bash\";\n");
        }
        if self.cmd && !skip.cmd {
            let _ = writeln!(
                out,
                "type Cmd={{{cmd_key}?:string;argv?:string[];shell?:ShellKind;env?:Record<string,string>}};"
            );
        }
        if self.proc_wait && !skip.proc_wait {
            out.push_str("type ProcWait={id:string;wait_ms?:number;wait_for?:string;view?:\"screen\"|\"stream\"|\"both\"};\n");
        }
        if self.read_opts && !skip.read_opts {
            let _ = writeln!(
                out,
                "type ReadOpts={{{off_key}?:number;{lim_key}?:number;tail?:boolean|number;outline?:boolean;pattern?:string;diff?:boolean;raw?:boolean}};"
            );
        }
        if self.file_entry && !skip.file_entry {
            out.push_str("type FileEntry={path:string;sha256?:string;bytes?:number;total_lines?:number;text?:string;raw_text?:string;ok?:boolean;json?:()=>any;next_offset?:number;eof?:boolean;next_symbols?:string[];unchanged?:boolean;diff?:string;language?:string;symbols?:any[];files?:any[];entries?:any[];mime_type?:string;data?:string;truncated?:boolean;error?:Err};\n");
        }
        if self.file_edit && !skip.file_edit {
            let _ = writeln!(
                out,
                "type EditOp={{{old_key}?:string;start_line?:number;end_line?:number;{new_key}:string;replace_all?:boolean}};"
            );
            let _ = writeln!(
                out,
                "type FileEdit=Partial<EditOp>&{{{edit_path}:string;edits?:EditOp[];expected_sha256?:string}};"
            );
        }
        if self.err_ctx && !skip.err_ctx {
            out.push_str("type ErrCtx={path:string;sha256:string;line:number;start_line:number;snippet:string};\n");
        }
        if self.file_res && !skip.file_res {
            out.push_str("type FileRes={path:string;sha256?:string;outcome:string;matched_by?:string;diff?:string;diff_truncated?:boolean;total_lines?:number;line_delta?:number;edit_spans?:{start_line:number;end_line:number;delta:number}[];seam_preview?:string;impact_hint?:string;error?:Err};\n");
        }
        if self.shell_res && !skip.shell_res {
            out.push_str("type ShellRes={exit_code?:number;ok?:boolean;output?:string;json?:()=>any;stdout?:string;raw_stdout?:string;stderr?:string;spill_key?:string;truncated?:boolean;error_context?:ErrCtx[];hint?:string;error?:Err};\n");
        }
        if self.mut_res && !skip.mut_res {
            out.push_str("type MutRes={status:string;id?:string;sha256?:string;outcome?:string;success?:boolean;ok?:boolean;not_found?:boolean;recovery_available?:boolean;files?:FileRes[];error?:Err};\n");
        }
        if self.proc_io && !skip.proc_io {
            out.push_str("type ProcScreen={version:string;rows:number;cols:number;cursor:[number,number];lines:string[];scrollback?:string[]};\n");
            out.push_str("type ProcStream={text?:string;next_cursor:number;gap?:{from:number;to:number};has_more?:boolean};\n");
        }
        if self.proc_read && !skip.proc_read {
            out.push_str("type ProcReadRes={id:string;pty?:boolean;state?:string;exit_code?:number;ok?:boolean;screen?:ProcScreen;stream?:ProcStream;wait_for_matched?:boolean;error?:Err};\n");
        }
        if self.proc_rec && !skip.proc_rec {
            out.push_str("type ProcRec=ProcReadRes&{cwd:string;program:string;pid?:number;rows?:number;cols?:number};\n");
        }
    }

    /// Lean outer prompt TypeScript skeleton: preserves 100% exact input parameter whitelists
    /// (`ShellKind`, `Cmd`, `ProcWait`, `ReadOpts`, `EditOp`, `FileEdit`) projected for `dialect`,
    /// while folding verbose read-only return fields (`help(name)` provides full details).
    pub(in crate::code_mode::schema) fn emit_lean_into(
        &self,
        out: &mut String,
        already_emitted: Option<&AliasNeeds>,
        dialect: DialectKind,
    ) {
        let overlay = dialect.overlay();
        let cmd_key = overlay.inner_param(OperationKind::Shell, "command");
        let off_key = overlay.inner_param(OperationKind::Read, "offset");
        let lim_key = overlay.inner_param(OperationKind::Read, "limit");
        let old_key = overlay.inner_param(OperationKind::Edit, "old_string");
        let new_key = overlay.inner_param(OperationKind::Edit, "new_string");
        let edit_path = overlay.inner_param(OperationKind::Edit, "path");
        let skip = already_emitted.copied().unwrap_or_default();
        if self.err && !skip.err {
            out.push_str("type Err={code:string;message:string};\n");
        }
        if self.shell_kind && !skip.shell_kind {
            out.push_str("type ShellKind=\"auto\"|\"pwsh\"|\"powershell\"|\"cmd\"|\"bash\";\n");
        }
        if self.cmd && !skip.cmd {
            let _ = writeln!(
                out,
                "type Cmd={{{cmd_key}?:string;argv?:string[];shell?:ShellKind;env?:Record<string,string>}};"
            );
        }
        if self.proc_wait && !skip.proc_wait {
            out.push_str("type ProcWait={id:string;wait_ms?:number;wait_for?:string;view?:\"screen\"|\"stream\"|\"both\"};\n");
        }
        if self.read_opts && !skip.read_opts {
            let _ = writeln!(
                out,
                "type ReadOpts={{{off_key}?:number;{lim_key}?:number;tail?:boolean|number;outline?:boolean;pattern?:string;diff?:boolean;raw?:boolean}};"
            );
        }
        if self.file_entry && !skip.file_entry {
            out.push_str(
                "type FileEntry={path:string;raw_text?:string;json?:()=>any;eof?:boolean};\n",
            );
        }
        if self.file_edit && !skip.file_edit {
            let _ = writeln!(
                out,
                "type EditOp={{{old_key}?:string;start_line?:number;end_line?:number;{new_key}:string;replace_all?:boolean}};"
            );
            let _ = writeln!(
                out,
                "type FileEdit=Partial<EditOp>&{{{edit_path}:string;edits?:EditOp[];expected_sha256?:string}};"
            );
        }
        if self.shell_res && !skip.shell_res {
            out.push_str(
                "type ShellRes={ok?:boolean;exit_code?:number;output?:string;spill_key?:string};\n",
            );
        }
        if self.mut_res && !skip.mut_res {
            out.push_str("type MutRes={ok?:boolean;status:string;id?:string;sha256?:string};\n");
        }
        if self.proc_read && !skip.proc_read {
            out.push_str("type ProcReadRes={id:string;ok?:boolean;state?:string;exit_code?:number;wait_for_matched?:boolean/*ProcScreen/ProcStream*/};\n");
        }
        if self.proc_rec && !skip.proc_rec {
            out.push_str("type ProcRec=ProcReadRes&{pid?:number};\n");
        }
    }
}

pub(super) fn semantic_field_type(
    kind: Option<OperationKind>,
    field_name: &str,
    base_ty: String,
    use_aliases: bool,
) -> String {
    if use_aliases && kind == Some(OperationKind::Edit) && field_name == "edits" {
        return "EditOp[]".to_string();
    }
    if let (Some(OperationKind::Grep), "glob") = (kind, field_name) {
        return format!("{base_ty}/*or type:rust|ts|py...*/");
    }
    if let (Some(OperationKind::ProcSend), "key") = (kind, field_name) {
        return format!("{base_ty}/*enter|esc|tab|up|f1..f12|ctrl+c*/");
    }
    if let (Some(OperationKind::Shell), "timeout") = (kind, field_name) {
        if let Some(rest) = base_ty.strip_prefix("number/*") {
            return format!("number/*ms; {rest}");
        }
        return format!("{base_ty}/*ms*/");
    }
    base_ty
}

//! Compact TypeScript declaration rendering for Code Mode tool schemas with bounded `$ref`
//! expansion and literal work budgets.
//!
//! Submodule map:
//! - [`aliases`]: canonical field ordering, parameter doc extraction, hoisted `type` aliases, and
//!   operation-specific field type overrides.
//! - [`type_render`]: bounded recursive JSON Schema -> TypeScript type rendering (`RenderState`,
//!   `$ref` decoding, literal bounds, objects, unions/intersections, and arrays).
// Adapted in part from openai/codex (codex-rs/code-mode/src/json_schema_types.rs),
// Copyright 2025 OpenAI, licensed under Apache-2.0; modified for Reach.

mod aliases;
mod type_render;

use crate::operation::{OperationKind, dialect::DialectKind};
use serde_json::Value;

pub(super) use aliases::{AliasNeeds, extract_param_docs};
use type_render::{RenderState, render_ts_object};

pub(super) fn format_signature(
    kind: Option<OperationKind>,
    js_name: &str,
    schema: &Value,
    ts_ret: &str,
    hoist_common: bool,
    dialect: DialectKind,
) -> String {
    let overlay = dialect.overlay();
    let omit: &[&str] = if hoist_common {
        &["cwd", "workdir", "preview", "operation_id"]
    } else {
        &[]
    };
    if hoist_common {
        match kind {
            Some(OperationKind::Read) => {
                let p = overlay.inner_param(OperationKind::Read, "path");
                return format!("{js_name}(a:string|({{{p}:string}}&ReadOpts)):Promise<{ts_ret}>");
            }
            Some(OperationKind::Glob) => {
                return format!(
                    "{js_name}(a:string|{{pattern:string;path?:string;limit?:number;include_ignored?:boolean}}):Promise<{ts_ret}>"
                );
            }
            Some(OperationKind::Grep) => {
                return format!(
                    "{js_name}(a:string|{{pattern:string;path?:string;glob?:string/*or type:rust|ts|py...*/;limit?:number;fixed_strings?:boolean;case_insensitive?:boolean;files_only?:boolean;context?:number;include_ignored?:boolean/*more: help()*/}}):Promise<{ts_ret}>"
                );
            }
            Some(OperationKind::Shell) => {
                let tmo_key = overlay.inner_param(OperationKind::Shell, "timeout_ms");
                let tmo_decl = if tmo_key == "timeout" {
                    "timeout?:number/*ms*/"
                } else {
                    "timeout_ms?:number"
                };
                return format!(
                    "{js_name}(a:string|string[]|(Cmd&{{stdin?:string;{tmo_decl};compact?:boolean/*more: help()*/}})):Promise<{ts_ret}>"
                );
            }
            Some(OperationKind::Edit) => {
                return format!("{js_name}(a:FileEdit|{{files:FileEdit[]}}):Promise<{ts_ret}>");
            }
            Some(OperationKind::Delete) => {
                let p = overlay.inner_param(OperationKind::Delete, "path");
                return format!(
                    "{js_name}(a:string|{{{p}:string;expected_sha256?:string;empty_dir?:boolean;if_exists?:boolean}}):Promise<{ts_ret}>"
                );
            }
            Some(OperationKind::ProcOpen) => {
                return format!(
                    "{js_name}(a:string|string[]|(Cmd&{{pty?:boolean;rows?:number;cols?:number}})):Promise<{ts_ret}>"
                );
            }
            Some(OperationKind::ProcRead) => {
                return format!(
                    "{js_name}(a:string|(ProcWait&{{cursor?:number;scrollback?:number/*more: help()*/}})):Promise<{ts_ret}>"
                );
            }
            Some(OperationKind::ProcSend) => {
                return format!(
                    "{js_name}(a:ProcWait&{{text?:string;key?:string;eof?:boolean;close?:boolean/*more: help()*/}}):Promise<{ts_ret}>"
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

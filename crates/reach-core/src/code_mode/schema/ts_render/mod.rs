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

use crate::operation::OperationKind;
use serde_json::Value;

pub(super) use aliases::{AliasNeeds, extract_param_docs};
use type_render::{RenderState, render_ts_object};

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
                    "{js_name}(a:string|string[]|{{command?:string;argv?:string[];stdin?:string;shell?:ShellKind;env?:Record<string,string>;timeout_s?:number;quiet?:boolean;raw_ansi?:boolean;compact?:\"auto\"}}):Promise<{ts_ret}>"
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

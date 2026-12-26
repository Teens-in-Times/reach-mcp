//! Bounded recursive JSON Schema -> TypeScript type rendering with `$ref` cycle tracking and
//! literal byte-work budgets.

use crate::operation::OperationKind;
use serde_json::Value;
use std::collections::BTreeSet;

use super::aliases::{semantic_field_type, sorted_object_props};

const MAX_REF_EXPANSIONS: usize = 32;
const MAX_RENDER_WORK_BYTES: usize = 64 * 1024;

pub(super) struct RenderState {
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

pub(super) fn render_ts_object(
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

//! Safe, zero-`eval` jq-like JSON path parser and evaluator for native Rust `load(key, { jq })`
//! queries over spilled `_out_N` JSON text and structured `store()` objects/arrays.
//!
//! Supported syntax:
//! - Root: empty, `$`, `.`
//! - Property access: `.prop`, bare leading `prop`, `["prop"]`, `['prop']`
//! - Index access: `[0]`, `[-1]` (negative index from end)
//! - Slices (arrays and strings): `[start..end]`, `[start:end]`, `[..end]`, `[start..]`
//! - Wildcard fan-out over arrays: `[*]` (bounded by `MAX_JQ_OUTPUT_NODES` against combinatorial blowup)
//! - Optional trailing pipe transform: `| length`, `| count`, `| keys`

use serde_json::{Value, json};

const MAX_JQ_EXPR_BYTES: usize = 1024;
const MAX_JQ_TOKENS: usize = 64;
const MAX_JQ_OUTPUT_NODES: usize = 10_000;

#[derive(Clone, Debug, PartialEq, Eq)]
enum JqToken {
    Prop(String),
    Index(isize),
    Slice {
        start: Option<isize>,
        end: Option<isize>,
    },
    Wildcard,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum JqPipeOp {
    Length,
    Keys,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedJq {
    tokens: Vec<JqToken>,
    pipe: Option<JqPipeOp>,
}

fn is_forbidden_prop(key: &str) -> bool {
    matches!(key, "__proto__" | "constructor" | "prototype")
}

/// Split an optional trailing pipe transform (`| length`, `| count`, `| keys`) outside quotes/brackets.
fn split_trailing_pipe(raw: &str) -> Result<(&str, Option<JqPipeOp>), String> {
    let mut in_single = false;
    let mut in_double = false;
    let mut bracket_depth = 0usize;
    let mut escape = false;
    let mut pipe_pos: Option<usize> = None;

    for (idx, ch) in raw.char_indices() {
        if escape {
            escape = false;
            continue;
        }
        if (in_single || in_double) && ch == '\\' {
            escape = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            continue;
        }
        if in_single || in_double {
            continue;
        }
        match ch {
            '[' => bracket_depth += 1,
            ']' => bracket_depth = bracket_depth.saturating_sub(1),
            '|' if bracket_depth == 0 => {
                if pipe_pos.is_some() {
                    return Err(
                        "load.jq supports at most one trailing pipe (`| length` or `| keys`)"
                            .to_string(),
                    );
                }
                pipe_pos = Some(idx);
            }
            _ => {}
        }
    }

    let Some(pos) = pipe_pos else {
        return Ok((raw, None));
    };
    let head = raw[..pos].trim();
    let tail = raw[pos + 1..].trim();
    let op = match tail {
        "length" | "count" => JqPipeOp::Length,
        "keys" => JqPipeOp::Keys,
        other => {
            return Err(format!(
                "load.jq unsupported pipe transform `| {other}`; supported: `| length`, `| count`, `| keys`"
            ));
        }
    };
    Ok((head, Some(op)))
}

fn unescape_quoted(inner: &str, quote: char) -> Result<String, String> {
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('"') => out.push('"'),
                Some('\'') => out.push('\''),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => {
                    return Err(format!(
                        "load.jq trailing backslash in {quote}...{quote} key"
                    ));
                }
            }
        } else if c == quote {
            return Err(format!(
                "load.jq unescaped quote {quote} inside bracketed key"
            ));
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

fn parse_jq(expr: &str) -> Result<ParsedJq, String> {
    if expr.len() > MAX_JQ_EXPR_BYTES {
        return Err(format!(
            "load.jq expression exceeds {MAX_JQ_EXPR_BYTES}-byte limit"
        ));
    }
    let trimmed = expr.trim();
    if trimmed.is_empty() {
        return Err("load.jq expression must not be empty".to_string());
    }
    let (path_part, pipe) = split_trailing_pipe(trimmed)?;
    let mut s = path_part.trim();
    if s.is_empty() || s == "$" || s == "." {
        return Ok(ParsedJq {
            tokens: Vec::new(),
            pipe,
        });
    }
    if let Some(rest) = s.strip_prefix('$') {
        s = rest;
    }

    let bytes = s.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut tokens = Vec::new();

    while i < len {
        if tokens.len() >= MAX_JQ_TOKENS {
            return Err(format!(
                "load.jq expression exceeds {MAX_JQ_TOKENS}-segment limit"
            ));
        }
        match bytes[i] {
            b'.' => {
                i += 1;
                if i >= len {
                    return Err(format!("load.jq trailing '.' in `{expr}`"));
                }
                if bytes[i] == b'[' {
                    continue;
                }
                let start = i;
                while i < len && bytes[i] != b'.' && bytes[i] != b'[' && bytes[i] != b']' {
                    i += 1;
                }
                if i < len && bytes[i] == b']' {
                    return Err(format!("load.jq unexpected ']' in `{expr}`"));
                }
                let prop = &s[start..i];
                if prop.is_empty() || is_forbidden_prop(prop) {
                    return Err(format!("load.jq invalid property `{prop}`"));
                }
                tokens.push(JqToken::Prop(prop.to_owned()));
            }
            b'[' => {
                let mut j = i + 1;
                let mut in_q: Option<u8> = None;
                let mut esc = false;
                let mut close_idx = None;
                while j < len {
                    let b = bytes[j];
                    if esc {
                        esc = false;
                    } else if in_q.is_some() && b == b'\\' {
                        esc = true;
                    } else if let Some(q) = in_q {
                        if b == q {
                            in_q = None;
                        }
                    } else if b == b'"' || b == b'\'' {
                        in_q = Some(b);
                    } else if b == b']' {
                        close_idx = Some(j);
                        break;
                    }
                    j += 1;
                }
                let Some(end_bracket) = close_idx else {
                    return Err(format!("load.jq unclosed '[' in `{expr}`"));
                };
                let inner = s[i + 1..end_bracket].trim();
                i = end_bracket + 1;

                if inner == "*" {
                    tokens.push(JqToken::Wildcard);
                } else if (inner.starts_with('"') && inner.ends_with('"') && inner.len() >= 2)
                    || (inner.starts_with('\'') && inner.ends_with('\'') && inner.len() >= 2)
                {
                    let quote = if inner.starts_with('"') { '"' } else { '\'' };
                    let key = unescape_quoted(&inner[1..inner.len() - 1], quote)?;
                    if is_forbidden_prop(&key) {
                        return Err(format!("load.jq forbidden property `{key}`"));
                    }
                    tokens.push(JqToken::Prop(key));
                } else if let Some((a_raw, b_raw)) =
                    inner.split_once("..").or_else(|| inner.split_once(':'))
                {
                    let start =
                        if a_raw.trim().is_empty() {
                            None
                        } else {
                            Some(a_raw.trim().parse::<isize>().map_err(|_| {
                                format!("load.jq invalid slice start in `[{inner}]`")
                            })?)
                        };
                    let end = if b_raw.trim().is_empty() {
                        None
                    } else {
                        Some(
                            b_raw
                                .trim()
                                .parse::<isize>()
                                .map_err(|_| format!("load.jq invalid slice end in `[{inner}]`"))?,
                        )
                    };
                    tokens.push(JqToken::Slice { start, end });
                } else if let Ok(idx) = inner.parse::<isize>() {
                    tokens.push(JqToken::Index(idx));
                } else {
                    return Err(format!("load.jq unsupported bracket selector `[{inner}]`"));
                }
            }
            _ => {
                let start = i;
                while i < len && bytes[i] != b'.' && bytes[i] != b'[' && bytes[i] != b']' {
                    i += 1;
                }
                if i < len && bytes[i] == b']' {
                    return Err(format!("load.jq unexpected ']' in `{expr}`"));
                }
                let prop = &s[start..i];
                if prop.is_empty() || is_forbidden_prop(prop) {
                    return Err(format!("load.jq invalid property `{prop}`"));
                }
                tokens.push(JqToken::Prop(prop.to_owned()));
            }
        }
    }

    Ok(ParsedJq { tokens, pipe })
}

fn clamp_slice_bound(bound: Option<isize>, default: usize, len: usize) -> usize {
    match bound {
        None => default,
        Some(v) if v < 0 => len.saturating_sub(v.unsigned_abs()),
        Some(v) => (v as usize).min(len),
    }
}

fn eval_tokens(
    current: &Value,
    tokens: &[JqToken],
    budget: &mut usize,
) -> Result<Option<Value>, String> {
    if *budget == 0 {
        return Err(format!(
            "load.jq evaluation exceeded {MAX_JQ_OUTPUT_NODES}-node limit (narrow wildcard slice)"
        ));
    }
    *budget -= 1;

    let Some((first, rest)) = tokens.split_first() else {
        return Ok(Some(current.clone()));
    };

    match first {
        JqToken::Prop(key) => {
            let Some(map) = current.as_object() else {
                return Ok(None);
            };
            let Some(next) = map.get(key) else {
                return Ok(None);
            };
            eval_tokens(next, rest, budget)
        }
        JqToken::Index(idx) => {
            let Some(arr) = current.as_array() else {
                return Ok(None);
            };
            let resolved = if *idx < 0 {
                arr.len().checked_sub(idx.unsigned_abs())
            } else {
                usize::try_from(*idx).ok().filter(|&i| i < arr.len())
            };
            let Some(pos) = resolved else {
                return Ok(None);
            };
            eval_tokens(&arr[pos], rest, budget)
        }
        JqToken::Slice { start, end } => match current {
            Value::Array(arr) => {
                let lo = clamp_slice_bound(*start, 0, arr.len());
                let hi = clamp_slice_bound(*end, arr.len(), arr.len());
                let sliced = if lo >= hi {
                    Vec::new()
                } else {
                    if hi - lo > *budget {
                        return Err(format!(
                            "load.jq slice exceeds {MAX_JQ_OUTPUT_NODES}-node limit"
                        ));
                    }
                    *budget -= hi - lo;
                    arr[lo..hi].to_vec()
                };
                eval_tokens(&Value::Array(sliced), rest, budget)
            }
            Value::String(s) => {
                let sliced: String = match (*start, *end) {
                    (s_opt, None) if s_opt.unwrap_or(0) >= 0 => {
                        let lo = s_opt.unwrap_or(0) as usize;
                        s.chars().skip(lo).collect()
                    }
                    (s_opt, Some(e)) if s_opt.unwrap_or(0) >= 0 && e >= 0 => {
                        let lo = s_opt.unwrap_or(0) as usize;
                        let hi = e as usize;
                        if lo >= hi {
                            String::new()
                        } else {
                            s.chars().skip(lo).take(hi - lo).collect()
                        }
                    }
                    _ => {
                        let chars: Vec<char> = s.chars().collect();
                        let lo = clamp_slice_bound(*start, 0, chars.len());
                        let hi = clamp_slice_bound(*end, chars.len(), chars.len());
                        if lo >= hi {
                            String::new()
                        } else {
                            chars[lo..hi].iter().collect()
                        }
                    }
                };
                eval_tokens(&Value::String(sliced), rest, budget)
            }
            _ => Ok(None),
        },
        JqToken::Wildcard => {
            let Some(arr) = current.as_array() else {
                return Ok(None);
            };
            if rest.is_empty() {
                if arr.len() > *budget {
                    return Err(format!(
                        "load.jq wildcard exceeds {MAX_JQ_OUTPUT_NODES}-node limit"
                    ));
                }
                *budget -= arr.len();
                return Ok(Some(Value::Array(arr.clone())));
            }
            let mut out = Vec::with_capacity(arr.len().min(*budget));
            for item in arr {
                let mapped = eval_tokens(item, rest, budget)?.unwrap_or(Value::Null);
                out.push(mapped);
            }
            Ok(Some(Value::Array(out)))
        }
    }
}

fn apply_pipe_op(val: Option<Value>, op: JqPipeOp) -> Value {
    match op {
        JqPipeOp::Length => match val {
            Some(Value::Array(a)) => json!(a.len()),
            Some(Value::Object(m)) => json!(m.len()),
            Some(Value::String(s)) => json!(s.chars().count()),
            Some(Value::Null) | None => json!(0),
            Some(_) => json!(1),
        },
        JqPipeOp::Keys => match val {
            Some(Value::Object(m)) => {
                let mut keys: Vec<String> = m.keys().cloned().collect();
                keys.sort();
                Value::Array(keys.into_iter().map(Value::String).collect())
            }
            Some(Value::Array(a)) => Value::Array((0..a.len()).map(|i| json!(i)).collect()),
            _ => Value::Array(Vec::new()),
        },
    }
}

/// Evaluate a safe jq-like selector against `root`, returning formatted text ready for line
/// pagination. Returns `"undefined"` when the path resolves to a missing field/index.
pub(crate) fn eval_jq_to_text(root: &Value, expr: &str) -> Result<String, String> {
    let parsed = parse_jq(expr)?;
    let mut budget = MAX_JQ_OUTPUT_NODES;
    let selected = eval_tokens(root, &parsed.tokens, &mut budget)?;
    let final_val = match parsed.pipe {
        Some(op) => Some(apply_pipe_op(selected, op)),
        None => selected,
    };
    match final_val {
        None => Ok("undefined".to_owned()),
        Some(Value::String(s)) => Ok(s),
        Some(v) => serde_json::to_string_pretty(&v)
            .map_err(|e| format!("load.jq failed to serialize result: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jq_supports_nested_props_slices_negative_index_wildcards_and_pipes() {
        let doc = json!({
            "meta": { "total": 3, "x-env": "prod" },
            "items": [
                { "id": 10, "name": "alpha", "sev": "P0" },
                { "id": 20, "name": "beta", "sev": "P1" },
                { "id": 30, "name": "gamma", "sev": "P0" }
            ]
        });

        assert_eq!(eval_jq_to_text(&doc, "$.meta.total").unwrap(), "3");
        assert_eq!(eval_jq_to_text(&doc, "meta[\"x-env\"]").unwrap(), "prod");
        assert_eq!(eval_jq_to_text(&doc, ".items[-1].name").unwrap(), "gamma");
        assert_eq!(eval_jq_to_text(&doc, ".items | length").unwrap(), "3");
        assert_eq!(
            eval_jq_to_text(&doc, ".meta | keys").unwrap(),
            "[\n  \"total\",\n  \"x-env\"\n]"
        );

        let names: Value =
            serde_json::from_str(&eval_jq_to_text(&doc, ".items[*].name").unwrap()).unwrap();
        assert_eq!(names, json!(["alpha", "beta", "gamma"]));

        let sliced: Value =
            serde_json::from_str(&eval_jq_to_text(&doc, ".items[0..2][*].id").unwrap()).unwrap();
        assert_eq!(sliced, json!([10, 20]));

        assert_eq!(
            eval_jq_to_text(&doc, ".missing.field").unwrap(),
            "undefined"
        );
    }

    #[test]
    fn jq_rejects_prototype_keys_malformed_syntax_and_wildcard_explosion() {
        let doc = json!({ "a": 1 });
        assert!(eval_jq_to_text(&doc, ".__proto__").is_err());
        assert!(eval_jq_to_text(&doc, "['constructor']").is_err());
        assert!(eval_jq_to_text(&doc, ".items[").is_err());
        assert!(eval_jq_to_text(&doc, ".items[0]]").is_err());
        assert!(eval_jq_to_text(&doc, r#"["a"foo"b"]"#).is_err());
        assert!(eval_jq_to_text(&doc, ". | unknown_op").is_err());

        // Combinatorial wildcard explosion is capped cleanly.
        let nested = json!({ "rows": vec![vec![1; 120]; 120] });
        assert!(eval_jq_to_text(&nested, ".rows[*][*]").is_err());
    }
}

use super::*;

/// Serialize `val` with `v8::json::stringify`.
/// `_max_hint` is advisory only; unbounded V8 allocations are bounded by the isolate's
/// `near_heap_limit` callback before returning here.
pub(in crate::code_mode::runtime) fn stringify_v8<'s>(
    scope: &mut v8::PinScope<'s, '_>,
    val: v8::Local<'s, v8::Value>,
    _max_hint: Option<usize>,
) -> Result<Option<v8::Local<'s, v8::String>>, String> {
    tc!(tc = scope);
    if let Some(s) = v8::json::stringify(&tc, val) {
        return Ok(Some(s));
    }
    let terminated = tc.has_terminated() || !tc.can_continue();
    if terminated {
        tc.rethrow();
        return Err(host_bridge::TERMINATED_ERROR_TEXT.to_string());
    }
    if tc.has_caught() {
        return Err(match tc.exception() {
            Some(exc) => value_to_error_text(&mut tc, exc),
            None => "unknown JavaScript exception".to_string(),
        });
    }
    Ok(None)
}

pub(in crate::code_mode::runtime) fn v8_to_raw_json<'a>(
    scope: &mut v8::PinScope<'a, '_>,
    val: v8::Local<'a, v8::Value>,
    max_bytes: usize,
) -> Result<Option<(Box<RawValue>, usize)>, String> {
    if scope.is_execution_terminating() {
        return Err(host_bridge::TERMINATED_ERROR_TEXT.to_string());
    }
    if val.is_undefined() {
        return Ok(None);
    }
    let Some(s) = stringify_v8(scope, val, Some(max_bytes))? else {
        return Ok(None);
    };
    let len = s.utf8_length(scope);
    if len > max_bytes {
        return Err(host_bridge::serialized_value_too_large_error(
            max_bytes, len, false,
        ));
    }
    host_bridge::validate_store_json(s.to_rust_string_lossy(scope), max_bytes).map(Some)
}

pub(in crate::code_mode::runtime) fn raw_json_to_v8<'s>(
    scope: &mut v8::PinScope<'s, '_>,
    raw_json: &str,
) -> Option<v8::Local<'s, v8::Value>> {
    if raw_json.len() > MAX_TOOL_REPLY_BYTES {
        return None;
    }
    v8::String::new(scope, raw_json).and_then(|js| v8::json::parse(scope, js))
}

const MAX_ERROR_CAUSE_DEPTH: usize = 4;

fn format_single_error_value(
    scope: &mut v8::PinScope<'_, '_>,
    val: v8::Local<'_, v8::Value>,
    max_bytes: usize,
) -> Option<String> {
    if scope.is_execution_terminating() {
        return Some(host_bridge::TERMINATED_ERROR_TEXT.to_string());
    }
    if is_exit_requested(scope) {
        return Some(String::new());
    }
    tc!(tc = scope);
    let stack = v8::Local::<v8::Object>::try_from(val)
        .ok()
        .and_then(|o| v8::String::new(&tc, "stack").and_then(|k| o.get(&tc, k.into())));
    if tc.has_terminated() || !tc.can_continue() {
        tc.rethrow();
        return Some(host_bridge::TERMINATED_ERROR_TEXT.to_string());
    }
    if tc.has_caught() {
        tc.reset();
    } else if let Some(s) = stack.and_then(|v| v8::Local::<v8::String>::try_from(v).ok()) {
        return Some(copy_v8_string_truncated(&mut tc, s, max_bytes).0);
    }
    if is_exit_requested(&tc) {
        return Some(String::new());
    }
    let s = val.to_string(&tc);
    if tc.has_terminated() || !tc.can_continue() {
        tc.rethrow();
        return Some(host_bridge::TERMINATED_ERROR_TEXT.to_string());
    }
    if tc.has_caught() {
        tc.reset();
        return None;
    }
    s.map(|s| copy_v8_string_truncated(&mut tc, s, max_bytes).0)
}

pub(in crate::code_mode::runtime) fn value_to_error_text(
    scope: &mut v8::PinScope<'_, '_>,
    val: v8::Local<'_, v8::Value>,
) -> String {
    let mut out = format_single_error_value(scope, val, MAX_ERROR_TEXT_BYTES)
        .unwrap_or_else(|| "JavaScript error".to_string());
    if scope.is_execution_terminating() || is_exit_requested(scope) {
        return out;
    }
    let Ok(mut current_obj) = v8::Local::<v8::Object>::try_from(val) else {
        return out;
    };
    let mut visited: Vec<v8::Local<'_, v8::Value>> = Vec::with_capacity(MAX_ERROR_CAUSE_DEPTH + 1);
    visited.push(current_obj.into());

    for _ in 0..MAX_ERROR_CAUSE_DEPTH {
        if out.len() >= MAX_ERROR_TEXT_BYTES
            || scope.is_execution_terminating()
            || is_exit_requested(scope)
        {
            break;
        }
        let cause = {
            tc!(tc = scope);
            let val = v8::String::new(&tc, "cause").and_then(|k| current_obj.get(&tc, k.into()));
            if tc.has_terminated() || !tc.can_continue() {
                tc.rethrow();
                return host_bridge::TERMINATED_ERROR_TEXT.to_string();
            }
            if tc.has_caught() {
                tc.reset();
                break;
            }
            val
        };
        let Some(cause_val) = cause else {
            break;
        };
        if cause_val.is_null_or_undefined() {
            break;
        }
        let next_obj = v8::Local::<v8::Object>::try_from(cause_val).ok();
        if let Some(obj) = next_obj {
            let obj_val: v8::Local<'_, v8::Value> = obj.into();
            if visited.iter().any(|seen| seen.same_value(obj_val)) {
                let marker = "\n[cause: circular]";
                if out.len() + marker.len() <= MAX_ERROR_TEXT_BYTES {
                    out.push_str(marker);
                }
                break;
            }
            visited.push(obj_val);
        }
        let prefix = "\nCaused by: ";
        let Some(remain) = MAX_ERROR_TEXT_BYTES.checked_sub(out.len() + prefix.len()) else {
            break;
        };
        if remain == 0 {
            break;
        }
        let cause_text = format_single_error_value(scope, cause_val, remain)
            .unwrap_or_else(|| "JavaScript error".to_string());
        if scope.is_execution_terminating() {
            return host_bridge::TERMINATED_ERROR_TEXT.to_string();
        }
        if !cause_text.is_empty() {
            out.push_str(prefix);
            out.push_str(&cause_text);
            host_bridge::truncate_utf8_in_place(&mut out, MAX_ERROR_TEXT_BYTES);
        }
        match next_obj {
            Some(obj) => current_obj = obj,
            None => break,
        }
    }
    out
}

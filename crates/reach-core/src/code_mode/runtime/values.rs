//! V8<->JSON value marshaling, error formatting, output block callbacks, and store/timer bindings.

use super::*;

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

pub(in crate::code_mode::runtime) fn emit_text(
    scope: &mut v8::PinScope<'_, '_>,
    text: String,
    was_truncated: bool,
) {
    if let Some(s) = scope.get_slot_mut::<RuntimeState>() {
        s.host.emit_text(text, was_truncated);
    }
}

pub(in crate::code_mode::runtime) fn emit_image(
    scope: &mut v8::PinScope<'_, '_>,
    item: OutputItem,
) {
    if let Some(s) = scope.get_slot_mut::<RuntimeState>() {
        s.host.emit_image(item);
    }
}

pub(in crate::code_mode::runtime) fn copy_v8_string_truncated(
    scope: &mut v8::PinScope<'_, '_>,
    s: v8::Local<'_, v8::String>,
    max_bytes: usize,
) -> (String, bool) {
    if max_bytes == 0 {
        return (String::new(), s.utf8_length(scope) > 0);
    }
    if s.utf8_length(scope) <= max_bytes {
        return (s.to_rust_string_lossy(scope), false);
    }
    let mut buf = vec![0u8; max_bytes];
    let written = s.write_utf8_v2(scope, &mut buf, v8::WriteFlags::kReplaceInvalidUtf8, None);
    buf.truncate(written);
    let mut text = String::from_utf8_lossy(&buf).into_owned();
    host_bridge::truncate_utf8_in_place(&mut text, max_bytes);
    (text, true)
}

v8_cb!(pub(in crate::code_mode::runtime) text_callback(scope, args, _retval) {
    let Some(remain) = scope.get_slot_mut::<RuntimeState>().and_then(|s| s.host.take_text_budget()) else {
        return;
    };
    let val = if args.length() == 0 {
        v8::undefined(scope).into()
    } else {
        args.get(0)
    };
    if val.is_null_or_undefined() || val.is_boolean() || val.is_number() || val.is_big_int() || val.is_string() {
        let (text, cut) = if let Ok(s) = v8::Local::<v8::String>::try_from(val) {
            copy_v8_string_truncated(scope, s, remain)
        } else {
            let mut s = val.to_rust_string_lossy(scope);
            let cut = host_bridge::truncate_utf8_in_place(&mut s, remain);
            (s, cut)
        };
        return emit_text(scope, text, cut);
    }
    match stringify_v8(scope, val, Some(remain)) {
        Ok(Some(s)) => {
            let (kept, cut) = copy_v8_string_truncated(scope, s, remain);
            emit_text(scope, kept, cut);
        }
        Ok(None) | Err(_) if !scope.is_execution_terminating() && !is_exit_requested(scope) => {
            tc!(tc = scope);
            if let Some(s) = val.to_string(&tc) {
                if tc.has_terminated() || !tc.can_continue() {
                    tc.rethrow();
                    return;
                }
                let (kept, cut) = copy_v8_string_truncated(&mut tc, s, remain);
                emit_text(&mut tc, kept, cut);
            } else if tc.has_terminated() || !tc.can_continue() {
                tc.rethrow();
            } else {
                let (kept, cut) = truncate_utf8("[object Object]", remain);
                emit_text(&mut tc, kept, cut);
            }
        }
        _ => {}
    }
});

fn emit_or_throw<T>(
    scope: &mut v8::PinScope<'_, '_>,
    res: Result<T, String>,
    emit: impl FnOnce(&mut v8::PinScope<'_, '_>, T),
) {
    match res {
        Ok(val) => emit(scope, val),
        Err(e) if !e.is_empty() => throw_error(scope, &e),
        Err(_) => {}
    }
}

v8_cb!(pub(in crate::code_mode::runtime) image_callback(scope, args, _retval) {
    if args.length() == 0 {
        return throw_error(scope, host_bridge::IMAGE_ARG_ERROR);
    }
    let res = parse_image_value(scope, args.get(0));
    emit_or_throw(scope, res, emit_image);
});

v8_cb!(pub(in crate::code_mode::runtime) audio_callback(scope, args, _retval) {
    let Some(obj) = (args.length() > 0).then(|| as_plain_object(args.get(0))).flatten() else {
        return throw_error(scope, "audio emission requires { data, mime_type }");
    };
    let res = (|| -> Result<OutputItem, String> {
        let data = get_v8_string_prop(scope, obj, "data", MAX_SINGLE_IMAGE_B64_BYTES)?
            .ok_or("audio object requires non-empty `data`")?;
        let mime = get_v8_string_prop(scope, obj, "mime_type", 128)?
            .ok_or("audio object requires non-empty `mime_type`")?;
        validate_audio_item(&mime, &data)
    })();
    emit_or_throw(scope, res, emit_image);
});

v8_cb!(pub(in crate::code_mode::runtime) blob_callback(scope, args, _retval) {
    let Some(obj) = (args.length() > 0).then(|| as_plain_object(args.get(0))).flatten() else {
        return throw_error(scope, "blob emission requires { uri, data, mime_type }");
    };
    let res = (|| -> Result<OutputItem, String> {
        let uri = get_v8_string_prop(scope, obj, "uri", 2048)?
            .ok_or("blob object requires non-empty `uri`")?;
        let data = get_v8_string_prop(scope, obj, "data", MAX_SINGLE_IMAGE_B64_BYTES)?
            .ok_or("blob object requires non-empty `data`")?;
        let mime = get_v8_string_prop(scope, obj, "mime_type", 128)?
            .ok_or("blob object requires non-empty `mime_type`")?;
        validate_blob_item(&uri, &mime, &data)
    })();
    emit_or_throw(scope, res, emit_image);
});

fn get_v8_string_prop(
    scope: &mut v8::PinScope<'_, '_>,
    obj: v8::Local<'_, v8::Object>,
    name: &str,
    max_bytes: usize,
) -> Result<Option<String>, String> {
    tc!(tc = scope);
    let k = v8::String::new(&tc, name).ok_or("alloc property key")?;
    let val = obj.get(&tc, k.into());
    if tc.has_terminated() || !tc.can_continue() {
        tc.rethrow();
        return Err(String::new());
    }
    if tc.has_caught() {
        return Err(extract_catch!(tc));
    }
    let Some(val) = val else { return Ok(None) };
    if val.is_null_or_undefined() {
        return Ok(None);
    }
    let Ok(s) = v8::Local::<v8::String>::try_from(val) else {
        return Err(format!("`{name}` must be a string"));
    };
    if s.utf8_length(&tc) > max_bytes {
        return Err(host_bridge::prop_too_large_error(name, max_bytes));
    }
    Ok(Some(s.to_rust_string_lossy(&tc)))
}

fn parse_image_object(
    scope: &mut v8::PinScope<'_, '_>,
    obj: v8::Local<'_, v8::Object>,
) -> Result<OutputItem, String> {
    host_bridge::parse_image_object_with(
        |name, max| get_v8_string_prop(scope, obj, name, max),
        |e| e,
    )
}

v8_cb!(pub(in crate::code_mode::runtime) content_callback(scope, args, _retval) {
    if args.length() == 0 {
        return throw_error(scope, host_bridge::CONTENT_ARG_ERROR);
    }
    let Some(obj) = as_plain_object(args.get(0)) else {
        return throw_error(scope, host_bridge::CONTENT_OBJECT_ERROR);
    };
    let kind = match get_v8_string_prop(scope, obj, "type", 64) {
        Ok(k) => k.unwrap_or_default(),
        Err(e) => {
            if !e.is_empty() {
                throw_error(scope, &e);
            }
            return;
        }
    };
    match kind.as_str() {
        "text" => {
            let Some(remain) = scope.get_slot_mut::<RuntimeState>().and_then(|s| s.host.take_text_budget()) else {
                return;
            };
            let extracted = {
                tc!(tc = scope);
                let Some(k) = v8::String::new(&tc, "text") else {
                    return;
                };
                let val = obj.get(&tc, k.into());
                if tc.has_terminated() || !tc.can_continue() {
                    tc.rethrow();
                    return;
                }
                if tc.has_caught() {
                    Err(extract_catch!(tc))
                } else if let Some(s) = val.and_then(|v| v8::Local::<v8::String>::try_from(v).ok()) {
                    Ok(copy_v8_string_truncated(&mut tc, s, remain))
                } else {
                    Err(host_bridge::CONTENT_TEXT_ERROR.to_string())
                }
            };
            emit_or_throw(scope, extracted, |sc, (text, cut)| emit_text(sc, text, cut));
        }
        "image" => {
            let res = parse_image_object(scope, obj);
            emit_or_throw(scope, res, emit_image);
        }
        other => throw_error(scope, &host_bridge::format_content_block_error(other)),
    }
});

pub(in crate::code_mode::runtime) fn as_plain_object<'s>(
    val: v8::Local<'s, v8::Value>,
) -> Option<v8::Local<'s, v8::Object>> {
    (!val.is_null() && !val.is_array() && val.is_object())
        .then(|| v8::Local::<v8::Object>::try_from(val).ok())
        .flatten()
}

pub(in crate::code_mode::runtime) fn parse_image_value(
    scope: &mut v8::PinScope<'_, '_>,
    val: v8::Local<'_, v8::Value>,
) -> Result<OutputItem, String> {
    if let Ok(s) = v8::Local::<v8::String>::try_from(val) {
        if s.utf8_length(scope) > MAX_SINGLE_IMAGE_B64_BYTES + 64 {
            return Err(host_bridge::IMAGE_PAYLOAD_LIMIT_ERROR.to_string());
        }
        return parse_data_uri(&s.to_rust_string_lossy(scope));
    }
    parse_image_object(
        scope,
        as_plain_object(val).ok_or_else(|| host_bridge::IMAGE_TYPE_ERROR.to_string())?,
    )
}

pub(in crate::code_mode::runtime) fn throw_error(scope: &mut v8::PinScope<'_, '_>, msg: &str) {
    if !scope.is_execution_terminating()
        && let Some(s) = v8::String::new(scope, msg)
    {
        let err = v8::Exception::type_error(scope, s);
        scope.throw_exception(err);
    }
}

pub(in crate::code_mode::runtime) enum StoreKey {
    Ok(String),
    TooLong,
    Failed,
}

pub(in crate::code_mode::runtime) fn read_store_key(
    scope: &mut v8::PinScope<'_, '_>,
    val: v8::Local<'_, v8::Value>,
    fn_name: &str,
) -> StoreKey {
    if val.is_null_or_undefined() {
        throw_error(scope, &format!("{fn_name}() key must be a string"));
        return StoreKey::Failed;
    }
    tc!(tc = scope);
    let Some(key_v8) = val.to_string(&tc) else {
        if tc.has_caught() || tc.has_terminated() {
            tc.rethrow();
        } else {
            throw_error(&mut tc, &format!("{fn_name}() key must be a string"));
        }
        return StoreKey::Failed;
    };
    if tc.has_caught() || tc.has_terminated() {
        tc.rethrow();
        return StoreKey::Failed;
    }
    if key_v8.utf8_length(&tc) > MAX_STORE_KEY_BYTES {
        StoreKey::TooLong
    } else {
        StoreKey::Ok(key_v8.to_rust_string_lossy(&tc))
    }
}

v8_cb!(pub(in crate::code_mode::runtime) store_callback(scope, args, _retval) {
    let key = match read_store_key(scope, args.get(0), "store") {
        StoreKey::Ok(k) => k,
        StoreKey::TooLong => return throw_error(scope, &host_bridge::store_key_too_long_error()),
        StoreKey::Failed => return,
    };
    if args.length() < 2 || args.get(1).is_undefined() {
        if let Some(state) = scope.get_slot_mut::<RuntimeState>()
            && !state.host.exit_requested
        {
            state.host.delete_stored(key);
        }
        return;
    }
    let (val, val_bytes) = match v8_to_raw_json(scope, args.get(1), MAX_STORED_VALUE_BYTES) {
        Ok(Some(pair)) => pair,
        Ok(None) => return throw_error(scope, &host_bridge::unserializable_store_error(&key)),
        Err(e) => return throw_error(scope, &e),
    };
    if scope.is_execution_terminating() {
        return;
    }
    let put_res = scope
        .get_slot_mut::<RuntimeState>()
        .and_then(|s| (!s.host.exit_requested).then(|| s.host.put_stored(key, val, val_bytes)));
    if let Some(Err(msg)) = put_res {
        throw_error(scope, &msg);
    }
});

v8_cb!(pub(in crate::code_mode::runtime) store_keys_callback(scope, _args, mut retval) {
    let keys = scope
        .get_slot::<RuntimeState>()
        .map(|s| s.host.sorted_store_keys())
        .unwrap_or_default();
    let arr = v8::Array::new(scope, keys.len() as i32);
    for (i, k) in keys.iter().enumerate() {
        if let Some(js_k) = v8::String::new(scope, k) {
            let _ = arr.set_index(scope, i as u32, js_k.into());
        }
    }
    retval.set(arr.into());
});

v8_cb!(pub(in crate::code_mode::runtime) perf_now_callback(scope, _args, mut retval) {
    let ms = scope
        .get_slot::<RuntimeState>()
        .map_or(0.0, |s| s.host.elapsed_ms());
    retval.set(v8::Number::new(scope, ms).into());
});

v8_cb!(pub(in crate::code_mode::runtime) load_callback(scope, args, mut retval) {
    let key = match read_store_key(scope, args.get(0), "load") {
        StoreKey::Ok(k) => k,
        StoreKey::TooLong => return retval.set(v8::undefined(scope).into()),
        StoreKey::Failed => return,
    };
    let query_opts = if args.length() >= 2 && !args.get(1).is_undefined() {
        match crate::code_mode::runtime::load_opts::parse_load_opts(scope, args.get(1)) {
            Ok(opts) => Some(opts),
            Err(()) => return,
        }
    } else {
        None
    };
    if let Some(opts) = query_opts {
        let found = scope
            .get_slot::<RuntimeState>()
            .and_then(|s| s.host.load_stored_with_cache(&key));
        match found {
            Some((v, cache)) => {
                match crate::code_mode::output::query_stored_cached(v.get(), Some(&cache), &opts) {
                    Ok(out) => match v8::String::new(scope, &out) {
                        Some(js) => retval.set(js.into()),
                        None => throw_error(scope, "load() query result exceeds V8 string limit"),
                    },
                    Err(msg) => crate::code_mode::runtime::load_opts::throw_type_error(scope, &msg),
                }
            }
            None => retval.set(v8::undefined(scope).into()),
        }
        return;
    }
    let found = scope
        .get_slot::<RuntimeState>()
        .and_then(|s| s.host.load_stored(&key));
    match found {
        Some(v) => {
            tc!(tc = scope);
            match raw_json_to_v8(&mut tc, v.get()) {
                Some(js) => retval.set(js),
                None if tc.has_caught() => {
                    tc.rethrow();
                }
                None => throw_error(&mut tc, "failed to deserialize stored value"),
            }
        }
        None => retval.set(v8::undefined(scope).into()),
    }
});

v8_cb!(pub(in crate::code_mode::runtime) yield_control_callback(scope, _args, _retval) {
    if let Some(state) = scope.get_slot_mut::<RuntimeState>() {
        state.host.request_yield();
    }
});

v8_cb!(pub(in crate::code_mode::runtime) exit_callback(scope, _args, _retval) {
    if let Some(state) = scope.get_slot_mut::<RuntimeState>() {
        state.host.exit_requested = true;
    }
    scope.terminate_execution();
});

pub(in crate::code_mode::runtime) fn try_coerce_number(
    scope: &mut v8::PinScope<'_, '_>,
    val: v8::Local<'_, v8::Value>,
) -> Option<Option<f64>> {
    tc!(tc = scope);
    let num = val.number_value(&tc);
    if tc.has_caught() || tc.has_terminated() {
        tc.rethrow();
        return None;
    }
    Some(num)
}

v8_cb!(pub(in crate::code_mode::runtime) set_timeout_callback(scope, args, mut retval) {
    let Ok(cb) = v8::Local::<v8::Function>::try_from(args.get(0)) else {
        return throw_error(scope, host_bridge::SET_TIMEOUT_CALLBACK_ERROR);
    };
    let delay = if args.length() < 2 || args.get(1).is_undefined() {
        0
    } else {
        let Some(num) = try_coerce_number(scope, args.get(1)) else {
            return;
        };
        num.map(host_bridge::clamp_timeout_delay_ms).unwrap_or(0)
    };
    if is_exit_requested(scope) {
        return retval.set(v8::Number::new(scope, 0.0).into());
    }
    let global_cb = v8::Global::new(scope, cb);
    let Some(state) = scope.get_slot_mut::<RuntimeState>() else {
        return;
    };
    match state
        .host
        .schedule_timeout(state.pending_timeouts.len(), delay)
    {
        Ok(id) => {
            state.pending_timeouts.insert(id, global_cb);
            retval.set(v8::Number::new(scope, id as f64).into());
        }
        Err(e) => throw_error(scope, &e),
    }
});

v8_cb!(pub(in crate::code_mode::runtime) clear_timeout_callback(scope, args, _retval) {
    if args.length() == 0 || args.get(0).is_null_or_undefined() || is_exit_requested(scope) {
        return;
    }
    let id = try_coerce_number(scope, args.get(0))
        .flatten()
        .and_then(host_bridge::parse_timeout_id);
    if is_exit_requested(scope) {
        return;
    }
    if let Some(id) = id
        && let Some(state) = scope.get_slot_mut::<RuntimeState>()
    {
        state.pending_timeouts.remove(&id);
    }
});

pub(in crate::code_mode::runtime) fn invoke_timeout(
    scope: &mut v8::PinScope<'_, '_>,
    id: u64,
) -> Result<(), String> {
    let Some(callback) = scope
        .get_slot_mut::<RuntimeState>()
        .and_then(|s| s.pending_timeouts.remove(&id))
    else {
        return Ok(());
    };
    v8::scope!(let scope, scope);
    tc!(tc = scope);
    let cb = v8::Local::new(&tc, &callback);
    let recv = v8::undefined(&tc).into();
    let _ = cb.call(&tc, recv, &[]);
    if tc.has_caught() || tc.has_terminated() {
        return Err(extract_catch!(tc));
    }
    Ok(())
}

fn read_promise_rejection_key(
    scope: &mut v8::PinScope<'_, '_>,
    promise: v8::Local<'_, v8::Promise>,
) -> Option<u64> {
    let key = scope
        .get_slot::<RuntimeState>()
        .map(|s| s.promise_rejection_id_key.clone())?;
    let local_key = v8::Local::new(scope, &key);
    let val = promise.get_private(scope, local_key)?;
    let bigint = v8::Local::<v8::BigInt>::try_from(val).ok()?;
    let (id, lossless) = bigint.u64_value();
    lossless.then_some(id)
}

fn get_or_assign_promise_rejection_key(
    scope: &mut v8::PinScope<'_, '_>,
    promise: v8::Local<'_, v8::Promise>,
) -> u64 {
    if let Some(id) = read_promise_rejection_key(scope, promise) {
        return id;
    }
    let fallback = promise.get_identity_hash().get() as u32 as u64;
    let Some((key, id)) = scope.get_slot_mut::<RuntimeState>().map(|s| {
        let key = s.promise_rejection_id_key.clone();
        let id = s.alloc_promise_rejection_id();
        (key, id)
    }) else {
        return fallback;
    };
    let local_key = v8::Local::new(scope, &key);
    let val = v8::BigInt::new_from_u64(scope, id);
    if promise.set_private(scope, local_key, val.into()) == Some(true) {
        id
    } else {
        fallback
    }
}

pub(in crate::code_mode::runtime) extern "C" fn promise_reject_callback(
    msg: v8::PromiseRejectMessage,
) {
    v8::callback_scope!(unsafe scope, &msg);
    let promise = msg.get_promise();
    match msg.get_event() {
        v8::PromiseRejectEvent::PromiseRejectWithNoHandler => {
            let key = get_or_assign_promise_rejection_key(scope, promise);
            if scope
                .get_slot_mut::<RuntimeState>()
                .is_some_and(|s| s.unhandled_rejections.record_pending(key))
            {
                let text = msg.get_value().map_or_else(
                    || "Promise rejected".to_string(),
                    |v| value_to_error_text(scope, v),
                );
                if let Some(s) = scope.get_slot_mut::<RuntimeState>() {
                    s.unhandled_rejections.set_message(key, text);
                }
            }
        }
        v8::PromiseRejectEvent::PromiseHandlerAddedAfterReject => {
            let key = read_promise_rejection_key(scope, promise)
                .unwrap_or_else(|| promise.get_identity_hash().get() as u32 as u64);
            if let Some(s) = scope.get_slot_mut::<RuntimeState>() {
                s.unhandled_rejections.mark_handled(key);
            }
        }
        _ => {}
    }
}

pub(in crate::code_mode::runtime) fn dynamic_import_callback<'s>(
    scope: &mut v8::PinScope<'s, '_>,
    _host_opts: v8::Local<'s, v8::Data>,
    _resource: v8::Local<'s, v8::Value>,
    specifier: v8::Local<'s, v8::String>,
    _attrs: v8::Local<'s, v8::FixedArray>,
) -> Option<v8::Local<'s, v8::Promise>> {
    let spec = specifier.to_rust_string_lossy(scope);
    let resolver = v8::PromiseResolver::new(scope)?;
    if let Some(msg) = v8::String::new(scope, &host_bridge::unsupported_import_error(&spec)) {
        let err = v8::Exception::type_error(scope, msg);
        resolver.reject(scope, err);
    }
    Some(resolver.get_promise(scope))
}

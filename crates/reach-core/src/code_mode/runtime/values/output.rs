use super::*;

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

v8_cb!(pub(in crate::code_mode::runtime) image_callback(scope, args, _retval) {
    if args.length() == 0 {
        return throw_error(scope, host_bridge::IMAGE_ARG_ERROR);
    }
    match parse_image_value(scope, args.get(0)) {
        Ok(item) => emit_image(scope, item),
        Err(e) if !e.is_empty() => throw_error(scope, &e),
        Err(_) => {}
    }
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
    match res {
        Ok(item) => emit_image(scope, item),
        Err(e) if !e.is_empty() => throw_error(scope, &e),
        Err(_) => {}
    }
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
    match res {
        Ok(item) => emit_image(scope, item),
        Err(e) if !e.is_empty() => throw_error(scope, &e),
        Err(_) => {}
    }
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
    let Ok(s) = v8::Local::<v8::String>::try_from(val) else {
        return Ok(None);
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
            match extracted {
                Ok((text, cut)) => emit_text(scope, text, cut),
                Err(e) if !e.is_empty() => throw_error(scope, &e),
                Err(_) => {}
            }
        }
        "image" => match parse_image_object(scope, obj) {
            Ok(item) => emit_image(scope, item),
            Err(e) if !e.is_empty() => throw_error(scope, &e),
            Err(_) => {}
        },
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

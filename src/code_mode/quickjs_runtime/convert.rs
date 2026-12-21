use super::*;
use rquickjs::function::This;

pub(super) struct OriginalStringSlice(pub(super) rquickjs::Persistent<Function<'static>>);

unsafe impl<'js> rquickjs::JsLifetime<'js> for OriginalStringSlice {
    type Changed<'to> = OriginalStringSlice;
}

#[inline]
pub(super) fn qjs_string_utf16_len<'js>(
    ctx: &Ctx<'js>,
    s: &rquickjs::String<'js>,
) -> Option<usize> {
    let mut len: i64 = 0;
    let rc = unsafe { rquickjs::qjs::JS_GetLength(ctx.as_raw().as_ptr(), s.as_raw(), &mut len) };
    if rc == 0 && len >= 0 {
        usize::try_from(len).ok()
    } else {
        None
    }
}

pub(super) fn qjs_string_to_lossy_truncated<'js>(
    s: &rquickjs::String<'js>,
    max_bytes: usize,
) -> rquickjs::Result<(String, bool)> {
    let ctx = s.ctx();
    let (target, force_truncated) = match qjs_string_utf16_len(ctx, s) {
        Some(len) if max_bytes == 0 => return Ok((String::new(), len > 0)),
        Some(len) if len > max_bytes => {
            // Slice to at most `max_bytes` UTF-16 code units using the realm-captured pristine
            // `String.prototype.slice` (immune to prototype tampering) and propagate OOM/interrupt.
            let sliced = if let Some(orig) = ctx.userdata::<OriginalStringSlice>() {
                let slice_fn = orig.0.clone().restore(ctx)?;
                slice_fn.call::<_, rquickjs::String<'js>>((This(s.clone()), 0usize, max_bytes))?
            } else {
                let f = ctx.eval::<Function<'js>, _>("(s, n) => s.slice(0, n)")?;
                f.call::<_, rquickjs::String<'js>>((s.clone(), max_bytes))?
            };
            if qjs_string_utf16_len(ctx, &sliced).is_some_and(|l| l <= max_bytes) {
                (sliced, true)
            } else {
                return Ok((String::new(), true));
            }
        }
        _ => (s.clone(), false),
    };
    let cstr = target.to_cstring()?;
    let bytes = cstr.as_bytes();
    if max_bytes == 0 {
        return Ok((String::new(), force_truncated || !bytes.is_empty()));
    }
    if bytes.len() <= max_bytes {
        return Ok((String::from_utf8_lossy(bytes).into_owned(), force_truncated));
    }
    let mut end = max_bytes;
    while end > 0 && (bytes[end] & 0xC0) == 0x80 {
        end -= 1;
    }
    let mut out = String::from_utf8_lossy(&bytes[..end]).into_owned();
    host_bridge::truncate_utf8_in_place(&mut out, max_bytes);
    Ok((out, true))
}

pub(super) fn qjs_string_bounded<'js>(
    ctx: &Ctx<'js>,
    s: &rquickjs::String<'js>,
    max_bytes: usize,
    err_msg: &str,
) -> rquickjs::Result<String> {
    // UTF-8 byte length is always >= UTF-16 code-unit length; reject oversized strings in O(1)
    // before allocating a C UTF-8 buffer in QuickJS.
    if let Some(utf16_len) = qjs_string_utf16_len(ctx, s)
        && utf16_len > max_bytes
    {
        return Err(Exception::throw_type(ctx, err_msg));
    }
    let cstr = s.clone().to_cstring()?;
    let bytes = cstr.as_bytes();
    if bytes.len() > max_bytes {
        return Err(Exception::throw_type(ctx, err_msg));
    }
    Ok(String::from_utf8_lossy(bytes).into_owned())
}

/// Non-recursive JS-to-Rust string coercion bounded to `max_bytes`.
/// Propagates uncatchable OOM/interrupt errors as `Err(&'static str)` and clears catchable errors.
pub(super) fn value_to_js_string_checked<'js>(
    ctx: &Ctx<'js>,
    val: &Value<'js>,
    max_bytes: usize,
) -> Result<Option<(String, bool)>, &'static str> {
    if let Some(s) = val.as_string() {
        return match qjs_string_to_lossy_truncated(s, max_bytes) {
            Ok(pair) => Ok(Some(pair)),
            Err(_) => {
                if let Some(text) = catch_uncatchable_error_text(ctx) {
                    Err(text)
                } else {
                    Ok(None)
                }
            }
        };
    }
    if val.is_undefined() {
        return Ok(Some(truncate_utf8("undefined", max_bytes)));
    }
    if val.is_null() {
        return Ok(Some(truncate_utf8("null", max_bytes)));
    }
    if let Some(b) = val.as_bool() {
        return Ok(Some(truncate_utf8(
            if b { "true" } else { "false" },
            max_bytes,
        )));
    }
    if let Some(i) = val.as_int() {
        return Ok(Some(truncate_utf8(&i.to_string(), max_bytes)));
    }
    if let Some(f) = val.as_float() {
        let s = if f.is_nan() {
            "NaN".to_string()
        } else if f.is_infinite() {
            if f.is_sign_positive() {
                "Infinity".to_string()
            } else {
                "-Infinity".to_string()
            }
        } else if f == 0.0 {
            "0".to_string()
        } else {
            f.to_string()
        };
        return Ok(Some(truncate_utf8(&s, max_bytes)));
    }
    match Coerced::<rquickjs::String<'js>>::from_js(ctx, val.clone()) {
        Ok(coerced) => match qjs_string_to_lossy_truncated(&coerced.0, max_bytes) {
            Ok(pair) => Ok(Some(pair)),
            Err(_) => {
                if let Some(text) = catch_uncatchable_error_text(ctx) {
                    Err(text)
                } else {
                    Ok(None)
                }
            }
        },
        Err(_) => {
            if let Some(text) = catch_uncatchable_error_text(ctx) {
                Err(text)
            } else {
                Ok(None)
            }
        }
    }
}

/// Non-recursive JS-to-Rust string coercion bounded to `max_bytes`.
/// Never calls `format_qjs_err` or `format_exception_value`; clears any secondary exception.
pub(super) fn value_to_js_string<'js>(
    ctx: &Ctx<'js>,
    val: &Value<'js>,
    max_bytes: usize,
) -> Option<(String, bool)> {
    value_to_js_string_checked(ctx, val, max_bytes)
        .ok()
        .flatten()
}

fn inspect_uncatchable_message<'js>(ctx: &Ctx<'js>, val: &Value<'js>) -> Option<String> {
    let exc = val.as_exception()?;
    // Never call `value_to_js_string_checked` here: during OOM or interruption, coercing
    // arbitrary values can re-enter JS (`toString()`) and recurse back into
    // `catch_uncatchable_error_text`.
    match exc.as_object().get::<_, Value<'js>>("message") {
        Ok(v) => {
            let s = v.as_string()?;
            match qjs_string_to_lossy_truncated(s, 256) {
                Ok((m, _)) => Some(m),
                Err(_) => {
                    let _ = ctx.catch();
                    None
                }
            }
        }
        Err(_) => {
            let _ = ctx.catch();
            None
        }
    }
}

fn catch_uncatchable_error_text<'js>(ctx: &Ctx<'js>) -> Option<&'static str> {
    let caught = ctx.catch();
    if !caught.is_uncatchable_error() {
        return None;
    }
    if let Some(m) = inspect_uncatchable_message(ctx, &caught)
        && host_bridge::is_oom_message(&m)
    {
        return Some(OOM_ERROR_TEXT);
    }
    Some(TERMINATED_ERROR_TEXT)
}

pub(super) fn format_js_exception<'js>(ctx: &Ctx<'js>, exc: &Exception<'js>) -> String {
    let get_str = |key: &str, max_bytes: usize| -> Result<Option<String>, &'static str> {
        match exc.as_object().get::<_, Value<'js>>(key) {
            Ok(v) if !v.is_undefined() => {
                Ok(value_to_js_string_checked(ctx, &v, max_bytes)?.map(|(s, _)| s))
            }
            Ok(_) => Ok(None),
            Err(_) => {
                if let Some(text) = catch_uncatchable_error_text(ctx) {
                    Err(text)
                } else {
                    Ok(None)
                }
            }
        }
    };
    let name = match get_str("name", 256) {
        Ok(opt) => opt.unwrap_or_else(|| "Error".to_string()),
        Err(text) => return text.to_string(),
    };
    let msg = match get_str("message", MAX_ERROR_TEXT_BYTES) {
        Ok(opt) => opt.unwrap_or_default(),
        Err(text) => return text.to_string(),
    };
    if let Some(text) = catch_uncatchable_error_text(ctx) {
        return text.to_string();
    }
    if host_bridge::is_oom_message(&msg) {
        return OOM_ERROR_TEXT.to_string();
    }
    if name == "InternalError" && msg.contains("interrupted") {
        return TERMINATED_ERROR_TEXT.to_string();
    }
    let header = host_bridge::format_js_error_header(&name, &msg);
    let stack = match get_str("stack", MAX_ERROR_TEXT_BYTES) {
        Ok(opt) => opt,
        Err(text) => return text.to_string(),
    };
    if let Some(text) = catch_uncatchable_error_text(ctx) {
        return text.to_string();
    }
    let full = host_bridge::format_error_with_stack(&header, stack);
    truncate_utf8(&full, MAX_ERROR_TEXT_BYTES).0
}

pub(super) fn format_exception_value<'js>(ctx: &Ctx<'js>, val: Value<'js>) -> String {
    if val.is_uncatchable_error() {
        if let Some(m) = inspect_uncatchable_message(ctx, &val) {
            if host_bridge::is_oom_message(&m) {
                return OOM_ERROR_TEXT.to_string();
            }
            if m.contains("interrupted") {
                return TERMINATED_ERROR_TEXT.to_string();
            }
            return truncate_utf8(
                &host_bridge::format_js_error_header("InternalError", &m),
                MAX_ERROR_TEXT_BYTES,
            )
            .0;
        }
        return TERMINATED_ERROR_TEXT.to_string();
    }
    if let Some(exc) = val.as_exception() {
        return format_js_exception(ctx, exc);
    }
    if let Some(obj) = val.as_object() {
        match obj.get::<_, Value<'js>>("stack") {
            Ok(stack_val) => {
                if let Some(stack_s) = stack_val.as_string()
                    && let Ok((stack, _)) =
                        qjs_string_to_lossy_truncated(stack_s, MAX_ERROR_TEXT_BYTES)
                    && !stack.trim().is_empty()
                {
                    let header = match value_to_js_string_checked(ctx, &val, MAX_ERROR_TEXT_BYTES) {
                        Ok(opt) => opt.map(|(s, _)| s).unwrap_or_default(),
                        Err(text) => return text.to_string(),
                    };
                    return host_bridge::finalize_error_text(
                        &host_bridge::format_error_with_stack(&header, Some(stack)),
                    );
                }
                if let Some(text) = catch_uncatchable_error_text(ctx) {
                    return text.to_string();
                }
            }
            Err(_) => {
                if let Some(text) = catch_uncatchable_error_text(ctx) {
                    return text.to_string();
                }
            }
        }
    }
    let raw = match value_to_js_string_checked(ctx, &val, MAX_ERROR_TEXT_BYTES) {
        Ok(opt) => opt
            .map(|(s, _)| s)
            .unwrap_or_else(|| "JavaScript error".to_string()),
        Err(text) => return text.to_string(),
    };
    host_bridge::finalize_error_text(&raw)
}

pub(super) fn format_qjs_err<'js>(ctx: &Ctx<'js>, err: QjsError) -> String {
    match err {
        QjsError::Allocation => OOM_ERROR_TEXT.to_string(),
        QjsError::Exception => {
            let val = ctx.catch();
            format_exception_value(ctx, val)
        }
        other => host_bridge::finalize_error_text(&other.to_string()),
    }
}

pub(super) fn format_qjs_compile_err<'js>(ctx: &Ctx<'js>, err: QjsError, source: &str) -> String {
    match err {
        QjsError::Allocation => OOM_ERROR_TEXT.to_string(),
        QjsError::Exception => {
            let val = ctx.catch();
            let base = format_exception_value(ctx, val.clone());
            if !base.contains("SyntaxError") {
                return base;
            }
            let loc =
                crate::code_mode::common::parse_quickjs_syntax_location(&base).or_else(|| {
                    let obj = val.as_object()?;
                    let line = obj.get::<_, usize>("lineNumber").ok()?;
                    let col = obj.get::<_, usize>("columnNumber").ok();
                    Some((line, col))
                });
            let _ = ctx.catch();
            if let Some((line, col)) = loc {
                crate::code_mode::common::format_syntax_error_with_location(
                    &base, source, line, col,
                )
            } else {
                base
            }
        }
        other => host_bridge::finalize_error_text(&other.to_string()),
    }
}

pub(super) fn qjs_to_raw_json<'js>(
    ctx: &Ctx<'js>,
    val: Value<'js>,
    max_bytes: usize,
) -> Result<Option<(Box<RawValue>, usize)>, QjsError> {
    if val.is_undefined() {
        return Ok(None);
    }
    let Some(js_str) = ctx.json_stringify(val)? else {
        return Ok(None);
    };
    if let Some(utf16_len) = qjs_string_utf16_len(ctx, &js_str)
        && utf16_len > max_bytes
    {
        return Err(Exception::throw_type(
            ctx,
            &format!("serialized JS value exceeds {max_bytes}-byte limit ({utf16_len}+ bytes)"),
        ));
    }
    let cstr = js_str.to_cstring()?;
    let bytes = cstr.as_bytes();
    if bytes.len() > max_bytes {
        return Err(Exception::throw_type(
            ctx,
            &format!(
                "serialized JS value exceeds {max_bytes}-byte limit ({} bytes)",
                bytes.len()
            ),
        ));
    }
    let json = String::from_utf8_lossy(bytes).into_owned();
    host_bridge::validate_store_json(json, max_bytes)
        .map(Some)
        .map_err(|e| Exception::throw_type(ctx, &e))
}

pub(super) fn get_qjs_string_prop<'js>(
    ctx: &Ctx<'js>,
    obj: &Object<'js>,
    name: &str,
    max_bytes: usize,
) -> Result<Option<String>, QjsError> {
    let val: Value<'js> = obj.get(name)?;
    if let Some(s) = val.as_string() {
        let rust_s = qjs_string_bounded(
            ctx,
            s,
            max_bytes,
            &format!("`{name}` exceeds {max_bytes}-byte limit"),
        )?;
        Ok(Some(rust_s))
    } else {
        Ok(None)
    }
}

pub(super) fn parse_qjs_image_object<'js>(
    ctx: &Ctx<'js>,
    obj: &Object<'js>,
) -> Result<OutputItem, QjsError> {
    let image_url = get_qjs_string_prop(ctx, obj, "image_url", MAX_SINGLE_IMAGE_B64_BYTES + 64)?;
    if image_url.is_some() {
        return host_bridge::parse_image_fields(image_url, None, None, None)
            .map_err(|e| Exception::throw_type(ctx, &e));
    }
    let data = get_qjs_string_prop(ctx, obj, "data", MAX_SINGLE_IMAGE_B64_BYTES)?;
    if data.as_deref().is_none_or(|d| d.trim().is_empty()) {
        return host_bridge::parse_image_fields(None, data, None, None)
            .map_err(|e| Exception::throw_type(ctx, &e));
    }
    let mime_type = get_qjs_string_prop(ctx, obj, "mime_type", 128)?;
    let mime_type_camel = if mime_type.is_none() {
        get_qjs_string_prop(ctx, obj, "mimeType", 128)?
    } else {
        None
    };
    host_bridge::parse_image_fields(None, data, mime_type, mime_type_camel)
        .map_err(|e| Exception::throw_type(ctx, &e))
}

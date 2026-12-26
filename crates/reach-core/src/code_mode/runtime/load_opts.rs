//! V8 option parsing for `load(key, opts)` native Rust-side spill queries.
use super::values::as_plain_object;
use crate::code_mode::output::SpillQueryOpts;

const MAX_OPT_STRING_BYTES: usize = 4096;

pub(super) fn throw_type_error(scope: &mut v8::PinScope<'_, '_>, msg: &str) {
    if let Some(s) = v8::String::new(scope, msg) {
        let exc = v8::Exception::type_error(scope, s);
        scope.throw_exception(exc);
    }
}

fn get_prop<'s>(
    scope: &mut v8::PinScope<'s, '_>,
    obj: v8::Local<'s, v8::Object>,
    name: &str,
) -> Result<Option<v8::Local<'s, v8::Value>>, ()> {
    let tc = std::pin::pin!(v8::TryCatch::new(scope));
    let mut tc = tc.init();
    let Some(k) = v8::String::new(&tc, name) else {
        return Err(());
    };
    let val = obj.get(&tc, k.into());
    if tc.has_terminated() || !tc.can_continue() || tc.has_caught() {
        tc.rethrow();
        return Err(());
    }
    Ok(val.filter(|v| !v.is_undefined()))
}

fn parse_opt_string<'s>(
    scope: &mut v8::PinScope<'s, '_>,
    obj: v8::Local<'s, v8::Object>,
    name: &str,
) -> Result<Option<String>, ()> {
    let Some(val) = get_prop(scope, obj, name)? else {
        return Ok(None);
    };
    let Ok(s) = v8::Local::<v8::String>::try_from(val) else {
        throw_type_error(scope, &format!("load() option `{name}` must be a string"));
        return Err(());
    };
    if s.utf8_length(scope) > MAX_OPT_STRING_BYTES {
        throw_type_error(
            scope,
            &format!("load() option `{name}` exceeds {MAX_OPT_STRING_BYTES}-byte limit"),
        );
        return Err(());
    }
    Ok(Some(s.to_rust_string_lossy(scope)))
}

fn parse_opt_bool<'s>(
    scope: &mut v8::PinScope<'s, '_>,
    obj: v8::Local<'s, v8::Object>,
    name: &str,
) -> Result<bool, ()> {
    let Some(val) = get_prop(scope, obj, name)? else {
        return Ok(false);
    };
    if !val.is_boolean() {
        throw_type_error(scope, &format!("load() option `{name}` must be a boolean"));
        return Err(());
    }
    Ok(val.boolean_value(scope))
}

fn parse_opt_nonneg_int<'s>(
    scope: &mut v8::PinScope<'s, '_>,
    obj: v8::Local<'s, v8::Object>,
    name: &str,
    min_value: usize,
) -> Result<Option<usize>, ()> {
    let Some(val) = get_prop(scope, obj, name)? else {
        return Ok(None);
    };
    if !val.is_number() {
        throw_type_error(scope, &format!("load() option `{name}` must be a number"));
        return Err(());
    }
    let Some(n) = val.number_value(scope) else {
        throw_type_error(scope, &format!("load() option `{name}` must be a number"));
        return Err(());
    };
    if !n.is_finite() || n.fract() != 0.0 || n < min_value as f64 {
        throw_type_error(
            scope,
            &format!("load() option `{name}` must be an integer >= {min_value}"),
        );
        return Err(());
    }
    let clamped = if n >= usize::MAX as f64 {
        usize::MAX
    } else {
        n as usize
    };
    Ok(Some(clamped))
}

fn as_plain_opts_object<'s>(val: v8::Local<'s, v8::Value>) -> Option<v8::Local<'s, v8::Object>> {
    if val.is_function()
        || val.is_reg_exp()
        || val.is_date()
        || val.is_map()
        || val.is_set()
        || val.is_weak_map()
        || val.is_weak_set()
        || val.is_promise()
        || val.is_array_buffer()
        || val.is_array_buffer_view()
    {
        return None;
    }
    as_plain_object(val)
}

pub(super) fn parse_load_opts<'s>(
    scope: &mut v8::PinScope<'s, '_>,
    val: v8::Local<'s, v8::Value>,
) -> Result<SpillQueryOpts, ()> {
    let Some(obj) = as_plain_opts_object(val) else {
        throw_type_error(scope, "load() second argument must be an options object");
        return Err(());
    };
    let section = parse_opt_string(scope, obj, "section")?;
    let grep = parse_opt_string(scope, obj, "grep")?;
    let fixed_strings = parse_opt_bool(scope, obj, "fixed_strings")?;
    let case_insensitive = parse_opt_bool(scope, obj, "case_insensitive")?;
    let context = parse_opt_nonneg_int(scope, obj, "context", 0)?.unwrap_or(0);
    let offset = parse_opt_nonneg_int(scope, obj, "offset", 1)?.unwrap_or(1);
    let limit = parse_opt_nonneg_int(scope, obj, "limit", 0)?;
    Ok(SpillQueryOpts {
        section,
        grep,
        fixed_strings,
        case_insensitive,
        context,
        offset,
        limit,
    })
}

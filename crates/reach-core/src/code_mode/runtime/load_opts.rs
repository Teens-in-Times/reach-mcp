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

fn validate_known_opt_keys<'s>(
    scope: &mut v8::PinScope<'s, '_>,
    obj: v8::Local<'s, v8::Object>,
) -> Result<(), ()> {
    let args = v8::GetPropertyNamesArgsBuilder::new()
        .mode(v8::KeyCollectionMode::OwnOnly)
        .property_filter(v8::PropertyFilter::ONLY_ENUMERABLE | v8::PropertyFilter::SKIP_SYMBOLS)
        .build();
    let keys = {
        let tc = std::pin::pin!(v8::TryCatch::new(scope));
        let mut tc = tc.init();
        let names = obj.get_own_property_names(&tc, args);
        if tc.has_terminated() || !tc.can_continue() || tc.has_caught() {
            tc.rethrow();
            return Err(());
        }
        let Some(arr) = names else {
            return Ok(());
        };
        let len = arr.length();
        let mut out = Vec::with_capacity(len.min(32) as usize);
        for i in 0..len {
            let Some(k_val) = arr.get_index(&tc, i) else {
                if tc.has_terminated() || !tc.can_continue() || tc.has_caught() {
                    tc.rethrow();
                    return Err(());
                }
                continue;
            };
            if let Ok(ks) = v8::Local::<v8::String>::try_from(k_val) {
                out.push(ks.to_rust_string_lossy(&tc));
            }
        }
        out
    };

    for key in keys {
        if !matches!(
            key.as_str(),
            "section"
                | "query"
                | "grep"
                | "pattern"
                | "jq"
                | "jq_path"
                | "jqPath"
                | "path"
                | "fixed_strings"
                | "fixedStrings"
                | "literal"
                | "case_insensitive"
                | "caseInsensitive"
                | "ignore_case"
                | "ignoreCase"
                | "context"
                | "offset"
                | "start_line"
                | "startLine"
                | "limit"
                | "tail"
        ) {
            throw_type_error(
                scope,
                &format!(
                    "load() unknown option `{key}`; expected {{ section, query, grep, jq, fixed_strings, case_insensitive, context, offset, limit, tail }}"
                ),
            );
            return Err(());
        }
    }
    Ok(())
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

fn parse_opt_bool_aliases<'s>(
    scope: &mut v8::PinScope<'s, '_>,
    obj: v8::Local<'s, v8::Object>,
    canonical: &str,
    names: &[&str],
) -> Result<bool, ()> {
    let mut resolved: Option<(bool, &str)> = None;
    for &name in names {
        let Some(v) = get_prop(scope, obj, name)? else {
            continue;
        };
        if !v.is_boolean() {
            throw_type_error(scope, &format!("load() option `{name}` must be a boolean"));
            return Err(());
        }
        let b = v.boolean_value(scope);
        if let Some((prev, prev_name)) = resolved
            && prev != b
        {
            throw_type_error(
                scope,
                &format!("load() conflicting `{prev_name}` and `{name}` values for `{canonical}`"),
            );
            return Err(());
        }
        resolved = Some((b, name));
    }
    Ok(resolved.is_some_and(|(b, _)| b))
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

const DEFAULT_TAIL_LINES: usize = 100;
const MAX_SAFE_INT: f64 = 9_007_199_254_740_991.0;

fn parse_opt_tail<'s>(
    scope: &mut v8::PinScope<'s, '_>,
    obj: v8::Local<'s, v8::Object>,
) -> Result<Option<usize>, ()> {
    let Some(val) = get_prop(scope, obj, "tail")? else {
        return Ok(None);
    };
    if val.is_boolean() {
        return Ok(val.boolean_value(scope).then_some(DEFAULT_TAIL_LINES));
    }
    if val.is_number()
        && let Some(n) = val.number_value(scope)
        && n.is_finite()
        && n.fract() == 0.0
        && (1.0..=MAX_SAFE_INT).contains(&n)
    {
        let clamped = if n >= usize::MAX as f64 {
            usize::MAX
        } else {
            n as usize
        };
        return Ok(Some(clamped));
    }
    throw_type_error(
        scope,
        "load() option `tail` must be a boolean or an integer >= 1",
    );
    Err(())
}

pub(super) fn parse_load_opts<'s>(
    scope: &mut v8::PinScope<'s, '_>,
    val: v8::Local<'s, v8::Value>,
) -> Result<SpillQueryOpts, ()> {
    let Some(obj) = as_plain_opts_object(val) else {
        throw_type_error(scope, "load() second argument must be an options object");
        return Err(());
    };
    validate_known_opt_keys(scope, obj)?;
    let section = parse_opt_string(scope, obj, "section")?;
    let query = parse_opt_string(scope, obj, "query")?;
    let mut grep = parse_opt_string(scope, obj, "grep")?;
    if let Some(pat) = parse_opt_string(scope, obj, "pattern")? {
        if let Some(prev) = grep.as_deref()
            && prev != pat
        {
            throw_type_error(scope, "load() conflicting `grep` and `pattern` values");
            return Err(());
        }
        grep = Some(pat);
    }
    let mut jq: Option<String> = None;
    for alias in ["jq", "jq_path", "jqPath", "path"] {
        if let Some(val) = parse_opt_string(scope, obj, alias)? {
            if let Some(prev) = jq.as_deref()
                && prev != val
            {
                throw_type_error(
                    scope,
                    &format!("load() conflicting `jq` alias `{alias}` value"),
                );
                return Err(());
            }
            jq = Some(val);
        }
    }
    if let Some(ref expr) = jq
        && expr.trim().is_empty()
    {
        throw_type_error(scope, "load() option `jq` must be a non-empty string");
        return Err(());
    }
    if jq.is_some() && (query.is_some() || grep.is_some()) {
        throw_type_error(
            scope,
            "load() option `jq` cannot be combined with `query` or `grep`",
        );
        return Err(());
    }
    if query.is_some() && grep.is_some() {
        throw_type_error(
            scope,
            "load() options `query` and `grep` are mutually exclusive; pass `query` for BM25 ranking or `grep` for regex/literal filtering",
        );
        return Err(());
    }
    if let Some(ref q) = query
        && q.trim().is_empty()
    {
        throw_type_error(scope, "load() option `query` must be a non-empty string");
        return Err(());
    }
    let fixed_strings = parse_opt_bool_aliases(
        scope,
        obj,
        "fixed_strings",
        &["fixed_strings", "fixedStrings", "literal"],
    )?;
    if query.is_some() && fixed_strings {
        throw_type_error(
            scope,
            "load() option `fixed_strings` applies only to `grep`, not BM25 `query`",
        );
        return Err(());
    }
    let case_insensitive = parse_opt_bool_aliases(
        scope,
        obj,
        "case_insensitive",
        &[
            "case_insensitive",
            "caseInsensitive",
            "ignore_case",
            "ignoreCase",
        ],
    )?;
    let context = parse_opt_nonneg_int(scope, obj, "context", 0)?.unwrap_or(0);
    if jq.is_some() && (fixed_strings || case_insensitive || context > 0) {
        throw_type_error(
            scope,
            "load() options `fixed_strings`, `case_insensitive`, and `context` do not apply to `jq`",
        );
        return Err(());
    }
    let mut explicit_offset: Option<usize> = None;
    for alias in ["offset", "start_line", "startLine"] {
        if let Some(val) = parse_opt_nonneg_int(scope, obj, alias, 1)? {
            if let Some(prev) = explicit_offset
                && prev != val
            {
                throw_type_error(
                    scope,
                    &format!("load() conflicting `offset` alias `{alias}` value"),
                );
                return Err(());
            }
            explicit_offset = Some(val);
        }
    }
    let limit = parse_opt_nonneg_int(scope, obj, "limit", 0)?;
    let tail = parse_opt_tail(scope, obj)?;
    if query.is_some() && tail.is_some() {
        throw_type_error(
            scope,
            "load() option `tail` applies to raw/section/grep line slicing, not BM25 `query`",
        );
        return Err(());
    }
    if tail.is_some() && explicit_offset.is_some() {
        throw_type_error(
            scope,
            "load() options `tail` and `offset` cannot be combined",
        );
        return Err(());
    }
    Ok(SpillQueryOpts {
        section,
        query,
        grep,
        jq,
        fixed_strings,
        case_insensitive,
        context,
        offset: explicit_offset.unwrap_or(1),
        limit,
        tail,
    })
}

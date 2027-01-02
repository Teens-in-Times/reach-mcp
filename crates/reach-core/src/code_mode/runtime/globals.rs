use super::values::{
    audio_callback, blob_callback, clear_timeout_callback, content_callback, exit_callback,
    image_callback, load_callback, perf_now_callback, raw_json_to_v8, set_timeout_callback,
    store_callback, store_keys_callback, text_callback, throw_error, v8_to_raw_json,
    value_to_error_text, yield_control_callback,
};
use super::*;

pub(super) struct HelperHooks<'s> {
    install_inputs: v8::Local<'s, v8::Function>,
    wrap_tools: v8::Local<'s, v8::Function>,
    pub(super) emit_return_value: v8::Local<'s, v8::Function>,
}
fn get_helper_hook<'s>(
    scope: &v8::PinScope<'s, '_>,
    hooks_obj: v8::Local<'s, v8::Object>,
    name: &str,
) -> Result<v8::Local<'s, v8::Function>, String> {
    let key = v8::String::new(scope, name).ok_or_else(|| format!("alloc hook key `{name}`"))?;
    let val = hooks_obj
        .get(scope, key.into())
        .ok_or_else(|| format!("missing helper hook `{name}`"))?;
    v8::Local::<v8::Function>::try_from(val)
        .map_err(|_| format!("helper hook `{name}` is not a function"))
}
pub(super) fn install_cell_wrappers<'s>(
    scope: &mut v8::PinScope<'s, '_>,
    hooks: HelperHooks<'s>,
    inputs: &[(String, String)],
    tool_surface: crate::types::ToolSurface,
) -> Result<(), String> {
    {
        tc!(tc = scope);
        tc.set_verbose(false);
        tc.set_capture_message(false);
        let mutating = host_bridge::non_read_only_js_tools();
        let mutating_arr = v8::Array::new(&tc, mutating.len() as i32);
        for (i, name) in mutating.iter().enumerate() {
            let s = v8::String::new(&tc, name).ok_or("alloc mutating tool name")?;
            mutating_arr.set_index(&tc, i as u32, s.into());
        }
        let surf = v8::String::new(&tc, tool_surface.as_str()).ok_or("alloc tool surface")?;
        let recv = v8::undefined(&tc).into();
        hooks
            .wrap_tools
            .call(&tc, recv, &[mutating_arr.into(), surf.into()])
            .ok_or_else(|| "wrap `tools` proxy".to_string())?;
    }
    let null = v8::null(scope);
    let obj = v8::Object::with_prototype_and_properties(scope, null.into(), &[], &[]);
    for (k, v) in inputs {
        let key = v8::String::new(scope, k).ok_or("alloc input key")?;
        let val = v8::String::new(scope, v).ok_or("alloc input value")?;
        if obj.create_data_property(scope, key.into(), val.into()) != Some(true) {
            return Err("define `INPUTS` entry".to_string());
        }
    }
    if obj.set_integrity_level(scope, v8::IntegrityLevel::Frozen) != Some(true) {
        return Err("freeze `INPUTS`".to_string());
    }
    tc!(tc = scope);
    tc.set_verbose(false);
    tc.set_capture_message(false);
    let recv = v8::undefined(&tc).into();
    hooks
        .install_inputs
        .call(&tc, recv, &[obj.into()])
        .ok_or_else(|| "install `INPUTS` proxy".to_string())?;
    Ok(())
}

pub(super) fn install_base_globals<'s>(
    scope: &mut v8::PinScope<'s, '_>,
) -> Result<HelperHooks<'s>, String> {
    let global = scope.get_current_context().global(scope);
    for f in host_bridge::FORBIDDEN_GLOBALS {
        if let Some(k) = v8::String::new(scope, f) {
            let _ = global.delete(scope, k.into());
        }
    }
    for name in ["tools", "ALL_TOOLS"] {
        let key = v8::String::new(scope, name).ok_or("alloc global key")?;
        if global.set_lazy_data_property(scope, key.into(), catalog_global) != Some(true) {
            return Err(format!("failed to install `{name}`"));
        }
    }
    macro_rules! bind {
        ($($name:literal => $cb:ident),+ $(,)?) => { $(bind_fn(scope, global, $name, $cb)?;)+ };
    }
    bind!(
        "text" => text_callback, "content" => content_callback, "image" => image_callback,
        "__reach_emit_audio" => audio_callback, "__reach_emit_blob" => blob_callback,
        "store" => store_callback, "load" => load_callback, "store_keys" => store_keys_callback,
        "yield_control" => yield_control_callback, "exit" => exit_callback,
        "setTimeout" => set_timeout_callback, "clearTimeout" => clear_timeout_callback,
        "__reach_mark_call_form" => mark_call_form_callback,
    );
    let perf = v8::Object::new(scope);
    bind_fn(scope, perf, "now", perf_now_callback)?;
    let _ = perf.set_integrity_level(scope, v8::IntegrityLevel::Frozen);
    let perf_key = v8::String::new(scope, "performance").ok_or("alloc performance key")?;
    if global.set(scope, perf_key.into(), perf.into()) != Some(true) {
        return Err("set `performance`".to_string());
    }
    tc!(tc = scope);
    tc.set_verbose(false);
    tc.set_capture_message(false);
    let node_platform = match std::env::consts::OS {
        "windows" => "win32",
        "macos" => "darwin",
        other => other,
    };
    let plat_k = v8::String::new(&tc, "__reach_platform").ok_or("alloc platform key")?;
    let plat_v = v8::String::new(&tc, node_platform).ok_or("alloc platform value")?;
    let _ = global.set(&tc, plat_k.into(), plat_v.into());
    let ret = code_cache::compile_helpers_script(&mut tc, HELPERS_JS)?
        .run(&tc)
        .ok_or("run helpers.js")?;
    let hooks_obj = v8::Local::<v8::Object>::try_from(ret)
        .map_err(|_| "helpers.js did not return hooks object".to_string())?;
    Ok(HelperHooks {
        install_inputs: get_helper_hook(&tc, hooks_obj, "installInputs")?,
        wrap_tools: get_helper_hook(&tc, hooks_obj, "wrapTools")?,
        emit_return_value: get_helper_hook(&tc, hooks_obj, "emitReturnValue")?,
    })
}

fn bind_fn<'s, F: v8::MapFnTo<v8::FunctionCallback>>(
    scope: &mut v8::PinScope<'s, '_>,
    target: v8::Local<'s, v8::Object>,
    name: &str,
    cb: F,
) -> Result<(), String> {
    let key = v8::String::new(scope, name).ok_or("alloc helper key")?;
    let func = v8::FunctionTemplate::new(scope, cb)
        .get_function(scope)
        .ok_or_else(|| format!("create `{name}`"))?;
    (target.set(scope, key.into(), func.into()) == Some(true))
        .then_some(())
        .ok_or_else(|| format!("set `{name}`"))
}

fn catalog_global(
    scope: &mut v8::PinScope<'_, '_>,
    key: v8::Local<v8::Name>,
    _args: v8::PropertyCallbackArguments,
    mut retval: v8::ReturnValue<v8::Value>,
) {
    let Some(tools) = scope
        .get_slot::<RuntimeState>()
        .map(|s| Arc::clone(&s.host.enabled_tools))
    else {
        return throw_error(scope, "code-mode catalog unavailable");
    };
    if key.to_rust_string_lossy(scope) == "tools" {
        let obj = v8::Object::new(scope);
        for (idx, spec) in tools.iter().enumerate() {
            let Some(k) = v8::String::new(scope, &spec.js_name) else {
                return throw_error(scope, "alloc tool name");
            };
            let data = v8::Integer::new(scope, idx as i32);
            let Some(func) = v8::FunctionTemplate::builder(tool_callback)
                .data(data.into())
                .build(scope)
                .get_function(scope)
            else {
                return throw_error(scope, "create tool fn");
            };
            let _ = obj.create_data_property(scope, k.into(), func.into());
        }
        return retval.set(obj.into());
    }
    let Some(v) = host_bridge::serialize_all_tools(&tools)
        .ok()
        .and_then(|s| raw_json_to_v8(scope, &s))
    else {
        return throw_error(scope, "failed to construct ALL_TOOLS");
    };
    fn freeze_array(
        scope: &mut v8::PinScope<'_, '_>,
        arr: v8::Local<'_, v8::Array>,
        pk: Option<v8::Local<'_, v8::String>>,
    ) {
        for i in 0..arr.length() {
            let Some(el) = arr
                .get_index(scope, i)
                .and_then(|x| v8::Local::<v8::Object>::try_from(x).ok())
            else {
                continue;
            };
            if let Some(p_arr) = pk
                .and_then(|k| el.get(scope, k.into()))
                .and_then(|pv| v8::Local::<v8::Array>::try_from(pv).ok())
            {
                freeze_array(scope, p_arr, None);
            }
            let _ = el.set_integrity_level(scope, v8::IntegrityLevel::Frozen);
        }
        let _ = arr.set_integrity_level(scope, v8::IntegrityLevel::Frozen);
    }
    if let Ok(arr) = v8::Local::<v8::Array>::try_from(v) {
        let pk = v8::String::new(scope, "params");
        freeze_array(scope, arr, pk);
    }
    retval.set(v);
}

fn make_cell_origin<'s>(scope: &v8::PinScope<'s, '_>) -> Result<v8::ScriptOrigin<'s>, String> {
    let name = v8::String::new(scope, "exec_main.mjs").ok_or("alloc origin")?;
    Ok(v8::ScriptOrigin::new(
        scope,
        name.into(),
        0,
        0,
        true,
        0,
        None,
        true,
        false,
        false,
        None,
    ))
}

fn compile_js_candidates<'s>(
    scope: &mut v8::PinScope<'s, '_>,
    source_text: &str,
) -> Result<Option<v8::Local<'s, v8::Script>>, String> {
    for candidate in [
        wrap_cell_expression_fn(source_text),
        crate::code_mode::common::wrap_cell_tail_return_fn(source_text),
    ]
    .into_iter()
    .flatten()
    {
        tc!(immut tc = scope);
        if let Some(src) = v8::String::new(&tc, &format!("{candidate}()")) {
            let origin = make_cell_origin(&tc)?;
            if let Some(script) = v8::Script::compile(&tc, src, Some(&origin)) {
                return Ok(Some(script));
            }
        }
        if tc.has_terminated() || !tc.can_continue() {
            return Err(host_bridge::TERMINATED_ERROR_TEXT.to_string());
        }
    }
    Ok(None)
}

fn compile_cell_script<'s>(
    scope: &mut v8::PinScope<'s, '_>,
    source_text: &str,
) -> Result<v8::Local<'s, v8::Script>, String> {
    if let Some(script) = compile_js_candidates(scope, source_text)? {
        return Ok(script);
    }
    let first_err = {
        tc!(tc = scope);
        let src = v8::String::new(&tc, &format!("{}()", wrap_cell_statement_fn(source_text)))
            .ok_or("failed to allocate script source")?;
        let origin = make_cell_origin(&tc)?;
        if let Some(script) = v8::Script::compile(&tc, src, Some(&origin)) {
            return Ok(script);
        }
        let loc = tc.message().and_then(|msg| {
            let line = msg.get_line_number(&tc)?;
            let col = Some(msg.get_start_column().saturating_add(1));
            Some((line, col))
        });
        let base = extract_catch!(tc);
        (base, loc)
    };

    // Fallback on SyntaxError only: strip TypeScript type annotations via 0-offset space masking
    // so valid JS pays zero overhead and line/column numbers stay untouched.
    if first_err.0.contains("SyntaxError")
        && let Some(stripped) = crate::code_mode::common::strip_typescript_annotations(source_text)
    {
        if let Some(script) = compile_js_candidates(scope, &stripped)? {
            return Ok(script);
        }
        tc!(immut tc = scope);
        if let Some(src) = v8::String::new(&tc, &format!("{}()", wrap_cell_statement_fn(&stripped)))
        {
            let origin = make_cell_origin(&tc)?;
            if let Some(script) = v8::Script::compile(&tc, src, Some(&origin)) {
                return Ok(script);
            }
        }
    }

    let (base, loc) = first_err;
    if base.contains("SyntaxError")
        && let Some((line, col)) = loc
    {
        Err(crate::code_mode::common::format_syntax_error_with_location(
            &base,
            source_text,
            line,
            col,
        ))
    } else {
        Err(base)
    }
}

pub(super) fn evaluate_main_script(
    scope: &mut v8::PinScope<'_, '_>,
    source_text: &str,
) -> Result<Option<v8::Global<v8::Promise>>, String> {
    let script = compile_cell_script(scope, source_text)?;
    tc!(tc = scope);
    let result = script.run(&tc).ok_or_else(|| extract_catch!(tc))?;
    tc.perform_microtask_checkpoint();
    if tc.has_terminated() || !tc.can_continue() {
        return Err(host_bridge::TERMINATED_ERROR_TEXT.to_string());
    }
    if result.is_promise() {
        let promise = v8::Local::<v8::Promise>::try_from(result)
            .map_err(|_| "failed to read module promise".to_string())?;
        Ok(Some(v8::Global::new(&tc, promise)))
    } else {
        Ok(None)
    }
}

pub(super) fn completion_state(
    scope: &mut v8::PinScope<'_, '_>,
    pending_promise: Option<&v8::Global<v8::Promise>>,
    emit_return_fn: &v8::Global<v8::Function>,
) -> CompletionState {
    if let Some(state) = scope.get_slot::<RuntimeState>() {
        if state.host.exit_requested {
            return CompletionState::Completed { error_text: None };
        }
        if state.oom_flag.load(Ordering::Acquire) {
            return CompletionState::Completed {
                error_text: Some(host_bridge::OOM_ERROR_TEXT.to_string()),
            };
        }
    }
    if scope.is_execution_terminating() {
        return CompletionState::Completed {
            error_text: Some(host_bridge::TERMINATED_ERROR_TEXT.to_string()),
        };
    }
    let Some(p) = pending_promise else {
        let error_text = scope
            .get_slot_mut::<RuntimeState>()
            .and_then(|s| s.unhandled_rejections.take_error());
        return CompletionState::Completed { error_text };
    };
    let promise = v8::Local::new(scope, p);
    match promise.state() {
        v8::PromiseState::Pending => CompletionState::Pending,
        v8::PromiseState::Rejected => CompletionState::Completed {
            error_text: Some(value_to_error_text(scope, promise.result(scope))),
        },
        v8::PromiseState::Fulfilled => {
            if let Some(err) = scope
                .get_slot_mut::<RuntimeState>()
                .and_then(|s| s.unhandled_rejections.take_error())
            {
                return CompletionState::Completed {
                    error_text: Some(err),
                };
            }
            let val = promise.result(scope);
            if !val.is_undefined() {
                tc!(tc = scope);
                let emit_fn = v8::Local::new(&tc, emit_return_fn);
                let recv = v8::undefined(&tc).into();
                let _ = emit_fn.call(&tc, recv, &[val]);
                if tc.has_terminated() || !tc.can_continue() {
                    let error_text = (!is_exit_requested(&tc))
                        .then(|| host_bridge::TERMINATED_ERROR_TEXT.to_string());
                    return CompletionState::Completed { error_text };
                }
                if tc.has_caught() {
                    return CompletionState::Completed {
                        error_text: Some(extract_catch!(tc)),
                    };
                }
            }
            CompletionState::Completed { error_text: None }
        }
    }
}

pub(super) fn resolve_tool(
    scope: &mut v8::PinScope<'_, '_>,
    id: &str,
    response: Result<Box<RawValue>, (String, Option<String>, Option<String>)>,
) -> Result<(), String> {
    let resolver = scope
        .get_slot_mut::<RuntimeState>()
        .and_then(|s| {
            let (resolver, input_bytes) = s.pending_tool_calls.remove(id)?;
            s.host.release_tool_input_bytes(input_bytes);
            Some(resolver)
        })
        .ok_or_else(|| format!("unknown tool call `{id}`"))?;
    tc!(tc = scope);
    let resolver = v8::Local::new(&tc, &resolver);
    match response {
        Ok(val) => {
            let v = raw_json_to_v8(&mut tc, val.get())
                .ok_or_else(|| "failed to serialize tool response into V8".to_string())?;
            resolver.resolve(&tc, v);
        }
        Err((msg, code, recovery)) => {
            let s = v8::String::new(&tc, &msg).ok_or("alloc error msg")?;
            let err = v8::Exception::error(&tc, s);
            if let Ok(obj) = v8::Local::<v8::Object>::try_from(err) {
                for (name, val) in [("code", code), ("recovery", recovery)] {
                    if let Some(val) = val
                        && let (Some(k), Some(v)) =
                            (v8::String::new(&tc, name), v8::String::new(&tc, &val))
                    {
                        let _ = obj.create_data_property(&tc, k.into(), v.into());
                    }
                }
            }
            resolver.reject(&tc, err);
        }
    }
    if tc.has_caught() || tc.has_terminated() {
        return Err(extract_catch!(tc));
    }
    Ok(())
}

v8_cb!(mark_call_form_callback(scope, args, _retval) {
    let is_pos = args.get(0).boolean_value(scope);
    if let Some(state) = scope.get_slot_mut::<RuntimeState>() {
        state.host.next_call_positional = is_pos;
    }
});

v8_cb!(tool_callback(scope, args, mut retval) {
    let Some(idx) = args
        .data()
        .int32_value(scope)
        .and_then(|i| usize::try_from(i).ok())
    else {
        return throw_error(scope, "invalid tool callback index");
    };
    if is_exit_requested(scope) {
        if let Some(p) = pending_promise_obj(scope) {
            retval.set(p);
        }
        return;
    }
    let (input, input_bytes) = match v8_to_raw_json(scope, args.get(0), MAX_TOOL_INPUT_BYTES) {
        Ok(Some(pair)) => pair,
        Ok(None) if args.length() == 0 || args.get(0).is_undefined() => {
            let raw = empty_raw_object();
            let len = raw.get().len();
            (raw, len)
        }
        Ok(None) => return throw_error(scope, "tool argument must be JSON-serializable"),
        Err(e) => return throw_error(scope, &e),
    };
    if scope.is_execution_terminating() {
        return;
    }
    if is_exit_requested(scope) {
        if let Some(p) = pending_promise_obj(scope) {
            retval.set(p);
        }
        return;
    }
    let Some(resolver) = v8::PromiseResolver::new(scope) else {
        return throw_error(scope, "failed to create promise");
    };
    let promise = resolver.get_promise(scope);
    let global_resolver = v8::Global::new(scope, resolver);
    let Some(state) = scope.get_slot_mut::<RuntimeState>() else {
        return throw_error(scope, "runtime state unavailable");
    };
    match state.host.check_and_reserve_tool_call(idx, input_bytes) {
        Ok((id, op_name)) => {
            state.pending_tool_calls.insert(id.clone(), (global_resolver, input_bytes));
            state.host.send_tool_call(id, op_name, input, input_bytes);
            retval.set(promise.into());
        }
        Err(e) => throw_error(scope, &e),
    }
});

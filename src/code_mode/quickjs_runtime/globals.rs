use super::convert::{
    get_qjs_string_prop, parse_qjs_image_object, qjs_string_bounded, qjs_string_to_lossy_truncated,
    qjs_string_utf16_len, qjs_to_raw_json, value_to_js_string,
};
use super::*;

fn install_output_globals<'js>(
    ctx: &Ctx<'js>,
    global: &Object<'js>,
    state: &Rc<RefCell<QjsState<'js>>>,
) -> rquickjs::Result<()> {
    {
        let st = Rc::clone(state);
        let f = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, args: Rest<Value<'js>>| -> rquickjs::Result<()> {
                let Some(remain) = st.borrow_mut().host.take_text_budget() else {
                    return Ok(());
                };
                let val = args
                    .0
                    .into_iter()
                    .next()
                    .unwrap_or_else(|| Value::new_undefined(ctx.clone()));
                if val.is_undefined()
                    || val.is_null()
                    || val.is_bool()
                    || val.is_number()
                    || val.is_big_int()
                    || val.is_string()
                {
                    let (kept, cut) = value_to_js_string(&ctx, &val, remain)
                        .unwrap_or_else(|| (String::new(), false));
                    st.borrow_mut().host.emit_text(kept, cut);
                    return Ok(());
                }
                match ctx.json_stringify(val.clone()) {
                    Ok(Some(js_s)) => {
                        let (kept, cut) = qjs_string_to_lossy_truncated(&js_s, remain)?;
                        st.borrow_mut().host.emit_text(kept, cut);
                        Ok(())
                    }
                    Ok(None) => {
                        let (kept, cut) = value_to_js_string(&ctx, &val, remain)
                            .unwrap_or_else(|| truncate_utf8("[object Object]", remain));
                        st.borrow_mut().host.emit_text(kept, cut);
                        Ok(())
                    }
                    Err(QjsError::Exception) => {
                        {
                            let s = st.borrow();
                            if s.host.exit_requested || s.host.is_terminated() {
                                return Err(QjsError::Exception);
                            }
                        }
                        let exc = ctx.catch();
                        if exc.is_uncatchable_error() {
                            return Err(ctx.throw(exc));
                        }
                        let (kept, cut) = value_to_js_string(&ctx, &val, remain)
                            .unwrap_or_else(|| truncate_utf8("[object Object]", remain));
                        st.borrow_mut().host.emit_text(kept, cut);
                        Ok(())
                    }
                    Err(e) => Err(e),
                }
            },
        )?;
        global.set("text", f)?;
    }

    {
        let st = Rc::clone(state);
        let f = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, args: Rest<Value<'js>>| -> rquickjs::Result<()> {
                let Some(raw) = args.0.into_iter().next() else {
                    return Err(Exception::throw_type(&ctx, CONTENT_ARG_ERROR));
                };
                if raw.is_array() || raw.is_null() || !raw.is_object() {
                    return Err(Exception::throw_type(&ctx, CONTENT_OBJECT_ERROR));
                }
                let obj = raw
                    .into_object()
                    .ok_or_else(|| Exception::throw_type(&ctx, CONTENT_OBJECT_ERROR))?;
                let kind = get_qjs_string_prop(&ctx, &obj, "type", 64)?.unwrap_or_default();
                match kind.as_str() {
                    "text" => {
                        let Some(remain) = st.borrow_mut().host.take_text_budget() else {
                            return Ok(());
                        };
                        let tv: Value<'js> = obj.get("text")?;
                        let Some(s) = tv.as_string() else {
                            return Err(Exception::throw_type(&ctx, CONTENT_TEXT_ERROR));
                        };
                        let (kept, cut) = qjs_string_to_lossy_truncated(s, remain)?;
                        st.borrow_mut().host.emit_text(kept, cut);
                        Ok(())
                    }
                    "image" => {
                        let item = parse_qjs_image_object(&ctx, &obj)?;
                        st.borrow_mut().host.emit_image(item);
                        Ok(())
                    }
                    other => Err(Exception::throw_type(
                        &ctx,
                        &host_bridge::format_content_block_error(other),
                    )),
                }
            },
        )?;
        global.set("content", f)?;
    }

    {
        let st = Rc::clone(state);
        let f = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, args: Rest<Value<'js>>| -> rquickjs::Result<()> {
                let Some(val) = args.0.into_iter().next() else {
                    return Err(Exception::throw_type(&ctx, IMAGE_ARG_ERROR));
                };
                let item = if let Some(s) = val.as_string() {
                    let uri = qjs_string_bounded(
                        &ctx,
                        s,
                        MAX_SINGLE_IMAGE_B64_BYTES + 64,
                        IMAGE_PAYLOAD_LIMIT_ERROR,
                    )?;
                    parse_data_uri(&uri).map_err(|e| Exception::throw_type(&ctx, &e))?
                } else if val.is_object() && !val.is_null() && !val.is_array() {
                    let obj = val.into_object().expect("object");
                    parse_qjs_image_object(&ctx, &obj)?
                } else {
                    return Err(Exception::throw_type(&ctx, IMAGE_TYPE_ERROR));
                };
                st.borrow_mut().host.emit_image(item);
                Ok(())
            },
        )?;
        global.set("image", f)?;
    }

    Ok(())
}

fn install_store_globals<'js>(
    ctx: &Ctx<'js>,
    global: &Object<'js>,
    state: &Rc<RefCell<QjsState<'js>>>,
) -> rquickjs::Result<()> {
    {
        let st = Rc::clone(state);
        let f = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, args: Rest<Value<'js>>| -> rquickjs::Result<()> {
                let mut it = args.0.into_iter();
                let key_val = it
                    .next()
                    .unwrap_or_else(|| Value::new_undefined(ctx.clone()));
                let key_str = Coerced::<rquickjs::String<'js>>::from_js(&ctx, key_val)?.0;
                let key = qjs_string_bounded(
                    &ctx,
                    &key_str,
                    MAX_STORE_KEY_BYTES,
                    &host_bridge::store_key_too_long_error(),
                )?;
                let val = it
                    .next()
                    .unwrap_or_else(|| Value::new_undefined(ctx.clone()));
                if val.is_undefined() {
                    let mut s = st.borrow_mut();
                    if !s.host.exit_requested {
                        s.host.delete_stored(key);
                    }
                    return Ok(());
                }
                let Some((raw_val, val_bytes)) =
                    qjs_to_raw_json(&ctx, val, MAX_STORED_VALUE_BYTES)?
                else {
                    return Err(Exception::throw_type(
                        &ctx,
                        &host_bridge::unserializable_store_error(&key),
                    ));
                };
                let mut s = st.borrow_mut();
                if s.host.exit_requested {
                    return Ok(());
                }
                s.host
                    .put_stored(key, raw_val, val_bytes)
                    .map_err(|e| Exception::throw_type(&ctx, &e))
            },
        )?;
        global.set("store", f)?;
    }

    {
        let st = Rc::clone(state);
        let f = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, args: Rest<Value<'js>>| -> rquickjs::Result<Value<'js>> {
                let key_val = args
                    .0
                    .into_iter()
                    .next()
                    .unwrap_or_else(|| Value::new_undefined(ctx.clone()));
                let key_str = Coerced::<rquickjs::String<'js>>::from_js(&ctx, key_val)?.0;
                if let Some(utf16_len) = qjs_string_utf16_len(&ctx, &key_str)
                    && utf16_len > MAX_STORE_KEY_BYTES
                {
                    return Ok(Value::new_undefined(ctx));
                }
                let key_cstr = key_str.to_cstring()?;
                let key_bytes = key_cstr.as_bytes();
                if key_bytes.len() > MAX_STORE_KEY_BYTES {
                    return Ok(Value::new_undefined(ctx));
                }
                let key = String::from_utf8_lossy(key_bytes).into_owned();
                match st.borrow().host.load_stored(&key) {
                    Some(v) => ctx.json_parse(v.get()),
                    None => Ok(Value::new_undefined(ctx)),
                }
            },
        )?;
        global.set("load", f)?;
    }

    {
        let st = Rc::clone(state);
        let f = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>| -> rquickjs::Result<Array<'js>> {
                let keys = st.borrow().host.sorted_store_keys();
                let arr = Array::new(ctx)?;
                for (i, k) in keys.into_iter().enumerate() {
                    arr.set(i, k)?;
                }
                Ok(arr)
            },
        )?;
        global.set("store_keys", f)?;
    }

    Ok(())
}

fn install_control_and_timer_globals<'js>(
    ctx: &Ctx<'js>,
    global: &Object<'js>,
    state: &Rc<RefCell<QjsState<'js>>>,
) -> rquickjs::Result<()> {
    {
        let st = Rc::clone(state);
        let f = Function::new(ctx.clone(), move || {
            st.borrow_mut().host.request_yield();
        })?;
        global.set("yield_control", f)?;
    }

    {
        let st = Rc::clone(state);
        let f = Function::new(ctx.clone(), move |ctx: Ctx<'js>| -> rquickjs::Result<()> {
            {
                let mut s = st.borrow_mut();
                s.host.exit_requested = true;
                s.exit_flag.store(true, Ordering::SeqCst);
            }
            if let Ok(exc) = Exception::from_message(ctx.clone(), "exit") {
                let val = exc.into_object().into_value();
                unsafe {
                    rquickjs::qjs::JS_SetUncatchableError(ctx.as_raw().as_ptr(), val.as_raw());
                }
                Err(ctx.throw(val))
            } else {
                Err(Exception::throw_internal(&ctx, "exit"))
            }
        })?;
        global.set("exit", f)?;
    }

    {
        let st = Rc::clone(state);
        let f = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, args: Rest<Value<'js>>| -> rquickjs::Result<f64> {
                let mut it = args.0.into_iter();
                let Some(cb) = it.next().and_then(Value::into_function) else {
                    return Err(Exception::throw_type(&ctx, SET_TIMEOUT_CALLBACK_ERROR));
                };
                let delay_ms = match it.next() {
                    Some(v) if !v.is_undefined() => {
                        host_bridge::clamp_timeout_delay_ms(Coerced::<f64>::from_js(&ctx, v)?.0)
                    }
                    _ => 0,
                };
                let mut s = st.borrow_mut();
                if s.host.exit_requested {
                    return Ok(0.0);
                }
                let pending_len = s.pending_timeouts.len();
                let id = s
                    .host
                    .schedule_timeout(pending_len, delay_ms)
                    .map_err(|e| Exception::throw_type(&ctx, &e))?;
                s.pending_timeouts.insert(id, cb);
                Ok(id as f64)
            },
        )?;
        global.set("setTimeout", f)?;
    }

    {
        let st = Rc::clone(state);
        let f = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, args: Rest<Value<'js>>| -> rquickjs::Result<()> {
                if let Some(v) = args.0.into_iter().next()
                    && !v.is_null()
                    && !v.is_undefined()
                    && let Some(id) =
                        host_bridge::parse_timeout_id(Coerced::<f64>::from_js(&ctx, v)?.0)
                {
                    st.borrow_mut().pending_timeouts.remove(&id);
                }
                Ok(())
            },
        )?;
        global.set("clearTimeout", f)?;
    }

    {
        let st = Rc::clone(state);
        let perf = Object::new(ctx.clone())?;
        let now_fn = Function::new(ctx.clone(), move || -> f64 {
            st.borrow().host.elapsed_ms()
        })?;
        perf.set("now", now_fn)?;
        let freeze: Function<'js> = ctx.eval("Object.freeze")?;
        let frozen_perf: Value<'js> = freeze.call((perf,))?;
        global.set("performance", frozen_perf)?;
    }

    Ok(())
}

fn install_tools_globals<'js>(
    ctx: &Ctx<'js>,
    global: &Object<'js>,
    state: &Rc<RefCell<QjsState<'js>>>,
    enabled: &Arc<Vec<ToolSpecEntry>>,
    all_tools_json: &str,
) -> rquickjs::Result<()> {
    let tools_obj = Object::new(ctx.clone())?;
    for (idx, spec) in enabled.iter().enumerate() {
        let st = Rc::clone(state);
        let tool_fn = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, args: Rest<Value<'js>>| -> rquickjs::Result<Value<'js>> {
                if st.borrow().host.exit_requested {
                    let (promise, _, _) = ctx.promise()?;
                    return promise.into_js(&ctx);
                }
                let (input, input_bytes) = match args.0.into_iter().next() {
                    Some(v) if !v.is_undefined() => {
                        match qjs_to_raw_json(&ctx, v, MAX_TOOL_INPUT_BYTES)? {
                            Some(pair) => pair,
                            None => (empty_raw_object(), 2),
                        }
                    }
                    _ => (empty_raw_object(), 2),
                };
                let (promise, resolve, reject) = ctx.promise()?;
                let mut s = st.borrow_mut();
                if s.host.exit_requested {
                    return promise.into_js(&ctx);
                }
                let (id, op_name) = s
                    .host
                    .check_and_reserve_tool_call(idx, input_bytes)
                    .map_err(|e| Exception::throw_type(&ctx, &e))?;
                s.pending_tool_calls
                    .insert(id.clone(), (resolve, reject, input_bytes));
                s.host.send_tool_call(id, op_name, input, input_bytes);
                promise.into_js(&ctx)
            },
        )?;
        tools_obj.set(spec.js_name.as_str(), tool_fn)?;
    }
    global.set("tools", tools_obj)?;

    let js_arr = ctx.json_parse(all_tools_json)?;
    let freeze: Function<'js> = ctx.eval("Object.freeze")?;
    if let Some(arr) = js_arr.as_array() {
        for item in arr.iter::<Value<'js>>().flatten() {
            if let Some(obj) = item.as_object() {
                if let Ok(params) = obj.get::<_, Value<'js>>("params")
                    && let Some(p_arr) = params.as_array()
                {
                    for pair in p_arr.iter::<Value<'js>>().flatten() {
                        if pair.is_object() {
                            let _ = freeze.call::<_, Value<'js>>((pair,));
                        }
                    }
                    let _ = freeze.call::<_, Value<'js>>((params,));
                }
                let _ = freeze.call::<_, Value<'js>>((item,));
            }
        }
    }
    let frozen_all_tools: Value<'js> = freeze.call((js_arr,))?;
    global.prop("ALL_TOOLS", Property::from(frozen_all_tools).enumerable())?;
    Ok(())
}

pub(super) fn install_globals<'js>(
    ctx: &Ctx<'js>,
    state: &Rc<RefCell<QjsState<'js>>>,
    inputs: &[(String, String)],
    tool_surface: crate::types::ToolSurface,
) -> Result<Function<'js>, String> {
    let global = ctx.globals();
    for forbidden in FORBIDDEN_GLOBALS {
        let _ = global.remove(*forbidden);
    }

    let enabled = Arc::clone(&state.borrow().host.enabled_tools);
    let all_tools_json = host_bridge::serialize_all_tools(&enabled)?;

    (move || -> rquickjs::Result<Function<'js>> {
        install_output_globals(ctx, &global, state)?;
        install_store_globals(ctx, &global, state)?;
        install_control_and_timer_globals(ctx, &global, state)?;
        install_tools_globals(ctx, &global, state, &enabled, &all_tools_json)?;

        let hooks: Object<'js> = ctx.eval(crate::code_mode::js::HELPERS_JS)?;
        let install_inputs_fn: Function<'js> = hooks.get("installInputs")?;
        let wrap_tools_fn: Function<'js> = hooks.get("wrapTools")?;
        let emit_return_fn: Function<'js> = hooks.get("emitReturnValue")?;

        let mutating_arr = Array::new(ctx.clone())?;
        for (i, name) in host_bridge::non_read_only_js_tools()
            .into_iter()
            .enumerate()
        {
            mutating_arr.set(i, name)?;
        }
        wrap_tools_fn.call::<_, ()>((mutating_arr, tool_surface.as_str()))?;

        let raw_inputs = Object::new_proto(ctx.clone(), None)?;
        for (k, v) in inputs {
            raw_inputs.set(k.as_str(), v.as_str())?;
        }
        install_inputs_fn.call::<_, ()>((raw_inputs,))?;
        Ok(emit_return_fn)
    })()
    .map_err(|e| format_qjs_err(ctx, e))
}

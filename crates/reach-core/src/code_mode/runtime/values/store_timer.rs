use super::*;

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

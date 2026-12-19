//! In-process QuickJS-NG (`rquickjs`) Code Mode runtime.
//!
//! Default JS engine for Reach:
//! - ~1 ms cold start, ~2-4 MB per active cell, 0 MB idle, zero subprocess/conhost overhead.
//! - Hard 64 MiB per-cell memory limit (`Runtime::set_memory_limit`) and 512 KiB stack cap —
//!   oversized allocations fail cleanly inside the cell without aborting the host daemon.
//! - Runs each cell on its own dedicated OS thread with an interrupt handler wired to cell
//!   termination / `exit()`, static & dynamic `import` denied via `DenyResolver`/`DenyLoader`,
//!   and full API/quota parity with the optional V8 backend.
use super::common::*;
use super::host_bridge::{
    self, CONTENT_ARG_ERROR, CONTENT_OBJECT_ERROR, CONTENT_TEXT_ERROR, CellHostState,
    FORBIDDEN_GLOBALS, IMAGE_ARG_ERROR, IMAGE_PAYLOAD_LIMIT_ERROR, IMAGE_TYPE_ERROR,
    OOM_ERROR_TEXT, SET_TIMEOUT_CALLBACK_ERROR, TERMINATED_ERROR_TEXT, TOP_LEVEL_AWAIT_ERROR_TEXT,
};
use super::schema::ToolSpecEntry;
use rquickjs::{
    Array, Coerced, Context, Ctx, Error as QjsError, Exception, FromJs, Function, IntoJs, Module,
    Object, Runtime, Value,
    function::Rest,
    loader::{ImportAttributes, Loader, Resolver},
    object::Property,
    promise::PromiseState,
};
use serde_json::value::RawValue;
use std::{
    cell::RefCell,
    collections::HashMap,
    panic::{AssertUnwindSafe, catch_unwind},
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc as std_mpsc,
    },
};
use tokio::sync::mpsc as tokio_mpsc;

const QUICKJS_MEMORY_LIMIT_BYTES: usize = 64 * 1024 * 1024;
const QUICKJS_MAX_STACK_BYTES: usize = 512 * 1024;

struct DenyResolver;
impl Resolver for DenyResolver {
    fn resolve<'js>(
        &mut self,
        ctx: &Ctx<'js>,
        _base: &str,
        name: &str,
        _attributes: Option<ImportAttributes<'js>>,
    ) -> rquickjs::Result<String> {
        Err(Exception::throw_type(
            ctx,
            &host_bridge::unsupported_import_error(name),
        ))
    }
}

struct DenyLoader;
impl Loader for DenyLoader {
    fn load<'js>(
        &mut self,
        ctx: &Ctx<'js>,
        name: &str,
        _attributes: Option<ImportAttributes<'js>>,
    ) -> rquickjs::Result<Module<'js, rquickjs::module::Declared>> {
        Err(Exception::throw_type(
            ctx,
            &host_bridge::unsupported_import_error(name),
        ))
    }
}

struct QjsState<'js> {
    host: CellHostState,
    pending_tool_calls: HashMap<String, (Function<'js>, Function<'js>, usize)>,
    pending_timeouts: HashMap<u64, Function<'js>>,
    exit_flag: Arc<AtomicBool>,
    unhandled_rejections: Rc<RefCell<UnhandledRejections>>,
}

impl<'js> QjsState<'js> {
    fn clear_js_handles(&mut self) {
        self.pending_tool_calls.clear();
        self.pending_timeouts.clear();
    }

    fn pop_due_timeout(&mut self, now: std::time::Instant) -> Option<Function<'js>> {
        let pending = &self.pending_timeouts;
        let id = self
            .host
            .pop_due_timer(now, |id| pending.contains_key(&id))?;
        self.pending_timeouts.remove(&id)
    }

    fn next_timeout_deadline(&mut self) -> Option<std::time::Instant> {
        let pending = &self.pending_timeouts;
        self.host
            .next_timer_deadline(|id| pending.contains_key(&id))
    }

    fn send_result(&mut self, error_text: Option<String>) {
        self.host.send_result(error_text, false);
    }
}

pub(crate) fn spawn_runtime(
    spec: RuntimeSpec,
    terminated_flag: Arc<AtomicBool>,
    yield_queued: Arc<AtomicBool>,
    event_tx: tokio_mpsc::UnboundedSender<RuntimeEvent>,
) -> Result<RuntimeSender, String> {
    let (command_tx, command_rx) = std_mpsc::channel::<RuntimeCommand>();
    let interrupt = Arc::new(AtomicBool::new(false));
    let interrupt_for_thread = Arc::clone(&interrupt);
    let panic_tx = event_tx.clone();

    std::thread::Builder::new()
        .name("reach-qjs-cell".to_string())
        .stack_size(4 * 1024 * 1024)
        .spawn(move || {
            let res = catch_unwind(AssertUnwindSafe(|| {
                run_quickjs_cell(
                    spec,
                    terminated_flag,
                    interrupt_for_thread,
                    yield_queued,
                    command_rx,
                    EventSink::Channel(event_tx),
                );
            }));
            if res.is_err() {
                let _ = panic_tx.send(RuntimeEvent::ThreadPanicked);
            }
        })
        .map_err(|e| format!("failed to spawn QuickJS worker thread: {e}"))?;

    Ok(RuntimeSender::QuickJs {
        tx: command_tx,
        interrupt,
    })
}

fn run_quickjs_cell(
    spec: RuntimeSpec,
    terminated_flag: Arc<AtomicBool>,
    interrupt_flag: Arc<AtomicBool>,
    yield_queued: Arc<AtomicBool>,
    command_rx: std_mpsc::Receiver<RuntimeCommand>,
    mut event_sink: EventSink,
) {
    let rt = match Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            event_sink.send(RuntimeEvent::WorkerFailed(format!(
                "QuickJS runtime init failed: {e}"
            )));
            return;
        }
    };
    rt.set_memory_limit(QUICKJS_MEMORY_LIMIT_BYTES);
    rt.set_max_stack_size(QUICKJS_MAX_STACK_BYTES);
    rt.set_loader(DenyResolver, DenyLoader);

    let unhandled_rejections = Rc::new(RefCell::new(UnhandledRejections::default()));
    {
        let tracker_ref = Rc::clone(&unhandled_rejections);
        rt.set_host_promise_rejection_tracker(Some(Box::new(
            move |ctx, promise, reason, is_handled| {
                let key =
                    unsafe { rquickjs::qjs::JS_VALUE_GET_PTR(promise.as_raw()) } as usize as u64;
                if is_handled {
                    if let Ok(mut ur) = tracker_ref.try_borrow_mut() {
                        ur.mark_handled(key);
                    }
                } else {
                    let needs_message = tracker_ref
                        .try_borrow_mut()
                        .is_ok_and(|mut ur| ur.record_pending(key));
                    if needs_message {
                        let msg = format_exception_value(&ctx, reason);
                        if let Ok(mut ur) = tracker_ref.try_borrow_mut() {
                            ur.set_message(key, msg);
                        }
                    }
                }
            },
        )));
    }

    let exit_flag = Arc::new(AtomicBool::new(false));
    {
        let term = Arc::clone(&terminated_flag);
        let int = Arc::clone(&interrupt_flag);
        let ex = Arc::clone(&exit_flag);
        rt.set_interrupt_handler(Some(Box::new(move || {
            term.load(Ordering::Acquire)
                || int.load(Ordering::Acquire)
                || ex.load(Ordering::Acquire)
        })));
    }

    let context = match Context::full(&rt) {
        Ok(c) => c,
        Err(e) => {
            event_sink.send(RuntimeEvent::WorkerFailed(format!(
                "QuickJS context init failed: {e}"
            )));
            return;
        }
    };

    context.with(|ctx| {
        let host = CellHostState::new(
            spec.enabled_tools,
            spec.stored_values,
            event_sink,
            Arc::clone(&terminated_flag),
            Some(yield_queued),
        );
        let state = Rc::new(RefCell::new(QjsState {
            host,
            pending_tool_calls: HashMap::new(),
            pending_timeouts: HashMap::new(),
            exit_flag: Arc::clone(&exit_flag),
            unhandled_rejections: Rc::clone(&unhandled_rejections),
        }));

        struct ClearHandlesGuard<'a, 'js> {
            ctx: &'a Ctx<'js>,
            state: &'a Rc<RefCell<QjsState<'js>>>,
        }
        impl Drop for ClearHandlesGuard<'_, '_> {
            fn drop(&mut self) {
                if let Ok(mut s) = self.state.try_borrow_mut() {
                    s.clear_js_handles();
                }
                let _ = self.ctx.catch();
            }
        }
        let _clear_guard = ClearHandlesGuard {
            ctx: &ctx,
            state: &state,
        };

        let emit_return_fn = match install_globals(&ctx, &state, &spec.inputs, spec.tool_surface) {
            Ok(f) => f,
            Err(err) => {
                state.borrow_mut().send_result(Some(err));
                return;
            }
        };

        drive_quickjs(&ctx, &state, &spec.source, &emit_return_fn, &command_rx);
    });
    rt.set_host_promise_rejection_tracker(None);
}

#[inline]
fn qjs_string_utf16_len<'js>(ctx: &Ctx<'js>, s: &rquickjs::String<'js>) -> Option<usize> {
    let mut len: i64 = 0;
    let rc = unsafe { rquickjs::qjs::JS_GetLength(ctx.as_raw().as_ptr(), s.as_raw(), &mut len) };
    if rc == 0 && len >= 0 {
        usize::try_from(len).ok()
    } else {
        None
    }
}

fn qjs_string_to_lossy_truncated<'js>(
    s: &rquickjs::String<'js>,
    max_bytes: usize,
) -> rquickjs::Result<(String, bool)> {
    if max_bytes == 0
        && let Some(len) = qjs_string_utf16_len(s.ctx(), s)
    {
        return Ok((String::new(), len > 0));
    }
    let cstr = s.clone().to_cstring()?;
    let bytes = cstr.as_bytes();
    if max_bytes == 0 {
        return Ok((String::new(), !bytes.is_empty()));
    }
    if bytes.len() <= max_bytes {
        return Ok((String::from_utf8_lossy(bytes).into_owned(), false));
    }
    let mut end = max_bytes;
    while end > 0 && (bytes[end] & 0xC0) == 0x80 {
        end -= 1;
    }
    let mut out = String::from_utf8_lossy(&bytes[..end]).into_owned();
    host_bridge::truncate_utf8_in_place(&mut out, max_bytes);
    Ok((out, true))
}

fn qjs_string_bounded<'js>(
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
/// Never calls `format_qjs_err` or `format_exception_value`; clears any secondary exception.
fn value_to_js_string<'js>(
    ctx: &Ctx<'js>,
    val: &Value<'js>,
    max_bytes: usize,
) -> Option<(String, bool)> {
    if let Some(s) = val.as_string() {
        return qjs_string_to_lossy_truncated(s, max_bytes)
            .ok()
            .or_else(|| {
                let _ = ctx.catch();
                None
            });
    }
    if val.is_undefined() {
        return Some(truncate_utf8("undefined", max_bytes));
    }
    if val.is_null() {
        return Some(truncate_utf8("null", max_bytes));
    }
    if let Some(b) = val.as_bool() {
        return Some(truncate_utf8(if b { "true" } else { "false" }, max_bytes));
    }
    if let Some(i) = val.as_int() {
        return Some(truncate_utf8(&i.to_string(), max_bytes));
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
        return Some(truncate_utf8(&s, max_bytes));
    }
    match Coerced::<rquickjs::String<'js>>::from_js(ctx, val.clone()) {
        Ok(coerced) => qjs_string_to_lossy_truncated(&coerced.0, max_bytes)
            .ok()
            .or_else(|| {
                let _ = ctx.catch();
                None
            }),
        Err(_) => {
            let _ = ctx.catch();
            None
        }
    }
}

fn format_js_exception<'js>(ctx: &Ctx<'js>, exc: &Exception<'js>) -> String {
    let get_str = |key: &str, max_bytes: usize| -> Option<String> {
        match exc.as_object().get::<_, Value<'js>>(key) {
            Ok(v) if !v.is_undefined() => value_to_js_string(ctx, &v, max_bytes).map(|(s, _)| s),
            Ok(_) => None,
            Err(_) => {
                let _ = ctx.catch();
                None
            }
        }
    };
    let name = get_str("name", 256).unwrap_or_else(|| "Error".to_string());
    let msg = get_str("message", MAX_ERROR_TEXT_BYTES).unwrap_or_default();
    let _ = ctx.catch();
    if host_bridge::is_oom_message(&msg) {
        return OOM_ERROR_TEXT.to_string();
    }
    if name == "InternalError" && msg.contains("interrupted") {
        return TERMINATED_ERROR_TEXT.to_string();
    }
    let header = host_bridge::format_js_error_header(&name, &msg);
    let stack = get_str("stack", MAX_ERROR_TEXT_BYTES);
    let _ = ctx.catch();
    let full = host_bridge::format_error_with_stack(&header, stack);
    truncate_utf8(&full, MAX_ERROR_TEXT_BYTES).0
}

fn format_exception_value<'js>(ctx: &Ctx<'js>, val: Value<'js>) -> String {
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
                    let header = value_to_js_string(ctx, &val, MAX_ERROR_TEXT_BYTES)
                        .map(|(s, _)| s)
                        .unwrap_or_default();
                    return host_bridge::finalize_error_text(
                        &host_bridge::format_error_with_stack(&header, Some(stack)),
                    );
                }
                let _ = ctx.catch();
            }
            Err(_) => {
                let _ = ctx.catch();
            }
        }
    }
    let raw = value_to_js_string(ctx, &val, MAX_ERROR_TEXT_BYTES)
        .map(|(s, _)| s)
        .unwrap_or_else(|| "JavaScript error".to_string());
    host_bridge::finalize_error_text(&raw)
}

fn format_qjs_err<'js>(ctx: &Ctx<'js>, err: QjsError) -> String {
    match err {
        QjsError::Allocation => OOM_ERROR_TEXT.to_string(),
        QjsError::Exception => {
            let val = ctx.catch();
            format_exception_value(ctx, val)
        }
        other => host_bridge::finalize_error_text(&other.to_string()),
    }
}

fn qjs_to_raw_json<'js>(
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

fn get_qjs_string_prop<'js>(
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

fn parse_qjs_image_object<'js>(ctx: &Ctx<'js>, obj: &Object<'js>) -> Result<OutputItem, QjsError> {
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

fn install_globals<'js>(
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

        let hooks: Object<'js> = ctx.eval(super::js::HELPERS_JS)?;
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

fn check_stopped(state: &Rc<RefCell<QjsState<'_>>>) -> Option<Option<String>> {
    let s = state.borrow();
    if s.host.exit_requested {
        return Some(None);
    }
    if s.host.is_terminated() {
        return Some(Some(TERMINATED_ERROR_TEXT.to_string()));
    }
    None
}

fn check_module_done<'js>(
    ctx: &Ctx<'js>,
    state: &Rc<RefCell<QjsState<'js>>>,
    module_promise: &rquickjs::Promise<'js>,
    emit_return_fn: &Function<'js>,
) -> Option<Option<String>> {
    if let Some(res) = check_stopped(state) {
        return Some(res);
    }
    if let Err(job_err) = ctx.drain_jobs() {
        if let Some(res) = check_stopped(state) {
            return Some(res);
        }
        return Some(Some(match job_err.into_value(ctx) {
            Ok(exc) => format_exception_value(ctx, exc),
            Err(e) => format_qjs_err(ctx, e),
        }));
    }
    if let Some(res) = check_stopped(state) {
        return Some(res);
    }
    match module_promise.state() {
        PromiseState::Pending => None,
        PromiseState::Resolved => {
            let err = state
                .borrow()
                .unhandled_rejections
                .try_borrow_mut()
                .ok()
                .and_then(|mut ur| ur.take_error());
            if err.is_some() {
                return Some(err);
            }
            if let Some(Ok(val)) = module_promise.result::<Value<'js>>()
                && !val.is_undefined()
            {
                if let Err(call_err) = emit_return_fn.call::<_, ()>((val,)) {
                    if let Some(res) = check_stopped(state) {
                        return Some(res);
                    }
                    return Some(Some(format_qjs_err(ctx, call_err)));
                }
                if let Some(res) = check_stopped(state) {
                    return Some(res);
                }
            }
            Some(None)
        }
        PromiseState::Rejected => {
            if let Some(Err(QjsError::Exception)) = module_promise.result::<Value<'js>>() {
                let exc = ctx.catch();
                Some(Some(format_exception_value(ctx, exc)))
            } else {
                Some(Some("JavaScript module promise rejected".to_string()))
            }
        }
    }
}

fn resolve_tool<'js>(
    ctx: &Ctx<'js>,
    state: &Rc<RefCell<QjsState<'js>>>,
    id: &str,
    response: Result<Box<RawValue>, (String, Option<String>, Option<String>)>,
) -> Result<(), String> {
    let (resolve, reject) = {
        let mut s = state.borrow_mut();
        let Some((res, rej, bytes)) = s.pending_tool_calls.remove(id) else {
            return Err(format!("unknown tool call `{id}`"));
        };
        s.host.release_tool_input_bytes(bytes);
        (res, rej)
    };

    match response {
        Ok(raw) => {
            if raw.get().len() > MAX_TOOL_REPLY_BYTES {
                return Err("failed to serialize tool response into QuickJS".to_string());
            }
            let val = ctx
                .json_parse(raw.get())
                .map_err(|e| format_qjs_err(ctx, e))?;
            resolve
                .call::<_, ()>((val,))
                .map_err(|e| format_qjs_err(ctx, e))?;
        }
        Err((msg, code, recovery)) => {
            let exc =
                Exception::from_message(ctx.clone(), &msg).map_err(|e| format_qjs_err(ctx, e))?;
            let obj = exc.as_object();
            if let Some(c) = code {
                let _ = obj.prop(
                    "code",
                    Property::from(c).writable().enumerable().configurable(),
                );
            }
            if let Some(r) = recovery {
                let _ = obj.prop(
                    "recovery",
                    Property::from(r).writable().enumerable().configurable(),
                );
            }
            reject
                .call::<_, ()>((exc,))
                .map_err(|e| format_qjs_err(ctx, e))?;
        }
    }
    Ok(())
}

fn finish_with_qjs_err<'js>(ctx: &Ctx<'js>, state: &Rc<RefCell<QjsState<'js>>>, err: QjsError) {
    let err_text = if state.borrow().host.exit_requested {
        None
    } else {
        Some(format_qjs_err(ctx, err))
    };
    state.borrow_mut().send_result(err_text);
}

fn evaluate_cell_script<'js>(
    ctx: &Ctx<'js>,
    state: &Rc<RefCell<QjsState<'js>>>,
    source: &str,
) -> rquickjs::Result<rquickjs::Promise<'js>> {
    let mut compiled: Option<Function<'js>> = None;
    if let Some(expr_src) = wrap_cell_expression_fn(source) {
        match ctx.eval::<Function<'js>, _>(expr_src) {
            Ok(func) => compiled = Some(func),
            Err(QjsError::Allocation) => return Err(QjsError::Allocation),
            Err(err) => {
                if state.borrow().host.exit_requested || state.borrow().host.is_terminated() {
                    return Err(err);
                }
                let _ = ctx.catch();
            }
        }
    }
    let func = match compiled {
        Some(f) => f,
        None => ctx.eval::<Function<'js>, _>(wrap_cell_statement_fn(source))?,
    };
    func.call(())
}

fn drive_quickjs<'js>(
    ctx: &Ctx<'js>,
    state: &Rc<RefCell<QjsState<'js>>>,
    source: &str,
    emit_return_fn: &Function<'js>,
    command_rx: &std_mpsc::Receiver<RuntimeCommand>,
) {
    let module_promise = match evaluate_cell_script(ctx, state, source) {
        Ok(p) => p,
        Err(err) => {
            finish_with_qjs_err(ctx, state, err);
            return;
        }
    };

    if let Some(err_opt) = check_module_done(ctx, state, &module_promise, emit_return_fn) {
        state.borrow_mut().send_result(err_opt);
        return;
    }

    loop {
        loop {
            let Some(cb) = state
                .borrow_mut()
                .pop_due_timeout(std::time::Instant::now())
            else {
                break;
            };
            if state.borrow().host.is_terminated() {
                return;
            }
            state.borrow_mut().host.yield_sent_this_turn = false;
            if let Err(err) = cb.call::<_, ()>(()) {
                finish_with_qjs_err(ctx, state, err);
                return;
            }
            if let Some(err_opt) = check_module_done(ctx, state, &module_promise, emit_return_fn) {
                state.borrow_mut().send_result(err_opt);
                return;
            }
        }
        if state.borrow().host.is_terminated() {
            return;
        }

        let next_deadline = state.borrow_mut().next_timeout_deadline();
        if next_deadline.is_none() && state.borrow().pending_tool_calls.is_empty() {
            state
                .borrow_mut()
                .send_result(Some(TOP_LEVEL_AWAIT_ERROR_TEXT.to_string()));
            return;
        }
        let command = match next_deadline {
            Some(when) => {
                let wait = when.saturating_duration_since(std::time::Instant::now());
                match command_rx.recv_timeout(wait) {
                    Ok(c) => c,
                    Err(std_mpsc::RecvTimeoutError::Timeout) => continue,
                    Err(std_mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
            None => match command_rx.recv() {
                Ok(c) => c,
                Err(_) => break,
            },
        };
        if state.borrow().host.is_terminated() {
            break;
        }
        state.borrow_mut().host.yield_sent_this_turn = false;
        match command {
            RuntimeCommand::Terminate => break,
            RuntimeCommand::ToolResponse { id, value } => {
                state
                    .borrow_mut()
                    .host
                    .event_sink
                    .send(RuntimeEvent::ToolAck { id: id.clone() });
                if let Err(err) = resolve_tool(ctx, state, &id, Ok(value)) {
                    state.borrow_mut().send_result(Some(err));
                    return;
                }
            }
            RuntimeCommand::ToolError {
                id,
                error_text,
                code,
                recovery,
            } => {
                if let Err(err) = resolve_tool(ctx, state, &id, Err((error_text, code, recovery))) {
                    state.borrow_mut().send_result(Some(err));
                    return;
                }
            }
        }
        if let Some(err_opt) = check_module_done(ctx, state, &module_promise, emit_return_fn) {
            state.borrow_mut().send_result(err_opt);
            return;
        }
    }
}

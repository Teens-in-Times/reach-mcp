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
use super::schema::ToolSpecEntry;
use rquickjs::{
    Array, Coerced, Context, Ctx, Error as QjsError, Exception, FromJs, Function, IntoJs, Module,
    Object, Runtime, Value,
    function::Rest,
    loader::{ImportAttributes, Loader, Resolver},
    object::Property,
    promise::PromiseState,
};
use serde::Serialize;
use serde_json::value::RawValue;
use std::{
    cell::RefCell,
    cmp::Reverse,
    collections::{BinaryHeap, HashMap, HashSet},
    panic::{AssertUnwindSafe, catch_unwind},
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc as std_mpsc,
    },
    time::{Duration, Instant},
};
use tokio::sync::mpsc as tokio_mpsc;

const QUICKJS_MEMORY_LIMIT_BYTES: usize = 64 * 1024 * 1024;
const QUICKJS_MAX_STACK_BYTES: usize = 512 * 1024;
const OOM_ERROR_TEXT: &str = "JavaScript heap memory limit exceeded";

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
            &format!("Unsupported import in exec: {name}"),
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
            &format!("Unsupported import in exec: {name}"),
        ))
    }
}

struct QjsState<'js> {
    event_sink: EventSink,
    pending_tool_calls: HashMap<String, (Function<'js>, Function<'js>, usize)>,
    pending_tool_input_bytes: usize,
    pending_timeouts: HashMap<u64, Function<'js>>,
    timer_heap: BinaryHeap<Reverse<(Instant, u64)>>,
    initial_store_keys: HashSet<String>,
    stored_values: HashMap<String, (SharedRawJson, usize)>,
    stored_writes: HashMap<String, (Option<(SharedRawJson, usize)>, u64)>,
    stored_write_seq: u64,
    stored_total_bytes: usize,
    enabled_tools: Arc<Vec<ToolSpecEntry>>,
    next_tool_call_id: u64,
    total_tool_calls: usize,
    next_timeout_id: u64,
    total_timeouts: usize,
    emitted_items: usize,
    emitted_text_bytes: usize,
    emitted_images: usize,
    emitted_image_bytes: usize,
    truncation_notified: bool,
    exit_requested: bool,
    exit_flag: Arc<AtomicBool>,
    started_at: Instant,
    terminated_flag: Arc<AtomicBool>,
    yield_queued: Arc<AtomicBool>,
    yield_sent_this_turn: bool,
    unhandled_rejections: Rc<RefCell<UnhandledRejections>>,
}

impl<'js> QjsState<'js> {
    fn clear_js_handles(&mut self) {
        self.pending_tool_calls.clear();
        self.pending_timeouts.clear();
    }

    fn prune_cancelled_timers(&mut self) {
        while let Some(&Reverse((_, id))) = self.timer_heap.peek() {
            if self.pending_timeouts.contains_key(&id) {
                break;
            }
            self.timer_heap.pop();
        }
    }

    fn pop_due_timeout(&mut self, now: Instant) -> Option<Function<'js>> {
        self.prune_cancelled_timers();
        if let Some(&Reverse((when, id))) = self.timer_heap.peek()
            && when <= now
        {
            self.timer_heap.pop();
            return self.pending_timeouts.remove(&id);
        }
        None
    }

    fn next_timeout_deadline(&mut self) -> Option<Instant> {
        self.prune_cancelled_timers();
        self.timer_heap.peek().map(|&Reverse((when, _))| when)
    }

    fn mark_truncated(&mut self) {
        if self.exit_requested {
            return;
        }
        if !self.truncation_notified {
            self.truncation_notified = true;
            self.event_sink.send(RuntimeEvent::OutputTruncated);
        }
    }

    fn remaining_text_budget(&self) -> usize {
        if self.exit_requested || self.emitted_items >= MAX_OUTPUT_ITEMS_PER_CELL {
            0
        } else {
            MAX_CELL_TEXT_BYTES
                .saturating_sub(self.emitted_text_bytes)
                .min(MAX_SINGLE_TEXT_BYTES)
        }
    }

    fn take_text_budget(&mut self) -> Option<usize> {
        let r = self.remaining_text_budget();
        if r == 0 {
            self.mark_truncated();
            None
        } else {
            Some(r)
        }
    }

    fn emit_text(&mut self, text: String, was_truncated: bool) {
        if self.exit_requested {
            return;
        }
        if was_truncated {
            self.mark_truncated();
        }
        if text.is_empty() && was_truncated {
            return;
        }
        if self.emitted_items >= MAX_OUTPUT_ITEMS_PER_CELL {
            self.mark_truncated();
            return;
        }
        let remain = MAX_CELL_TEXT_BYTES.saturating_sub(self.emitted_text_bytes);
        if remain == 0 {
            self.mark_truncated();
            return;
        }
        let (kept, cut) = truncate_utf8(&text, remain);
        self.emitted_text_bytes += kept.len();
        self.emitted_items += 1;
        self.event_sink
            .send(RuntimeEvent::Output(OutputItem::Text { text: kept }));
        if cut {
            self.mark_truncated();
        }
    }

    fn emit_image(&mut self, item: OutputItem) {
        if self.exit_requested {
            return;
        }
        let OutputItem::Image { ref data, .. } = item else {
            return;
        };
        if self.emitted_items >= MAX_OUTPUT_ITEMS_PER_CELL
            || self.emitted_images >= MAX_CELL_IMAGES
            || self.emitted_image_bytes + data.len() > MAX_CELL_IMAGE_B64_BYTES
        {
            self.mark_truncated();
            return;
        }
        self.emitted_images += 1;
        self.emitted_image_bytes += data.len();
        self.emitted_items += 1;
        self.event_sink.send(RuntimeEvent::Output(item));
    }

    fn send_result(&mut self, error_text: Option<String>) {
        let mut writes: Vec<_> = self
            .stored_writes
            .drain()
            .map(|(k, (val, seq))| (k, val, seq))
            .collect();
        writes.sort_by_key(|(_, _, seq)| *seq);
        let ordered: Vec<StoredWrite> = writes.into_iter().map(|(k, v, _)| (k, v)).collect();
        let error_text = if self.exit_requested {
            None
        } else {
            error_text
        };
        self.event_sink.send(RuntimeEvent::Result {
            stored_writes: ordered,
            error_text,
        });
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
        let initial_store_keys: HashSet<String> = spec.stored_values.keys().cloned().collect();
        let stored_total_bytes: usize = spec
            .stored_values
            .iter()
            .map(|(k, (_, b))| k.len() + *b)
            .sum();
        let state = Rc::new(RefCell::new(QjsState {
            event_sink,
            pending_tool_calls: HashMap::new(),
            pending_tool_input_bytes: 0,
            pending_timeouts: HashMap::new(),
            timer_heap: BinaryHeap::new(),
            initial_store_keys,
            stored_values: spec.stored_values,
            stored_writes: HashMap::new(),
            stored_write_seq: 0,
            stored_total_bytes,
            enabled_tools: spec.enabled_tools,
            next_tool_call_id: 1,
            total_tool_calls: 0,
            next_timeout_id: 1,
            total_timeouts: 0,
            emitted_items: 0,
            emitted_text_bytes: 0,
            emitted_images: 0,
            emitted_image_bytes: 0,
            truncation_notified: false,
            exit_requested: false,
            exit_flag: Arc::clone(&exit_flag),
            started_at: Instant::now(),
            terminated_flag: Arc::clone(&terminated_flag),
            yield_queued,
            yield_sent_this_turn: false,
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

        let emit_return_fn = match install_globals(&ctx, &state, &spec.inputs) {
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
    let out = String::from_utf8_lossy(&bytes[..end]).into_owned();
    let (kept, _) = truncate_utf8(&out, max_bytes);
    Ok((kept, true))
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
        return match qjs_string_to_lossy_truncated(s, max_bytes) {
            Ok(pair) => Some(pair),
            Err(_) => {
                let _ = ctx.catch();
                None
            }
        };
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
        let s = i.to_string();
        return Some(truncate_utf8(&s, max_bytes));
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
        Ok(coerced) => match qjs_string_to_lossy_truncated(&coerced.0, max_bytes) {
            Ok(pair) => Some(pair),
            Err(_) => {
                let _ = ctx.catch();
                None
            }
        },
        Err(_) => {
            let _ = ctx.catch();
            None
        }
    }
}

#[inline]
fn is_oom_message(msg: &str) -> bool {
    msg.to_ascii_lowercase().contains("out of memory")
}

#[inline]
fn finalize_error_text(text: &str) -> String {
    if is_oom_message(text) {
        OOM_ERROR_TEXT.to_string()
    } else {
        truncate_utf8(text, MAX_ERROR_TEXT_BYTES).0
    }
}

fn format_js_exception<'js>(ctx: &Ctx<'js>, exc: &Exception<'js>) -> String {
    let name: String = match exc.as_object().get::<_, Value<'js>>("name") {
        Ok(nv) => {
            if nv.is_undefined() {
                "Error".to_string()
            } else {
                value_to_js_string(ctx, &nv, 256)
                    .map(|(s, _)| s)
                    .unwrap_or_else(|| "Error".to_string())
            }
        }
        Err(_) => {
            let _ = ctx.catch();
            "Error".to_string()
        }
    };
    let msg: String = match exc.as_object().get::<_, Value<'js>>("message") {
        Ok(mv) if !mv.is_undefined() => value_to_js_string(ctx, &mv, MAX_ERROR_TEXT_BYTES)
            .map(|(s, _)| s)
            .unwrap_or_default(),
        Ok(_) => String::new(),
        Err(_) => {
            let _ = ctx.catch();
            String::new()
        }
    };
    let _ = ctx.catch();
    if is_oom_message(&msg) {
        return OOM_ERROR_TEXT.to_string();
    }
    if name == "InternalError" && msg.contains("interrupted") {
        return "JavaScript execution terminated".to_string();
    }
    let header = if msg.is_empty() {
        if name == "AggregateError" {
            "AggregateError: All promises were rejected".to_string()
        } else {
            name
        }
    } else {
        format!("{name}: {msg}")
    };
    let stack_opt: Option<String> = match exc.as_object().get::<_, Value<'js>>("stack") {
        Ok(sv) if !sv.is_undefined() => {
            value_to_js_string(ctx, &sv, MAX_ERROR_TEXT_BYTES).map(|(s, _)| s)
        }
        Ok(_) => None,
        Err(_) => {
            let _ = ctx.catch();
            None
        }
    };
    let _ = ctx.catch();
    let full = match stack_opt {
        Some(stack) if !stack.trim().is_empty() => {
            if stack.starts_with(&header) {
                stack
            } else {
                format!("{header}\n{}", stack.trim_end())
            }
        }
        _ => header,
    };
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
                    let full = if !header.is_empty() && !stack.starts_with(&header) {
                        format!("{header}\n{}", stack.trim_end())
                    } else {
                        stack
                    };
                    return finalize_error_text(&full);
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
    finalize_error_text(&raw)
}

fn format_qjs_err<'js>(ctx: &Ctx<'js>, err: QjsError) -> String {
    match err {
        QjsError::Allocation => OOM_ERROR_TEXT.to_string(),
        QjsError::Exception => {
            let val = ctx.catch();
            format_exception_value(ctx, val)
        }
        other => finalize_error_text(&other.to_string()),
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
    if contains_reserved_serde_key(&json) {
        return Err(Exception::throw_type(
            ctx,
            "reserved JSON key is not permitted",
        ));
    }
    let raw = RawValue::from_string(json).map_err(|e| {
        Exception::throw_type(ctx, &format!("failed to serialize JavaScript value: {e}"))
    })?;
    let bytes = raw.get().len();
    Ok(Some((raw, bytes)))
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
    if let Some(url) = get_qjs_string_prop(ctx, obj, "image_url", MAX_SINGLE_IMAGE_B64_BYTES + 64)?
    {
        return parse_data_uri(&url).map_err(|e| Exception::throw_type(ctx, &e));
    }
    let data =
        get_qjs_string_prop(ctx, obj, "data", MAX_SINGLE_IMAGE_B64_BYTES)?.ok_or_else(|| {
            Exception::throw_type(
                ctx,
                "image() object requires non-empty `data` or `image_url`",
            )
        })?;
    let mime = match get_qjs_string_prop(ctx, obj, "mime_type", 128)? {
        Some(m) => m,
        None => get_qjs_string_prop(ctx, obj, "mimeType", 128)?.ok_or_else(|| {
            Exception::throw_type(ctx, "image() object requires non-empty `mime_type`")
        })?,
    };
    validate_image_item(&mime, &data).map_err(|e| Exception::throw_type(ctx, &e))
}

fn install_output_globals<'js>(
    ctx: &Ctx<'js>,
    global: &Object<'js>,
    state: &Rc<RefCell<QjsState<'js>>>,
) -> rquickjs::Result<()> {
    // text(value) — helpers.js wraps variadic text(...args) over this fast-path native emitter.
    {
        let st = Rc::clone(state);
        let f = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, args: Rest<Value<'js>>| -> rquickjs::Result<()> {
                let Some(remain) = st.borrow_mut().take_text_budget() else {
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
                    st.borrow_mut().emit_text(kept, cut);
                    return Ok(());
                }
                match ctx.json_stringify(val.clone()) {
                    Ok(Some(js_s)) => {
                        let (kept, cut) = qjs_string_to_lossy_truncated(&js_s, remain)?;
                        st.borrow_mut().emit_text(kept, cut);
                        Ok(())
                    }
                    Ok(None) => {
                        let (kept, cut) = value_to_js_string(&ctx, &val, remain)
                            .unwrap_or_else(|| truncate_utf8("[object Object]", remain));
                        st.borrow_mut().emit_text(kept, cut);
                        Ok(())
                    }
                    Err(QjsError::Exception) => {
                        {
                            let s = st.borrow();
                            if s.exit_requested || s.terminated_flag.load(Ordering::Acquire) {
                                return Err(QjsError::Exception);
                            }
                        }
                        let exc = ctx.catch();
                        if exc.is_uncatchable_error() {
                            return Err(ctx.throw(exc));
                        }
                        let (kept, cut) = value_to_js_string(&ctx, &val, remain)
                            .unwrap_or_else(|| truncate_utf8("[object Object]", remain));
                        st.borrow_mut().emit_text(kept, cut);
                        Ok(())
                    }
                    Err(e) => Err(e),
                }
            },
        )?;
        global.set("text", f)?;
    }

    // content(block) — helpers.js handles iterables and invokes this per block.
    {
        let st = Rc::clone(state);
        let f = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, args: Rest<Value<'js>>| -> rquickjs::Result<()> {
                let Some(raw) = args.0.into_iter().next() else {
                    return Err(Exception::throw_type(
                        &ctx,
                        "content() expects a ContentBlock",
                    ));
                };
                if raw.is_array() || raw.is_null() || !raw.is_object() {
                    return Err(Exception::throw_type(
                        &ctx,
                        "content() expects a ContentBlock object",
                    ));
                }
                let obj = raw.into_object().ok_or_else(|| {
                    Exception::throw_type(&ctx, "content() expects a ContentBlock object")
                })?;
                let kind = get_qjs_string_prop(&ctx, &obj, "type", 64)?.unwrap_or_default();
                match kind.as_str() {
                    "text" => {
                        let Some(remain) = st.borrow_mut().take_text_budget() else {
                            return Ok(());
                        };
                        let tv: Value<'js> = obj.get("text")?;
                        let Some(s) = tv.as_string() else {
                            return Err(Exception::throw_type(
                                &ctx,
                                "text ContentBlock requires string `text`",
                            ));
                        };
                        let (kept, cut) = qjs_string_to_lossy_truncated(s, remain)?;
                        st.borrow_mut().emit_text(kept, cut);
                        Ok(())
                    }
                    "image" => {
                        let item = parse_qjs_image_object(&ctx, &obj)?;
                        st.borrow_mut().emit_image(item);
                        Ok(())
                    }
                    other => Err(Exception::throw_type(
                        &ctx,
                        &format!("unsupported ContentBlock type `{other}`"),
                    )),
                }
            },
        )?;
        global.set("content", f)?;
    }

    // image(item)
    {
        let st = Rc::clone(state);
        let f = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, args: Rest<Value<'js>>| -> rquickjs::Result<()> {
                let Some(val) = args.0.into_iter().next() else {
                    return Err(Exception::throw_type(
                        &ctx,
                        "image() expects a data: URI, { image_url }, or { data, mime_type }",
                    ));
                };
                let item = if let Some(s) = val.as_string() {
                    let uri = qjs_string_bounded(
                        &ctx,
                        s,
                        MAX_SINGLE_IMAGE_B64_BYTES + 64,
                        "image() payload exceeds 8 MiB limit",
                    )?;
                    parse_data_uri(&uri).map_err(|e| Exception::throw_type(&ctx, &e))?
                } else if val.is_object() && !val.is_null() && !val.is_array() {
                    let obj = val.into_object().expect("object");
                    parse_qjs_image_object(&ctx, &obj)?
                } else {
                    return Err(Exception::throw_type(
                        &ctx,
                        "image() expects a data: URI or image object",
                    ));
                };
                st.borrow_mut().emit_image(item);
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
    // store(key, value) — undefined deletes key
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
                    &format!("store() key exceeds {MAX_STORE_KEY_BYTES} bytes"),
                )?;
                let val = it
                    .next()
                    .unwrap_or_else(|| Value::new_undefined(ctx.clone()));
                if val.is_undefined() {
                    let mut s = st.borrow_mut();
                    if !s.exit_requested {
                        if let Some((_, prev_b)) = s.stored_values.remove(&key) {
                            s.stored_total_bytes =
                                s.stored_total_bytes.saturating_sub(key.len() + prev_b);
                        }
                        if s.initial_store_keys.contains(&key) {
                            s.stored_write_seq += 1;
                            let seq = s.stored_write_seq;
                            s.stored_writes.insert(key, (None, seq));
                        } else {
                            s.stored_writes.remove(&key);
                        }
                    }
                    return Ok(());
                }
                let Some((raw_val, val_bytes)) =
                    qjs_to_raw_json(&ctx, val, MAX_STORED_VALUE_BYTES)?
                else {
                    return Err(Exception::throw_type(
                        &ctx,
                        &format!(
                            "Unable to store {key:?}: only plain JSON-serializable values can be stored"
                        ),
                    ));
                };
                let mut s = st.borrow_mut();
                if s.exit_requested {
                    return Ok(());
                }
                let prev_bytes = s.stored_values.get(&key).map_or(0, |(_, b)| key.len() + *b);
                let next_bytes =
                    s.stored_total_bytes.saturating_sub(prev_bytes) + key.len() + val_bytes;
                let is_new = !s.stored_values.contains_key(&key);
                if is_new && s.stored_values.len() >= MAX_STORE_KEYS_PER_PRINCIPAL {
                    return Err(Exception::throw_type(
                        &ctx,
                        &format!(
                            "store() key limit exceeded ({MAX_STORE_KEYS_PER_PRINCIPAL} keys)"
                        ),
                    ));
                }
                if next_bytes > MAX_STORE_BYTES_PER_PRINCIPAL {
                    return Err(Exception::throw_type(
                        &ctx,
                        "store() total memory limit exceeded (4 MiB)",
                    ));
                }
                s.stored_total_bytes = next_bytes;
                s.stored_write_seq += 1;
                let seq = s.stored_write_seq;
                let val = Arc::new(raw_val);
                s.stored_values
                    .insert(key.clone(), (Arc::clone(&val), val_bytes));
                s.stored_writes.insert(key, (Some((val, val_bytes)), seq));
                Ok(())
            },
        )?;
        global.set("store", f)?;
    }

    // load(key)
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
                let found = st
                    .borrow()
                    .stored_values
                    .get(&key)
                    .map(|(v, _)| Arc::clone(v));
                match found {
                    Some(v) => ctx.json_parse(v.get()),
                    None => Ok(Value::new_undefined(ctx)),
                }
            },
        )?;
        global.set("load", f)?;
    }

    // store_keys()
    {
        let st = Rc::clone(state);
        let f = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>| -> rquickjs::Result<Array<'js>> {
                let mut keys: Vec<String> = st.borrow().stored_values.keys().cloned().collect();
                keys.sort();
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
    // yield_control()
    {
        let st = Rc::clone(state);
        let f = Function::new(ctx.clone(), move || {
            let mut s = st.borrow_mut();
            if !s.exit_requested && !s.yield_sent_this_turn {
                s.yield_sent_this_turn = true;
                if !s.yield_queued.swap(true, Ordering::AcqRel) {
                    s.event_sink.send(RuntimeEvent::YieldRequested);
                }
            }
        })?;
        global.set("yield_control", f)?;
    }

    // exit()
    {
        let st = Rc::clone(state);
        let f = Function::new(ctx.clone(), move |ctx: Ctx<'js>| -> rquickjs::Result<()> {
            {
                let mut s = st.borrow_mut();
                s.exit_requested = true;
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

    // setTimeout(cb, ms?)
    {
        let st = Rc::clone(state);
        let f = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, args: Rest<Value<'js>>| -> rquickjs::Result<f64> {
                let mut it = args.0.into_iter();
                let Some(cb_val) = it.next() else {
                    return Err(Exception::throw_type(
                        &ctx,
                        "setTimeout expects a function callback",
                    ));
                };
                let Some(cb) = cb_val.into_function() else {
                    return Err(Exception::throw_type(
                        &ctx,
                        "setTimeout expects a function callback",
                    ));
                };
                let delay_ms = match it.next() {
                    Some(v) if !v.is_undefined() => {
                        let n = Coerced::<f64>::from_js(&ctx, v)?.0;
                        if n.is_finite() && n > 0.0 {
                            n.trunc().min(600_000.0) as u64
                        } else {
                            0
                        }
                    }
                    _ => 0,
                };
                let mut s = st.borrow_mut();
                if s.exit_requested {
                    return Ok(0.0);
                }
                if s.pending_timeouts.len() >= MAX_PENDING_TIMEOUTS
                    || s.total_timeouts >= MAX_TOTAL_TIMEOUTS
                {
                    return Err(Exception::throw_type(
                        &ctx,
                        &format!(
                            "setTimeout limit exceeded (max {MAX_PENDING_TIMEOUTS} pending / {MAX_TOTAL_TIMEOUTS} total)"
                        ),
                    ));
                }
                let id = s.next_timeout_id;
                s.next_timeout_id += 1;
                s.total_timeouts += 1;
                let fire_at = Instant::now() + Duration::from_millis(delay_ms);
                s.pending_timeouts.insert(id, cb);
                s.timer_heap.push(Reverse((fire_at, id)));
                Ok(id as f64)
            },
        )?;
        global.set("setTimeout", f)?;
    }

    // clearTimeout(id?)
    {
        let st = Rc::clone(state);
        let f = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, args: Rest<Value<'js>>| -> rquickjs::Result<()> {
                if let Some(v) = args.0.into_iter().next()
                    && !v.is_null()
                    && !v.is_undefined()
                {
                    let n = Coerced::<f64>::from_js(&ctx, v)?.0;
                    if n.is_finite() && n > 0.0 {
                        let id = n.trunc().min(u64::MAX as f64) as u64;
                        st.borrow_mut().pending_timeouts.remove(&id);
                    }
                }
                Ok(())
            },
        )?;
        global.set("clearTimeout", f)?;
    }

    // performance.now()
    {
        let st = Rc::clone(state);
        let perf = Object::new(ctx.clone())?;
        let now_fn = Function::new(ctx.clone(), move || -> f64 {
            st.borrow().started_at.elapsed().as_secs_f64() * 1000.0
        })?;
        perf.set("now", now_fn)?;
        let freeze: Function<'js> = ctx.eval("Object.freeze")?;
        let frozen_perf: Value<'js> = freeze.call((perf,))?;
        global.set("performance", frozen_perf)?;
    }

    Ok(())
}

fn serialize_all_tools(enabled: &[ToolSpecEntry]) -> Result<String, String> {
    #[derive(Serialize)]
    struct AllToolEntry<'a> {
        name: &'a str,
        description: &'a str,
        signature: &'a str,
        read_only: bool,
        cold: bool,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        params: &'a Vec<(String, String)>,
    }
    let arr: Vec<AllToolEntry<'_>> = enabled
        .iter()
        .map(|t| AllToolEntry {
            name: &t.js_name,
            description: &t.description,
            signature: if t.full_ts_signature.is_empty() {
                &t.ts_signature
            } else {
                &t.full_ts_signature
            },
            read_only: t.read_only,
            cold: t.cold,
            params: &t.params,
        })
        .collect();
    serde_json::to_string(&arr).map_err(|e| e.to_string())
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
                if st.borrow().exit_requested {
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
                if s.exit_requested {
                    return promise.into_js(&ctx);
                }
                if s.total_tool_calls >= MAX_NESTED_TOOL_CALLS {
                    return Err(Exception::throw_type(
                        &ctx,
                        &format!("nested tool call limit exceeded ({MAX_NESTED_TOOL_CALLS})"),
                    ));
                }
                if s.pending_tool_input_bytes.saturating_add(input_bytes)
                    > MAX_PENDING_HOST_BYTES_PER_CELL
                {
                    return Err(Exception::throw_type(
                        &ctx,
                        &format!(
                            "pending nested tool input buffer exceeded ({MAX_PENDING_HOST_BYTES_PER_CELL} bytes); await existing calls first"
                        ),
                    ));
                }
                let Some(spec) = s.enabled_tools.get(idx) else {
                    return Err(Exception::throw_type(&ctx, "tool index out of range"));
                };
                let op_name = spec.op_name.clone();
                let id = format!("t-{}", s.next_tool_call_id);
                s.next_tool_call_id += 1;
                s.total_tool_calls += 1;
                s.pending_tool_input_bytes = s.pending_tool_input_bytes.saturating_add(input_bytes);
                s.pending_tool_calls
                    .insert(id.clone(), (resolve, reject, input_bytes));
                s.event_sink.send(RuntimeEvent::ToolCall {
                    id,
                    op_name,
                    input,
                    input_bytes,
                });
                promise.into_js(&ctx)
            },
        )?;
        tools_obj.set(spec.js_name.as_str(), tool_fn)?;
    }
    global.set("tools", tools_obj)?;

    let js_arr = ctx.json_parse(all_tools_json)?;
    let freeze: Function<'js> = ctx.eval("Object.freeze")?;
    if let Some(arr) = js_arr.as_array() {
        for item in arr.iter::<Value<'js>>() {
            if let Ok(v) = item
                && v.is_object()
            {
                if let Some(obj) = v.as_object()
                    && let Ok(params) = obj.get::<_, Value<'js>>("params")
                    && let Some(p_arr) = params.as_array()
                {
                    for pair in p_arr.iter::<Value<'js>>() {
                        if let Ok(pv) = pair
                            && pv.is_object()
                        {
                            let _ = freeze.call::<_, Value<'js>>((pv,));
                        }
                    }
                    let _ = freeze.call::<_, Value<'js>>((params,));
                }
                let _ = freeze.call::<_, Value<'js>>((v,));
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
) -> Result<Function<'js>, String> {
    let global = ctx.globals();
    for forbidden in ["console", "Atomics", "SharedArrayBuffer", "WebAssembly"] {
        let _ = global.remove(forbidden);
    }

    let enabled = Arc::clone(&state.borrow().enabled_tools);
    let all_tools_json = serialize_all_tools(&enabled)?;

    (move || -> rquickjs::Result<Function<'js>> {
        install_output_globals(ctx, &global, state)?;
        install_store_globals(ctx, &global, state)?;
        install_control_and_timer_globals(ctx, &global, state)?;
        install_tools_globals(ctx, &global, state, &enabled, &all_tools_json)?;

        // Run shared helpers.js, wrap tools with Proxy/shortcuts/inDir, and install strict INPUTS proxy.
        let hooks: Object<'js> = ctx.eval(include_str!("helpers.js"))?;
        let install_inputs_fn: Function<'js> = hooks.get("installInputs")?;
        let wrap_tools_fn: Function<'js> = hooks.get("wrapTools")?;
        let emit_return_fn: Function<'js> = hooks.get("emitReturnValue")?;

        wrap_tools_fn.call::<_, ()>(())?;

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
    if s.exit_requested {
        return Some(None);
    }
    if s.terminated_flag.load(Ordering::Acquire) {
        return Some(Some("JavaScript execution terminated".to_string()));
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
        s.pending_tool_input_bytes = s.pending_tool_input_bytes.saturating_sub(bytes);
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
    let err_text = if state.borrow().exit_requested {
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
                if state.borrow().exit_requested
                    || state.borrow().terminated_flag.load(Ordering::Acquire)
                {
                    return Err(err);
                }
                // Discard expression-mode SyntaxError and fall back to statement mode.
                let _ = ctx.catch();
            }
        }
    }
    let func = match compiled {
        Some(f) => f,
        None => {
            let stmt_src = wrap_cell_statement_fn(source);
            ctx.eval::<Function<'js>, _>(stmt_src)?
        }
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
        // 1. Fire all due timers.
        loop {
            let Some(cb) = state.borrow_mut().pop_due_timeout(Instant::now()) else {
                break;
            };
            if state.borrow().terminated_flag.load(Ordering::Acquire) {
                return;
            }
            state.borrow_mut().yield_sent_this_turn = false;
            if let Err(err) = cb.call::<_, ()>(()) {
                finish_with_qjs_err(ctx, state, err);
                return;
            }
            if let Some(err_opt) = check_module_done(ctx, state, &module_promise, emit_return_fn) {
                state.borrow_mut().send_result(err_opt);
                return;
            }
        }
        if state.borrow().terminated_flag.load(Ordering::Acquire) {
            return;
        }

        // 2. Wait for next host command or earliest scheduled timer.
        let next_deadline = state.borrow_mut().next_timeout_deadline();
        if next_deadline.is_none() && state.borrow().pending_tool_calls.is_empty() {
            state.borrow_mut().send_result(Some(
                "Top-level await never settled (no pending tool calls or timers)".to_string(),
            ));
            return;
        }
        let command = match next_deadline {
            Some(when) => {
                let wait = when.saturating_duration_since(Instant::now());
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
        if state.borrow().terminated_flag.load(Ordering::Acquire) {
            break;
        }
        state.borrow_mut().yield_sent_this_turn = false;
        match command {
            RuntimeCommand::Terminate => break,
            RuntimeCommand::ToolResponse { id, value } => {
                state
                    .borrow_mut()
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

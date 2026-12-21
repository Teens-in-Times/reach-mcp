//! In-process QuickJS-NG (`rquickjs`) Code Mode runtime.
//!
//! Default JS engine for Reach:
//! - ~1 ms cold start, ~2-4 MB per active cell, 0 MB idle, zero subprocess/conhost overhead.
//! - Hard 64 MiB per-cell memory limit (`Runtime::set_memory_limit`) and 512 KiB stack cap —
//!   oversized allocations fail cleanly inside the cell without aborting the host daemon.
//! - Runs each cell on its own dedicated OS thread with an interrupt handler wired to cell
//!   termination / `exit()`, static & dynamic `import` denied via `DenyResolver`/`DenyLoader`,
//!   and full API/quota parity with the optional V8 backend.
mod convert;
mod globals;
use convert::{format_exception_value, format_qjs_err};
use globals::install_globals;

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

pub(super) struct QjsState<'js> {
    pub(super) host: CellHostState,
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
                if !promise.is_object() {
                    return;
                }
                // SAFETY: `promise.is_object()` guarantees `promise` is a heap-allocated JS
                // object (a Promise), so `JS_VALUE_GET_PTR` extracts a valid object pointer
                // without misinterpreting primitive/tag bits.
                let key =
                    unsafe { rquickjs::qjs::JS_VALUE_GET_PTR(promise.as_raw()) }.addr() as u64;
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
        if let Ok(slice_fn) = ctx.eval::<Function<'_>, _>("String.prototype.slice") {
            let _ = ctx.store_userdata(convert::OriginalStringSlice(rquickjs::Persistent::save(
                &ctx, slice_fn,
            )));
        }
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
) -> Result<rquickjs::Promise<'js>, String> {
    let mut compiled: Option<Function<'js>> = None;
    if let Some(expr_src) = wrap_cell_expression_fn(source) {
        match ctx.eval::<Function<'js>, _>(expr_src) {
            Ok(func) => compiled = Some(func),
            Err(QjsError::Allocation) => return Err(host_bridge::OOM_ERROR_TEXT.to_string()),
            Err(err) => {
                if state.borrow().host.exit_requested || state.borrow().host.is_terminated() {
                    return Err(format_qjs_err(ctx, err));
                }
                let _ = ctx.catch();
            }
        }
    }
    let func = match compiled {
        Some(f) => f,
        None => ctx
            .eval::<Function<'js>, _>(wrap_cell_statement_fn(source))
            .map_err(|err| convert::format_qjs_compile_err(ctx, err, source))?,
    };
    func.call(()).map_err(|err| format_qjs_err(ctx, err))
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
        Err(err_text) => {
            let err_opt = if state.borrow().host.exit_requested {
                None
            } else {
                Some(err_text)
            };
            state.borrow_mut().send_result(err_opt);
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
            RuntimeCommand::InjectSpill { key, value, bytes } => {
                state.borrow_mut().host.inject_spill(key, value, bytes);
                continue;
            }
        }
        if let Some(err_opt) = check_module_done(ctx, state, &module_promise, emit_return_fn) {
            state.borrow_mut().send_result(err_opt);
            return;
        }
    }
}

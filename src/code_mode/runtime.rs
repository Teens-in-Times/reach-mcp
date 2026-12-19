//! Supervised V8 isolate worker thread implementing OpenAI Codex's async ES module execution.
use super::{
    common::*,
    host_bridge::{self, CellHostState},
    js::HELPERS_JS,
    v8_init::ensure_initialized,
};
use serde_json::value::RawValue;
use std::{
    alloc::{Layout, alloc, alloc_zeroed, dealloc},
    collections::HashMap,
    ffi::c_void,
    ptr::null_mut,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc as std_mpsc,
    },
    time::Instant,
};
#[cfg(test)]
pub(crate) use test_support::spawn_runtime;

const MAX_HEAP_BYTES: usize = 128 * 1024 * 1024;
const AB_ALIGN: usize = 16;
macro_rules! tc {
    ($tc:ident = $scope:expr) => {
        let $tc = std::pin::pin!(v8::TryCatch::new($scope));
        #[allow(unused_mut)]
        let mut $tc = $tc.init();
    };
}

/// True only when the cell ran to normal completion without JS errors, OOM, or termination.
pub(crate) struct IsolateOutcome {
    pub(crate) clean: bool,
}
struct RuntimeState {
    host: CellHostState,
    pending_tool_calls: HashMap<String, (v8::Global<v8::PromiseResolver>, usize)>,
    pending_timeouts: HashMap<u64, v8::Global<v8::Function>>,
    oom_flag: Arc<AtomicBool>,
    unhandled_rejections: UnhandledRejections,
}

impl RuntimeState {
    fn pop_due_timer(&mut self) -> Option<u64> {
        let pending = &self.pending_timeouts;
        self.host
            .pop_due_timer(Instant::now(), |id| pending.contains_key(&id))
    }
    fn next_timer_deadline(&mut self) -> Option<Instant> {
        let pending = &self.pending_timeouts;
        self.host
            .next_timer_deadline(|id| pending.contains_key(&id))
    }
}
enum CompletionState {
    Pending,
    Completed { error_text: Option<String> },
}

// `rusty_v8` builds with `v8_typed_array_max_size_in_heap = 0`, so every non-empty TypedArray
// allocates off-heap at construction (yielding a catchable RangeError) instead of deferring to
// `JSTypedArray::GetBuffer` where a null return would call `FatalProcessOutOfMemory`. Lock this
// invariant at compile time so a future `v8` upgrade cannot silently regress it.
const _: () = assert!(v8::TYPED_ARRAY_MAX_SIZE_IN_HEAP == 0);

// --- Bounded off-heap ArrayBuffer allocator (prevents Uint8Array/ArrayBuffer bypassing V8 heap cap) ---
static ZERO_SENTINEL: [u128; 1] = [0];
struct BoundedArrayBufferAllocator {
    used: AtomicUsize,
}
impl BoundedArrayBufferAllocator {
    fn alloc_impl(&self, len: usize, zeroed: bool) -> *mut c_void {
        if len == 0 {
            return ZERO_SENTINEL.as_ptr() as *mut c_void;
        }
        let Ok(layout) = Layout::from_size_align(len, AB_ALIGN) else {
            return null_mut();
        };
        let reserved = self
            .used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                cur.checked_add(len)
                    .filter(|&n| n <= MAX_ARRAY_BUFFER_BYTES)
            });
        if reserved.is_err() {
            return null_mut();
        }
        let ptr = unsafe {
            if zeroed {
                alloc_zeroed(layout)
            } else {
                alloc(layout)
            }
        };
        if ptr.is_null() {
            self.used.fetch_sub(len, Ordering::AcqRel);
        }
        ptr as *mut c_void
    }
}
unsafe extern "C" fn ab_allocate(h: &BoundedArrayBufferAllocator, len: usize) -> *mut c_void {
    h.alloc_impl(len, true)
}
unsafe extern "C" fn ab_allocate_uninit(
    h: &BoundedArrayBufferAllocator,
    len: usize,
) -> *mut c_void {
    h.alloc_impl(len, false)
}
unsafe extern "C" fn ab_free(h: &BoundedArrayBufferAllocator, data: *mut c_void, len: usize) {
    if len == 0 || data.is_null() || data == ZERO_SENTINEL.as_ptr() as *mut c_void {
        return;
    }
    if let Ok(layout) = Layout::from_size_align(len, AB_ALIGN) {
        unsafe { dealloc(data as *mut u8, layout) };
        h.used.fetch_sub(len, Ordering::AcqRel);
    }
}
unsafe extern "C" fn ab_drop(h: *const BoundedArrayBufferAllocator) {
    if !h.is_null() {
        unsafe { drop(Box::from_raw(h as *mut BoundedArrayBufferAllocator)) };
    }
}
unsafe extern "C" fn ab_max_size(_h: &BoundedArrayBufferAllocator) -> usize {
    MAX_ARRAY_BUFFER_BYTES
}
static AB_VTABLE: v8::RustAllocatorVtable<BoundedArrayBufferAllocator> = v8::RustAllocatorVtable {
    allocate: ab_allocate,
    allocate_uninitialized: ab_allocate_uninit,
    free: ab_free,
    drop: ab_drop,
    max_allocation_size: Some(ab_max_size),
};

// --- Near-heap-limit callback + RAII guard guaranteeing callback removal and drop order ---
struct OomContext {
    handle: v8::IsolateHandle,
    flag: Arc<AtomicBool>,
}
unsafe extern "C" fn near_heap_limit(
    data: *mut c_void,
    current_heap_limit: usize,
    _initial: usize,
) -> usize {
    if !data.is_null() {
        let ctx = unsafe { &*(data as *const OomContext) };
        let already = ctx.flag.swap(true, Ordering::AcqRel);
        ctx.handle.terminate_execution();
        if !already {
            // Grant unwind headroom exactly once so V8 unwinds via TerminationException.
            return current_heap_limit.saturating_add(16 * 1024 * 1024);
        }
    }
    current_heap_limit
}
struct GuardedIsolate {
    isolate: Option<v8::OwnedIsolate>,
    oom_ptr: *mut OomContext,
}
impl Drop for GuardedIsolate {
    fn drop(&mut self) {
        if let Some(mut iso) = self.isolate.take() {
            iso.remove_near_heap_limit_callback(near_heap_limit, MAX_HEAP_BYTES);
            drop(iso);
        }
        if !self.oom_ptr.is_null() {
            unsafe { drop(Box::from_raw(self.oom_ptr)) };
        }
    }
}

/// Initialize a fresh V8 isolate, context, globals, and `helpers.js` upfront, then invoke
/// `on_ready` (which receives the `IsolateHandle` and blocks waiting for the cell's `RuntimeSpec`).
/// Returning `Ok(None)` shuts the isolate down cleanly without running user code.
pub(crate) fn run_warm_isolate(
    terminated_flag: Arc<AtomicBool>,
    yield_queued: Option<Arc<AtomicBool>>,
    command_rx: std_mpsc::Receiver<RuntimeCommand>,
    on_ready: impl FnOnce(v8::IsolateHandle) -> Result<Option<RuntimeSpec>, String>,
    event_sink: EventSink,
) -> Result<IsolateOutcome, String> {
    ensure_initialized()?;
    let ab_handle = Box::into_raw(Box::new(BoundedArrayBufferAllocator {
        used: AtomicUsize::new(0),
    }));
    let allocator = unsafe { v8::new_rust_allocator(ab_handle, &AB_VTABLE) };
    let params = v8::CreateParams::default()
        .heap_limits(0, MAX_HEAP_BYTES)
        .array_buffer_allocator(allocator);
    let mut isolate = v8::Isolate::new(params);
    let isolate_handle = isolate.thread_safe_handle();
    let oom_flag = Arc::new(AtomicBool::new(false));
    let oom_ptr = Box::into_raw(Box::new(OomContext {
        handle: isolate_handle.clone(),
        flag: Arc::clone(&oom_flag),
    }));
    isolate.add_near_heap_limit_callback(near_heap_limit, oom_ptr as *mut c_void);
    isolate.set_host_import_module_dynamically_callback(dynamic_import_callback);
    isolate.set_promise_reject_callback(promise_reject_callback);

    let mut guarded = GuardedIsolate {
        isolate: Some(isolate),
        oom_ptr,
    };
    let clean = {
        let iso = guarded.isolate.as_mut().expect("isolate");
        v8::scope!(let scope, iso);
        let context = v8::Context::new(scope, Default::default());
        let scope = &mut v8::ContextScope::new(scope, context);

        let hooks = install_base_globals(scope)?;
        let emit_return_fn = v8::Global::new(scope, hooks.emit_return_value);
        let Some(spec) = on_ready(isolate_handle)? else {
            return Ok(IsolateOutcome { clean: false });
        };
        if terminated_flag.load(Ordering::Acquire) {
            return Ok(IsolateOutcome { clean: false });
        }
        scope.set_slot(RuntimeState {
            host: CellHostState::new(
                spec.enabled_tools,
                spec.stored_values,
                event_sink,
                Arc::clone(&terminated_flag),
                yield_queued,
            ),
            pending_tool_calls: HashMap::new(),
            pending_timeouts: HashMap::new(),
            oom_flag: Arc::clone(&oom_flag),
            unhandled_rejections: UnhandledRejections::default(),
        });
        if let Err(err) = install_cell_wrappers(scope, hooks, &spec.inputs, spec.tool_surface) {
            send_result(scope, Some(err));
            false
        } else {
            drive_isolate(scope, &spec.source, &emit_return_fn, &command_rx);
            scope
                .get_slot::<RuntimeState>()
                .is_some_and(|s| !s.host.had_error && !s.oom_flag.load(Ordering::Acquire))
                && !terminated_flag.load(Ordering::Acquire)
        }
    };
    drop(guarded);
    Ok(IsolateOutcome { clean })
}

#[inline]
fn is_terminated(s: &v8::PinScope<'_, '_>) -> bool {
    s.get_slot::<RuntimeState>()
        .is_some_and(|st| st.host.is_terminated())
}
#[inline]
fn is_exit_requested(s: &v8::PinScope<'_, '_>) -> bool {
    s.get_slot::<RuntimeState>()
        .is_some_and(|st| st.host.exit_requested)
}
#[inline]
fn pending_promise_obj<'s>(s: &mut v8::PinScope<'s, '_>) -> Option<v8::Local<'s, v8::Value>> {
    v8::PromiseResolver::new(s).map(|r| r.get_promise(s).into())
}
fn drain_microtasks_and_check(
    scope: &mut v8::PinScope<'_, '_>,
    pending_promise: &mut Option<v8::Global<v8::Promise>>,
    emit_return_fn: &v8::Global<v8::Function>,
) -> bool {
    {
        tc!(tc = scope);
        tc.perform_microtask_checkpoint();
        if tc.has_terminated() || !tc.can_continue() {
            send_result(
                &mut tc,
                Some(host_bridge::TERMINATED_ERROR_TEXT.to_string()),
            );
            return false;
        }
    }
    if let CompletionState::Completed { error_text } =
        completion_state(scope, pending_promise.as_ref(), emit_return_fn)
    {
        send_result(scope, error_text);
        return false;
    }
    if let Some(p) = pending_promise.as_ref()
        && v8::Local::new(scope, p).state() != v8::PromiseState::Pending
    {
        *pending_promise = None;
    }
    true
}
fn fire_due_timers(
    scope: &mut v8::PinScope<'_, '_>,
    pending_promise: &mut Option<v8::Global<v8::Promise>>,
    emit_return_fn: &v8::Global<v8::Function>,
) -> bool {
    while let Some(id) = scope
        .get_slot_mut::<RuntimeState>()
        .and_then(RuntimeState::pop_due_timer)
    {
        if is_terminated(scope) {
            return false;
        }
        if let Some(s) = scope.get_slot_mut::<RuntimeState>() {
            s.host.yield_sent_this_turn = false;
        }
        v8::scope!(let iter_scope, scope);
        if let Err(err) = invoke_timeout(iter_scope, id) {
            send_result(iter_scope, Some(err));
            return false;
        }
        if !drain_microtasks_and_check(iter_scope, pending_promise, emit_return_fn) {
            return false;
        }
    }
    !is_terminated(scope)
}
fn handle_command(
    scope: &mut v8::PinScope<'_, '_>,
    command: RuntimeCommand,
    pending_promise: &mut Option<v8::Global<v8::Promise>>,
    emit_return_fn: &v8::Global<v8::Function>,
) -> bool {
    if let Some(s) = scope.get_slot_mut::<RuntimeState>() {
        s.host.yield_sent_this_turn = false;
    }
    v8::scope!(let iter_scope, scope);
    let res = match command {
        RuntimeCommand::Terminate => return false,
        RuntimeCommand::ToolResponse { id, value } => {
            if let Some(s) = iter_scope.get_slot_mut::<RuntimeState>() {
                s.host
                    .event_sink
                    .send(RuntimeEvent::ToolAck { id: id.clone() });
            }
            resolve_tool(iter_scope, &id, Ok(value))
        }
        RuntimeCommand::ToolError {
            id,
            error_text,
            code,
            recovery,
        } => resolve_tool(iter_scope, &id, Err((error_text, code, recovery))),
    };
    if let Err(err) = res {
        send_result(iter_scope, Some(err));
        return false;
    }
    drain_microtasks_and_check(iter_scope, pending_promise, emit_return_fn)
}
fn drive_isolate(
    scope: &mut v8::PinScope<'_, '_>,
    source: &str,
    emit_return_fn: &v8::Global<v8::Function>,
    command_rx: &std_mpsc::Receiver<RuntimeCommand>,
) {
    let mut pending_promise = match evaluate_main_script(scope, source) {
        Ok(p) => p,
        Err(err) => return send_result(scope, Some(err)),
    };
    if let CompletionState::Completed { error_text } =
        completion_state(scope, pending_promise.as_ref(), emit_return_fn)
    {
        return send_result(scope, error_text);
    }
    loop {
        if !fire_due_timers(scope, &mut pending_promise, emit_return_fn) {
            return;
        }
        if let Some(s) = scope.get_slot_mut::<RuntimeState>() {
            s.host.event_sink.flush();
        }
        let next_deadline = scope
            .get_slot_mut::<RuntimeState>()
            .and_then(RuntimeState::next_timer_deadline);
        let no_pending_tools = scope
            .get_slot::<RuntimeState>()
            .is_some_and(|s| s.pending_tool_calls.is_empty());
        if next_deadline.is_none() && no_pending_tools {
            return send_result(
                scope,
                Some(host_bridge::TOP_LEVEL_AWAIT_ERROR_TEXT.to_string()),
            );
        }
        let command = match next_deadline {
            Some(when) => {
                match command_rx.recv_timeout(when.saturating_duration_since(Instant::now())) {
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
        if is_terminated(scope)
            || !handle_command(scope, command, &mut pending_promise, emit_return_fn)
        {
            return;
        }
    }
}
fn send_result(scope: &mut v8::PinScope<'_, '_>, error_text: Option<String>) {
    if let Some(s) = scope.get_slot_mut::<RuntimeState>() {
        s.host
            .send_result(error_text, s.oom_flag.load(Ordering::Acquire));
    }
}

struct HelperHooks<'s> {
    install_inputs: v8::Local<'s, v8::Function>,
    wrap_tools: v8::Local<'s, v8::Function>,
    emit_return_value: v8::Local<'s, v8::Function>,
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
fn install_cell_wrappers<'s>(
    scope: &mut v8::PinScope<'s, '_>,
    hooks: HelperHooks<'s>,
    inputs: &[(String, String)],
    tool_surface: crate::types::ToolSurface,
) -> Result<(), String> {
    {
        tc!(tc = scope);
        tc.set_verbose(false);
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
    let recv = v8::undefined(&tc).into();
    hooks
        .install_inputs
        .call(&tc, recv, &[obj.into()])
        .ok_or_else(|| "install `INPUTS` proxy".to_string())?;
    Ok(())
}

fn install_base_globals<'s>(scope: &mut v8::PinScope<'s, '_>) -> Result<HelperHooks<'s>, String> {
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
        "store" => store_callback, "load" => load_callback, "store_keys" => store_keys_callback,
        "yield_control" => yield_control_callback, "exit" => exit_callback,
        "setTimeout" => set_timeout_callback, "clearTimeout" => clear_timeout_callback,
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
    let src = v8::String::new(&tc, HELPERS_JS).ok_or("alloc helpers.js")?;
    let ret = v8::Script::compile(&tc, src, None)
        .ok_or("compile helpers.js")?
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

macro_rules! extract_catch {
    ($tc:expr) => {{
        let tc = &mut $tc;
        if tc.has_terminated() || !tc.can_continue() {
            host_bridge::TERMINATED_ERROR_TEXT.to_string()
        } else if let Some(exc) = tc.exception() {
            value_to_error_text(tc, exc)
        } else {
            "unknown JavaScript exception".to_string()
        }
    }};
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

fn compile_cell_script<'s>(
    scope: &mut v8::PinScope<'s, '_>,
    source_text: &str,
) -> Result<v8::Local<'s, v8::Script>, String> {
    if let Some(expr_fn) = wrap_cell_expression_fn(source_text) {
        tc!(tc = scope);
        if let Some(src) = v8::String::new(&tc, &format!("{expr_fn}()")) {
            let origin = make_cell_origin(&tc)?;
            if let Some(script) = v8::Script::compile(&tc, src, Some(&origin)) {
                return Ok(script);
            }
        }
        if tc.has_terminated() || !tc.can_continue() {
            return Err(host_bridge::TERMINATED_ERROR_TEXT.to_string());
        }
    }
    tc!(tc = scope);
    let src = v8::String::new(&tc, &format!("{}()", wrap_cell_statement_fn(source_text)))
        .ok_or("failed to allocate script source")?;
    let origin = make_cell_origin(&tc)?;
    v8::Script::compile(&tc, src, Some(&origin)).ok_or_else(|| extract_catch!(tc))
}

fn evaluate_main_script(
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

fn completion_state(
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

fn resolve_tool(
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

macro_rules! v8_cb {
    ($name:ident ($scope:ident, $args:ident, $retval:ident) $body:block) => {
        fn $name<'a>(
            $scope: &mut v8::PinScope<'a, '_>,
            $args: v8::FunctionCallbackArguments<'a>,
            #[allow(unused_mut)] mut $retval: v8::ReturnValue<'a, v8::Value>,
        ) $body
    };
}

v8_cb!(tool_callback(scope, args, retval) {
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
        Ok(None) => (empty_raw_object(), 2),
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

fn emit_text(scope: &mut v8::PinScope<'_, '_>, text: String, was_truncated: bool) {
    if let Some(s) = scope.get_slot_mut::<RuntimeState>() {
        s.host.emit_text(text, was_truncated);
    }
}
fn emit_image(scope: &mut v8::PinScope<'_, '_>, item: OutputItem) {
    if let Some(s) = scope.get_slot_mut::<RuntimeState>() {
        s.host.emit_image(item);
    }
}

fn copy_v8_string_truncated(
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

v8_cb!(text_callback(scope, args, _retval) {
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

v8_cb!(image_callback(scope, args, _retval) {
    if args.length() == 0 {
        return throw_error(scope, host_bridge::IMAGE_ARG_ERROR);
    }
    match parse_image_value(scope, args.get(0)) {
        Ok(item) => emit_image(scope, item),
        Err(e) => throw_error(scope, &e),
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
    if tc.has_caught() || tc.has_terminated() {
        return Err(extract_catch!(tc));
    }
    let Some(val) = val else { return Ok(None) };
    let Ok(s) = v8::Local::<v8::String>::try_from(val) else {
        return Ok(None);
    };
    if s.utf8_length(&tc) > max_bytes {
        return Err(format!("`{name}` exceeds {max_bytes}-byte limit"));
    }
    Ok(Some(s.to_rust_string_lossy(&tc)))
}

fn parse_image_object(
    scope: &mut v8::PinScope<'_, '_>,
    obj: v8::Local<'_, v8::Object>,
) -> Result<OutputItem, String> {
    let image_url = get_v8_string_prop(scope, obj, "image_url", MAX_SINGLE_IMAGE_B64_BYTES + 64)?;
    if image_url.is_some() {
        return host_bridge::parse_image_fields(image_url, None, None, None);
    }
    let data = get_v8_string_prop(scope, obj, "data", MAX_SINGLE_IMAGE_B64_BYTES)?;
    if data.as_deref().is_none_or(|d| d.trim().is_empty()) {
        return host_bridge::parse_image_fields(None, data, None, None);
    }
    let mime = get_v8_string_prop(scope, obj, "mime_type", 128)?;
    let mime_camel = match mime {
        None => get_v8_string_prop(scope, obj, "mimeType", 128)?,
        Some(_) => None,
    };
    host_bridge::parse_image_fields(None, data, mime, mime_camel)
}

v8_cb!(content_callback(scope, args, _retval) {
    if args.length() == 0 {
        return throw_error(scope, host_bridge::CONTENT_ARG_ERROR);
    }
    let Some(obj) = as_plain_object(args.get(0)) else {
        return throw_error(scope, host_bridge::CONTENT_OBJECT_ERROR);
    };
    let kind = match get_v8_string_prop(scope, obj, "type", 64) {
        Ok(k) => k.unwrap_or_default(),
        Err(e) => return throw_error(scope, &e),
    };
    match kind.as_str() {
        "text" => {
            let Some(remain) = scope.get_slot_mut::<RuntimeState>().and_then(|s| s.host.take_text_budget()) else {
                return;
            };
            tc!(tc = scope);
            let Some(k) = v8::String::new(&tc, "text") else {
                return;
            };
            let val = obj.get(&tc, k.into());
            if tc.has_caught() || tc.has_terminated() {
                let err = extract_catch!(tc);
                return throw_error(&mut tc, &err);
            }
            if let Some(s) = val.and_then(|v| v8::Local::<v8::String>::try_from(v).ok()) {
                let (text, cut) = copy_v8_string_truncated(&mut tc, s, remain);
                emit_text(&mut tc, text, cut);
            } else {
                throw_error(&mut tc, host_bridge::CONTENT_TEXT_ERROR);
            }
        }
        "image" => match parse_image_object(scope, obj) {
            Ok(item) => emit_image(scope, item),
            Err(e) => throw_error(scope, &e),
        },
        other => throw_error(scope, &host_bridge::format_content_block_error(other)),
    }
});

fn as_plain_object<'s>(val: v8::Local<'s, v8::Value>) -> Option<v8::Local<'s, v8::Object>> {
    (!val.is_null() && !val.is_array() && val.is_object())
        .then(|| v8::Local::<v8::Object>::try_from(val).ok())
        .flatten()
}

fn parse_image_value(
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

enum StoreKey {
    Ok(String),
    TooLong,
    Failed,
}

fn read_store_key(
    scope: &mut v8::PinScope<'_, '_>,
    val: v8::Local<'_, v8::Value>,
    fn_name: &str,
) -> StoreKey {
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

v8_cb!(store_callback(scope, args, _retval) {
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

v8_cb!(store_keys_callback(scope, _args, retval) {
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

v8_cb!(perf_now_callback(scope, _args, retval) {
    let ms = scope
        .get_slot::<RuntimeState>()
        .map_or(0.0, |s| s.host.elapsed_ms());
    retval.set(v8::Number::new(scope, ms).into());
});

v8_cb!(load_callback(scope, args, retval) {
    let key = match read_store_key(scope, args.get(0), "load") {
        StoreKey::Ok(k) => k,
        StoreKey::TooLong => return retval.set(v8::undefined(scope).into()),
        StoreKey::Failed => return,
    };
    let found = scope
        .get_slot::<RuntimeState>()
        .and_then(|s| s.host.load_stored(&key));
    match found {
        Some(v) => match raw_json_to_v8(scope, v.get()) {
            Some(js) => retval.set(js),
            None => throw_error(scope, "failed to deserialize stored value"),
        },
        None => retval.set(v8::undefined(scope).into()),
    }
});

v8_cb!(yield_control_callback(scope, _args, _retval) {
    if let Some(state) = scope.get_slot_mut::<RuntimeState>() {
        state.host.request_yield();
    }
});

v8_cb!(exit_callback(scope, _args, _retval) {
    if let Some(state) = scope.get_slot_mut::<RuntimeState>() {
        state.host.exit_requested = true;
    }
    scope.terminate_execution();
});

fn try_coerce_number(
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

v8_cb!(set_timeout_callback(scope, args, retval) {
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

v8_cb!(clear_timeout_callback(scope, args, _retval) {
    if args.length() == 0 || args.get(0).is_null_or_undefined() {
        return;
    }
    if let Some(id) = try_coerce_number(scope, args.get(0))
        .flatten()
        .and_then(host_bridge::parse_timeout_id)
        && let Some(state) = scope.get_slot_mut::<RuntimeState>()
    {
        state.pending_timeouts.remove(&id);
    }
});

fn invoke_timeout(scope: &mut v8::PinScope<'_, '_>, id: u64) -> Result<(), String> {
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

extern "C" fn promise_reject_callback(msg: v8::PromiseRejectMessage) {
    v8::callback_scope!(unsafe scope, &msg);
    let key = msg.get_promise().get_identity_hash().get() as u32 as u64;
    match msg.get_event() {
        v8::PromiseRejectEvent::PromiseRejectWithNoHandler
            if scope
                .get_slot_mut::<RuntimeState>()
                .is_some_and(|s| s.unhandled_rejections.record_pending(key)) =>
        {
            let text = msg.get_value().map_or_else(
                || "Promise rejected".to_string(),
                |v| value_to_error_text(scope, v),
            );
            if let Some(s) = scope.get_slot_mut::<RuntimeState>() {
                s.unhandled_rejections.set_message(key, text);
            }
        }
        v8::PromiseRejectEvent::PromiseHandlerAddedAfterReject => {
            if let Some(s) = scope.get_slot_mut::<RuntimeState>() {
                s.unhandled_rejections.mark_handled(key);
            }
        }
        _ => {}
    }
}

fn dynamic_import_callback<'s>(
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

fn stringify_v8<'s>(
    scope: &mut v8::PinScope<'s, '_>,
    val: v8::Local<'s, v8::Value>,
    _max_hint: Option<usize>,
) -> Result<Option<v8::Local<'s, v8::String>>, String> {
    tc!(tc = scope);
    if let Some(s) = v8::json::stringify(&tc, val) {
        return Ok(Some(s));
    }
    let terminated = tc.has_terminated() || !tc.can_continue();
    if terminated {
        tc.rethrow();
        return Err(host_bridge::TERMINATED_ERROR_TEXT.to_string());
    }
    if tc.has_caught() {
        return Err(match tc.exception() {
            Some(exc) => value_to_error_text(&mut tc, exc),
            None => "unknown JavaScript exception".to_string(),
        });
    }
    Ok(None)
}

fn v8_to_raw_json<'a>(
    scope: &mut v8::PinScope<'a, '_>,
    val: v8::Local<'a, v8::Value>,
    max_bytes: usize,
) -> Result<Option<(Box<RawValue>, usize)>, String> {
    if scope.is_execution_terminating() {
        return Err(host_bridge::TERMINATED_ERROR_TEXT.to_string());
    }
    if val.is_undefined() {
        return Ok(None);
    }
    let Some(s) = stringify_v8(scope, val, Some(max_bytes))? else {
        return Ok(None);
    };
    let len = s.utf8_length(scope);
    if len > max_bytes {
        return Err(format!(
            "serialized JS value exceeds {max_bytes}-byte limit ({len} bytes)"
        ));
    }
    host_bridge::validate_store_json(s.to_rust_string_lossy(scope), max_bytes).map(Some)
}

fn raw_json_to_v8<'s>(
    scope: &mut v8::PinScope<'s, '_>,
    raw_json: &str,
) -> Option<v8::Local<'s, v8::Value>> {
    if raw_json.len() > MAX_TOOL_REPLY_BYTES {
        return None;
    }
    v8::String::new(scope, raw_json).and_then(|js| v8::json::parse(scope, js))
}

fn value_to_error_text(scope: &mut v8::PinScope<'_, '_>, val: v8::Local<'_, v8::Value>) -> String {
    if scope.is_execution_terminating() {
        return host_bridge::TERMINATED_ERROR_TEXT.to_string();
    }
    if is_exit_requested(scope) {
        return String::new();
    }
    tc!(tc = scope);
    let stack = v8::Local::<v8::Object>::try_from(val)
        .ok()
        .and_then(|o| v8::String::new(&tc, "stack").and_then(|k| o.get(&tc, k.into())));
    if tc.has_terminated() || !tc.can_continue() {
        tc.rethrow();
        return host_bridge::TERMINATED_ERROR_TEXT.to_string();
    }
    if let Some(s) = stack.and_then(|v| v8::Local::<v8::String>::try_from(v).ok()) {
        return copy_v8_string_truncated(&mut tc, s, MAX_ERROR_TEXT_BYTES).0;
    }
    if is_exit_requested(&tc) {
        return String::new();
    }
    let s = val.to_string(&tc);
    if tc.has_terminated() || !tc.can_continue() {
        tc.rethrow();
        return host_bridge::TERMINATED_ERROR_TEXT.to_string();
    }
    s.map_or_else(
        || "JavaScript error".to_string(),
        |s| copy_v8_string_truncated(&mut tc, s, MAX_ERROR_TEXT_BYTES).0,
    )
}

fn throw_error(scope: &mut v8::PinScope<'_, '_>, msg: &str) {
    if !scope.is_execution_terminating()
        && let Some(s) = v8::String::new(scope, msg)
    {
        let err = v8::Exception::type_error(scope, s);
        scope.throw_exception(err);
    }
}

#[cfg(test)]
mod test_support {
    use super::*;

    pub(crate) async fn spawn_runtime(
        spec: RuntimeSpec,
        terminated_flag: Arc<AtomicBool>,
        yield_queued: Arc<AtomicBool>,
        event_tx: tokio::sync::mpsc::UnboundedSender<RuntimeEvent>,
    ) -> Result<(std_mpsc::Sender<RuntimeCommand>, v8::IsolateHandle), String> {
        use std::panic::{AssertUnwindSafe, catch_unwind};
        tokio::task::spawn_blocking(ensure_initialized)
            .await
            .map_err(|e| format!("V8 init task failed: {e}"))??;
        let (command_tx, command_rx) = std_mpsc::channel();
        let (handle_tx, handle_rx) = tokio::sync::oneshot::channel();
        let (mut handle_tx, mut spec) = (Some(handle_tx), Some(spec));
        std::thread::Builder::new()
            .name("reach-v8-cell".to_string())
            .spawn(move || {
                let panic_tx = event_tx.clone();
                let res = catch_unwind(AssertUnwindSafe(|| {
                    let _ = run_warm_isolate(
                        terminated_flag,
                        Some(yield_queued),
                        command_rx,
                        |iso_handle| {
                            let tx = handle_tx
                                .take()
                                .ok_or_else(|| "handle_tx taken".to_string())?;
                            tx.send(iso_handle)
                                .map_err(|_| "handle_rx dropped".to_string())?;
                            Ok(spec.take())
                        },
                        EventSink::Channel(event_tx),
                    );
                }));
                if res.is_err() {
                    let _ = panic_tx.send(RuntimeEvent::ThreadPanicked);
                }
            })
            .map_err(|e| format!("failed to spawn V8 worker thread: {e}"))?;
        let isolate_handle = handle_rx
            .await
            .map_err(|_| "V8 worker thread exited before initialization".to_string())?;
        Ok((command_tx, isolate_handle))
    }
}

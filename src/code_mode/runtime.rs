//! Supervised V8 isolate worker thread implementing OpenAI Codex's async ES module execution.
use super::common::*;
use super::schema::ToolSpecEntry;
use super::v8_init::ensure_initialized;
use serde::Serialize;
use serde_json::value::RawValue;
use std::{
    alloc::{Layout, alloc, alloc_zeroed, dealloc},
    cmp::Reverse,
    collections::{BinaryHeap, HashMap, HashSet},
    ffi::c_void,
    ptr::null_mut,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc as std_mpsc,
    },
    time::{Duration, Instant},
};

const MAX_HEAP_BYTES: usize = 128 * 1024 * 1024;
const AB_ALIGN: usize = 16;

pub(crate) struct IsolateOutcome {
    /// True only when the cell ran to normal completion without JS errors, OOM, or termination.
    pub(crate) clean: bool,
}

struct RuntimeState {
    event_sink: EventSink,
    pending_tool_calls: HashMap<String, (v8::Global<v8::PromiseResolver>, usize)>,
    pending_tool_input_bytes: usize,
    pending_timeouts: HashMap<u64, v8::Global<v8::Function>>,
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
    had_error: bool,
    started_at: Instant,
    oom_flag: Arc<AtomicBool>,
    terminated_flag: Arc<AtomicBool>,
    yield_sent_this_turn: bool,
    yield_queued: Option<Arc<AtomicBool>>,
    unhandled_rejections: UnhandledRejections,
}

impl RuntimeState {
    fn pop_due_timer(&mut self) -> Option<u64> {
        let now = Instant::now();
        while let Some(&Reverse((when, id))) = self.timer_heap.peek() {
            if !self.pending_timeouts.contains_key(&id) {
                self.timer_heap.pop();
                continue;
            }
            if when <= now {
                self.timer_heap.pop();
                return Some(id);
            }
            break;
        }
        None
    }

    fn next_timer_deadline(&mut self) -> Option<Instant> {
        while let Some(&Reverse((when, id))) = self.timer_heap.peek() {
            if self.pending_timeouts.contains_key(&id) {
                return Some(when);
            }
            self.timer_heap.pop();
        }
        None
    }

    fn delete_stored(&mut self, key: String) {
        if let Some((_, prev_b)) = self.stored_values.remove(&key) {
            self.stored_total_bytes = self.stored_total_bytes.saturating_sub(key.len() + prev_b);
        }
        if self.initial_store_keys.contains(&key) {
            self.stored_write_seq += 1;
            let seq = self.stored_write_seq;
            self.stored_writes.insert(key, (None, seq));
        } else {
            self.stored_writes.remove(&key);
        }
    }

    fn put_stored(
        &mut self,
        key: String,
        val: Box<RawValue>,
        val_bytes: usize,
    ) -> Result<(), String> {
        let prev_bytes = self
            .stored_values
            .get(&key)
            .map_or(0, |(_, b)| key.len() + *b);
        let next_bytes = self.stored_total_bytes.saturating_sub(prev_bytes) + key.len() + val_bytes;
        let is_new = !self.stored_values.contains_key(&key);
        if is_new && self.stored_values.len() >= MAX_STORE_KEYS_PER_PRINCIPAL {
            return Err(format!(
                "store() key limit exceeded ({MAX_STORE_KEYS_PER_PRINCIPAL} keys)"
            ));
        }
        if next_bytes > MAX_STORE_BYTES_PER_PRINCIPAL {
            return Err("store() total memory limit exceeded (4 MiB)".to_string());
        }
        self.stored_total_bytes = next_bytes;
        self.stored_write_seq += 1;
        let seq = self.stored_write_seq;
        let val = Arc::new(val);
        self.stored_values
            .insert(key.clone(), (Arc::clone(&val), val_bytes));
        self.stored_writes
            .insert(key, (Some((val, val_bytes)), seq));
        Ok(())
    }
}

enum CompletionState {
    Pending,
    Completed { error_text: Option<String> },
}

#[cfg(test)]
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
    let mut handle_tx = Some(handle_tx);
    let mut spec = Some(spec);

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
                        if handle_tx
                            .take()
                            .is_none_or(|tx| tx.send(iso_handle).is_err())
                        {
                            return Ok(None);
                        }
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
    fn reserve(&self, len: usize) -> bool {
        self.used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                cur.checked_add(len)
                    .filter(|&next| next <= MAX_ARRAY_BUFFER_BYTES)
            })
            .is_ok()
    }

    fn alloc_impl(&self, len: usize, zeroed: bool) -> *mut c_void {
        if len == 0 {
            return ZERO_SENTINEL.as_ptr() as *mut c_void;
        }
        let Ok(layout) = Layout::from_size_align(len, AB_ALIGN) else {
            return null_mut();
        };
        if !self.reserve(len) {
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
            null_mut()
        } else {
            ptr as *mut c_void
        }
    }
}

unsafe extern "C" fn ab_allocate(handle: &BoundedArrayBufferAllocator, len: usize) -> *mut c_void {
    handle.alloc_impl(len, true)
}

unsafe extern "C" fn ab_allocate_uninit(
    handle: &BoundedArrayBufferAllocator,
    len: usize,
) -> *mut c_void {
    handle.alloc_impl(len, false)
}

unsafe extern "C" fn ab_free(handle: &BoundedArrayBufferAllocator, data: *mut c_void, len: usize) {
    if len == 0 || data.is_null() || data == ZERO_SENTINEL.as_ptr() as *mut c_void {
        return;
    }
    if let Ok(layout) = Layout::from_size_align(len, AB_ALIGN) {
        unsafe { dealloc(data as *mut u8, layout) };
        handle.used.fetch_sub(len, Ordering::AcqRel);
    }
}

unsafe extern "C" fn ab_drop(handle: *const BoundedArrayBufferAllocator) {
    if !handle.is_null() {
        unsafe { drop(Box::from_raw(handle as *mut BoundedArrayBufferAllocator)) };
    }
}

unsafe extern "C" fn ab_max_size(_handle: &BoundedArrayBufferAllocator) -> usize {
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
    _initial_heap_limit: usize,
) -> usize {
    if !data.is_null() {
        let ctx = unsafe { &*(data as *const OomContext) };
        let already_triggered = ctx.flag.swap(true, Ordering::AcqRel);
        ctx.handle.terminate_execution();
        if !already_triggered {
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

        let spec = match on_ready(isolate_handle)? {
            Some(s) => s,
            None => return Ok(IsolateOutcome { clean: false }),
        };
        if terminated_flag.load(Ordering::Acquire) {
            return Ok(IsolateOutcome { clean: false });
        }

        let RuntimeSpec {
            source,
            enabled_tools,
            stored_values,
            inputs,
        } = spec;
        let initial_store_keys: HashSet<String> = stored_values.keys().cloned().collect();
        let stored_total_bytes: usize = stored_values.iter().map(|(k, (_, b))| k.len() + *b).sum();
        scope.set_slot(RuntimeState {
            event_sink,
            pending_tool_calls: HashMap::new(),
            pending_tool_input_bytes: 0,
            pending_timeouts: HashMap::new(),
            timer_heap: BinaryHeap::new(),
            initial_store_keys,
            stored_values,
            stored_writes: HashMap::new(),
            stored_write_seq: 0,
            stored_total_bytes,
            enabled_tools,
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
            had_error: false,
            started_at: Instant::now(),
            oom_flag: Arc::clone(&oom_flag),
            terminated_flag: Arc::clone(&terminated_flag),
            yield_sent_this_turn: false,
            yield_queued,
            unhandled_rejections: UnhandledRejections::default(),
        });

        if let Err(err) =
            install_cell_wrappers(scope, hooks.wrap_tools, hooks.install_inputs, &inputs)
        {
            send_result(scope, Some(err));
            false
        } else {
            drive_isolate(scope, &source, &emit_return_fn, &command_rx);
            scope
                .get_slot::<RuntimeState>()
                .is_some_and(|s| !s.had_error && !s.oom_flag.load(Ordering::Acquire))
                && !terminated_flag.load(Ordering::Acquire)
        }
    };
    drop(guarded);
    Ok(IsolateOutcome { clean })
}

#[inline]
fn is_terminated(scope: &v8::PinScope<'_, '_>) -> bool {
    scope
        .get_slot::<RuntimeState>()
        .is_some_and(|s| s.terminated_flag.load(Ordering::Acquire))
}

fn drain_microtasks_and_check(
    scope: &mut v8::PinScope<'_, '_>,
    pending_promise: &mut Option<v8::Global<v8::Promise>>,
    emit_return_fn: &v8::Global<v8::Function>,
) -> bool {
    {
        let tc = std::pin::pin!(v8::TryCatch::new(scope));
        let mut tc = tc.init();
        tc.perform_microtask_checkpoint();
        if tc.has_terminated() || !tc.can_continue() {
            send_result(&mut tc, Some("JavaScript execution terminated".to_string()));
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
    loop {
        let due_id = scope
            .get_slot_mut::<RuntimeState>()
            .and_then(RuntimeState::pop_due_timer);
        let Some(id) = due_id else { break };
        if is_terminated(scope) {
            return false;
        }
        if let Some(s) = scope.get_slot_mut::<RuntimeState>() {
            s.yield_sent_this_turn = false;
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
        s.yield_sent_this_turn = false;
    }
    v8::scope!(let iter_scope, scope);
    match command {
        RuntimeCommand::Terminate => return false,
        RuntimeCommand::ToolResponse { id, value } => {
            if let Some(s) = iter_scope.get_slot_mut::<RuntimeState>() {
                s.event_sink.send(RuntimeEvent::ToolAck { id: id.clone() });
            }
            if let Err(err) = resolve_tool(iter_scope, &id, Ok(value)) {
                send_result(iter_scope, Some(err));
                return false;
            }
        }
        RuntimeCommand::ToolError {
            id,
            error_text,
            code,
            recovery,
        } => {
            if let Err(err) = resolve_tool(iter_scope, &id, Err((error_text, code, recovery))) {
                send_result(iter_scope, Some(err));
                return false;
            }
        }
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
        Err(err) => {
            send_result(scope, Some(err));
            return;
        }
    };

    if let CompletionState::Completed { error_text } =
        completion_state(scope, pending_promise.as_ref(), emit_return_fn)
    {
        send_result(scope, error_text);
        return;
    }

    loop {
        // 1. Fire all due timers without needing a Tokio runtime inside the worker.
        if !fire_due_timers(scope, &mut pending_promise, emit_return_fn) {
            return;
        }

        // 2. Flush buffered text output and block until the next host command or timer.
        if let Some(s) = scope.get_slot_mut::<RuntimeState>() {
            s.event_sink.flush();
        }
        let next_deadline = scope
            .get_slot_mut::<RuntimeState>()
            .and_then(RuntimeState::next_timer_deadline);
        let no_pending_tools = scope
            .get_slot::<RuntimeState>()
            .is_some_and(|s| s.pending_tool_calls.is_empty());
        if next_deadline.is_none() && no_pending_tools {
            send_result(
                scope,
                Some("Top-level await never settled (no pending tool calls or timers)".to_string()),
            );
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
        if is_terminated(scope) {
            break;
        }
        if !handle_command(scope, command, &mut pending_promise, emit_return_fn) {
            return;
        }
    }
}

fn send_result(scope: &mut v8::PinScope<'_, '_>, error_text: Option<String>) {
    if let Some(s) = scope.get_slot_mut::<RuntimeState>() {
        let mut writes: Vec<_> = s
            .stored_writes
            .drain()
            .map(|(k, (val, seq))| (k, val, seq))
            .collect();
        writes.sort_by_key(|(_, _, seq)| *seq);
        let ordered: Vec<StoredWrite> = writes.into_iter().map(|(k, v, _)| (k, v)).collect();
        let error_text = if s.exit_requested {
            None
        } else if s.oom_flag.load(Ordering::Acquire) {
            Some("JavaScript heap memory limit exceeded".to_string())
        } else {
            error_text
        };
        if error_text.is_some() {
            s.had_error = true;
        }
        s.event_sink.send(RuntimeEvent::Result {
            stored_writes: ordered,
            error_text,
        });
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
    wrap_tools: v8::Local<'s, v8::Function>,
    install_inputs: v8::Local<'s, v8::Function>,
    inputs: &[(String, String)],
) -> Result<(), String> {
    {
        let tc = std::pin::pin!(v8::TryCatch::new(scope));
        let mut tc = tc.init();
        tc.set_verbose(false);
        let recv = v8::undefined(&tc).into();
        wrap_tools
            .call(&tc, recv, &[])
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
    let tc = std::pin::pin!(v8::TryCatch::new(scope));
    let mut tc = tc.init();
    tc.set_verbose(false);
    let recv = v8::undefined(&tc).into();
    install_inputs
        .call(&tc, recv, &[obj.into()])
        .ok_or_else(|| "install `INPUTS` proxy".to_string())?;
    Ok(())
}

fn install_base_globals<'s>(scope: &mut v8::PinScope<'s, '_>) -> Result<HelperHooks<'s>, String> {
    let global = scope.get_current_context().global(scope);
    for forbidden in ["console", "Atomics", "SharedArrayBuffer", "WebAssembly"] {
        if let Some(k) = v8::String::new(scope, forbidden) {
            let _ = global.delete(scope, k.into());
        }
    }

    for name in ["tools", "ALL_TOOLS"] {
        let key = v8::String::new(scope, name).ok_or("alloc global key")?;
        if global.set_lazy_data_property(scope, key.into(), catalog_global) != Some(true) {
            return Err(format!("failed to install `{name}`"));
        }
    }

    bind_fn(scope, global, "text", text_callback)?;
    bind_fn(scope, global, "content", content_callback)?;
    bind_fn(scope, global, "image", image_callback)?;
    bind_fn(scope, global, "store", store_callback)?;
    bind_fn(scope, global, "load", load_callback)?;
    bind_fn(scope, global, "store_keys", store_keys_callback)?;
    bind_fn(scope, global, "yield_control", yield_control_callback)?;
    bind_fn(scope, global, "exit", exit_callback)?;
    bind_fn(scope, global, "setTimeout", set_timeout_callback)?;
    bind_fn(scope, global, "clearTimeout", clear_timeout_callback)?;

    let perf = v8::Object::new(scope);
    bind_fn(scope, perf, "now", perf_now_callback)?;
    let _ = perf.set_integrity_level(scope, v8::IntegrityLevel::Frozen);
    let perf_key = v8::String::new(scope, "performance").ok_or("alloc performance key")?;
    if global.set(scope, perf_key.into(), perf.into()) != Some(true) {
        return Err("set `performance`".to_string());
    }

    let tc = std::pin::pin!(v8::TryCatch::new(scope));
    let mut tc = tc.init();
    tc.set_verbose(false);
    let src = v8::String::new(&tc, include_str!("helpers.js")).ok_or("alloc helpers.js")?;
    let script = v8::Script::compile(&tc, src, None).ok_or("compile helpers.js")?;
    let ret = script.run(&tc).ok_or("run helpers.js")?;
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
    global: v8::Local<'s, v8::Object>,
    name: &str,
    cb: F,
) -> Result<(), String> {
    let key = v8::String::new(scope, name).ok_or("alloc helper key")?;
    let tmpl = v8::FunctionTemplate::new(scope, cb);
    let func = tmpl
        .get_function(scope)
        .ok_or_else(|| format!("create `{name}`"))?;
    if global.set(scope, key.into(), func.into()) != Some(true) {
        return Err(format!("set `{name}`"));
    }
    Ok(())
}

fn catalog_global(
    scope: &mut v8::PinScope<'_, '_>,
    key: v8::Local<v8::Name>,
    _args: v8::PropertyCallbackArguments,
    mut retval: v8::ReturnValue<v8::Value>,
) {
    let Some(tools) = scope
        .get_slot::<RuntimeState>()
        .map(|s| Arc::clone(&s.enabled_tools))
    else {
        throw_error(scope, "code-mode catalog unavailable");
        return;
    };
    let key_str = key.to_rust_string_lossy(scope);
    if key_str == "tools" {
        let obj = v8::Object::new(scope);
        for (idx, spec) in tools.iter().enumerate() {
            let Some(k) = v8::String::new(scope, &spec.js_name) else {
                throw_error(scope, "alloc tool name");
                return;
            };
            let data = v8::Integer::new(scope, idx as i32);
            let tmpl = v8::FunctionTemplate::builder(tool_callback)
                .data(data.into())
                .build(scope);
            let Some(func) = tmpl.get_function(scope) else {
                throw_error(scope, "create tool fn");
                return;
            };
            let _ = obj.create_data_property(scope, k.into(), func.into());
        }
        retval.set(obj.into());
    } else {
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
        let arr: Vec<AllToolEntry<'_>> = tools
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
        match serde_json::to_string(&arr)
            .ok()
            .and_then(|s| raw_json_to_v8(scope, &s))
        {
            Some(v) => {
                if let Ok(arr_obj) = v8::Local::<v8::Array>::try_from(v) {
                    let len = arr_obj.length();
                    let params_key = v8::String::new(scope, "params");
                    for i in 0..len {
                        if let Some(elem) = arr_obj.get_index(scope, i)
                            && let Ok(elem_obj) = v8::Local::<v8::Object>::try_from(elem)
                        {
                            if let Some(pk) = params_key
                                && let Some(pv) = elem_obj.get(scope, pk.into())
                                && let Ok(p_arr) = v8::Local::<v8::Array>::try_from(pv)
                            {
                                for j in 0..p_arr.length() {
                                    if let Some(pair) = p_arr.get_index(scope, j)
                                        && let Ok(pair_obj) =
                                            v8::Local::<v8::Object>::try_from(pair)
                                    {
                                        let _ = pair_obj
                                            .set_integrity_level(scope, v8::IntegrityLevel::Frozen);
                                    }
                                }
                                let _ =
                                    p_arr.set_integrity_level(scope, v8::IntegrityLevel::Frozen);
                            }
                            let _ = elem_obj.set_integrity_level(scope, v8::IntegrityLevel::Frozen);
                        }
                    }
                    let _ = arr_obj.set_integrity_level(scope, v8::IntegrityLevel::Frozen);
                }
                retval.set(v);
            }
            None => throw_error(scope, "failed to construct ALL_TOOLS"),
        }
    }
}

macro_rules! extract_catch {
    ($tc:expr) => {{
        let tc = &mut $tc;
        if tc.has_terminated() || !tc.can_continue() {
            "JavaScript execution terminated".to_string()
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
        let expr_call = format!("{expr_fn}()");
        let tc = std::pin::pin!(v8::TryCatch::new(scope));
        let tc = tc.init();
        if let Some(src) = v8::String::new(&tc, &expr_call) {
            let origin = make_cell_origin(&tc)?;
            if let Some(script) = v8::Script::compile(&tc, src, Some(&origin)) {
                return Ok(script);
            }
        }
        if tc.has_terminated() || !tc.can_continue() {
            return Err("JavaScript execution terminated".to_string());
        }
        // Discard expression-mode SyntaxError and fall back to statement mode.
    }

    let stmt_call = format!("{}()", wrap_cell_statement_fn(source_text));
    let tc = std::pin::pin!(v8::TryCatch::new(scope));
    let mut tc = tc.init();
    let src = v8::String::new(&tc, &stmt_call).ok_or("failed to allocate script source")?;
    let origin = make_cell_origin(&tc)?;
    v8::Script::compile(&tc, src, Some(&origin)).ok_or_else(|| extract_catch!(tc))
}

fn evaluate_main_script(
    scope: &mut v8::PinScope<'_, '_>,
    source_text: &str,
) -> Result<Option<v8::Global<v8::Promise>>, String> {
    let script = compile_cell_script(scope, source_text)?;
    let tc = std::pin::pin!(v8::TryCatch::new(scope));
    let mut tc = tc.init();
    let result = script.run(&tc).ok_or_else(|| extract_catch!(tc))?;
    tc.perform_microtask_checkpoint();
    if tc.has_terminated() || !tc.can_continue() {
        return Err("JavaScript execution terminated".to_string());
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
        if state.exit_requested {
            return CompletionState::Completed { error_text: None };
        }
        if state.oom_flag.load(Ordering::Acquire) {
            return CompletionState::Completed {
                error_text: Some("JavaScript heap memory limit exceeded".to_string()),
            };
        }
    }
    if scope.is_execution_terminating() {
        return CompletionState::Completed {
            error_text: Some("JavaScript execution terminated".to_string()),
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
        v8::PromiseState::Fulfilled => {
            let error_text = scope
                .get_slot_mut::<RuntimeState>()
                .and_then(|s| s.unhandled_rejections.take_error());
            if error_text.is_some() {
                return CompletionState::Completed { error_text };
            }
            let val = promise.result(scope);
            if !val.is_undefined() {
                let tc = std::pin::pin!(v8::TryCatch::new(scope));
                let mut tc = tc.init();
                let emit_fn = v8::Local::new(&tc, emit_return_fn);
                let recv = v8::undefined(&tc).into();
                let _ = emit_fn.call(&tc, recv, &[val]);
                if tc.has_terminated() || !tc.can_continue() {
                    if tc
                        .get_slot::<RuntimeState>()
                        .is_some_and(|s| s.exit_requested)
                    {
                        return CompletionState::Completed { error_text: None };
                    }
                    return CompletionState::Completed {
                        error_text: Some("JavaScript execution terminated".to_string()),
                    };
                }
                if tc.has_caught() {
                    return CompletionState::Completed {
                        error_text: Some(extract_catch!(tc)),
                    };
                }
            }
            CompletionState::Completed { error_text: None }
        }
        v8::PromiseState::Rejected => {
            let err = promise.result(scope);
            CompletionState::Completed {
                error_text: Some(value_to_error_text(scope, err)),
            }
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
            s.pending_tool_input_bytes = s.pending_tool_input_bytes.saturating_sub(input_bytes);
            Some(resolver)
        })
        .ok_or_else(|| format!("unknown tool call `{id}`"))?;

    let tc = std::pin::pin!(v8::TryCatch::new(scope));
    let mut tc = tc.init();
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
                if let Some(c) = code
                    && let (Some(k), Some(v)) =
                        (v8::String::new(&tc, "code"), v8::String::new(&tc, &c))
                {
                    let _ = obj.create_data_property(&tc, k.into(), v.into());
                }
                if let Some(r) = recovery
                    && let (Some(k), Some(v)) =
                        (v8::String::new(&tc, "recovery"), v8::String::new(&tc, &r))
                {
                    let _ = obj.create_data_property(&tc, k.into(), v.into());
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

fn tool_callback(
    scope: &mut v8::PinScope<'_, '_>,
    args: v8::FunctionCallbackArguments,
    mut retval: v8::ReturnValue<v8::Value>,
) {
    let Some(idx) = args
        .data()
        .int32_value(scope)
        .and_then(|i| usize::try_from(i).ok())
    else {
        throw_error(scope, "invalid tool callback index");
        return;
    };
    if scope
        .get_slot::<RuntimeState>()
        .is_some_and(|s| s.exit_requested)
    {
        if let Some(resolver) = v8::PromiseResolver::new(scope) {
            retval.set(resolver.get_promise(scope).into());
        }
        return;
    }
    let (input, input_bytes) = if args.length() == 0 || args.get(0).is_undefined() {
        (empty_raw_object(), 2)
    } else {
        match v8_to_raw_json(scope, args.get(0), MAX_TOOL_INPUT_BYTES) {
            Ok(Some((v, len))) => (v, len),
            Ok(None) => (empty_raw_object(), 2),
            Err(e) => {
                throw_error(scope, &e);
                return;
            }
        }
    };
    if scope.is_execution_terminating() {
        return;
    }
    if scope
        .get_slot::<RuntimeState>()
        .is_some_and(|s| s.exit_requested)
    {
        if let Some(resolver) = v8::PromiseResolver::new(scope) {
            retval.set(resolver.get_promise(scope).into());
        }
        return;
    }

    let op_name = {
        let Some(state) = scope.get_slot::<RuntimeState>() else {
            throw_error(scope, "runtime state unavailable");
            return;
        };
        if state.total_tool_calls >= MAX_NESTED_TOOL_CALLS {
            throw_error(
                scope,
                &format!("nested tool call limit exceeded ({MAX_NESTED_TOOL_CALLS})"),
            );
            return;
        }
        if state.pending_tool_input_bytes.saturating_add(input_bytes)
            > MAX_PENDING_HOST_BYTES_PER_CELL
        {
            throw_error(
                scope,
                &format!(
                    "pending nested tool input buffer exceeded ({MAX_PENDING_HOST_BYTES_PER_CELL} bytes); await existing calls first"
                ),
            );
            return;
        }
        let Some(spec) = state.enabled_tools.get(idx) else {
            throw_error(scope, "tool index out of range");
            return;
        };
        spec.op_name.clone()
    };

    let Some(resolver) = v8::PromiseResolver::new(scope) else {
        throw_error(scope, "failed to create promise");
        return;
    };
    let promise = resolver.get_promise(scope);
    let global_resolver = v8::Global::new(scope, resolver);

    if let Some(state) = scope.get_slot_mut::<RuntimeState>() {
        let id = format!("t-{}", state.next_tool_call_id);
        state.next_tool_call_id += 1;
        state.total_tool_calls += 1;
        state.pending_tool_input_bytes = state.pending_tool_input_bytes.saturating_add(input_bytes);
        state
            .pending_tool_calls
            .insert(id.clone(), (global_resolver, input_bytes));
        state.event_sink.send(RuntimeEvent::ToolCall {
            id,
            op_name,
            input,
            input_bytes,
        });
    }
    retval.set(promise.into());
}

fn mark_truncated(state: &mut RuntimeState) {
    if state.exit_requested {
        return;
    }
    if !state.truncation_notified {
        state.truncation_notified = true;
        state.event_sink.send(RuntimeEvent::OutputTruncated);
    }
}

fn truncate_utf8_in_place(s: &mut String, max_bytes: usize) -> bool {
    if s.len() <= max_bytes {
        return false;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
    true
}

fn take_text_budget_or_mark_truncated(scope: &mut v8::PinScope<'_, '_>) -> Option<usize> {
    let remain = scope
        .get_slot::<RuntimeState>()
        .map(|s| {
            if s.exit_requested || s.emitted_items >= MAX_OUTPUT_ITEMS_PER_CELL {
                0
            } else {
                MAX_CELL_TEXT_BYTES
                    .saturating_sub(s.emitted_text_bytes)
                    .min(MAX_SINGLE_TEXT_BYTES)
            }
        })
        .unwrap_or(0);
    if remain == 0 {
        if let Some(state) = scope.get_slot_mut::<RuntimeState>() {
            mark_truncated(state);
        }
        None
    } else {
        Some(remain)
    }
}

fn emit_text(scope: &mut v8::PinScope<'_, '_>, mut text: String, was_truncated: bool) {
    let Some(state) = scope.get_slot_mut::<RuntimeState>() else {
        return;
    };
    if state.exit_requested {
        return;
    }
    if was_truncated {
        mark_truncated(state);
    }
    if text.is_empty() && was_truncated {
        return;
    }
    if state.emitted_items >= MAX_OUTPUT_ITEMS_PER_CELL {
        mark_truncated(state);
        return;
    }
    let remain = MAX_CELL_TEXT_BYTES.saturating_sub(state.emitted_text_bytes);
    if remain == 0 {
        mark_truncated(state);
        return;
    }
    let cut = truncate_utf8_in_place(&mut text, remain);
    state.emitted_text_bytes += text.len();
    state.emitted_items += 1;
    state
        .event_sink
        .send(RuntimeEvent::Output(OutputItem::Text { text }));
    if cut {
        mark_truncated(state);
    }
}

fn emit_image(scope: &mut v8::PinScope<'_, '_>, item: OutputItem) {
    let Some(state) = scope.get_slot_mut::<RuntimeState>() else {
        return;
    };
    if state.exit_requested {
        return;
    }
    let OutputItem::Image { ref data, .. } = item else {
        return;
    };
    if state.emitted_items >= MAX_OUTPUT_ITEMS_PER_CELL
        || state.emitted_images >= MAX_CELL_IMAGES
        || state.emitted_image_bytes + data.len() > MAX_CELL_IMAGE_B64_BYTES
    {
        mark_truncated(state);
        return;
    }
    state.emitted_images += 1;
    state.emitted_image_bytes += data.len();
    state.emitted_items += 1;
    state.event_sink.send(RuntimeEvent::Output(item));
}

fn copy_v8_string_truncated(
    scope: &mut v8::PinScope<'_, '_>,
    s: v8::Local<'_, v8::String>,
    max_bytes: usize,
) -> (String, bool) {
    if max_bytes == 0 {
        return (String::new(), s.utf8_length(scope) > 0);
    }
    let total = s.utf8_length(scope);
    if total <= max_bytes {
        return (s.to_rust_string_lossy(scope), false);
    }
    let mut buf = vec![0u8; max_bytes];
    let written = s.write_utf8_v2(scope, &mut buf, v8::WriteFlags::kReplaceInvalidUtf8, None);
    buf.truncate(written);
    let mut text = String::from_utf8_lossy(&buf).into_owned();
    truncate_utf8_in_place(&mut text, max_bytes);
    (text, true)
}

fn text_callback(
    scope: &mut v8::PinScope<'_, '_>,
    args: v8::FunctionCallbackArguments,
    _retval: v8::ReturnValue<v8::Value>,
) {
    let Some(remain) = take_text_budget_or_mark_truncated(scope) else {
        return;
    };
    let val = if args.length() == 0 {
        v8::undefined(scope).into()
    } else {
        args.get(0)
    };
    if val.is_undefined()
        || val.is_null()
        || val.is_boolean()
        || val.is_number()
        || val.is_big_int()
        || val.is_string()
    {
        let (text, cut) = if let Ok(s) = v8::Local::<v8::String>::try_from(val) {
            copy_v8_string_truncated(scope, s, remain)
        } else {
            let mut s = val.to_rust_string_lossy(scope);
            let cut = truncate_utf8_in_place(&mut s, remain);
            (s, cut)
        };
        emit_text(scope, text, cut);
        return;
    }

    match stringify_v8_truncated(scope, val, remain) {
        Ok(Some((s, cut))) => emit_text(scope, s, cut),
        Ok(None) | Err(_) => {
            if !scope.is_execution_terminating()
                && !scope
                    .get_slot::<RuntimeState>()
                    .is_some_and(|s| s.exit_requested)
            {
                let tc = std::pin::pin!(v8::TryCatch::new(scope));
                let mut tc = tc.init();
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
        }
    }
}

fn image_callback(
    scope: &mut v8::PinScope<'_, '_>,
    args: v8::FunctionCallbackArguments,
    _retval: v8::ReturnValue<v8::Value>,
) {
    if args.length() == 0 {
        throw_error(
            scope,
            "image() expects a data: URI, { image_url }, or { data, mime_type }",
        );
        return;
    }
    match parse_image_value(scope, args.get(0)) {
        Ok(item) => emit_image(scope, item),
        Err(e) => throw_error(scope, &e),
    }
}

fn get_v8_string_prop(
    scope: &mut v8::PinScope<'_, '_>,
    obj: v8::Local<'_, v8::Object>,
    name: &str,
    max_bytes: usize,
) -> Result<Option<String>, String> {
    let tc = std::pin::pin!(v8::TryCatch::new(scope));
    let mut tc = tc.init();
    let Some(k) = v8::String::new(&tc, name) else {
        return Err("alloc property key".to_string());
    };
    let Some(val) = obj.get(&tc, k.into()) else {
        if tc.has_caught() || tc.has_terminated() {
            return Err(extract_catch!(tc));
        }
        return Ok(None);
    };
    if tc.has_caught() || tc.has_terminated() {
        return Err(extract_catch!(tc));
    }
    if let Ok(s) = v8::Local::<v8::String>::try_from(val) {
        if s.utf8_length(&tc) > max_bytes {
            return Err(format!("`{name}` exceeds {max_bytes}-byte limit"));
        }
        Ok(Some(s.to_rust_string_lossy(&tc)))
    } else {
        Ok(None)
    }
}

fn parse_image_object(
    scope: &mut v8::PinScope<'_, '_>,
    obj: v8::Local<'_, v8::Object>,
) -> Result<OutputItem, String> {
    if let Some(url) = get_v8_string_prop(scope, obj, "image_url", MAX_SINGLE_IMAGE_B64_BYTES + 64)?
    {
        return parse_data_uri(&url);
    }
    let data = get_v8_string_prop(scope, obj, "data", MAX_SINGLE_IMAGE_B64_BYTES)?
        .ok_or("image() object requires non-empty `data` or `image_url`")?;
    let mime = match get_v8_string_prop(scope, obj, "mime_type", 128)? {
        Some(m) => m,
        None => get_v8_string_prop(scope, obj, "mimeType", 128)?
            .ok_or("image() object requires non-empty `mime_type`")?,
    };
    validate_image_item(&mime, &data)
}

fn content_callback(
    scope: &mut v8::PinScope<'_, '_>,
    args: v8::FunctionCallbackArguments,
    _retval: v8::ReturnValue<v8::Value>,
) {
    if args.length() == 0 {
        throw_error(scope, "content() expects a ContentBlock");
        return;
    }
    let Some(obj) = as_plain_object(args.get(0)) else {
        throw_error(scope, "content() expects a ContentBlock object");
        return;
    };
    let kind = match get_v8_string_prop(scope, obj, "type", 64) {
        Ok(Some(k)) => k,
        Ok(None) => String::new(),
        Err(e) => {
            throw_error(scope, &e);
            return;
        }
    };
    match kind.as_str() {
        "text" => {
            let Some(remain) = take_text_budget_or_mark_truncated(scope) else {
                return;
            };
            let tc = std::pin::pin!(v8::TryCatch::new(scope));
            let mut tc = tc.init();
            let Some(k) = v8::String::new(&tc, "text") else {
                return;
            };
            let val = obj.get(&tc, k.into());
            if tc.has_caught() || tc.has_terminated() {
                let err = extract_catch!(tc);
                throw_error(&mut tc, &err);
                return;
            }
            if let Some(v) = val
                && let Ok(s) = v8::Local::<v8::String>::try_from(v)
            {
                let (text, cut) = copy_v8_string_truncated(&mut tc, s, remain);
                emit_text(&mut tc, text, cut);
            } else {
                throw_error(&mut tc, "text ContentBlock requires string `text`");
            }
        }
        "image" => match parse_image_object(scope, obj) {
            Ok(item) => emit_image(scope, item),
            Err(e) => throw_error(scope, &e),
        },
        other => throw_error(scope, &format!("unsupported ContentBlock type `{other}`")),
    }
}

fn as_plain_object<'s>(val: v8::Local<'s, v8::Value>) -> Option<v8::Local<'s, v8::Object>> {
    if !val.is_object() || val.is_null() || val.is_array() {
        return None;
    }
    v8::Local::<v8::Object>::try_from(val).ok()
}

fn parse_image_value(
    scope: &mut v8::PinScope<'_, '_>,
    val: v8::Local<'_, v8::Value>,
) -> Result<OutputItem, String> {
    if let Ok(s) = v8::Local::<v8::String>::try_from(val) {
        if s.utf8_length(scope) > MAX_SINGLE_IMAGE_B64_BYTES + 64 {
            return Err("image() payload exceeds 8 MiB limit".to_string());
        }
        return parse_data_uri(&s.to_rust_string_lossy(scope));
    }
    let obj = as_plain_object(val)
        .ok_or_else(|| "image() expects a data: URI or image object".to_string())?;
    parse_image_object(scope, obj)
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
    let tc = std::pin::pin!(v8::TryCatch::new(scope));
    let mut tc = tc.init();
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
        return StoreKey::TooLong;
    }
    StoreKey::Ok(key_v8.to_rust_string_lossy(&tc))
}

fn store_callback(
    scope: &mut v8::PinScope<'_, '_>,
    args: v8::FunctionCallbackArguments,
    _retval: v8::ReturnValue<v8::Value>,
) {
    let key = match read_store_key(scope, args.get(0), "store") {
        StoreKey::Ok(k) => k,
        StoreKey::TooLong => {
            throw_error(
                scope,
                &format!("store() key exceeds {MAX_STORE_KEY_BYTES} bytes"),
            );
            return;
        }
        StoreKey::Failed => return,
    };
    // `store(key, undefined)` (or omitting the value) deletes the persisted key.
    if args.length() < 2 || args.get(1).is_undefined() {
        if let Some(state) = scope.get_slot_mut::<RuntimeState>()
            && !state.exit_requested
        {
            state.delete_stored(key);
        }
        return;
    }
    let (val, val_bytes) = match v8_to_raw_json(scope, args.get(1), MAX_STORED_VALUE_BYTES) {
        Ok(Some(pair)) => pair,
        Ok(None) => {
            throw_error(
                scope,
                &format!(
                    "Unable to store {key:?}: only plain JSON-serializable values can be stored"
                ),
            );
            return;
        }
        Err(e) => {
            throw_error(scope, &e);
            return;
        }
    };
    if scope.is_execution_terminating() {
        return;
    }
    let put_res = {
        let Some(state) = scope.get_slot_mut::<RuntimeState>() else {
            return;
        };
        if state.exit_requested {
            return;
        }
        state.put_stored(key, val, val_bytes)
    };
    if let Err(msg) = put_res {
        throw_error(scope, &msg);
    }
}

fn store_keys_callback(
    scope: &mut v8::PinScope<'_, '_>,
    _args: v8::FunctionCallbackArguments,
    mut retval: v8::ReturnValue<v8::Value>,
) {
    let mut keys: Vec<String> = scope
        .get_slot::<RuntimeState>()
        .map(|s| s.stored_values.keys().cloned().collect())
        .unwrap_or_default();
    keys.sort();
    let arr = v8::Array::new(scope, keys.len() as i32);
    for (i, k) in keys.iter().enumerate() {
        if let Some(js_k) = v8::String::new(scope, k) {
            let _ = arr.set_index(scope, i as u32, js_k.into());
        }
    }
    retval.set(arr.into());
}

fn perf_now_callback(
    scope: &mut v8::PinScope<'_, '_>,
    _args: v8::FunctionCallbackArguments,
    mut retval: v8::ReturnValue<v8::Value>,
) {
    let ms = scope
        .get_slot::<RuntimeState>()
        .map_or(0.0, |s| s.started_at.elapsed().as_secs_f64() * 1000.0);
    retval.set(v8::Number::new(scope, ms).into());
}

fn load_callback(
    scope: &mut v8::PinScope<'_, '_>,
    args: v8::FunctionCallbackArguments,
    mut retval: v8::ReturnValue<v8::Value>,
) {
    let key = match read_store_key(scope, args.get(0), "load") {
        StoreKey::Ok(k) => k,
        StoreKey::TooLong => {
            retval.set(v8::undefined(scope).into());
            return;
        }
        StoreKey::Failed => return,
    };
    let found = scope
        .get_slot::<RuntimeState>()
        .and_then(|s| s.stored_values.get(&key))
        .map(|(v, _)| Arc::clone(v));
    match found {
        Some(v) => match raw_json_to_v8(scope, v.get()) {
            Some(js) => retval.set(js),
            None => throw_error(scope, "failed to deserialize stored value"),
        },
        None => retval.set(v8::undefined(scope).into()),
    }
}

fn yield_control_callback(
    scope: &mut v8::PinScope<'_, '_>,
    _args: v8::FunctionCallbackArguments,
    _retval: v8::ReturnValue<v8::Value>,
) {
    if let Some(state) = scope.get_slot_mut::<RuntimeState>()
        && !state.exit_requested
        && !state.yield_sent_this_turn
    {
        state.yield_sent_this_turn = true;
        let should_send = state
            .yield_queued
            .as_ref()
            .is_none_or(|f| !f.swap(true, Ordering::AcqRel));
        if should_send {
            state.event_sink.send(RuntimeEvent::YieldRequested);
        }
    }
}

fn exit_callback(
    scope: &mut v8::PinScope<'_, '_>,
    _args: v8::FunctionCallbackArguments,
    _retval: v8::ReturnValue<v8::Value>,
) {
    if let Some(state) = scope.get_slot_mut::<RuntimeState>() {
        state.exit_requested = true;
    }
    scope.terminate_execution();
}

fn try_coerce_number(
    scope: &mut v8::PinScope<'_, '_>,
    val: v8::Local<'_, v8::Value>,
) -> Option<Option<f64>> {
    let tc = std::pin::pin!(v8::TryCatch::new(scope));
    let mut tc = tc.init();
    let num = val.number_value(&tc);
    if tc.has_caught() || tc.has_terminated() {
        tc.rethrow();
        return None;
    }
    Some(num)
}

fn set_timeout_callback(
    scope: &mut v8::PinScope<'_, '_>,
    args: v8::FunctionCallbackArguments,
    mut retval: v8::ReturnValue<v8::Value>,
) {
    let Ok(cb) = v8::Local::<v8::Function>::try_from(args.get(0)) else {
        throw_error(scope, "setTimeout expects a function callback");
        return;
    };
    let delay = if args.length() < 2 || args.get(1).is_undefined() {
        0
    } else {
        let Some(num) = try_coerce_number(scope, args.get(1)) else {
            return;
        };
        num.filter(|n| n.is_finite() && *n > 0.0)
            .map(|n| n.trunc().min(600_000.0) as u64)
            .unwrap_or(0)
    };
    if scope
        .get_slot::<RuntimeState>()
        .is_some_and(|s| s.exit_requested)
    {
        retval.set(v8::Number::new(scope, 0.0).into());
        return;
    }
    let global_cb = v8::Global::new(scope, cb);
    let Some(state) = scope.get_slot_mut::<RuntimeState>() else {
        return;
    };
    if state.pending_timeouts.len() >= MAX_PENDING_TIMEOUTS
        || state.total_timeouts >= MAX_TOTAL_TIMEOUTS
    {
        throw_error(
            scope,
            &format!(
                "setTimeout limit exceeded (max {MAX_PENDING_TIMEOUTS} pending / {MAX_TOTAL_TIMEOUTS} total)"
            ),
        );
        return;
    }
    let id = state.next_timeout_id;
    state.next_timeout_id += 1;
    state.total_timeouts += 1;
    let fire_at = Instant::now() + Duration::from_millis(delay);
    state.pending_timeouts.insert(id, global_cb);
    state.timer_heap.push(Reverse((fire_at, id)));
    retval.set(v8::Number::new(scope, id as f64).into());
}

fn clear_timeout_callback(
    scope: &mut v8::PinScope<'_, '_>,
    args: v8::FunctionCallbackArguments,
    _retval: v8::ReturnValue<v8::Value>,
) {
    if args.length() == 0 || args.get(0).is_null_or_undefined() {
        return;
    }
    let Some(num) = try_coerce_number(scope, args.get(0)) else {
        return;
    };
    if let Some(n) = num
        && n.is_finite()
        && n > 0.0
    {
        let id = n.trunc().min(u64::MAX as f64) as u64;
        if let Some(state) = scope.get_slot_mut::<RuntimeState>() {
            state.pending_timeouts.remove(&id);
        }
    }
}

fn invoke_timeout(scope: &mut v8::PinScope<'_, '_>, id: u64) -> Result<(), String> {
    let Some(callback) = scope
        .get_slot_mut::<RuntimeState>()
        .and_then(|s| s.pending_timeouts.remove(&id))
    else {
        return Ok(());
    };
    v8::scope!(let scope, scope);
    let tc = std::pin::pin!(v8::TryCatch::new(scope));
    let mut tc = tc.init();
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
        v8::PromiseRejectEvent::PromiseRejectWithNoHandler => {
            let needs_message = scope
                .get_slot_mut::<RuntimeState>()
                .is_some_and(|state| state.unhandled_rejections.record_pending(key));
            if needs_message {
                let text = msg
                    .get_value()
                    .map(|v| value_to_error_text(scope, v))
                    .unwrap_or_else(|| "Promise rejected".to_string());
                if let Some(state) = scope.get_slot_mut::<RuntimeState>() {
                    state.unhandled_rejections.set_message(key, text);
                }
            }
        }
        v8::PromiseRejectEvent::PromiseHandlerAddedAfterReject => {
            if let Some(state) = scope.get_slot_mut::<RuntimeState>() {
                state.unhandled_rejections.mark_handled(key);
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
    if let Some(msg) = v8::String::new(scope, &format!("Unsupported import in exec: {spec}")) {
        let err = v8::Exception::type_error(scope, msg);
        resolver.reject(scope, err);
    }
    Some(resolver.get_promise(scope))
}

fn check_stringify_failure<T>(
    scope: &mut v8::PinScope<'_, '_>,
    terminated: bool,
    caught: bool,
    exception: Option<v8::Local<'_, v8::Value>>,
) -> Result<Option<T>, String> {
    if terminated {
        return Err("JavaScript execution terminated".to_string());
    }
    if caught {
        return Err(match exception {
            Some(exc) => value_to_error_text(scope, exc),
            None => "unknown JavaScript exception".to_string(),
        });
    }
    Ok(None)
}

fn stringify_v8_truncated(
    scope: &mut v8::PinScope<'_, '_>,
    val: v8::Local<'_, v8::Value>,
    max_bytes: usize,
) -> Result<Option<(String, bool)>, String> {
    let tc = std::pin::pin!(v8::TryCatch::new(scope));
    let mut tc = tc.init();
    if let Some(s) = v8::json::stringify(&tc, val) {
        return Ok(Some(copy_v8_string_truncated(&mut tc, s, max_bytes)));
    }
    let terminated = tc.has_terminated() || !tc.can_continue();
    if terminated {
        tc.rethrow();
    }
    let caught = tc.has_caught();
    let exception = if caught && !terminated {
        tc.exception()
    } else {
        None
    };
    check_stringify_failure(&mut tc, terminated, caught, exception)
}

fn v8_to_raw_json(
    scope: &mut v8::PinScope<'_, '_>,
    val: v8::Local<'_, v8::Value>,
    max_bytes: usize,
) -> Result<Option<(Box<RawValue>, usize)>, String> {
    if scope.is_execution_terminating() {
        return Err("JavaScript execution terminated".to_string());
    }
    if val.is_undefined() {
        return Ok(None);
    }
    let tc = std::pin::pin!(v8::TryCatch::new(scope));
    let mut tc = tc.init();
    let Some(s) = v8::json::stringify(&tc, val) else {
        let terminated = tc.has_terminated() || !tc.can_continue();
        if terminated {
            tc.rethrow();
        }
        let caught = tc.has_caught();
        let exception = if caught && !terminated {
            tc.exception()
        } else {
            None
        };
        return check_stringify_failure(&mut tc, terminated, caught, exception);
    };
    let len = s.utf8_length(&tc);
    if len > max_bytes {
        return Err(format!(
            "serialized JS value exceeds {max_bytes}-byte limit ({len} bytes)"
        ));
    }
    let json = s.to_rust_string_lossy(&tc);
    if contains_reserved_serde_key(&json) {
        return Err("reserved JSON key is not permitted".to_string());
    }
    let raw = RawValue::from_string(json)
        .map_err(|e| format!("failed to serialize JavaScript value: {e}"))?;
    let bytes = raw.get().len();
    Ok(Some((raw, bytes)))
}

fn raw_json_to_v8<'s>(
    scope: &mut v8::PinScope<'s, '_>,
    raw_json: &str,
) -> Option<v8::Local<'s, v8::Value>> {
    if raw_json.len() > MAX_TOOL_REPLY_BYTES {
        return None;
    }
    let js = v8::String::new(scope, raw_json)?;
    v8::json::parse(scope, js)
}

fn value_to_error_text(scope: &mut v8::PinScope<'_, '_>, val: v8::Local<'_, v8::Value>) -> String {
    if scope.is_execution_terminating() {
        return "JavaScript execution terminated".to_string();
    }
    if scope
        .get_slot::<RuntimeState>()
        .is_some_and(|s| s.exit_requested)
    {
        return String::new();
    }
    let tc = std::pin::pin!(v8::TryCatch::new(scope));
    let mut tc = tc.init();
    if val.is_object()
        && let Ok(obj) = v8::Local::<v8::Object>::try_from(val)
        && let Some(k) = v8::String::new(&tc, "stack")
        && let Some(stack) = obj.get(&tc, k.into())
    {
        if tc.has_terminated() || !tc.can_continue() {
            tc.rethrow();
            return "JavaScript execution terminated".to_string();
        }
        if let Ok(s) = v8::Local::<v8::String>::try_from(stack) {
            return copy_v8_string_truncated(&mut tc, s, MAX_ERROR_TEXT_BYTES).0;
        }
    }
    if tc.has_terminated() || !tc.can_continue() {
        tc.rethrow();
        return "JavaScript execution terminated".to_string();
    }
    if tc
        .get_slot::<RuntimeState>()
        .is_some_and(|s| s.exit_requested)
    {
        return String::new();
    }
    if let Some(s) = val.to_string(&tc) {
        if tc.has_terminated() || !tc.can_continue() {
            tc.rethrow();
            return "JavaScript execution terminated".to_string();
        }
        copy_v8_string_truncated(&mut tc, s, MAX_ERROR_TEXT_BYTES).0
    } else {
        "JavaScript error".to_string()
    }
}

fn throw_error(scope: &mut v8::PinScope<'_, '_>, msg: &str) {
    if scope.is_execution_terminating() {
        return;
    }
    if let Some(s) = v8::String::new(scope, msg) {
        let err = v8::Exception::type_error(scope, s);
        scope.throw_exception(err);
    }
}

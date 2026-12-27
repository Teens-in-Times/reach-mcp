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
    (immut $tc:ident = $scope:expr) => {
        let $tc = std::pin::pin!(v8::TryCatch::new($scope));
        let $tc = $tc.init();
    };
    ($tc:ident = $scope:expr) => {
        let $tc = std::pin::pin!(v8::TryCatch::new($scope));
        let mut $tc = $tc.init();
    };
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

macro_rules! v8_cb {
    ($vis:vis $name:ident ($scope:ident, $args:ident, mut $retval:ident) $body:block) => {
        $vis fn $name<'a>(
            $scope: &mut v8::PinScope<'a, '_>,
            $args: v8::FunctionCallbackArguments<'a>,
            mut $retval: v8::ReturnValue<'a, v8::Value>,
        ) $body
    };
    ($vis:vis $name:ident ($scope:ident, $args:ident, $retval:ident) $body:block) => {
        $vis fn $name<'a>(
            $scope: &mut v8::PinScope<'a, '_>,
            $args: v8::FunctionCallbackArguments<'a>,
            $retval: v8::ReturnValue<'a, v8::Value>,
        ) $body
    };
}

pub(super) mod code_cache;
mod globals;
mod load_opts;
mod values;

use globals::{
    completion_state, evaluate_main_script, install_base_globals, install_cell_wrappers,
    resolve_tool,
};
use values::{dynamic_import_callback, invoke_timeout, promise_reject_callback};

/// True only when the cell ran to normal completion without JS errors, OOM, or termination.
pub(crate) struct IsolateOutcome {
    pub(crate) clean: bool,
}
pub(super) struct RuntimeState {
    pub(super) host: CellHostState,
    pub(super) pending_tool_calls: HashMap<String, (v8::Global<v8::PromiseResolver>, usize)>,
    pending_timeouts: HashMap<u64, v8::Global<v8::Function>>,
    oom_flag: Arc<AtomicBool>,
    unhandled_rejections: UnhandledRejections,
    promise_rejection_id_key: v8::Global<v8::Private>,
    next_promise_rejection_id: u64,
}

impl RuntimeState {
    fn alloc_promise_rejection_id(&mut self) -> u64 {
        let id = self.next_promise_rejection_id;
        // Reserve 0..=u32::MAX for `identity_hash` fallback keys.
        self.next_promise_rejection_id = self
            .next_promise_rejection_id
            .wrapping_add(1)
            .max((u32::MAX as u64) + 1);
        id
    }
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
pub(super) enum CompletionState {
    Pending,
    Completed { error_text: Option<String> },
}

// `rusty_v8` builds with `v8_typed_array_max_size_in_heap = 0`, so every non-empty TypedArray
// allocates off-heap at construction (yielding a catchable RangeError) instead of deferring to
// `JSTypedArray::GetBuffer` where a null return would call `FatalProcessOutOfMemory`. Lock this
// invariant at compile time so a future `v8` upgrade cannot silently regress it.
const _: () = assert!(v8::TYPED_ARRAY_MAX_SIZE_IN_HEAP == 0);

// --- Bounded off-heap ArrayBuffer allocator (prevents Uint8Array/ArrayBuffer bypassing V8 heap cap) ---
// Aligned non-null dangling sentinel for zero-length ArrayBuffer allocations (strict provenance).
#[inline]
const fn zero_sentinel() -> *mut c_void {
    std::ptr::without_provenance_mut(AB_ALIGN)
}
struct BoundedArrayBufferAllocator {
    used: AtomicUsize,
}
impl BoundedArrayBufferAllocator {
    fn alloc_impl(&self, len: usize, zeroed: bool) -> *mut c_void {
        if len == 0 {
            return zero_sentinel();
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
        // SAFETY: `layout` succeeded `Layout::from_size_align(len, AB_ALIGN)` and `len > 0`
        // (early-returned above), so the global allocator's non-zero size precondition holds.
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
        ptr.cast::<c_void>()
    }
}
// SAFETY: Invoked by V8 through `AB_VTABLE`; V8 guarantees `h` points to the live
// `BoundedArrayBufferAllocator` created in `run_warm_isolate` and dropped only in `ab_drop`.
unsafe extern "C" fn ab_allocate(h: &BoundedArrayBufferAllocator, len: usize) -> *mut c_void {
    h.alloc_impl(len, true)
}
// SAFETY: Invoked by V8 through `AB_VTABLE`; V8 guarantees `h` points to the live
// `BoundedArrayBufferAllocator` created in `run_warm_isolate` and dropped only in `ab_drop`.
unsafe extern "C" fn ab_allocate_uninit(
    h: &BoundedArrayBufferAllocator,
    len: usize,
) -> *mut c_void {
    h.alloc_impl(len, false)
}
// SAFETY: Invoked by V8 through `AB_VTABLE`; V8 guarantees `h` is live and `data` is either
// null, `zero_sentinel()`, or a unique allocation returned by `alloc_impl` with `(len, AB_ALIGN)`.
unsafe extern "C" fn ab_free(h: &BoundedArrayBufferAllocator, data: *mut c_void, len: usize) {
    if len == 0 || data.is_null() || data.addr() == AB_ALIGN {
        return;
    }
    if let Ok(layout) = Layout::from_size_align(len, AB_ALIGN) {
        // SAFETY: `len > 0`, `data` is non-null and not `zero_sentinel()`, so `data` came from
        // `alloc`/`alloc_zeroed` with this exact `layout` and is freed by V8 at most once.
        unsafe { dealloc(data.cast::<u8>(), layout) };
        h.used.fetch_sub(len, Ordering::AcqRel);
    }
}
// SAFETY: Invoked by V8 once when destroying the isolate's allocator; `h` is either null
// or the raw pointer produced by `Box::into_raw` in `run_warm_isolate`.
unsafe extern "C" fn ab_drop(h: *const BoundedArrayBufferAllocator) {
    if !h.is_null() {
        // SAFETY: `h` was allocated via `Box::into_raw` in `run_warm_isolate`, is non-null,
        // and V8 invokes `ab_drop` at most once after all allocator callbacks have ceased.
        unsafe { drop(Box::from_raw(h.cast_mut())) };
    }
}
// SAFETY: Invoked by V8 through `AB_VTABLE`; returns a constant cap without dereferencing `h`.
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
// SAFETY: Registered with V8 via `add_near_heap_limit_callback`; `data` is either null or the
// live `OomContext` owned by `GuardedIsolate`, which removes this callback before dropping `oom_ptr`.
unsafe extern "C" fn near_heap_limit(
    data: *mut c_void,
    current_heap_limit: usize,
    _initial: usize,
) -> usize {
    if !data.is_null() {
        // SAFETY: `data` points to the initialized `OomContext` held by `GuardedIsolate`;
        // `OomContext` is `Sync` and accessed only via shared reference and atomic operations.
        let ctx = unsafe { &*data.cast::<OomContext>() };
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
    oom_registered: bool,
}
impl Drop for GuardedIsolate {
    fn drop(&mut self) {
        if let Some(mut iso) = self.isolate.take() {
            if self.oom_registered {
                iso.remove_near_heap_limit_callback(near_heap_limit, MAX_HEAP_BYTES);
            }
            drop(iso);
        }
        if !self.oom_ptr.is_null() {
            // SAFETY: `oom_ptr` came from `Box::into_raw` in `run_warm_isolate`, any registered
            // callback was removed and `iso` was dropped above, and `Drop` runs at most once.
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
    // SAFETY: `ab_handle` was created via `Box::into_raw` and ownership transfers to V8, which
    // invokes `AB_VTABLE.drop` (`ab_drop`) exactly once when tearing down the isolate's allocator.
    let allocator = unsafe { v8::new_rust_allocator(ab_handle, &AB_VTABLE) };
    let params = v8::CreateParams::default()
        .heap_limits(0, MAX_HEAP_BYTES)
        .array_buffer_allocator(allocator);
    let isolate = v8::Isolate::new(params);
    let isolate_handle = isolate.thread_safe_handle();
    let oom_flag = Arc::new(AtomicBool::new(false));
    let oom_ptr = Box::into_raw(Box::new(OomContext {
        handle: isolate_handle.clone(),
        flag: Arc::clone(&oom_flag),
    }));
    // Transfer `oom_ptr` ownership to `GuardedIsolate` before registering it with V8 so a panic
    // between registration and guard construction can never leak `oom_ptr`.
    let mut guarded = GuardedIsolate {
        isolate: Some(isolate),
        oom_ptr,
        oom_registered: false,
    };
    if let Some(iso) = guarded.isolate.as_mut() {
        iso.add_near_heap_limit_callback(near_heap_limit, oom_ptr.cast::<c_void>());
        guarded.oom_registered = true;
        iso.set_host_import_module_dynamically_callback(dynamic_import_callback);
        iso.set_promise_reject_callback(promise_reject_callback);
    }
    let clean = {
        let iso = guarded.isolate.as_mut().expect("isolate");
        v8::scope!(let scope, iso);
        let promise_rejection_id_key = {
            let key = v8::Private::new(scope, None);
            v8::Global::new(scope, key)
        };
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
            promise_rejection_id_key,
            next_promise_rejection_id: (u32::MAX as u64) + 1,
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
pub(super) fn is_terminated(s: &v8::PinScope<'_, '_>) -> bool {
    s.get_slot::<RuntimeState>()
        .is_some_and(|st| st.host.is_terminated())
}
#[inline]
pub(super) fn is_exit_requested(s: &v8::PinScope<'_, '_>) -> bool {
    s.get_slot::<RuntimeState>()
        .is_some_and(|st| st.host.exit_requested)
}
#[inline]
pub(super) fn pending_promise_obj<'s>(
    s: &mut v8::PinScope<'s, '_>,
) -> Option<v8::Local<'s, v8::Value>> {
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
        RuntimeCommand::InjectSpill { key, value, bytes } => {
            if let Some(s) = iter_scope.get_slot_mut::<RuntimeState>() {
                s.host.inject_spill(key, value, bytes);
            }
            Ok(())
        }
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

#[cfg(test)]
mod test_support {
    use super::*;

    struct SpawnCancelGuard {
        armed: bool,
        terminated: Arc<AtomicBool>,
        handle: Arc<std::sync::Mutex<Option<v8::IsolateHandle>>>,
    }

    impl Drop for SpawnCancelGuard {
        fn drop(&mut self) {
            if !self.armed {
                return;
            }
            self.terminated.store(true, Ordering::SeqCst);
            if let Some(h) = crate::util::lock_or_recover(&self.handle).as_ref() {
                h.terminate_execution();
            }
        }
    }

    pub(crate) async fn spawn_runtime(
        spec: RuntimeSpec,
        terminated_flag: Arc<AtomicBool>,
        yield_queued: Arc<AtomicBool>,
        event_tx: tokio::sync::mpsc::UnboundedSender<RuntimeEvent>,
    ) -> Result<(std_mpsc::Sender<RuntimeCommand>, v8::IsolateHandle), String> {
        use std::panic::{AssertUnwindSafe, catch_unwind};
        let shared_handle: Arc<std::sync::Mutex<Option<v8::IsolateHandle>>> =
            Arc::new(std::sync::Mutex::new(None));
        let mut cancel_guard = SpawnCancelGuard {
            armed: true,
            terminated: Arc::clone(&terminated_flag),
            handle: Arc::clone(&shared_handle),
        };
        tokio::task::spawn_blocking(ensure_initialized)
            .await
            .map_err(|e| format!("V8 init task failed: {e}"))??;
        let (command_tx, command_rx) = std_mpsc::channel();
        let (handle_tx, handle_rx) = tokio::sync::oneshot::channel();
        let (mut handle_tx, mut spec) = (Some(handle_tx), Some(spec));
        let worker_handle_slot = Arc::clone(&shared_handle);
        let worker_terminated = Arc::clone(&terminated_flag);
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
                            {
                                let mut slot = crate::util::lock_or_recover(&worker_handle_slot);
                                *slot = Some(iso_handle.clone());
                            }
                            if worker_terminated.load(Ordering::Acquire) {
                                return Err("spawn cancelled".to_string());
                            }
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
        cancel_guard.armed = false;
        Ok((command_tx, isolate_handle))
    }
}

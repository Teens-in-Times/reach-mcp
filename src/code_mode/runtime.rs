//! Supervised V8 isolate worker thread implementing OpenAI Codex's async ES module execution.
use super::schema::ToolSpecEntry;
use super::v8_init::ensure_initialized;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use std::{
    alloc::{Layout, alloc, alloc_zeroed, dealloc},
    collections::HashMap,
    ffi::c_void,
    panic::{AssertUnwindSafe, catch_unwind},
    ptr::null_mut,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc as std_mpsc,
    },
    thread,
    time::Duration,
};
use tokio::sync::{mpsc as tokio_mpsc, oneshot};

pub(crate) const MAX_STORE_KEYS_PER_PRINCIPAL: usize = 64;
pub(crate) const MAX_STORE_BYTES_PER_PRINCIPAL: usize = 4 * 1024 * 1024;
pub(crate) const MAX_STORE_KEY_BYTES: usize = 256;
pub(crate) const MAX_STORED_VALUE_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_INPUT_KEYS: usize = 64;
pub(crate) const MAX_INPUT_KEY_BYTES: usize = 256;
pub(crate) const MAX_INPUT_TOTAL_BYTES: usize = 8 * 1024 * 1024;
pub(crate) const MAX_CELL_IMAGE_B64_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const MAX_CELL_IMAGES: usize = 16;
pub(crate) const MAX_TOOL_REPLY_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const MAX_PENDING_HOST_BYTES_PER_CELL: usize = 16 * 1024 * 1024;

const MAX_HEAP_BYTES: usize = 128 * 1024 * 1024;
const MAX_ARRAY_BUFFER_BYTES: usize = 64 * 1024 * 1024;
const AB_ALIGN: usize = 16;
const MAX_NESTED_TOOL_CALLS: usize = 500;
const MAX_PENDING_TIMEOUTS: usize = 256;
const MAX_TOTAL_TIMEOUTS: usize = 4_096;
const MAX_TOOL_INPUT_BYTES: usize = 4 * 1024 * 1024;
const MAX_SINGLE_TEXT_BYTES: usize = 256 * 1024;
const MAX_CELL_TEXT_BYTES: usize = 1024 * 1024;
const MAX_SINGLE_IMAGE_B64_BYTES: usize = 11 * 1024 * 1024; // ~8 MiB decoded
const MAX_OUTPUT_ITEMS_PER_CELL: usize = 10_000;
const MAX_ERROR_TEXT_BYTES: usize = 16 * 1024;
const ALLOWED_IMAGE_MIMES: &[&str] = &["image/png", "image/jpeg", "image/gif", "image/webp"];

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum OutputItem {
    Text {
        text: String,
    },
    Image {
        /// Omitted when serialized into `structuredContent` so base64 payloads are not duplicated
        /// alongside native MCP `ContentBlock::image` blocks.
        #[serde(default, skip_serializing)]
        data: String,
        mime_type: String,
        bytes: usize,
    },
}

#[derive(Debug)]
pub(crate) enum RuntimeCommand {
    ToolResponse { id: String, value: JsonValue },
    ToolError { id: String, error_text: String },
    TimeoutFired { id: u64 },
    Terminate,
}

#[derive(Debug)]
pub(crate) enum RuntimeEvent {
    Output(OutputItem),
    OutputTruncated,
    YieldRequested,
    ToolCall {
        id: String,
        op_name: String,
        input: JsonValue,
        input_bytes: usize,
    },
    ToolAck {
        id: String,
    },
    Result {
        stored_writes: Vec<(String, Arc<JsonValue>, usize)>,
        error_text: Option<String>,
    },
    ThreadPanicked,
    WorkerFailed(String),
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct ScheduledTimeout {
    callback: v8::Global<v8::Function>,
    _task: AbortOnDrop,
}

struct RuntimeState {
    event_tx: tokio_mpsc::UnboundedSender<RuntimeEvent>,
    command_tx: std_mpsc::Sender<RuntimeCommand>,
    pending_tool_calls: HashMap<String, (v8::Global<v8::PromiseResolver>, usize)>,
    pending_tool_input_bytes: usize,
    pending_timeouts: HashMap<u64, ScheduledTimeout>,
    stored_values: HashMap<String, (Arc<JsonValue>, usize)>,
    stored_writes: HashMap<String, (Arc<JsonValue>, usize, u64)>,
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
    oom_flag: Arc<AtomicBool>,
    terminated_flag: Arc<AtomicBool>,
}

enum CompletionState {
    Pending,
    Completed { error_text: Option<String> },
}

pub(crate) struct RuntimeSpec {
    pub source: String,
    pub enabled_tools: Arc<Vec<ToolSpecEntry>>,
    pub stored_values: HashMap<String, (Arc<JsonValue>, usize)>,
    pub inputs: Vec<(String, String)>,
}

pub(crate) fn validate_inputs<'a>(
    inputs: impl ExactSizeIterator<Item = (&'a str, &'a str)>,
) -> Result<(), String> {
    if inputs.len() > MAX_INPUT_KEYS {
        return Err(format!("`inputs` exceeds {MAX_INPUT_KEYS}-key limit"));
    }
    let mut seen = std::collections::HashSet::with_capacity(inputs.len());
    let mut total = 0usize;
    for (k, v) in inputs {
        if k.len() > MAX_INPUT_KEY_BYTES {
            return Err(format!(
                "`inputs` key exceeds {MAX_INPUT_KEY_BYTES}-byte limit"
            ));
        }
        if !seen.insert(k) {
            return Err(format!("duplicate `inputs` key `{k}`"));
        }
        total = total.saturating_add(k.len()).saturating_add(v.len());
        if total > MAX_INPUT_TOTAL_BYTES {
            return Err(format!(
                "`inputs` total size exceeds {MAX_INPUT_TOTAL_BYTES}-byte limit"
            ));
        }
    }
    Ok(())
}

pub(crate) async fn spawn_runtime(
    spec: RuntimeSpec,
    terminated_flag: Arc<AtomicBool>,
    event_tx: tokio_mpsc::UnboundedSender<RuntimeEvent>,
) -> Result<(std_mpsc::Sender<RuntimeCommand>, v8::IsolateHandle), String> {
    tokio::task::spawn_blocking(ensure_initialized)
        .await
        .map_err(|e| format!("V8 init task failed: {e}"))??;

    let (command_tx, command_rx) = std_mpsc::channel();
    let runtime_command_tx = command_tx.clone();
    let (handle_tx, handle_rx) = oneshot::channel();
    let tokio_handle = tokio::runtime::Handle::current();

    thread::Builder::new()
        .name("reach-v8-cell".to_string())
        .spawn(move || {
            let _guard = tokio_handle.enter();
            let res = catch_unwind(AssertUnwindSafe(|| {
                run_isolate(
                    spec,
                    terminated_flag,
                    event_tx.clone(),
                    runtime_command_tx,
                    command_rx,
                    handle_tx,
                );
            }));
            if res.is_err() {
                let _ = event_tx.send(RuntimeEvent::ThreadPanicked);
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
            iso.remove_near_heap_limit_callback(near_heap_limit, 0);
            drop(iso);
        }
        if !self.oom_ptr.is_null() {
            unsafe { drop(Box::from_raw(self.oom_ptr)) };
        }
    }
}

fn run_isolate(
    spec: RuntimeSpec,
    terminated_flag: Arc<AtomicBool>,
    event_tx: tokio_mpsc::UnboundedSender<RuntimeEvent>,
    command_tx: std_mpsc::Sender<RuntimeCommand>,
    command_rx: std_mpsc::Receiver<RuntimeCommand>,
    handle_tx: oneshot::Sender<v8::IsolateHandle>,
) {
    let RuntimeSpec {
        source,
        enabled_tools,
        stored_values,
        inputs,
    } = spec;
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

    let mut guarded = GuardedIsolate {
        isolate: Some(isolate),
        oom_ptr,
    };

    if handle_tx.send(isolate_handle).is_err() || terminated_flag.load(Ordering::Acquire) {
        return;
    }

    let stored_total_bytes: usize = stored_values.iter().map(|(k, (_, b))| k.len() + *b).sum();
    let iso = guarded.isolate.as_mut().expect("isolate");
    drive_isolate(
        iso,
        source,
        inputs,
        RuntimeState {
            event_tx: event_tx.clone(),
            command_tx,
            pending_tool_calls: HashMap::new(),
            pending_tool_input_bytes: 0,
            pending_timeouts: HashMap::new(),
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
            oom_flag,
            terminated_flag,
        },
        &event_tx,
        &command_rx,
    );
}

fn drive_isolate(
    isolate: &mut v8::OwnedIsolate,
    source: String,
    inputs: Vec<(String, String)>,
    state: RuntimeState,
    event_tx: &tokio_mpsc::UnboundedSender<RuntimeEvent>,
    command_rx: &std_mpsc::Receiver<RuntimeCommand>,
) {
    v8::scope!(let scope, isolate);
    let context = v8::Context::new(scope, Default::default());
    let scope = &mut v8::ContextScope::new(scope, context);
    scope.set_slot(state);

    if let Err(err) = install_globals(scope, &inputs) {
        send_result(scope, event_tx, Some(err));
        return;
    }

    let mut pending_promise = match evaluate_main_module(scope, &source) {
        Ok(p) => p,
        Err(err) => {
            send_result(scope, event_tx, Some(err));
            return;
        }
    };

    if let CompletionState::Completed { error_text } =
        completion_state(scope, pending_promise.as_ref())
    {
        send_result(scope, event_tx, error_text);
        return;
    }

    while let Ok(command) = command_rx.recv() {
        if scope
            .get_slot::<RuntimeState>()
            .is_some_and(|s| s.terminated_flag.load(Ordering::Acquire))
        {
            break;
        }
        v8::scope!(let iter_scope, scope);
        match command {
            RuntimeCommand::Terminate => break,
            RuntimeCommand::ToolResponse { id, value } => {
                let _ = event_tx.send(RuntimeEvent::ToolAck { id: id.clone() });
                if let Err(err) = resolve_tool(iter_scope, &id, Ok(value)) {
                    send_result(iter_scope, event_tx, Some(err));
                    return;
                }
            }
            RuntimeCommand::ToolError { id, error_text } => {
                if let Err(err) = resolve_tool(iter_scope, &id, Err(error_text)) {
                    send_result(iter_scope, event_tx, Some(err));
                    return;
                }
            }
            RuntimeCommand::TimeoutFired { id } => {
                if let Err(err) = invoke_timeout(iter_scope, id) {
                    send_result(iter_scope, event_tx, Some(err));
                    return;
                }
            }
        }

        {
            let tc = std::pin::pin!(v8::TryCatch::new(iter_scope));
            let mut tc = tc.init();
            tc.perform_microtask_checkpoint();
            if tc.has_terminated() || !tc.can_continue() {
                send_result(
                    &mut tc,
                    event_tx,
                    Some("JavaScript execution terminated".to_string()),
                );
                return;
            }
        }

        if let CompletionState::Completed { error_text } =
            completion_state(iter_scope, pending_promise.as_ref())
        {
            send_result(iter_scope, event_tx, error_text);
            return;
        }

        if let Some(p) = pending_promise.as_ref()
            && v8::Local::new(iter_scope, p).state() != v8::PromiseState::Pending
        {
            pending_promise = None;
        }
    }
}

fn send_result(
    scope: &mut v8::PinScope<'_, '_>,
    event_tx: &tokio_mpsc::UnboundedSender<RuntimeEvent>,
    error_text: Option<String>,
) {
    let (stored_writes, exit_requested, oom) = scope
        .get_slot::<RuntimeState>()
        .map(|s| {
            let mut writes: Vec<_> = s
                .stored_writes
                .iter()
                .map(|(k, (v, bytes, seq))| (k.clone(), Arc::clone(v), *bytes, *seq))
                .collect();
            writes.sort_by_key(|(_, _, _, seq)| *seq);
            let ordered = writes
                .into_iter()
                .map(|(k, v, bytes, _)| (k, v, bytes))
                .collect();
            (
                ordered,
                s.exit_requested,
                s.oom_flag.load(Ordering::Acquire),
            )
        })
        .unwrap_or_default();
    let error_text = if exit_requested {
        None
    } else if oom {
        Some("JavaScript heap memory limit exceeded".to_string())
    } else {
        error_text
    };
    let _ = event_tx.send(RuntimeEvent::Result {
        stored_writes,
        error_text,
    });
}

fn install_inputs(
    scope: &mut v8::PinScope<'_, '_>,
    inputs: &[(String, String)],
) -> Result<(), String> {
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
    // Hand the frozen null-prototype map to `helpers.js` so it can wrap it in a strict `Proxy`
    // and delete this temporary binding before user code runs.
    let global = scope.get_current_context().global(scope);
    let name = v8::String::new(scope, "__REACH_RAW_INPUTS__").ok_or("alloc raw inputs key")?;
    let attr = v8::PropertyAttribute::DONT_ENUM;
    if global.define_own_property(scope, name.into(), obj.into(), attr) != Some(true) {
        return Err("define `__REACH_RAW_INPUTS__`".to_string());
    }
    Ok(())
}

fn install_globals(
    scope: &mut v8::PinScope<'_, '_>,
    inputs: &[(String, String)],
) -> Result<(), String> {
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
    bind_fn(scope, global, "yield_control", yield_control_callback)?;
    bind_fn(scope, global, "exit", exit_callback)?;
    bind_fn(scope, global, "setTimeout", set_timeout_callback)?;
    bind_fn(scope, global, "clearTimeout", clear_timeout_callback)?;
    install_inputs(scope, inputs)?;

    let tc = std::pin::pin!(v8::TryCatch::new(scope));
    let mut tc = tc.init();
    tc.set_verbose(false);
    let src = v8::String::new(&tc, include_str!("helpers.js")).ok_or("alloc helpers.js")?;
    let script = v8::Script::compile(&tc, src, None).ok_or("compile helpers.js")?;
    script.run(&tc).ok_or("run helpers.js")?;
    Ok(())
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
            let Some(data) = v8::String::new(scope, &idx.to_string()) else {
                throw_error(scope, "alloc tool data");
                return;
            };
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
        let arr: Vec<JsonValue> = tools
            .iter()
            .map(|t| {
                serde_json::json!({
                    "name": t.js_name,
                    "description": t.description,
                    "signature": t.ts_signature,
                })
            })
            .collect();
        match json_to_v8(scope, &JsonValue::Array(arr)) {
            Some(v) => retval.set(v),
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

fn evaluate_main_module(
    scope: &mut v8::PinScope<'_, '_>,
    source_text: &str,
) -> Result<Option<v8::Global<v8::Promise>>, String> {
    let tc = std::pin::pin!(v8::TryCatch::new(scope));
    let mut tc = tc.init();
    let src = v8::String::new(&tc, source_text).ok_or("failed to allocate script source")?;
    let name = v8::String::new(&tc, "exec_main.mjs").ok_or("alloc origin")?;
    let origin = v8::ScriptOrigin::new(
        &tc,
        name.into(),
        0,
        0,
        true,
        0,
        None,
        true,
        false,
        true,
        None,
    );
    let mut source = v8::script_compiler::Source::new(src, Some(&origin));
    let module =
        v8::script_compiler::compile_module(&tc, &mut source).ok_or_else(|| extract_catch!(tc))?;
    module
        .instantiate_module(&tc, resolve_module_callback)
        .ok_or_else(|| extract_catch!(tc))?;
    let result = module.evaluate(&tc).ok_or_else(|| extract_catch!(tc))?;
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
        return CompletionState::Completed { error_text: None };
    };
    let promise = v8::Local::new(scope, p);
    match promise.state() {
        v8::PromiseState::Pending => CompletionState::Pending,
        v8::PromiseState::Fulfilled => CompletionState::Completed { error_text: None },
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
    response: Result<JsonValue, String>,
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
            let v = json_to_v8(&mut tc, &val)
                .ok_or_else(|| "failed to serialize tool response into V8".to_string())?;
            resolver.resolve(&tc, v);
        }
        Err(msg) => {
            let s = v8::String::new(&tc, &msg).ok_or("alloc error msg")?;
            let err = v8::Exception::error(&tc, s);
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
    let Ok(idx) = args.data().to_rust_string_lossy(scope).parse::<usize>() else {
        throw_error(scope, "invalid tool callback index");
        return;
    };
    let (input, input_bytes) = if args.length() == 0 || args.get(0).is_undefined() {
        (JsonValue::Object(Default::default()), 2)
    } else {
        match v8_to_json(scope, args.get(0), MAX_TOOL_INPUT_BYTES) {
            Ok(Some((v, len))) => (v, len),
            Ok(None) => (JsonValue::Object(Default::default()), 2),
            Err(e) => {
                throw_error(scope, &e);
                return;
            }
        }
    };
    if scope.is_execution_terminating() {
        return;
    }

    let op_name = {
        let Some(state) = scope.get_slot::<RuntimeState>() else {
            throw_error(scope, "runtime state unavailable");
            return;
        };
        if state.exit_requested {
            return;
        }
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
        let _ = state.event_tx.send(RuntimeEvent::ToolCall {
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
        let _ = state.event_tx.send(RuntimeEvent::OutputTruncated);
    }
}

fn remaining_text_budget(scope: &v8::PinScope<'_, '_>) -> usize {
    scope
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
        .unwrap_or(0)
}

fn emit_text(scope: &mut v8::PinScope<'_, '_>, text: String, was_truncated: bool) {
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
    let (kept, cut) = if text.len() <= remain {
        (text, false)
    } else {
        let mut end = remain;
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        (text[..end].to_string(), true)
    };
    state.emitted_text_bytes += kept.len();
    state.emitted_items += 1;
    let _ = state
        .event_tx
        .send(RuntimeEvent::Output(OutputItem::Text { text: kept }));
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
    let _ = state.event_tx.send(RuntimeEvent::Output(item));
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
    if text.len() > max_bytes {
        let mut end = max_bytes;
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    (text, true)
}

fn text_callback(
    scope: &mut v8::PinScope<'_, '_>,
    args: v8::FunctionCallbackArguments,
    _retval: v8::ReturnValue<v8::Value>,
) {
    let remain = remaining_text_budget(scope);
    if remain == 0 {
        if let Some(state) = scope.get_slot_mut::<RuntimeState>() {
            mark_truncated(state);
        }
        return;
    }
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
            let s = val.to_rust_string_lossy(scope);
            let cut = s.len() > remain;
            if cut {
                let mut end = remain;
                while end > 0 && !s.is_char_boundary(end) {
                    end -= 1;
                }
                (s[..end].to_string(), true)
            } else {
                (s, false)
            }
        };
        emit_text(scope, text, cut);
        return;
    }

    match stringify_v8_truncated(scope, val, remain) {
        Ok(Some((s, cut))) => emit_text(scope, s, cut),
        Ok(None) => {
            if !scope.is_execution_terminating() {
                let tc = std::pin::pin!(v8::TryCatch::new(scope));
                let mut tc = tc.init();
                let s = val.to_rust_string_lossy(&tc);
                if tc.has_terminated() || !tc.can_continue() {
                    tc.rethrow();
                    return;
                }
                emit_text(&mut tc, s, false);
            }
        }
        Err(e) => throw_error(scope, &e),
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
            "image() expects a data: URI, { image_url }, or { data, mimeType }",
        );
        return;
    }
    match parse_image_value(scope, args.get(0)) {
        Ok(item) => emit_image(scope, item),
        Err(e) => throw_error(scope, &e),
    }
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
    let val = match v8_to_json(scope, args.get(0), MAX_SINGLE_IMAGE_B64_BYTES + 4096) {
        Ok(Some((v, _))) if v.is_object() => v,
        Ok(_) => {
            throw_error(scope, "content() expects a ContentBlock object");
            return;
        }
        Err(e) => {
            throw_error(scope, &e);
            return;
        }
    };
    let kind = val.get("type").and_then(JsonValue::as_str).unwrap_or("");
    match kind {
        "text" => {
            if let Some(t) = val.get("text").and_then(JsonValue::as_str) {
                emit_text(scope, t.to_string(), false);
            } else {
                throw_error(scope, "text ContentBlock requires string `text`");
            }
        }
        "image" => match parse_image_json(&val) {
            Ok(item) => emit_image(scope, item),
            Err(e) => throw_error(scope, &e),
        },
        other => throw_error(scope, &format!("unsupported ContentBlock type `{other}`")),
    }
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
    let Some((json, _)) = v8_to_json(scope, val, MAX_SINGLE_IMAGE_B64_BYTES + 4096)? else {
        return Err("image() expects a data: URI or image object".to_string());
    };
    parse_image_json(&json)
}

fn validate_image_item(mime: &str, data: &str) -> Result<OutputItem, String> {
    let mime_lower = mime.trim().to_ascii_lowercase();
    if !ALLOWED_IMAGE_MIMES.contains(&mime_lower.as_str()) {
        return Err(format!(
            "unsupported image MIME `{mime}` (allowed: png, jpeg, gif, webp)"
        ));
    }
    if data.is_empty() || data.len() > MAX_SINGLE_IMAGE_B64_BYTES {
        return Err("image() payload must be non-empty and <= 8 MiB decoded".to_string());
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(data)
        .map_err(|_| "image() payload is not valid base64".to_string())?;
    if decoded.len() > 8 * 1024 * 1024 {
        return Err("image() payload exceeds 8 MiB decoded".to_string());
    }
    Ok(OutputItem::Image {
        data: data.to_string(),
        mime_type: mime_lower,
        bytes: decoded.len(),
    })
}

fn parse_image_json(json: &JsonValue) -> Result<OutputItem, String> {
    let Some(obj) = json.as_object() else {
        return Err("image() expects a data: URI or image object".to_string());
    };
    if let Some(url) = obj.get("image_url").and_then(JsonValue::as_str) {
        return parse_data_uri(url);
    }
    let data = obj
        .get("data")
        .and_then(JsonValue::as_str)
        .ok_or("image() object requires non-empty `data` or `image_url`")?;
    let mime = obj
        .get("mimeType")
        .or_else(|| obj.get("mime_type"))
        .and_then(JsonValue::as_str)
        .ok_or("image() object requires non-empty `mimeType`")?;
    validate_image_item(mime, data)
}

fn parse_data_uri(uri: &str) -> Result<OutputItem, String> {
    let Some((scheme, rest)) = uri.split_once(':') else {
        return Err("invalid image URL; pass a base64 data: URI".to_string());
    };
    if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") {
        return Err("remote http(s) image URLs are not supported; pass a data: URI".to_string());
    }
    if !scheme.eq_ignore_ascii_case("data") {
        return Err("invalid image URL; pass a base64 data: URI".to_string());
    }
    let (meta, data) = rest
        .split_once(',')
        .ok_or("invalid data: URI (missing comma)")?;
    let (mime, _) = meta
        .rsplit_once(';')
        .filter(|(_, enc)| enc.eq_ignore_ascii_case("base64"))
        .ok_or("data: URI must be base64-encoded")?;
    validate_image_item(mime, data)
}

fn store_callback(
    scope: &mut v8::PinScope<'_, '_>,
    args: v8::FunctionCallbackArguments,
    _retval: v8::ReturnValue<v8::Value>,
) {
    let Some(key_v8) = args.get(0).to_string(scope) else {
        throw_error(scope, "store() key must be a string");
        return;
    };
    if scope.is_execution_terminating() {
        return;
    }
    if key_v8.utf8_length(scope) > MAX_STORE_KEY_BYTES {
        throw_error(
            scope,
            &format!("store() key exceeds {MAX_STORE_KEY_BYTES} bytes"),
        );
        return;
    }
    let key = key_v8.to_rust_string_lossy(scope);
    let (val, val_bytes) = match v8_to_json(scope, args.get(1), MAX_STORED_VALUE_BYTES) {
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
    let Some(state) = scope.get_slot_mut::<RuntimeState>() else {
        return;
    };
    if state.exit_requested {
        return;
    }
    let prev_bytes = state
        .stored_values
        .get(&key)
        .map_or(0, |(_, b)| key.len() + *b);
    let next_bytes = state.stored_total_bytes.saturating_sub(prev_bytes) + key.len() + val_bytes;
    let is_new = !state.stored_values.contains_key(&key);
    if is_new && state.stored_values.len() >= MAX_STORE_KEYS_PER_PRINCIPAL {
        throw_error(
            scope,
            &format!("store() key limit exceeded ({MAX_STORE_KEYS_PER_PRINCIPAL} keys)"),
        );
        return;
    }
    if next_bytes > MAX_STORE_BYTES_PER_PRINCIPAL {
        throw_error(scope, "store() total memory limit exceeded (4 MiB)");
        return;
    }
    state.stored_total_bytes = next_bytes;
    state.stored_write_seq += 1;
    let seq = state.stored_write_seq;
    let val = Arc::new(val);
    state
        .stored_values
        .insert(key.clone(), (Arc::clone(&val), val_bytes));
    state.stored_writes.insert(key, (val, val_bytes, seq));
}

fn load_callback(
    scope: &mut v8::PinScope<'_, '_>,
    args: v8::FunctionCallbackArguments,
    mut retval: v8::ReturnValue<v8::Value>,
) {
    let Some(key_v8) = args.get(0).to_string(scope) else {
        throw_error(scope, "load() key must be a string");
        return;
    };
    if scope.is_execution_terminating() {
        return;
    }
    if key_v8.utf8_length(scope) > MAX_STORE_KEY_BYTES {
        retval.set(v8::undefined(scope).into());
        return;
    }
    let key = key_v8.to_rust_string_lossy(scope);
    let found = scope
        .get_slot::<RuntimeState>()
        .and_then(|s| s.stored_values.get(&key))
        .map(|(v, _)| Arc::clone(v));
    match found {
        Some(v) => match json_to_v8(scope, &v) {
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
    if let Some(state) = scope.get_slot::<RuntimeState>()
        && !state.exit_requested
    {
        let _ = state.event_tx.send(RuntimeEvent::YieldRequested);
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

fn set_timeout_callback(
    scope: &mut v8::PinScope<'_, '_>,
    args: v8::FunctionCallbackArguments,
    mut retval: v8::ReturnValue<v8::Value>,
) {
    let Ok(cb) = v8::Local::<v8::Function>::try_from(args.get(0)) else {
        throw_error(scope, "setTimeout expects a function callback");
        return;
    };
    let delay = args
        .get(1)
        .number_value(scope)
        .filter(|n| n.is_finite() && *n > 0.0)
        .map(|n| n.trunc().min(600_000.0) as u64)
        .unwrap_or(0);
    if scope.is_execution_terminating() {
        return;
    }
    let global_cb = v8::Global::new(scope, cb);
    let Some(state) = scope.get_slot_mut::<RuntimeState>() else {
        return;
    };
    if state.exit_requested {
        return;
    }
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
    let tx = state.command_tx.clone();
    let handle = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(delay)).await;
        let _ = tx.send(RuntimeCommand::TimeoutFired { id });
    });
    state.pending_timeouts.insert(
        id,
        ScheduledTimeout {
            callback: global_cb,
            _task: AbortOnDrop(handle),
        },
    );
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
    if let Some(n) = args.get(0).number_value(scope)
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
    let Some(entry) = scope
        .get_slot_mut::<RuntimeState>()
        .and_then(|s| s.pending_timeouts.remove(&id))
    else {
        return Ok(());
    };
    v8::scope!(let scope, scope);
    let tc = std::pin::pin!(v8::TryCatch::new(scope));
    let mut tc = tc.init();
    let cb = v8::Local::new(&tc, &entry.callback);
    let recv = v8::undefined(&tc).into();
    let _ = cb.call(&tc, recv, &[]);
    if tc.has_caught() || tc.has_terminated() {
        return Err(extract_catch!(tc));
    }
    Ok(())
}

fn resolve_module_callback<'s>(
    context: v8::Local<'s, v8::Context>,
    specifier: v8::Local<'s, v8::String>,
    _attrs: v8::Local<'s, v8::FixedArray>,
    _referrer: v8::Local<'s, v8::Module>,
) -> Option<v8::Local<'s, v8::Module>> {
    v8::callback_scope!(unsafe scope, context);
    let spec = specifier.to_rust_string_lossy(scope);
    throw_error(scope, &format!("Unsupported import in exec: {spec}"));
    None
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
        let err = v8::Exception::error(scope, msg);
        resolver.reject(scope, err);
    }
    Some(resolver.get_promise(scope))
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
    if tc.has_terminated() || !tc.can_continue() {
        tc.rethrow();
        return Err("JavaScript execution terminated".to_string());
    }
    if tc.has_caught() {
        return Err(extract_catch!(tc));
    }
    Ok(None)
}

fn v8_to_json(
    scope: &mut v8::PinScope<'_, '_>,
    val: v8::Local<'_, v8::Value>,
    max_bytes: usize,
) -> Result<Option<(JsonValue, usize)>, String> {
    if scope.is_execution_terminating() {
        return Err("JavaScript execution terminated".to_string());
    }
    if val.is_undefined() {
        return Ok(None);
    }
    let tc = std::pin::pin!(v8::TryCatch::new(scope));
    let mut tc = tc.init();
    let Some(s) = v8::json::stringify(&tc, val) else {
        if tc.has_terminated() || !tc.can_continue() {
            tc.rethrow();
            return Err("JavaScript execution terminated".to_string());
        }
        if tc.has_caught() {
            return Err(extract_catch!(tc));
        }
        return Ok(None);
    };
    let len = s.utf8_length(&tc);
    if len > max_bytes {
        return Err(format!(
            "serialized JS value exceeds {max_bytes}-byte limit ({len} bytes)"
        ));
    }
    let json = s.to_rust_string_lossy(&tc);
    if [
        r#"{"$serde_json::private::RawValue":"#,
        r#","$serde_json::private::RawValue":"#,
        r#"{"$serde_json::private::Number":"#,
        r#","$serde_json::private::Number":"#,
    ]
    .iter()
    .any(|k| json.contains(k))
    {
        return Err("reserved JSON key is not permitted".to_string());
    }
    let parsed: JsonValue = serde_json::from_str(&json)
        .map_err(|e| format!("failed to serialize JavaScript value: {e}"))?;
    Ok(Some((parsed, json.len())))
}

fn json_to_v8<'s>(
    scope: &mut v8::PinScope<'s, '_>,
    val: &JsonValue,
) -> Option<v8::Local<'s, v8::Value>> {
    let s = serde_json::to_string(val).ok()?;
    if s.len() > MAX_TOOL_REPLY_BYTES {
        return None;
    }
    let js = v8::String::new(scope, &s)?;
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

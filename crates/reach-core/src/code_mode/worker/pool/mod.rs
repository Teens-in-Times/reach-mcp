//! Lazy warm/reusable V8 worker pool, reader/writer threads, and platform process spawning.
mod spawn;
mod transport;

use spawn::{NEXT_CELL_SEQ, resolve_exe, spawn_and_warm_worker};
use transport::AttachPayload;

use super::{
    MAX_INIT_FRAME_BYTES, MAX_IPC_FRAME_BYTES, MAX_WORKER_REUSE_CELLS, PIPE_BUF_CAP,
    PROTOCOL_VERSION, WORKER_ARG,
    protocol::{
        ParentInitOut, ParentMsg, WorkerMsg, WriterCmd, classify_worker_exit, drain_bounded,
        encode_frame_into, is_compatible_protocol, maybe_shrink_ipc_buf, read_frame_with_buf,
        sanitize_worker_error,
    },
};
use crate::code_mode::common::{RuntimeEvent, RuntimeSender, RuntimeSpec, StoredWrite};
use crate::error::{Code, Failure};
use crate::util::lock_or_recover;
use anyhow::{Context, Result, anyhow};
use serde_json::value::RawValue;
use std::{
    collections::{HashMap, VecDeque},
    io::{self, BufReader, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock, Weak,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc as std_mpsc,
    },
    thread,
    time::{Duration, Instant},
};
use tokio::sync::mpsc as tokio_mpsc;

const MAX_WORKER_STDERR_BYTES: usize = 4 * 1024;
const WORKER_READY_TIMEOUT: Duration = Duration::from_secs(15);
const WORKER_EXIT_GRACE: Duration = Duration::from_secs(2);
const WORKER_CMD_QUEUE_CAP: usize = 64;
const POOL_BURST_DECAY: Duration = Duration::from_secs(60);
const WORKER_IDLE_TTL: Duration = Duration::from_secs(120);
const MAX_WORKER_REUSE_AGE: Duration = Duration::from_secs(300);
const MAX_CONCURRENT_WARM_SPAWNS: usize = 2;

pub(super) struct WarmWorker {
    cmd_tx: tokio_mpsc::Sender<WriterCmd>,
    attach_tx: Option<std_mpsc::SyncSender<Option<AttachPayload>>>,
    stopper: Arc<dyn Fn() + Send + Sync>,
    is_alive: Arc<dyn Fn() -> bool + Send + Sync>,
    synced_revs: Arc<Mutex<HashMap<String, u64>>>,
    synced_tools_hash: Arc<AtomicU64>,
    worker_gen: u64,
    owner: Option<String>,
    cells_used: usize,
    created_at: Instant,
    idle_since: Instant,
    armed: bool,
}

impl WarmWorker {
    fn is_within_limits(&self) -> bool {
        !self.cmd_tx.is_closed()
            && self.cells_used < MAX_WORKER_REUSE_CELLS
            && self.created_at.elapsed() < MAX_WORKER_REUSE_AGE
    }

    fn is_healthy(&self) -> bool {
        self.is_within_limits() && (self.is_alive)()
    }

    #[allow(clippy::too_many_arguments)]
    fn attach(
        mut self,
        owner: String,
        cell_seq: u64,
        init_bytes: Vec<u8>,
        terminated_flag: Arc<AtomicBool>,
        yield_queued: Arc<AtomicBool>,
        inflight_output_bytes: Arc<std::sync::atomic::AtomicUsize>,
        event_tx: tokio_mpsc::UnboundedSender<RuntimeEvent>,
    ) -> std::result::Result<RuntimeSender, Failure> {
        let attach_tx = self
            .attach_tx
            .take()
            .ok_or_else(|| internal_failure("warm worker already attached"))?;
        let cell_active = Arc::new(AtomicBool::new(true));
        attach_tx
            .send(Some(AttachPayload {
                owner,
                cell_seq,
                event_tx,
                terminated_flag,
                yield_queued,
                inflight_output_bytes,
                cell_active: Arc::clone(&cell_active),
            }))
            .map_err(|_| {
                internal_failure(format!(
                    "V8 worker gen={} reader exited before attach",
                    self.worker_gen
                ))
            })?;
        self.cmd_tx
            .try_send(WriterCmd::RawFrame(init_bytes))
            .map_err(|_| {
                internal_failure(format!(
                    "V8 worker gen={} writer exited before Init",
                    self.worker_gen
                ))
            })?;
        self.armed = false;
        Ok(RuntimeSender::V8Worker {
            tx: self.cmd_tx.clone(),
            stopper: Arc::clone(&self.stopper),
            cell_active,
            cell_seq,
            retry_inflight: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        })
    }
}

impl Drop for WarmWorker {
    fn drop(&mut self) {
        if self.armed {
            if let Some(tx) = self.attach_tx.take() {
                let _ = tx.try_send(None);
            }
            (self.stopper)();
            let _ = self
                .cmd_tx
                .try_send(WriterCmd::Msg(ParentMsg::Terminate { cell_seq: None }));
        }
    }
}

const WORKER_RECYCLE_WAIT_GRACE: Duration = Duration::from_millis(1_000);

struct PoolState {
    idle: VecDeque<WarmWorker>,
    in_flight: usize,
    recycling_total: usize,
    recycling_by_owner: HashMap<String, usize>,
    closed: bool,
    target_idle: usize,
    last_acquire: Option<Instant>,
}

impl PoolState {
    fn drain_expired_limits(&mut self, evicted: &mut Vec<WarmWorker>, check_idle_ttl: bool) {
        let mut i = 0;
        while i < self.idle.len() {
            let keep = self.idle[i].is_within_limits()
                && (!check_idle_ttl || self.idle[i].idle_since.elapsed() < WORKER_IDLE_TTL);
            if keep {
                i += 1;
            } else if let Some(w) = self.idle.remove(i) {
                evicted.push(w);
            }
        }
    }

    fn apply_idle_decay(&mut self, trim_excess: bool, evicted: &mut Vec<WarmWorker>) -> bool {
        if let Some(last) = self.last_acquire {
            let idle_for = last.elapsed();
            if idle_for >= WORKER_IDLE_TTL {
                self.target_idle = 0;
                evicted.extend(self.idle.drain(..));
                return true;
            } else if idle_for >= POOL_BURST_DECAY {
                self.target_idle = self.target_idle.min(1);
                if trim_excess {
                    while self.idle.len() > self.target_idle {
                        if let Some(w) = self.idle.pop_back() {
                            evicted.push(w);
                        }
                    }
                }
            }
        }
        false
    }
}

struct InFlightGuard {
    pool: Arc<WorkerPool>,
    active: bool,
}

impl InFlightGuard {
    fn new(pool: Arc<WorkerPool>) -> Self {
        Self { pool, active: true }
    }

    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if self.active {
            {
                let mut st = lock_or_recover(&self.pool.state);
                st.in_flight = st.in_flight.saturating_sub(1);
            }
            self.pool.ready_notify.notify_waiters();
        }
    }
}

pub(in crate::code_mode::worker::pool) struct RecyclingGuard {
    pool: Arc<WorkerPool>,
    owner: String,
    active: bool,
}

impl RecyclingGuard {
    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for RecyclingGuard {
    fn drop(&mut self) {
        if self.active {
            {
                let mut st = lock_or_recover(&self.pool.state);
                st.recycling_total = st.recycling_total.saturating_sub(1);
                if let Some(cnt) = st.recycling_by_owner.get_mut(&self.owner) {
                    *cnt = cnt.saturating_sub(1);
                    if *cnt == 0 {
                        st.recycling_by_owner.remove(&self.owner);
                    }
                }
            }
            self.pool.ready_notify.notify_waiters();
        }
    }
}

pub(crate) struct WorkerPool {
    exe: Option<PathBuf>,
    max_idle: usize,
    state: Mutex<PoolState>,
    ready_notify: tokio::sync::Notify,
    last_init_bytes: AtomicU64,
}

impl WorkerPool {
    /// Create a lazy V8 worker pool (`target_idle = 0` at boot: 0 MB idle memory until first use).
    pub(crate) fn new(exe: Option<PathBuf>, max_idle: usize) -> Arc<Self> {
        Arc::new(Self {
            exe,
            max_idle,
            state: Mutex::new(PoolState {
                idle: VecDeque::with_capacity(max_idle),
                in_flight: 0,
                recycling_total: 0,
                recycling_by_owner: HashMap::new(),
                closed: false,
                target_idle: 0,
                last_acquire: None,
            }),
            ready_notify: tokio::sync::Notify::new(),
            last_init_bytes: AtomicU64::new(0),
        })
    }

    pub(crate) fn last_init_frame_bytes(&self) -> usize {
        self.last_init_bytes.load(Ordering::Relaxed) as usize
    }

    fn is_closed(&self) -> bool {
        lock_or_recover(&self.state).closed
    }

    pub(crate) fn evict_idle(&self) {
        let mut evicted = Vec::new();
        let probes: Vec<Arc<dyn Fn() -> bool + Send + Sync>> = {
            let mut st = lock_or_recover(&self.state);
            st.drain_expired_limits(&mut evicted, true);
            st.apply_idle_decay(true, &mut evicted);
            st.idle.iter().map(|w| Arc::clone(&w.is_alive)).collect()
        };
        drop(evicted);

        let dead: Vec<Arc<dyn Fn() -> bool + Send + Sync>> =
            probes.into_iter().filter(|probe| !(probe)()).collect();
        if !dead.is_empty() {
            let mut dead_workers = Vec::new();
            {
                let mut st = lock_or_recover(&self.state);
                let mut i = 0;
                while i < st.idle.len() {
                    if dead.iter().any(|d| Arc::ptr_eq(&st.idle[i].is_alive, d)) {
                        if let Some(w) = st.idle.remove(i) {
                            dead_workers.push(w);
                        }
                    } else {
                        i += 1;
                    }
                }
            }
            drop(dead_workers);
        }
    }

    pub(crate) fn shutdown(&self) {
        let evicted: Vec<WarmWorker> = {
            let mut st = lock_or_recover(&self.state);
            st.closed = true;
            st.idle.drain(..).collect()
        };
        self.ready_notify.notify_waiters();
        drop(evicted);
    }

    pub(in crate::code_mode::worker::pool) fn begin_recycling(
        self: &Arc<Self>,
        owner: &str,
    ) -> RecyclingGuard {
        let mut st = lock_or_recover(&self.state);
        st.recycling_total += 1;
        *st.recycling_by_owner.entry(owner.to_owned()).or_insert(0) += 1;
        RecyclingGuard {
            pool: Arc::clone(self),
            owner: owner.to_owned(),
            active: true,
        }
    }

    fn return_reusable(&self, warm: WarmWorker, mut guard: Option<RecyclingGuard>) -> bool {
        if !warm.is_healthy() {
            drop(warm);
            drop(guard);
            return false;
        }
        let mut evicted = Vec::new();
        let mut rejected: Option<WarmWorker> = None;
        let accepted = {
            let mut st = lock_or_recover(&self.state);
            if let Some(ref mut g) = guard
                && g.active
            {
                g.disarm();
                st.recycling_total = st.recycling_total.saturating_sub(1);
                if let Some(cnt) = st.recycling_by_owner.get_mut(&g.owner) {
                    *cnt = cnt.saturating_sub(1);
                    if *cnt == 0 {
                        st.recycling_by_owner.remove(&g.owner);
                    }
                }
            }
            if st.closed {
                rejected = Some(warm);
                false
            } else {
                st.drain_expired_limits(&mut evicted, false);
                if self.max_idle == 0 {
                    evicted.push(warm);
                    false
                } else {
                    if st.idle.len() >= self.max_idle
                        && let Some(oldest) = st.idle.pop_back()
                    {
                        // Prefer keeping a same-principal warm worker over an oldest idle worker.
                        evicted.push(oldest);
                    }
                    st.idle.push_front(warm);
                    true
                }
            }
        };
        drop(rejected);
        drop(evicted);
        self.ready_notify.notify_waiters();
        accepted
    }

    fn ensure_warm(self: &Arc<Self>) {
        let mut evicted = Vec::new();
        let to_spawn = {
            let mut st = lock_or_recover(&self.state);
            if st.closed || st.target_idle == 0 || st.apply_idle_decay(false, &mut evicted) {
                0
            } else {
                st.drain_expired_limits(&mut evicted, false);
                let total = st.idle.len() + st.in_flight + st.recycling_total;
                let need = st.target_idle.saturating_sub(total);
                let slots = MAX_CONCURRENT_WARM_SPAWNS.saturating_sub(st.in_flight);
                let batch = need.min(slots);
                st.in_flight += batch;
                batch
            }
        };
        drop(evicted);
        for _ in 0..to_spawn {
            let pool = Arc::clone(self);
            let mut in_flight_guard = InFlightGuard::new(Arc::clone(self));
            let spawn_task = move || {
                let res = resolve_exe(pool.exe.as_deref())
                    .and_then(|exe| spawn_and_warm_worker(&exe, Arc::downgrade(&pool)));
                let mut rejected_warm: Option<WarmWorker> = None;
                let (pushed, need_more) = {
                    let mut st = lock_or_recover(&pool.state);
                    st.in_flight = st.in_flight.saturating_sub(1);
                    in_flight_guard.disarm();
                    let pushed = match res {
                        Ok(warm) if !st.closed && st.idle.len() < pool.max_idle => {
                            st.idle.push_back(warm);
                            true
                        }
                        Ok(warm) => {
                            rejected_warm = Some(warm);
                            false
                        }
                        Err(_) => false,
                    };
                    let need_more = !st.closed
                        && (st.idle.len() + st.in_flight + st.recycling_total) < st.target_idle;
                    (pushed, need_more)
                };
                drop(rejected_warm);
                if pushed {
                    pool.ready_notify.notify_one();
                } else {
                    pool.ready_notify.notify_waiters();
                }
                if pushed && need_more {
                    pool.ensure_warm();
                }
            };
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn_blocking(spawn_task);
            } else if thread::Builder::new()
                .name("reach-cm-warm".to_string())
                .spawn(spawn_task)
                .is_err()
            {
                // `spawn_task` was dropped on Err, so `in_flight_guard` already rolled back `in_flight`.
            }
        }
    }

    async fn acquire(self: &Arc<Self>, owner: &str) -> std::result::Result<WarmWorker, Failure> {
        let recycle_deadline = Instant::now() + WORKER_RECYCLE_WAIT_GRACE;
        loop {
            let notified = self.ready_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let recycle_remaining = recycle_deadline.saturating_duration_since(Instant::now());
            let mut evicted = Vec::new();
            let (popped, wait_for_own_recycle, has_in_flight) = {
                let mut st = lock_or_recover(&self.state);
                if st.closed {
                    return Err(internal_failure("V8 worker pool is shut down"));
                }
                st.last_acquire = Some(Instant::now());
                st.drain_expired_limits(&mut evicted, false);

                // 1. Prefer a same-principal warm reusable worker.
                // 2. If a same-principal worker is actively recycling (milliseconds away from Ready),
                //    wait briefly instead of grabbing a cold `owner: None` worker and retransmitting
                //    the full spill ring.
                // 3. Otherwise take an unassigned fresh worker (NEVER cross-principal).
                let own_idx = st
                    .idle
                    .iter()
                    .position(|w| w.owner.as_deref() == Some(owner));
                let own_recycling = st.recycling_by_owner.get(owner).copied().unwrap_or(0) > 0;
                let defer_to_recycle =
                    own_idx.is_none() && own_recycling && !recycle_remaining.is_zero();
                let idx = own_idx.or_else(|| {
                    if defer_to_recycle {
                        None
                    } else {
                        st.idle.iter().position(|w| w.owner.is_none())
                    }
                });
                let found = idx.and_then(|i| st.idle.remove(i));

                // Lazy warm target: 0 -> 1 on first use; burst up to `max_idle` only under real contention.
                if st.target_idle == 0 {
                    st.target_idle = 1.min(self.max_idle);
                } else if found.is_none() && !defer_to_recycle && st.target_idle < self.max_idle {
                    st.target_idle = (st.target_idle + 1).min(self.max_idle);
                }
                (found, defer_to_recycle, st.in_flight > 0)
            };
            drop(evicted);

            if let Some(warm) = popped {
                if !warm.is_healthy() {
                    drop(warm);
                    continue;
                }
                self.ensure_warm();
                return Ok(warm);
            }
            if wait_for_own_recycle {
                let _ = tokio::time::timeout(recycle_remaining, notified).await;
                continue;
            }
            if has_in_flight
                && tokio::time::timeout(Duration::from_millis(250), notified)
                    .await
                    .is_ok()
            {
                continue;
            }
            // Spawn 1 worker directly for this caller without racing a duplicate background spawn.
            let exe = resolve_exe(self.exe.as_deref())
                .map_err(|e| internal_failure(format!("resolve worker executable: {e}")))?;
            let pool_weak = Arc::downgrade(self);
            let warm = tokio::task::spawn_blocking(move || spawn_and_warm_worker(&exe, pool_weak))
                .await
                .map_err(|e| internal_failure(format!("spawn worker task failed: {e}")))?
                .map_err(|e| internal_failure(format!("failed to spawn V8 worker process: {e}")))?;
            if self.is_closed() {
                drop(warm);
                return Err(internal_failure("V8 worker pool is shut down"));
            }
            return Ok(warm);
        }
    }
}

impl Drop for WorkerPool {
    fn drop(&mut self) {
        self.shutdown();
    }
}

pub(super) fn nonzero_fnv1a64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    if h == 0 { 1 } else { h }
}

fn internal_failure(msg: impl Into<String>) -> Failure {
    Failure::new(Code::Internal, msg, "Retry or inspect executor logs.")
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn spawn_worker(
    pool: &Arc<WorkerPool>,
    owner: String,
    spec: RuntimeSpec,
    enabled_tools_raw: &RawValue,
    terminated_flag: Arc<AtomicBool>,
    yield_queued: Arc<AtomicBool>,
    inflight_output_bytes: Arc<std::sync::atomic::AtomicUsize>,
    event_tx: tokio_mpsc::UnboundedSender<RuntimeEvent>,
) -> std::result::Result<RuntimeSender, Failure> {
    // Acquire the bound/fresh `WarmWorker` BEFORE encoding `Init` so we can delta-sync only
    // new or modified `store()` / `_out_N` entries against this physical worker's `synced_revs` (`M-1`).
    let warm = pool.acquire(&owner).await?;
    let cell_seq = NEXT_CELL_SEQ.fetch_add(1, Ordering::Relaxed);
    let inputs: Vec<(&str, &str)> = spec
        .inputs
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let inputs_payload_bytes: usize = spec
        .inputs
        .iter()
        .map(|(k, v)| k.len() + v.len() + 16)
        .sum();

    let use_delta = spec.store_revs.len() == spec.stored_values.len();
    let tools_hash = nonzero_fnv1a64(enabled_tools_raw.get().as_bytes());
    let send_enabled_tools =
        (warm.synced_tools_hash.load(Ordering::Relaxed) != tools_hash).then_some(enabled_tools_raw);
    let tools_wire_len = send_enabled_tools.map_or(0, |raw| raw.get().len());
    let init_bytes = if use_delta {
        let mut store_upserts: Vec<(&str, u64, &RawValue, usize)> = Vec::new();
        let mut store_keep: Vec<(&str, u64)> = Vec::with_capacity(spec.stored_values.len());
        let mut upsert_payload_bytes = 0usize;
        {
            let known = lock_or_recover(&warm.synced_revs);
            for (k, (v, bytes)) in &spec.stored_values {
                let rev = spec.store_revs.get(k).copied().unwrap_or(0);
                store_keep.push((k.as_str(), rev));
                if rev == 0 || known.get(k.as_str()).copied() != Some(rev) {
                    upsert_payload_bytes = upsert_payload_bytes
                        .saturating_add(k.len())
                        .saturating_add(v.get().len())
                        .saturating_add(48);
                    store_upserts.push((k.as_str(), rev, v.as_ref().as_ref(), *bytes));
                }
            }
        }
        let init_msg = ParentInitOut::Init {
            protocol: PROTOCOL_VERSION,
            version: env!("CARGO_PKG_VERSION"),
            cell_seq,
            source: &spec.source,
            enabled_tools: send_enabled_tools,
            tools_hash: Some(tools_hash),
            stored_values: Vec::new(),
            store_upserts: store_upserts.clone(),
            store_keep: store_keep.clone(),
            delta_store: true,
            inputs,
            tool_surface: spec.tool_surface,
        };
        let est_cap = 320usize
            .saturating_add(spec.source.len())
            .saturating_add(tools_wire_len)
            .saturating_add(inputs_payload_bytes)
            .saturating_add(store_keep.len() * 32)
            .saturating_add(upsert_payload_bytes);
        let mut buf = Vec::with_capacity(est_cap.min(MAX_INIT_FRAME_BYTES + 8));
        if let Err(e) = encode_frame_into(&mut buf, &init_msg, MAX_INIT_FRAME_BYTES) {
            // Return the untouched `warm` worker to the pool on validation failure (e.g. oversized `code`).
            let _ = pool.return_reusable(warm, None);
            return Err(
                if e.kind() == io::ErrorKind::InvalidData && e.to_string().contains("exceeds") {
                    Failure::invalid(format!(
                        "Encoded worker init payload is too large ({e}); reduce `code`, `inputs`, or persisted `store` size."
                    ))
                } else {
                    internal_failure(format!("serialize worker init frame: {e}"))
                },
            );
        }
        {
            let mut known = lock_or_recover(&warm.synced_revs);
            known.retain(|k, _| spec.store_revs.contains_key(k));
            for (k, rev, _, _) in &store_upserts {
                if *rev != 0 {
                    known.insert((*k).to_owned(), *rev);
                }
            }
        }
        buf
    } else {
        let mut full_bytes = 0usize;
        let stored_values: Vec<(&str, &RawValue, usize)> = spec
            .stored_values
            .iter()
            .map(|(k, (v, bytes))| {
                full_bytes = full_bytes
                    .saturating_add(k.len())
                    .saturating_add(v.get().len())
                    .saturating_add(32);
                (k.as_str(), v.as_ref().as_ref(), *bytes)
            })
            .collect();
        let init_msg = ParentInitOut::Init {
            protocol: PROTOCOL_VERSION,
            version: env!("CARGO_PKG_VERSION"),
            cell_seq,
            source: &spec.source,
            enabled_tools: send_enabled_tools,
            tools_hash: Some(tools_hash),
            stored_values,
            store_upserts: Vec::new(),
            store_keep: Vec::new(),
            delta_store: false,
            inputs,
            tool_surface: spec.tool_surface,
        };
        let est_cap = 320usize
            .saturating_add(spec.source.len())
            .saturating_add(tools_wire_len)
            .saturating_add(inputs_payload_bytes)
            .saturating_add(full_bytes);
        let mut buf = Vec::with_capacity(est_cap.min(MAX_INIT_FRAME_BYTES + 8));
        if let Err(e) = encode_frame_into(&mut buf, &init_msg, MAX_INIT_FRAME_BYTES) {
            let _ = pool.return_reusable(warm, None);
            return Err(
                if e.kind() == io::ErrorKind::InvalidData && e.to_string().contains("exceeds") {
                    Failure::invalid(format!(
                        "Encoded worker init payload is too large ({e}); reduce `code`, `inputs`, or persisted `store` size."
                    ))
                } else {
                    internal_failure(format!("serialize worker init frame: {e}"))
                },
            );
        }
        lock_or_recover(&warm.synced_revs).clear();
        buf
    };

    warm.synced_tools_hash.store(tools_hash, Ordering::Relaxed);
    pool.last_init_bytes
        .store(init_bytes.len() as u64, Ordering::Relaxed);
    warm.attach(
        owner,
        cell_seq,
        init_bytes,
        terminated_flag,
        yield_queued,
        inflight_output_bytes,
        event_tx,
    )
}

#[cfg(test)]
mod pool_recycle_tests {
    use super::*;

    struct MockHandles {
        _cmd_rx: tokio_mpsc::Receiver<WriterCmd>,
        _attach_rx: std_mpsc::Receiver<Option<AttachPayload>>,
    }

    fn make_mock_worker(worker_gen: u64, owner: Option<&str>) -> (WarmWorker, MockHandles) {
        let (cmd_tx, _cmd_rx) = tokio_mpsc::channel(4);
        let (attach_tx, _attach_rx) = std_mpsc::sync_channel(1);
        let worker = WarmWorker {
            cmd_tx,
            attach_tx: Some(attach_tx),
            stopper: Arc::new(|| {}),
            is_alive: Arc::new(|| true),
            synced_revs: Arc::new(Mutex::new(HashMap::new())),
            synced_tools_hash: Arc::new(AtomicU64::new(0)),
            worker_gen,
            owner: owner.map(str::to_owned),
            cells_used: 1,
            created_at: Instant::now(),
            idle_since: Instant::now(),
            armed: false,
        };
        (
            worker,
            MockHandles {
                _cmd_rx,
                _attach_rx,
            },
        )
    }

    #[tokio::test]
    async fn acquire_waits_for_same_owner_recycling_worker_over_cold_idle_worker() {
        let pool = WorkerPool::new(None, 2);
        // Seed an unassigned cold idle worker (`owner: None`, gen=10) AND mark an active recycle for "alice".
        let (cold, _h_cold) = make_mock_worker(10, None);
        assert!(pool.return_reusable(cold, None));
        let guard = pool.begin_recycling("alice");

        let pool_ret = Arc::clone(&pool);
        let (alice_worker, _h_alice) = make_mock_worker(42, Some("alice"));
        let returner = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(25)).await;
            assert!(pool_ret.return_reusable(alice_worker, Some(guard)));
        });

        let acquired = pool.acquire("alice").await.expect("acquire warm worker");
        returner.await.expect("returner join");

        assert_eq!(
            acquired.worker_gen, 42,
            "acquire must wait for alice's recycling worker instead of grabbing cold owner:None worker"
        );
        assert_eq!(acquired.owner.as_deref(), Some("alice"));
        let st = lock_or_recover(&pool.state);
        assert_eq!(st.recycling_total, 0);
        assert!(st.recycling_by_owner.is_empty());
        assert_eq!(
            st.target_idle, 1,
            "deferring to recycling worker must not spuriously burst target_idle"
        );
    }

    #[tokio::test]
    async fn acquire_wakes_immediately_when_recycling_guard_drops_unreturned() {
        let pool = WorkerPool::new(None, 2);
        let (cold, _h_cold) = make_mock_worker(11, None);
        assert!(pool.return_reusable(cold, None));
        let guard = pool.begin_recycling("bob");

        let dropper = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            drop(guard);
        });

        let t0 = Instant::now();
        let acquired = pool.acquire("bob").await.expect("acquire fallback worker");
        dropper.await.expect("dropper join");

        assert_eq!(acquired.worker_gen, 11);
        assert!(
            t0.elapsed() < Duration::from_millis(400),
            "dropping RecyclingGuard must wake acquire immediately instead of waiting for full grace timeout"
        );
    }
}

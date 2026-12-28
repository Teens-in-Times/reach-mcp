// Adapted in part from QwinkleTee/fastsh (MIT License)
//! Terminal session manager facade.
//!
//! Submodule responsibility map:
//! - `io`: process spawning (`spawn`, `piped`), overlapped/nonblocking stdin (`stdin_io`),
//!   worker threads (`workers`), kill escalation (`unix_kill`)
//! - `lifecycle`: `Terminals` construction, quota checks, ownership-checked lookup, and `create_cancellable`
//! - `lookup`: prefix/UUID resolution (`resolve_owned`, `resolve_admin`), `list_active_owned`, collision-free IDs
//! - `ops`: client/admin operations (`manage`, `read`, `send`, `wait`, `wait_pred`)
//! - `setup`: command/env validation, persisted ledger loading, and expired tombstones
//! - `state`: `Session` construction, `100ms LINE_GRACE` piped merger, `stdin_desynced` state,
//!   condition signaling, persistence (`update`), and `close`
//!
//! Lock hierarchy (strictly top -> bottom):
//! - Manager: `sweep_lock` -> `sessions` (`RwLock`) -> `tombstones` (`RwLock`) -> `s.record` (when mutable state needed)
//! - Read-only lookups acquire read locks only and read immutable `Session` identity fields lock-free.
//! - Per-`Session`: `lifecycle` -> `save_lock` -> `record`; `lifecycle` -> `controls`;
//!   `lifecycle` -> `inputs` -> `sent.delivery`; `inputs` -> `stdin_desynced` -> `record`/`controls` -> `InputQueue::state`;
//!   `piped_merger` -> `output`.
//! - Lock-free on `Session`: `id`, `owner`, `program`, `pty`, `created_ms`,
//!   `reclaimed`, `last_wait_cursor`, `last_wait_scan_cursor`, `last_output_ms`,
//!   `last_conpty_ended_cr`, `bracketed_paste`, `application_cursor`, `stdin_stall_ms`,
//!   `stdin_shutdown`.

mod io;
mod lifecycle;
mod lookup;
mod ops;
mod setup;
mod state;

#[cfg(test)]
pub(super) use io::BackendControls;
pub(super) use io::Controls;
use io::{StdinShutdownSignal, spawn, spawn_piped};
pub(super) use setup::{
    ExpiredTerminalTombstone, LEDGER_SOFT_LIMIT, MAX_EXPIRED_EPHEMERAL, MAX_LEDGER_ENTRIES,
};
use state::{PipedLineMerger, PipedStream};

use super::{
    queue::{
        InputReceiver, InputSender, Message, ResponseSender, Sent, input_channel,
        resolve_or_enqueue_input,
    },
    record::{Delivery, ReadReceipt, Record, SendReceipt, State, save},
};
use crate::{
    error::{Code, Failure, Result},
    terminal_output::Output,
    types::{ProcReadArgs, ProcSendArgs, View},
    util::{hash, lock_or_recover, rwlock_read_or_recover, rwlock_write_or_recover},
};
use portable_pty::{CommandBuilder, MasterPty, PtySize};
use std::{
    collections::HashMap,
    io::{Read, Write},
    path::PathBuf,
    sync::{
        Arc, Condvar, Mutex, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

pub(super) struct Session {
    pub(super) id: Uuid,
    pub(super) owner: Arc<str>,
    pub(super) program: Arc<str>,
    pub(super) pty: bool,
    #[allow(dead_code)]
    pub(super) created_ms: u64,
    pub(super) record: Mutex<Record>,
    pub(super) save_lock: Mutex<()>,
    pub(super) reclaimed: AtomicBool,
    piped_merger: Mutex<PipedLineMerger>,
    pub(super) output: Mutex<Option<Output>>,
    pub(super) controls: Mutex<Option<Controls>>,
    pub(super) inputs: Mutex<HashMap<Uuid, Arc<Sent>>>,
    pub(super) stdin_desynced: Mutex<Option<(usize, usize)>>,
    pub(super) stdin_stall_ms: AtomicU64,
    stdin_shutdown: StdinShutdownSignal,
    pub(super) changed: Notify,
    pub(super) output_drained: (Mutex<bool>, Condvar),
    pub(super) exited_signal: (Mutex<bool>, Condvar),
    pub(super) last_wait_cursor: AtomicU64,
    /// Separate overlap scan cursor for `wait_for` so non-PTY stream delivery
    /// never rolls back and replays already-delivered tail bytes.
    pub(super) last_wait_scan_cursor: AtomicU64,
    pub(super) last_output_ms: AtomicU64,
    pub(super) last_wait_screen: Mutex<Option<(u64, String)>>,
    pub(super) last_conpty_ended_cr: AtomicBool,
    pub(super) bracketed_paste: AtomicBool,
    pub(super) application_cursor: AtomicBool,
    pub(super) root: PathBuf,
    pub(super) lifecycle: Mutex<()>,
}

#[derive(Clone)]
pub struct Limits {
    pub total: usize,
    pub per_owner: usize,
    pub idle: Duration,
    pub retention: Duration,
    pub output_bytes: usize,
    pub retained: usize,
    pub default_shell: crate::ShellKind,
    pub exec_limits: crate::config::ExecLimits,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            total: 8,
            per_owner: 4,
            idle: Duration::from_secs(1800),
            retention: Duration::from_secs(3600),
            output_bytes: 1024 * 1024,
            retained: 64,
            default_shell: crate::ShellKind::Auto,
            exec_limits: crate::config::ExecLimits::default(),
        }
    }
}

pub struct Terminals {
    pub(super) root: PathBuf,
    pub(super) sessions: RwLock<HashMap<Uuid, Arc<Session>>>,
    pub(super) tombstones: RwLock<HashMap<Uuid, ExpiredTerminalTombstone>>,
    sweep_lock: Mutex<()>,
    limits: Limits,
    stopped: AtomicBool,
}

impl Terminals {
    /// Override the per-chunk `stdin` stall timeout (`STDIN_STALL_MS = 10_000` default) for an
    /// active session (used by deterministic integration tests without altering wire schemas).
    #[doc(hidden)]
    pub fn set_session_stdin_stall_ms(&self, owner: &str, id: &str, stall_ms: u64) -> Result<()> {
        let tid = self.resolve_owned(owner, id)?;
        let s = self.get(owner, tid)?;
        s.stdin_stall_ms.store(stall_ms.max(10), Ordering::Release);
        Ok(())
    }

    /// Inspect whether a session has tripped the `stdin_desynced` circuit breaker, returning
    /// `Some((confirmed_bytes_written, attempted_total_bytes))` when desynchronized.
    #[doc(hidden)]
    pub fn session_stdin_desynced(&self, owner: &str, id: &str) -> Result<Option<(usize, usize)>> {
        let tid = self.resolve_owned(owner, id)?;
        let s = self.get(owner, tid)?;
        Ok(*lock_or_recover(&s.stdin_desynced))
    }
}

pub(super) fn now() -> u64 {
    crate::util::now_ms()
}

pub(super) fn unavailable() -> Failure {
    Failure::new(
        Code::NotFound,
        "Process not found",
        "Use Wait({}) to list owned active/recent processes.",
    )
}

pub(super) fn size(rows: u16, cols: u16) -> PtySize {
    PtySize {
        rows,
        cols,
        pixel_width: 0,
        pixel_height: 0,
    }
}

impl Drop for Terminals {
    fn drop(&mut self) {
        self.shutdown();
    }
}

// Adapted in part from QwinkleTee/fastsh (MIT License)
//! Process I/O controls and backend lifecycle facade.
//!
//! Submodule responsibility map:
//! - `piped`:     piped process spawning (`spawn_piped`) and Unix `waitid(WNOWAIT)` leader wait
//! - `spawn`:     PTY spawning (`spawn`) and shared activation/rollback helpers
//! - `stdin_io`:  Win32 overlapped / Unix nonblocking piped `stdin` writer with `10s` stall timeout
//! - `unix_kill`: Unix process-group signal escalation and non-blocking poll helpers
//! - `workers`:   output/input/exit background threads and exit finalization

mod piped;
mod spawn;
pub(in crate::terminal::session) mod stdin_io;
#[cfg(not(windows))]
pub(super) mod unix_kill;
mod workers;

pub(super) use piped::spawn_piped;
pub(super) use spawn::spawn;
pub(in crate::terminal::session) use stdin_io::{PipedStdinWriter, StdinShutdownSignal};
#[cfg(not(windows))]
use workers::spawn_piped_stream_thread_unix;
#[cfg(windows)]
use workers::{ReaderHandleSlot, cancel_and_join_reader, spawn_piped_stream_thread};
use workers::{
    ensure_starting, finalize_piped_exit, spawn_exit_thread, spawn_input_thread,
    spawn_output_thread, spawn_piped_input_thread,
};

use super::*;
use std::sync::atomic::AtomicUsize;

pub(crate) enum BackendControls {
    Pty {
        master: Box<dyn MasterPty + Send>,
        killer: Box<dyn portable_pty::ChildKiller + Send + Sync>,
        #[cfg(not(windows))]
        fg_pgid: Arc<std::sync::atomic::AtomicI32>,
    },
    Piped {
        #[cfg(windows)]
        job: Arc<crate::windows_pty::Job>,
        #[cfg(not(windows))]
        pgid: std::ffi::c_int,
        #[cfg(not(windows))]
        exited: Arc<AtomicBool>,
        #[cfg(not(windows))]
        escalating: Arc<AtomicBool>,
    },
}

// Field order is load-bearing: `sender` MUST drop before `backend` so the input worker
// stops and closes its stdin/PTY writer before `master` (and ConPTY) or Job is torn down.
pub(crate) struct Controls {
    pub(crate) sender: InputSender,
    pub(crate) backend: BackendControls,
}

impl Controls {
    pub(super) fn refresh_fg_pgid(&self) {
        #[cfg(not(windows))]
        if let BackendControls::Pty {
            master, fg_pgid, ..
        } = &self.backend
            && let Some(fg) = master.process_group_leader()
        {
            fg_pgid.store(fg as std::ffi::c_int, Ordering::Release);
        }
    }

    pub(super) fn kill(&mut self) -> std::io::Result<()> {
        self.refresh_fg_pgid();
        match &mut self.backend {
            BackendControls::Pty { killer, .. } => killer.kill(),
            #[cfg(windows)]
            BackendControls::Piped { job } => job
                .terminate()
                .map_err(|e| std::io::Error::other(e.to_string())),
            #[cfg(not(windows))]
            BackendControls::Piped {
                pgid,
                exited,
                escalating,
            } => unix_kill::terminate_pgid_with_escalation(*pgid, exited.clone(), escalating),
        }
    }

    pub(super) fn resize(&self, rows: u16, cols: u16) -> Result<()> {
        match &self.backend {
            BackendControls::Pty { master, .. } => {
                master.resize(size(rows, cols)).map_err(Failure::from)
            }
            BackendControls::Piped { .. } => Err(Failure::invalid(
                "resize is only supported for pty: true processes",
            )),
        }
    }
}

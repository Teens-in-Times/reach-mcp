//! Daemon lifecycle helpers for `reach-connect serve --background`, `stop`, and `status`.
//! Enforces single-instance OS locking on `<REACH_HOME>/state/connect.lock` and
//! size-based rotating append-only logs (`connect.log` + `connect.log.1`).
//!
//! Submodule map:
//! - `commands`: `cmd_serve_background`, `cmd_stop`, and `cmd_status` CLI handlers.
//! - `lock_files`: `DaemonLockGuard`, atomic PID file I/O, and shutdown-request signaling.
//! - `log_writer`: size-based rotating append-only log writer (`connect.log` + `connect.log.1`).
//! - `process`: cross-platform process ownership verification and termination helpers.
//! - `win_spawn` (`#[cfg(windows)]`): detached stdio-whitelisted Windows background spawn.

mod commands;
mod lock_files;
mod log_writer;
mod process;
#[cfg(windows)]
mod win_spawn;

pub use commands::{cmd_reload, cmd_serve_background, cmd_status, cmd_stop};
#[cfg(windows)]
pub use lock_files::spawn_shutdown_req_watcher;
pub use lock_files::{
    DaemonLockGuard, check_and_consume_reload_request, check_and_consume_shutdown_request,
    is_lock_held, read_pid_file, spawn_reload_req_watcher, write_pid_file_atomic,
    write_reload_request, write_shutdown_request,
};
pub use log_writer::{DEFAULT_LOG_MAX_BYTES, RotatingLogWriter, open_rotating_log_append};
pub use process::is_connect_process_alive;

//! Worker IPC transport threads, handshake, watchdog, and cell frame dispatch.
//!
//! - `handshake`: `AttachPayload`, writer thread spawn, initial `Ready` handshake, and `StopperWatchdog`.
//! - `cell_frames`: per-cell frame dispatch loop and sequence/ownership enforcement.
//! - `reader`: reader thread reuse loop and post-cell `Ready` wait.

use super::*;

mod cell_frames;
mod handshake;
mod reader;

pub(super) use cell_frames::{CellFrameCtx, drive_cell_frames};
pub(super) use handshake::{
    AttachPayload, StopperWatchdog, await_initial_ready, spawn_writer_thread,
};
pub(super) use reader::{ReaderThreadArgs, run_reader_thread};

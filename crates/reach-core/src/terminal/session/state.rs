// Adapted in part from QwinkleTee/fastsh (MIT License)
//! Per-session state transitions, `100ms LINE_GRACE` non-PTY stream line alignment,
//! `stdin_desynced` circuit breaker state, signaling, persistence, and graceful shutdown.

use super::{Delivery, Failure, Record, Session, State, StdinShutdownSignal, now, save};
use crate::{error::Code, terminal_output::Output, util::lock_or_recover};
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::Notify;

pub(in crate::terminal::session) const STDIN_STALL_MS: u64 = 10_000;
pub(in crate::terminal::session) const LINE_GRACE: Duration = Duration::from_millis(100);
pub(in crate::terminal::session) const HELD_SPILL_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::terminal::session) enum PipedStream {
    Stdout,
    Stderr,
}

/// Non-PTY stdout/stderr line-completeness merger (`100ms LINE_GRACE`, `64 KiB` spill cap).
///
/// Prevents mid-line tearing when one stream emits a line in multiple `write()` syscalls (e.g.
/// `"hello "` then `"world\n"`) while the other stream emits `"WARN\n"`, without delaying
/// single-stream prompts (`"> "`) or starving cross-stream output past `100ms`.
#[derive(Default)]
pub(in crate::terminal::session) struct PipedLineMerger {
    open_line: Option<(PipedStream, Instant)>,
    held_stream: Option<PipedStream>,
    held: Vec<u8>,
    held_since: Option<Instant>,
}

impl PipedLineMerger {
    fn release_held(&mut self, at: Instant, out: &mut Output) -> bool {
        if self.held.is_empty() {
            self.held_since = None;
            self.held_stream = None;
            return false;
        }
        out.push(&self.held);
        let ended_with_nl = self.held.last() == Some(&b'\n');
        self.open_line = if ended_with_nl {
            None
        } else {
            self.held_stream.map(|st| (st, at))
        };
        self.held.clear();
        self.held_since = None;
        self.held_stream = None;
        true
    }

    pub(in crate::terminal::session) fn release_overdue(
        &mut self,
        at: Instant,
        out: &mut Output,
    ) -> bool {
        if self
            .open_line
            .is_some_and(|(_, since)| at.saturating_duration_since(since) >= LINE_GRACE)
        {
            self.open_line = None;
        }
        if self
            .held_since
            .is_some_and(|since| at.saturating_duration_since(since) >= LINE_GRACE)
        {
            return self.release_held(at, out);
        }
        if self.open_line.is_none() && !self.held.is_empty() {
            return self.release_held(at, out);
        }
        false
    }

    pub(in crate::terminal::session) fn push_stream(
        &mut self,
        stream: PipedStream,
        data: &[u8],
        at: Instant,
        out: &mut Output,
    ) -> bool {
        let mut pushed = self.release_overdue(at, out);
        if data.is_empty() {
            return pushed;
        }
        match self.open_line {
            Some((open_st, _)) if open_st != stream => {
                self.held.extend_from_slice(data);
                self.held_stream = Some(stream);
                self.held_since.get_or_insert(at);
                if self.held.len() > HELD_SPILL_BYTES {
                    pushed |= self.release_held(at, out);
                }
                pushed
            }
            Some((open_st, _)) if open_st == stream && !self.held.is_empty() => {
                if let Some(last_nl) = memchr::memrchr(b'\n', data) {
                    let whole = last_nl + 1;
                    out.push(&data[..whole]);
                    self.open_line = None;

                    let held_bytes = std::mem::take(&mut self.held);
                    let held_st = self.held_stream.take().unwrap_or(stream);
                    self.held_since = None;

                    let held_whole = memchr::memrchr(b'\n', &held_bytes).map_or(0, |i| i + 1);
                    if held_whole > 0 {
                        out.push(&held_bytes[..held_whole]);
                    }
                    let data_tail = &data[whole..];
                    let held_tail = &held_bytes[held_whole..];
                    match (!data_tail.is_empty(), !held_tail.is_empty()) {
                        (true, true) => {
                            out.push(data_tail);
                            self.open_line = Some((stream, at));
                            self.held.extend_from_slice(held_tail);
                            self.held_stream = Some(held_st);
                            self.held_since = Some(at);
                        }
                        (true, false) => {
                            out.push(data_tail);
                            self.open_line = Some((stream, at));
                        }
                        (false, true) => {
                            out.push(held_tail);
                            self.open_line = Some((held_st, at));
                        }
                        (false, false) => {}
                    }
                    true
                } else {
                    out.push(data);
                    true
                }
            }
            _ => {
                out.push(data);
                if data.last() == Some(&b'\n') {
                    self.open_line = None;
                } else if self.open_line.map(|(st, _)| st) != Some(stream) {
                    self.open_line = Some((stream, at));
                }
                true
            }
        }
    }

    pub(in crate::terminal::session) fn end_stream(
        &mut self,
        stream: PipedStream,
        is_last_stream: bool,
        at: Instant,
        out: &mut Output,
    ) -> bool {
        if is_last_stream || self.open_line.map(|(st, _)| st) == Some(stream) {
            self.open_line = None;
            return self.release_held(at, out);
        }
        self.release_overdue(at, out)
    }

    pub(in crate::terminal::session) fn remaining_grace(&self, at: Instant) -> Option<Duration> {
        let since = self.held_since?;
        if self.held.is_empty() {
            return None;
        }
        let open_rem = self.open_line.map(|(_, open_since)| {
            LINE_GRACE.saturating_sub(at.saturating_duration_since(open_since))
        });
        let held_rem = LINE_GRACE.saturating_sub(at.saturating_duration_since(since));
        Some(open_rem.map_or(held_rem, |o| o.min(held_rem)))
    }
}

impl Session {
    pub(super) fn last_wait_screen_version(&self) -> Option<String> {
        lock_or_recover(&self.last_wait_screen)
            .as_ref()
            .map(|(_, ver)| ver.clone())
    }

    pub(super) fn advance_last_wait_screen(&self, end_cursor: u64, version: String) {
        let mut guard = lock_or_recover(&self.last_wait_screen);
        if guard
            .as_ref()
            .is_none_or(|(prev_end, _)| end_cursor >= *prev_end)
        {
            *guard = Some((end_cursor, version));
        }
    }

    pub(crate) fn sync_input_modes(&self, o: &Output) {
        self.bracketed_paste
            .store(o.bracketed_paste(), Ordering::Release);
        self.application_cursor
            .store(o.application_cursor(), Ordering::Release);
    }

    pub(in crate::terminal::session) fn push_piped_stream(&self, stream: PipedStream, data: &[u8]) {
        let at = Instant::now();
        {
            let mut merger = lock_or_recover(&self.piped_merger);
            let mut out_guard = lock_or_recover(&self.output);
            if let Some(o) = out_guard.as_mut() {
                let pushed = merger.push_stream(stream, data, at, o);
                if pushed {
                    self.last_output_ms.store(now(), Ordering::Release);
                    self.sync_input_modes(o);
                }
            }
        }
        // Always notify waiters even when bytes were temporarily held so `read_cancellable_inner`
        // clamps its sleep deadline to `LINE_GRACE (100ms)` and flushes right on schedule.
        self.changed.notify_waiters();
    }

    pub(in crate::terminal::session) fn end_piped_stream(
        &self,
        stream: PipedStream,
        is_last_stream: bool,
    ) {
        let at = Instant::now();
        let flushed = {
            let mut merger = lock_or_recover(&self.piped_merger);
            let mut out_guard = lock_or_recover(&self.output);
            out_guard
                .as_mut()
                .is_some_and(|o| merger.end_stream(stream, is_last_stream, at, o))
        };
        if flushed {
            self.last_output_ms.store(now(), Ordering::Release);
            self.changed.notify_waiters();
        }
    }

    pub(in crate::terminal::session) fn flush_overdue_piped_lines(&self) {
        if self.pty {
            return;
        }
        let at = Instant::now();
        let flushed = {
            let mut merger = lock_or_recover(&self.piped_merger);
            let mut out_guard = lock_or_recover(&self.output);
            out_guard
                .as_mut()
                .is_some_and(|o| merger.release_overdue(at, o))
        };
        if flushed {
            self.last_output_ms.store(now(), Ordering::Release);
            self.changed.notify_waiters();
        }
    }

    pub(in crate::terminal::session) fn next_piped_grace_deadline(
        &self,
    ) -> Option<tokio::time::Instant> {
        if self.pty {
            return None;
        }
        let rem = lock_or_recover(&self.piped_merger).remaining_grace(Instant::now())?;
        Some(tokio::time::Instant::now() + rem)
    }

    pub(in crate::terminal) fn ensure_stdin_writable(&self) -> crate::error::Result<()> {
        if let Some((written, total)) = *lock_or_recover(&self.stdin_desynced) {
            return Err(Failure::new(
                Code::InvalidState,
                format!(
                    "Process stdin is desynchronized (`stdin_desynced`) after an incomplete write ({written}/{total} bytes confirmed written; pipe handle kept open without EOF)"
                ),
                "Inspect output with proc_read, or close and reopen the process session (`proc_send({ close: true })`).",
            ));
        }
        Ok(())
    }

    pub(in crate::terminal::session) fn record_stdin_desynced(&self, written: usize, total: usize) {
        let mut guard = lock_or_recover(&self.stdin_desynced);
        if guard.is_none() {
            *guard = Some((written, total));
        }
    }

    pub(in crate::terminal::session) fn is_process_alive_for_port_probe(&self) -> bool {
        if *lock_or_recover(&self.exited_signal.0) {
            return false;
        }
        lock_or_recover(&self.record).state.active()
    }

    pub(in crate::terminal) fn new(
        root: PathBuf,
        record: Record,
        output: Option<Output>,
    ) -> Arc<Self> {
        let id = record.terminal_id;
        let owner: Arc<str> = Arc::from(record.owner.as_str());
        let program: Arc<str> = Arc::from(record.program.as_str());
        let pty = record.pty;
        let created_ms = record.created_ms;
        let bracketed_paste = output.as_ref().is_some_and(Output::bracketed_paste);
        let application_cursor = output.as_ref().is_some_and(Output::application_cursor);
        Arc::new(Self {
            id,
            owner,
            program,
            pty,
            created_ms,
            record: Mutex::new(record),
            save_lock: Mutex::new(()),
            reclaimed: AtomicBool::new(false),
            piped_merger: Mutex::new(PipedLineMerger::default()),
            output: Mutex::new(output),
            controls: Mutex::new(None),
            inputs: Mutex::new(HashMap::new()),
            stdin_desynced: Mutex::new(None),
            stdin_stall_ms: AtomicU64::new(STDIN_STALL_MS),
            stdin_shutdown: StdinShutdownSignal::new(),
            changed: Notify::new(),
            output_drained: (Mutex::new(false), Condvar::new()),
            exited_signal: (Mutex::new(false), Condvar::new()),
            last_wait_cursor: AtomicU64::new(0),
            last_wait_scan_cursor: AtomicU64::new(u64::MAX),
            last_output_ms: AtomicU64::new(created_ms),
            last_wait_screen: Mutex::new(None),
            last_conpty_ended_cr: AtomicBool::new(false),
            bracketed_paste: AtomicBool::new(bracketed_paste),
            application_cursor: AtomicBool::new(application_cursor),
            root,
            lifecycle: Mutex::new(()),
        })
    }

    pub(super) fn mark_output_drained(&self) {
        let mut done = lock_or_recover(&self.output_drained.0);
        *done = true;
        self.output_drained.1.notify_all();
    }

    fn wait_flag(signal: &(Mutex<bool>, Condvar), timeout: Duration) -> bool {
        let mut done = lock_or_recover(&signal.0);
        if *done {
            return true;
        }
        let res = signal.1.wait_timeout_while(done, timeout, |d| !*d);
        done = res
            .unwrap_or_else(|e| {
                signal.0.clear_poison();
                e.into_inner()
            })
            .0;
        *done
    }

    pub(super) fn wait_output_drained(&self, timeout: Duration) -> bool {
        Self::wait_flag(&self.output_drained, timeout)
    }

    pub(super) fn mark_exited(&self) {
        let mut done = lock_or_recover(&self.exited_signal.0);
        *done = true;
        self.exited_signal.1.notify_all();
        self.changed.notify_waiters();
    }

    pub(super) fn wait_exited(&self, timeout: Duration) -> bool {
        Self::wait_flag(&self.exited_signal, timeout)
    }

    pub(super) fn touch(&self) {
        lock_or_recover(&self.record).last_client_ms = now();
    }

    pub(super) fn update(&self, f: impl FnOnce(&mut Record)) {
        let _save = lock_or_recover(&self.save_lock);
        let snapshot = {
            let mut r = lock_or_recover(&self.record);
            f(&mut r);
            r.clone()
        };
        self.changed.notify_waiters();
        if self.reclaimed.load(Ordering::Acquire) {
            return;
        }
        if let Err(e) = save(&self.root, &snapshot) {
            lock_or_recover(&self.record).error = Some(e);
        }
    }

    pub(super) fn close(&self, state: State) {
        let _lifecycle = lock_or_recover(&self.lifecycle);
        self.stdin_shutdown.signal();
        if !lock_or_recover(&self.record).state.active() {
            return;
        }
        self.update(|r| {
            if r.state.active() {
                r.state = State::Closing;
                r.close_reason = Some(state);
            }
        });
        let controls = lock_or_recover(&self.controls).take();
        if let Some(mut c) = controls {
            c.sender.0.close_and_drain();
            if let Err(e) = c.kill() {
                self.update(|r| {
                    r.error = Some(Failure::new(
                        Code::Io,
                        e.to_string(),
                        "Process termination failed; inspect lifecycle and OS process state.",
                    ))
                });
            }
            drop(c);
        }
        for sent in lock_or_recover(&self.inputs).values() {
            sent.cancel_write.store(true, Ordering::Release);
            let mut delivery = lock_or_recover(&sent.delivery);
            if matches!(delivery.0, Delivery::Queued) {
                *delivery = (
                    Delivery::Unknown,
                    Some(Failure::new(
                        Code::Interrupted,
                        "Process closed before input delivery was confirmed",
                        "Inspect the final output; input may have been partly delivered and must not be blindly resent.",
                    )),
                );
                sent.changed.notify_waiters();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn piped_line_merger_spills_over_64k_and_flushes_overdue_and_eof_deterministically() {
        let mut merger = PipedLineMerger::default();
        let mut out = Output::new(24, 80, 256 * 1024);
        let t0 = Instant::now();

        // 1. Stdout opens an incomplete line; Stderr arrives within grace and is held.
        assert!(merger.push_stream(PipedStream::Stdout, b"prompt> ", t0, &mut out));
        assert!(!merger.push_stream(
            PipedStream::Stderr,
            b"WARN: minor\n",
            t0 + Duration::from_millis(10),
            &mut out
        ));
        // Before 100ms, overdue check keeps it held.
        assert!(!merger.release_overdue(t0 + Duration::from_millis(60), &mut out));
        // At >= 100ms since held_since (t0 + 10ms + 100ms = t0 + 110ms), it flushes deterministically!
        assert!(merger.release_overdue(t0 + Duration::from_millis(115), &mut out));
        let snap1 = out.stream(0, 4096).unwrap().text.unwrap();
        assert_eq!(snap1, "prompt> WARN: minor\n");

        // 2. HELD_SPILL_BYTES (64 KiB) forced spill without waiting 100ms and zero data loss.
        let mut merger2 = PipedLineMerger::default();
        let mut out2 = Output::new(24, 80, 256 * 1024);
        let t1 = Instant::now();
        assert!(merger2.push_stream(PipedStream::Stdout, b"head:", t1, &mut out2));
        let big_err = vec![b'E'; HELD_SPILL_BYTES + 1024];
        assert!(
            merger2.push_stream(
                PipedStream::Stderr,
                &big_err,
                t1 + Duration::from_millis(5),
                &mut out2
            ),
            "> 64 KiB held stream must spill immediately"
        );
        assert_eq!(
            out2.stream(0, 4096).unwrap().end_cursor as usize,
            5 + big_err.len()
        );

        // 3. end_stream on the open-line stream releases held bytes immediately.
        let mut merger3 = PipedLineMerger::default();
        let mut out3 = Output::new(24, 80, 16 * 1024);
        let t2 = Instant::now();
        assert!(merger3.push_stream(PipedStream::Stdout, b"partial", t2, &mut out3));
        assert!(!merger3.push_stream(PipedStream::Stderr, b"[err]\n", t2, &mut out3));
        assert!(merger3.end_stream(PipedStream::Stdout, false, t2, &mut out3));
        let snap3 = out3.stream(0, 4096).unwrap().text.unwrap();
        assert_eq!(snap3, "partial[err]\n");
    }
}

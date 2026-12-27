//! Per-session state transitions, signaling, persistence, and graceful shutdown.
use super::{Delivery, Failure, Record, Session, State, now, save};
use crate::{error::Code, terminal_output::Output, util::lock_or_recover};
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::sync::Notify;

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
            output: Mutex::new(output),
            controls: Mutex::new(None),
            inputs: Mutex::new(HashMap::new()),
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

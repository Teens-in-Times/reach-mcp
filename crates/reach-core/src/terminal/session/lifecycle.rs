//! `Terminals` construction, quota enforcement, ownership-checked lookup, and session creation.
use super::{
    ExpiredTerminalTombstone, Limits, MAX_LEDGER_ENTRIES, Session, Terminals, now, setup, spawn,
    spawn_piped, unavailable,
};
use crate::{
    error::{Code, Failure, Result},
    terminal::record::{Record, State, save},
    terminal_output::Output,
    types::ProcOpenArgs,
    util::{hash, lock_or_recover, rwlock_read_or_recover, rwlock_write_or_recover},
};
use std::{
    collections::HashMap,
    fs,
    path::Path,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use uuid::Uuid;

impl Terminals {
    pub fn open(state: &Path) -> Result<Arc<Self>> {
        Self::with_limits(state, Limits::default())
    }

    pub fn open_with_config(
        state: &Path,
        default_shell: crate::ShellKind,
        exec_limits: crate::config::ExecLimits,
    ) -> Result<Arc<Self>> {
        Self::with_limits(
            state,
            Limits {
                idle: Duration::from_secs(exec_limits.terminal_idle_s.max(10)),
                default_shell,
                exec_limits,
                ..Default::default()
            },
        )
    }

    pub fn open_with_shell(state: &Path, default_shell: crate::ShellKind) -> Result<Arc<Self>> {
        Self::open_with_config(state, default_shell, crate::config::ExecLimits::default())
    }

    pub fn with_limits(state: &Path, limits: Limits) -> Result<Arc<Self>> {
        if limits.total == 0
            || limits.per_owner == 0
            || limits.output_bytes < 4
            || limits.retained == 0
        {
            return Err(Failure::invalid(
                "Terminal limits must be positive and output capacity at least 4 bytes",
            ));
        }
        let root = state.join("terminals");
        fs::create_dir_all(&root)?;
        let (sessions, tombstones) = setup::load_persisted_ledger(&root, now())?;
        let manager = Arc::new(Self {
            root,
            sessions: RwLock::new(sessions),
            tombstones: RwLock::new(tombstones),
            sweep_lock: Mutex::new(()),
            limits,
            stopped: AtomicBool::new(false),
        });
        let weak = Arc::downgrade(&manager);
        std::thread::Builder::new()
            .name("reach-terminal-reaper".into())
            .spawn(move || {
                loop {
                    std::thread::sleep(Duration::from_secs(15));
                    let Some(m) = weak.upgrade() else { break };
                    if m.stopped.load(Ordering::SeqCst) {
                        break;
                    }
                    m.try_sweep();
                }
            })?;
        Ok(manager)
    }

    pub fn is_pty_owned(&self, owner: &str, id: Uuid) -> Option<bool> {
        if let Some(s) = rwlock_read_or_recover(&self.sessions).get(&id).cloned() {
            return (s.owner.as_ref() == owner).then_some(s.pty);
        }
        let tombstones = rwlock_read_or_recover(&self.tombstones);
        let t = tombstones.get(&id)?;
        (t.record.owner == owner).then_some(t.record.pty)
    }

    pub(super) fn get(&self, owner: &str, id: Uuid) -> Result<Arc<Session>> {
        let s = rwlock_read_or_recover(&self.sessions)
            .get(&id)
            .cloned()
            .ok_or_else(unavailable)?;
        if s.owner.as_ref() != owner {
            return Err(unavailable());
        }
        Ok(s)
    }

    pub(super) fn get_tombstone(&self, owner: &str, id: Uuid) -> Result<ExpiredTerminalTombstone> {
        let t = rwlock_read_or_recover(&self.tombstones)
            .get(&id)
            .cloned()
            .ok_or_else(unavailable)?;
        if t.record.owner != owner {
            return Err(unavailable());
        }
        Ok(t)
    }

    fn check_quota(
        &self,
        sessions: &HashMap<Uuid, Arc<Session>>,
        tombstone_count: usize,
        owner: &str,
    ) -> Result<()> {
        let mut active_total = 0usize;
        let mut active_owner = 0usize;
        for s in sessions.values() {
            let r = lock_or_recover(&s.record);
            if r.state.active() {
                active_total += 1;
                if s.owner.as_ref() == owner {
                    active_owner += 1;
                }
            }
        }
        if sessions.len() + tombstone_count >= MAX_LEDGER_ENTRIES
            || active_total >= self.limits.total
            || active_owner >= self.limits.per_owner
        {
            return Err(Failure::new(
                Code::CapacityExceeded,
                "Process quota reached",
                "Cancel an owned active process, or wait for idle recycling.",
            ));
        }
        Ok(())
    }

    pub fn create(&self, owner: &str, cwd: &Path, a: ProcOpenArgs) -> Result<Record> {
        self.create_cancellable(owner, cwd, a, None)
    }

    pub(crate) fn create_cancellable(
        &self,
        owner: &str,
        cwd: &Path,
        mut a: ProcOpenArgs,
        cancel: Option<&AtomicBool>,
    ) -> Result<Record> {
        let cancelled = || cancel.is_some_and(|c| c.load(Ordering::SeqCst));
        let cancel_err = || {
            Failure::new(
                Code::Interrupted,
                "Operation was cancelled before it started",
                "Start a new call if the process is still needed.",
            )
        };
        if cancelled() {
            return Err(cancel_err());
        }
        self.sweep();
        if self.stopped.load(Ordering::SeqCst) {
            return Err(Failure::new(
                Code::InvalidState,
                "Process manager is shutting down",
                "Reconnect after the executor restarts.",
            ));
        }
        setup::normalize_open_args(&mut a)?;
        a.cwd = None;
        let caller_id = a.operation_id.is_some();
        let explicit_id = a.operation_id.take();
        let fingerprint = hash(&serde_json::to_vec(&(owner, cwd, &a)).map_err(|e| {
            Failure::new(
                Code::Internal,
                e.to_string(),
                "Retry proc_open with valid arguments.",
            )
        })?);
        let rows = a.rows.map(|n| n.get() as u16).unwrap_or(24);
        let cols = a.cols.map(|n| n.get() as u16).unwrap_or(100);
        let (program, pty_command) = self.resolve_open_command(cwd, &a)?;
        let output = if a.pty {
            Output::new(rows, cols, self.limits.output_bytes)
        } else {
            Output::new_piped(rows, cols, self.limits.output_bytes)
        };
        let mut sessions = rwlock_write_or_recover(&self.sessions);
        if self.stopped.load(Ordering::SeqCst) {
            return Err(Failure::new(
                Code::InvalidState,
                "Process manager is shutting down",
                "Reconnect after restart.",
            ));
        }
        let (id, tombstone_count) = {
            let tombstones = rwlock_read_or_recover(&self.tombstones);
            let id =
                explicit_id.unwrap_or_else(|| Self::allocate_unique_uuid(&sessions, &tombstones));
            if let Some(s) = sessions.get(&id) {
                if s.owner.as_ref() != owner {
                    return Err(unavailable());
                }
                let r = lock_or_recover(&s.record);
                if r.fingerprint != fingerprint {
                    return Err(Failure::conflict(
                        "proc_open operation_id belongs to different arguments",
                    ));
                }
                return Ok(r.clone());
            }
            if let Some(t) = tombstones.get(&id) {
                if t.record.owner != owner {
                    return Err(unavailable());
                }
                if t.record.fingerprint != fingerprint {
                    return Err(Failure::conflict(
                        "proc_open operation_id belongs to different arguments",
                    ));
                }
                return Ok(t.record.clone());
            }
            (id, tombstones.len())
        };
        if cancelled() {
            return Err(cancel_err());
        }
        self.check_quota(&sessions, tombstone_count, owner)?;
        let record = Record {
            terminal_id: id,
            pty: a.pty,
            owner: owner.into(),
            cwd: crate::util::clean_path(cwd),
            program,
            pid: None,
            state: State::Starting,
            rows,
            cols,
            created_ms: now(),
            last_client_ms: now(),
            ended_ms: None,
            exit_code: None,
            output_closed: false,
            output_expired: false,
            error: None,
            fingerprint,
            close_reason: None,
            caller_id,
            screen: None,
            stream: None,
        };
        let s = Session::new(self.root.clone(), record, Some(output));
        sessions.insert(id, s.clone());
        drop(sessions);

        let initial_save = {
            let _save = lock_or_recover(&s.save_lock);
            let snapshot = lock_or_recover(&s.record).clone();
            save(&self.root, &snapshot)
        };
        if let Err(e) = initial_save {
            let err = e.clone();
            s.update(|r| {
                r.state = State::Interrupted;
                r.ended_ms = Some(now());
                r.error = Some(e);
                r.output_closed = true;
            });
            return Err(err);
        }
        if cancelled() {
            let _lifecycle = lock_or_recover(&s.lifecycle);
            s.update(|r| {
                if r.state.active() {
                    r.state = State::Closed;
                    r.close_reason = Some(State::Closed);
                    r.ended_ms = Some(now());
                }
                r.output_closed = true;
            });
            return Err(cancel_err());
        }
        let spawn_res = if let Some(cmd) = pty_command {
            spawn(s.clone(), cmd, rows, cols, &self.limits.exec_limits)
        } else {
            spawn_piped(
                s.clone(),
                cwd,
                a.command.as_deref(),
                a.argv.as_deref(),
                &a.env,
                a.shell.unwrap_or(self.limits.default_shell),
                &self.limits.exec_limits,
            )
        };
        if let Err(e) = spawn_res {
            s.close(State::Interrupted);
            s.update(|r| {
                r.state = State::Interrupted;
                r.ended_ms = Some(now());
                r.error = Some(e);
                r.output_closed = true;
            });
            s.mark_output_drained();
            s.mark_exited();
        } else if !cancelled() {
            // Catch immediate crash / fast-exit processes (piped or PTY) and attach drained output
            // so the caller sees error text immediately without an empty `state: "exited"`.
            let _ = s.wait_exited(Duration::from_millis(120));
        }
        if cancelled() {
            s.close(State::Closed);
            return Err(cancel_err());
        }
        if !lock_or_recover(&s.record).state.active() {
            let _ = s.wait_output_drained(Duration::from_millis(500));
        }
        let mut record = lock_or_recover(&s.record).clone();
        if !record.state.active()
            && let Some(o) = lock_or_recover(&s.output).as_mut()
            && o.end() > 0
        {
            if record.pty {
                record.screen = o
                    .screen_with_options(None, 0, record.rows.min(120), 0, true)
                    .ok()
                    .flatten()
                    .map(Box::new);
                if let Some(ref sc) = record.screen {
                    s.advance_last_wait_screen(o.end(), sc.version.clone());
                }
            } else {
                record.stream = o
                    .stream_encoded(0, 12000, crate::types::OutputEncoding::Text)
                    .ok()
                    .map(Box::new);
                if let Some(ref st) = record.stream {
                    s.last_wait_cursor
                        .fetch_max(st.next_cursor, Ordering::AcqRel);
                }
            }
        }
        Ok(record)
    }
}

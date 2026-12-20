mod io;
mod ops;

pub(super) use io::Controls;
use io::spawn;

use super::{
    protocol::encode,
    queue::{
        InputReceiver, InputSender, Message, ResponseSender, Sent, input_channel, lookup_input,
        resolve_or_enqueue_input,
    },
    record::{Delivery, InputReceipt, ReadReceipt, Record, State, Stored, save},
};
use crate::{
    error::{Code, Failure, Result},
    terminal_output::Output,
    types::{InputArgs, OpenArgs, ReadArgs, ResizeArgs, View},
    util::{hash, lock_or_recover},
};
use portable_pty::{CommandBuilder, MasterPty, PtySize};
use std::{
    collections::HashMap,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

pub(super) const MAX_EXPIRED_EPHEMERAL: usize = 512;

pub(super) struct Session {
    pub(super) record: Mutex<Record>,
    pub(super) save_lock: Mutex<()>,
    pub(super) reclaimed: AtomicBool,
    pub(super) output: Mutex<Option<Output>>,
    pub(super) controls: Mutex<Option<Controls>>,
    pub(super) inputs: Mutex<HashMap<Uuid, Arc<Sent>>>,
    pub(super) changed: Notify,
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
    pub(super) sessions: Mutex<HashMap<Uuid, Arc<Session>>>,
    sweep_lock: Mutex<()>,
    limits: Limits,
    stopped: AtomicBool,
}

pub(super) fn now() -> u64 {
    crate::util::now_ms()
}

fn unavailable() -> Failure {
    Failure::new(
        Code::NotFound,
        "Terminal not found",
        "Use Terminals to recover owned terminal IDs.",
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

impl Session {
    pub(super) fn new(root: PathBuf, record: Record, output: Option<Output>) -> Arc<Self> {
        Arc::new(Self {
            record: Mutex::new(record),
            save_lock: Mutex::new(()),
            reclaimed: AtomicBool::new(false),
            output: Mutex::new(output),
            controls: Mutex::new(None),
            inputs: Mutex::new(HashMap::new()),
            changed: Notify::new(),
            root,
            lifecycle: Mutex::new(()),
        })
    }

    pub(super) fn touch(&self) {
        lock_or_recover(&self.record).last_client_ms = now();
    }

    /// Mutate in-memory state briefly under `record`, release `record` before disk `fsync`,
    /// and serialize disk writes with `save_lock` so readers never block on storage I/O.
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

    fn close(&self, state: State) {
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
            c.refresh_fg_pgid();
            if let Err(e) = c.killer.kill() {
                self.update(|r| {
                    r.error = Some(Failure::new(
                        Code::Io,
                        e.to_string(),
                        "Terminal termination failed; inspect lifecycle and OS process state.",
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
                        "Terminal closed before input delivery was confirmed",
                        "Inspect the final screen; input may have been partly delivered and must not be blindly resent.",
                    )),
                );
                sent.changed.notify_waiters();
            }
        }
    }
}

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
        let mut sessions = HashMap::new();
        for entry in fs::read_dir(&root)? {
            let path = entry?.path();
            if path.extension().and_then(|p| p.to_str()) != Some("json") {
                continue;
            }
            if sessions.len() >= 10000 || fs::metadata(&path)?.len() > 65536 {
                return Err(Failure::new(
                    Code::CapacityExceeded,
                    "Terminal metadata ledger exceeds limits",
                    "Inspect private state or choose a new state namespace.",
                ));
            }
            let stored: Stored = serde_json::from_slice(&fs::read(path)?).map_err(|e| {
                Failure::new(
                    Code::Internal,
                    e.to_string(),
                    "Repair damaged terminal metadata before serving.",
                )
            })?;
            let mut r = stored.into_record();
            let mut changed = false;
            if r.state.active() {
                r.state = State::Interrupted;
                r.ended_ms = Some(now());
                changed = true;
            }
            if !r.output_closed {
                r.output_closed = true;
                changed = true;
            }
            if !r.output_expired {
                r.output_expired = true;
                changed = true;
            }
            if changed {
                save(&root, &r)?;
            }
            sessions.insert(r.terminal_id, Session::new(root.clone(), r, None));
        }
        let manager = Arc::new(Self {
            root,
            sessions: Mutex::new(sessions),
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

    pub(super) fn get(&self, owner: &str, id: Uuid) -> Result<Arc<Session>> {
        let s = lock_or_recover(&self.sessions)
            .get(&id)
            .cloned()
            .ok_or_else(unavailable)?;
        if lock_or_recover(&s.record).owner != owner {
            return Err(unavailable());
        }
        Ok(s)
    }

    fn check_quota(&self, sessions: &HashMap<Uuid, Arc<Session>>, owner: &str) -> Result<()> {
        let mut active_total = 0usize;
        let mut active_owner = 0usize;
        for s in sessions.values() {
            let r = lock_or_recover(&s.record);
            if r.state.active() {
                active_total += 1;
                if r.owner == owner {
                    active_owner += 1;
                }
            }
        }
        if sessions.len() >= 10000
            || active_total >= self.limits.total
            || active_owner >= self.limits.per_owner
        {
            return Err(Failure::new(
                Code::CapacityExceeded,
                "Terminal quota reached",
                "Close an owned active terminal, or wait for idle recycling. Durable retry identities are not silently forgotten.",
            ));
        }
        Ok(())
    }

    fn build_command(&self, cwd: &Path, a: &OpenArgs) -> Result<(String, CommandBuilder)> {
        let resolved_shell = self.limits.default_shell.resolve();
        let (default_program, default_args): (String, Vec<&'static str>) = if cfg!(windows) {
            match resolved_shell {
                crate::ShellKind::Pwsh => ("pwsh.exe".into(), vec!["-NoLogo", "-NoProfile"]),
                crate::ShellKind::Cmd => {
                    if a.args.is_empty() {
                        ("cmd.exe".into(), vec!["/D", "/K", "chcp 65001>nul"])
                    } else {
                        ("cmd.exe".into(), vec!["/D"])
                    }
                }
                crate::ShellKind::Bash => {
                    let bash = crate::config::detected_shells()
                        .bash_path
                        .as_ref()
                        .map(|p| p.to_string_lossy().into_owned())
                        .ok_or_else(|| {
                            Failure::new(
                                Code::NotFound,
                                "Git Bash was not found on this Windows host",
                                "Install Git for Windows or specify an explicit terminal program.",
                            )
                        })?;
                    (bash, vec!["--noprofile", "--norc"])
                }
                crate::ShellKind::Powershell | crate::ShellKind::Auto => {
                    ("powershell.exe".into(), vec!["-NoLogo", "-NoProfile"])
                }
            }
        } else {
            ("bash".into(), vec!["--noprofile", "--norc"])
        };
        let program = a.program.as_deref().unwrap_or(default_program.as_str());
        if program.is_empty()
            || program.contains('\0')
            || !cwd.is_absolute()
            || !cwd.is_dir()
            || a.args.iter().any(|s| s.contains('\0'))
            || a.args.len() > 128
            || a.env.len() > 128
            || a.env.iter().map(|(k, v)| k.len() + v.len()).sum::<usize>() > 16384
            || a.args.iter().map(String::len).sum::<usize>() > 24000
            || a.env
                .iter()
                .any(|(k, v)| k.contains(['=', '\0']) || k.is_empty() || v.contains('\0'))
        {
            return Err(Failure::invalid(
                "Invalid terminal program, argument count or environment",
            ));
        }
        let mut command = CommandBuilder::new(program);
        if a.program.is_none() {
            command.args(default_args);
        }
        command.args(&a.args);
        command.cwd(cwd);
        command.env("TERM", "xterm-256color");
        for (k, v) in &a.env {
            command.env(k, v);
        }
        Ok((program.into(), command))
    }

    pub fn create(&self, owner: &str, cwd: &Path, a: OpenArgs) -> Result<Record> {
        self.create_cancellable(owner, cwd, a, None)
    }

    pub(crate) fn create_cancellable(
        &self,
        owner: &str,
        cwd: &Path,
        mut a: OpenArgs,
        cancel: Option<&AtomicBool>,
    ) -> Result<Record> {
        let cancelled = || cancel.is_some_and(|c| c.load(Ordering::SeqCst));
        let cancel_err = || {
            Failure::new(
                Code::Interrupted,
                "Operation was cancelled before it started",
                "Start a new call if the terminal is still needed.",
            )
        };
        if cancelled() {
            return Err(cancel_err());
        }
        self.sweep();
        if self.stopped.load(Ordering::SeqCst) {
            return Err(Failure::new(
                Code::InvalidState,
                "Terminal system is shutting down",
                "Reconnect after the executor restarts.",
            ));
        }
        a.cwd = None;
        let caller_id = a.operation_id.is_some();
        let id = a.operation_id.take().unwrap_or_else(Uuid::new_v4);
        let fingerprint = hash(&serde_json::to_vec(&(owner, cwd, &a)).expect("terminal args"));
        let mut sessions = lock_or_recover(&self.sessions);
        if self.stopped.load(Ordering::SeqCst) {
            return Err(Failure::new(
                Code::InvalidState,
                "Terminal system is shutting down",
                "Reconnect after restart.",
            ));
        }
        if let Some(s) = sessions.get(&id) {
            let r = lock_or_recover(&s.record);
            if r.owner != owner {
                return Err(unavailable());
            }
            if r.fingerprint != fingerprint {
                return Err(Failure::conflict(
                    "Terminal operation_id belongs to different arguments",
                ));
            }
            return Ok(r.clone());
        }
        if cancelled() {
            return Err(cancel_err());
        }
        self.check_quota(&sessions, owner)?;
        let rows = a.rows.map(|n| n.get() as u16).unwrap_or(24);
        let cols = a.cols.map(|n| n.get() as u16).unwrap_or(100);
        let (program, command) = self.build_command(cwd, &a)?;
        let record = Record {
            terminal_id: id,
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
        };
        // Register under the lock so duplicate operation_id and quota checks see this
        // terminal, but persist and spawn without holding the shared sessions lock.
        let s = Session::new(
            self.root.clone(),
            record,
            Some(Output::new(rows, cols, self.limits.output_bytes)),
        );
        sessions.insert(id, s.clone());
        drop(sessions);
        // The durable reservation precedes process creation, so a crash never replays an open.
        let initial_save = {
            let _save = lock_or_recover(&s.save_lock);
            let snapshot = lock_or_recover(&s.record).clone();
            save(&self.root, &snapshot)
        };
        if let Err(e) = initial_save {
            s.update(|r| {
                r.state = State::Interrupted;
                r.ended_ms = Some(now());
                r.error = Some(e);
                r.output_closed = true;
            });
            return Err(lock_or_recover(&s.record)
                .error
                .clone()
                .expect("save error"));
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
        if let Err(e) = spawn(s.clone(), command, rows, cols, &self.limits.exec_limits) {
            s.close(State::Interrupted);
            s.update(|r| {
                r.state = State::Interrupted;
                r.ended_ms = Some(now());
                r.error = Some(e);
                r.output_closed = true;
            });
        }
        if cancelled() {
            s.close(State::Closed);
            return Err(cancel_err());
        }
        let record = lock_or_recover(&s.record).clone();
        Ok(record)
    }
}

impl Drop for Terminals {
    fn drop(&mut self) {
        self.shutdown();
    }
}

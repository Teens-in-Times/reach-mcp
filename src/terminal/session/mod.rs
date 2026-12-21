mod io;
mod ops;

#[cfg(test)]
pub(super) use io::BackendControls;
pub(super) use io::Controls;
use io::{spawn, spawn_piped};

use super::{
    protocol::encode,
    queue::{
        InputReceiver, InputSender, Message, ResponseSender, Sent, input_channel, lookup_input,
        resolve_or_enqueue_input,
    },
    record::{Delivery, ReadReceipt, Record, SendReceipt, State, Stored, save},
};
use crate::{
    error::{Code, Failure, Result},
    terminal_output::Output,
    types::{ProcOpenArgs, ProcReadArgs, ProcSendArgs, View, parse_proc_or_uuid},
    util::{hash, lock_or_recover},
};
use portable_pty::{CommandBuilder, MasterPty, PtySize};
use std::{
    collections::HashMap,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex,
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
    pub(super) output_drained: (Mutex<bool>, Condvar),
    pub(super) exited_signal: (Mutex<bool>, Condvar),
    pub(super) last_wait_cursor: Mutex<u64>,
    pub(super) last_wait_screen: Mutex<Option<String>>,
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
            output_drained: (Mutex::new(false), Condvar::new()),
            exited_signal: (Mutex::new(false), Condvar::new()),
            last_wait_cursor: Mutex::new(0),
            last_wait_screen: Mutex::new(None),
            root,
            lifecycle: Mutex::new(()),
        })
    }

    pub(super) fn mark_output_drained(&self) {
        let mut done = lock_or_recover(&self.output_drained.0);
        *done = true;
        self.output_drained.1.notify_all();
    }

    pub(super) fn wait_output_drained(&self, timeout: Duration) -> bool {
        let mut done = lock_or_recover(&self.output_drained.0);
        if *done {
            return true;
        }
        let res = self
            .output_drained
            .1
            .wait_timeout_while(done, timeout, |d| !*d);
        done = res
            .unwrap_or_else(|e| {
                self.output_drained.0.clear_poison();
                e.into_inner()
            })
            .0;
        *done
    }

    pub(super) fn mark_exited(&self) {
        let mut done = lock_or_recover(&self.exited_signal.0);
        *done = true;
        self.exited_signal.1.notify_all();
    }

    pub(super) fn wait_exited(&self, timeout: Duration) -> bool {
        let mut done = lock_or_recover(&self.exited_signal.0);
        if *done {
            return true;
        }
        let res = self
            .exited_signal
            .1
            .wait_timeout_while(done, timeout, |d| !*d);
        done = res
            .unwrap_or_else(|e| {
                self.exited_signal.0.clear_poison();
                e.into_inner()
            })
            .0;
        *done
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

    pub fn is_pty_owned(&self, owner: &str, id: Uuid) -> Option<bool> {
        let s = self.get(owner, id).ok()?;
        Some(lock_or_recover(&s.record).pty)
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
                "Process quota reached",
                "Cancel an owned active process, or wait for idle recycling.",
            ));
        }
        Ok(())
    }

    fn validate_env_and_cwd(
        cwd: &Path,
        env: &std::collections::BTreeMap<String, String>,
    ) -> Result<()> {
        if !cwd.is_absolute()
            || !cwd.is_dir()
            || env.len() > 128
            || env.iter().map(|(k, v)| k.len() + v.len()).sum::<usize>() > 16384
            || env
                .iter()
                .any(|(k, v)| k.contains(['=', '\0']) || k.is_empty() || v.contains('\0'))
        {
            return Err(Failure::invalid("Invalid working directory or environment"));
        }
        Ok(())
    }

    fn build_pty_command(&self, cwd: &Path, a: &ProcOpenArgs) -> Result<(String, CommandBuilder)> {
        Self::validate_env_and_cwd(cwd, &a.env)?;
        if let Some(argv) = &a.argv {
            if argv.is_empty()
                || argv.len() > 128
                || argv.iter().any(|s| s.contains('\0'))
                || argv[0].is_empty()
                || argv.iter().map(String::len).sum::<usize>() > 24000
            {
                return Err(Failure::invalid("Invalid argv for proc_open"));
            }
            let mut command = CommandBuilder::new(&argv[0]);
            command.args(&argv[1..]);
            command.cwd(cwd);
            command.env("TERM", "xterm-256color");
            for (k, v) in &a.env {
                command.env(k, v);
            }
            return Ok((argv[0].clone(), command));
        }
        let resolved_shell = a.shell.unwrap_or(self.limits.default_shell).resolve();
        let (default_program, default_args): (String, Vec<String>) = if cfg!(windows) {
            match resolved_shell {
                crate::ShellKind::Pwsh => (
                    "pwsh.exe".into(),
                    vec!["-NoLogo".into(), "-NoProfile".into()],
                ),
                crate::ShellKind::Cmd => {
                    if a.command.is_none() {
                        (
                            "cmd.exe".into(),
                            vec!["/D".into(), "/K".into(), "chcp 65001>nul".into()],
                        )
                    } else {
                        ("cmd.exe".into(), vec!["/D".into(), "/C".into()])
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
                                "Install Git for Windows or specify an explicit argv.",
                            )
                        })?;
                    (bash, vec!["--noprofile".into(), "--norc".into()])
                }
                crate::ShellKind::Powershell | crate::ShellKind::Auto => (
                    "powershell.exe".into(),
                    vec!["-NoLogo".into(), "-NoProfile".into()],
                ),
            }
        } else {
            ("bash".into(), vec!["--noprofile".into(), "--norc".into()])
        };
        let mut command = CommandBuilder::new(&default_program);
        command.args(&default_args);
        if let Some(cmd_str) = &a.command {
            if cmd_str.contains('\0') {
                return Err(Failure::invalid("command must not contain NUL bytes"));
            }
            if cfg!(windows) && matches!(resolved_shell, crate::ShellKind::Cmd) {
                command.arg(cmd_str);
            } else if cfg!(windows) && !matches!(resolved_shell, crate::ShellKind::Bash) {
                command.args(["-Command", cmd_str]);
            } else {
                command.args(["-c", cmd_str]);
            }
        }
        command.cwd(cwd);
        command.env("TERM", "xterm-256color");
        for (k, v) in &a.env {
            command.env(k, v);
        }
        Ok((default_program, command))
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
        if !a.args.is_empty() && a.program.is_none() {
            return Err(Failure::invalid("`args` requires `program` in proc_open"));
        }
        if a.program.is_some() && (a.command.is_some() || a.argv.is_some()) {
            return Err(Failure::invalid(
                "Provide only one of `command`, `argv`, or `program`",
            ));
        }
        if a.command.is_some() && a.argv.is_some() {
            return Err(Failure::invalid(
                "Provide either `command` or `argv`, not both",
            ));
        }
        if let Some(prog) = a.program.take() {
            let mut argv = Vec::with_capacity(1 + a.args.len());
            argv.push(prog);
            argv.extend(std::mem::take(&mut a.args));
            a.argv = Some(argv);
        }
        if !a.pty && a.command.is_none() && a.argv.is_none() {
            return Err(Failure::invalid(
                "Piped proc_open (pty: false) requires `command`, `argv`, or `program`",
            ));
        }
        a.cwd = None;
        let caller_id = a.operation_id.is_some();
        let id = a.operation_id.take().unwrap_or_else(Uuid::new_v4);
        let fingerprint = hash(&serde_json::to_vec(&(owner, cwd, &a)).expect("proc_open args"));
        let mut sessions = lock_or_recover(&self.sessions);
        if self.stopped.load(Ordering::SeqCst) {
            return Err(Failure::new(
                Code::InvalidState,
                "Process manager is shutting down",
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
                    "proc_open operation_id belongs to different arguments",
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

        let (program, pty_command) = if a.pty {
            let (prog, cmd) = self.build_pty_command(cwd, &a)?;
            (prog, Some(cmd))
        } else {
            Self::validate_env_and_cwd(cwd, &a.env)?;
            if let Some(argv) = &a.argv {
                if argv.is_empty()
                    || argv.len() > 128
                    || argv.iter().any(|s| s.contains('\0'))
                    || argv[0].is_empty()
                    || argv.iter().map(String::len).sum::<usize>() > 24000
                {
                    return Err(Failure::invalid("Invalid argv for proc_open"));
                }
                (argv[0].clone(), None)
            } else {
                let cmd_str = a.command.as_deref().unwrap_or("");
                if cmd_str.contains('\0') {
                    return Err(Failure::invalid("command must not contain NUL bytes"));
                }
                let effective_shell = a.shell.unwrap_or(self.limits.default_shell);
                let prog = if cfg!(windows) {
                    effective_shell.resolve().as_str().to_owned()
                } else {
                    "bash".to_owned()
                };
                (prog, None)
            }
        };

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
        let s = Session::new(
            self.root.clone(),
            record,
            Some(Output::new(rows, cols, self.limits.output_bytes)),
        );
        sessions.insert(id, s.clone());
        drop(sessions);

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
        let mut record = lock_or_recover(&s.record).clone();
        if !record.state.active() {
            let _ = s.wait_output_drained(Duration::from_millis(500));
            record = lock_or_recover(&s.record).clone();
            if let Some(o) = lock_or_recover(&s.output).as_mut()
                && o.end() > 0
            {
                if record.pty {
                    record.screen = o
                        .screen(None, 0, record.rows.min(120), 0)
                        .ok()
                        .flatten()
                        .map(Box::new);
                } else {
                    record.stream = o
                        .stream_encoded(0, 12000, crate::types::OutputEncoding::Text)
                        .ok()
                        .map(Box::new);
                }
            }
        }
        Ok(record)
    }
}

impl Drop for Terminals {
    fn drop(&mut self) {
        self.shutdown();
    }
}

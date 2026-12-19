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

#[cfg(not(windows))]
mod unix_kill {
    use std::{
        ffi::c_int,
        io,
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicI32, Ordering},
        },
        time::Duration,
    };

    pub(super) const SIGHUP: c_int = 1;
    pub(super) const SIGKILL: c_int = 9;
    pub(super) const SIGTERM: c_int = 15;
    const ESRCH: i32 = 3;
    const ESCALATE_GRACE: Duration = Duration::from_millis(500);
    const ESCALATE_POLL: Duration = Duration::from_millis(25);

    unsafe extern "C" {
        fn kill(pid: c_int, sig: c_int) -> c_int;
    }

    pub(super) fn send_pgid(pgid: c_int, sig: c_int) -> io::Result<()> {
        if pgid <= 0 {
            return Ok(());
        }
        if unsafe { kill(-pgid, sig) } == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(ESRCH) {
            return Ok(());
        }
        Err(err)
    }

    #[derive(Debug)]
    pub(super) struct UnixPtyKiller {
        pgid: c_int,
        fg_pgid: Arc<AtomicI32>,
        exited: Arc<AtomicBool>,
        escalating: Arc<AtomicBool>,
        fallback: Box<dyn portable_pty::ChildKiller + Send + Sync>,
    }

    impl UnixPtyKiller {
        pub(super) fn new(
            pgid: c_int,
            fg_pgid: Arc<AtomicI32>,
            exited: Arc<AtomicBool>,
            fallback: Box<dyn portable_pty::ChildKiller + Send + Sync>,
        ) -> Self {
            Self {
                pgid,
                fg_pgid,
                exited,
                escalating: Arc::new(AtomicBool::new(false)),
                fallback,
            }
        }
    }

    impl portable_pty::ChildKiller for UnixPtyKiller {
        fn kill(&mut self) -> io::Result<()> {
            if self.exited.load(Ordering::Acquire) {
                return Ok(());
            }
            if self.pgid <= 0 {
                return match self.fallback.kill() {
                    Ok(()) => Ok(()),
                    Err(e) if e.raw_os_error() == Some(ESRCH) => Ok(()),
                    Err(e) => Err(e),
                };
            }
            let fg = self.fg_pgid.load(Ordering::Acquire);
            send_pgid(self.pgid, SIGHUP)?;
            send_pgid(self.pgid, SIGTERM)?;
            if fg > 0 && fg != self.pgid {
                let _ = send_pgid(fg, SIGHUP);
                let _ = send_pgid(fg, SIGTERM);
            }
            if !self.exited.load(Ordering::Acquire) && !self.escalating.swap(true, Ordering::AcqRel)
            {
                let pgid = self.pgid;
                let fg_pgid = self.fg_pgid.clone();
                let exited = self.exited.clone();
                let _ = std::thread::Builder::new()
                    .name("reach-pty-kill-escalate".into())
                    .spawn(move || {
                        let deadline = std::time::Instant::now() + ESCALATE_GRACE;
                        while std::time::Instant::now() < deadline {
                            if exited.load(Ordering::Acquire) {
                                return;
                            }
                            std::thread::sleep(ESCALATE_POLL);
                        }
                        if !exited.load(Ordering::Acquire) {
                            let _ = send_pgid(pgid, SIGKILL);
                            let fg = fg_pgid.load(Ordering::Acquire);
                            if fg > 0 && fg != pgid {
                                let _ = send_pgid(fg, SIGKILL);
                            }
                        }
                    });
            }
            Ok(())
        }

        fn clone_killer(&self) -> Box<dyn portable_pty::ChildKiller + Send + Sync> {
            Box::new(Self {
                pgid: self.pgid,
                fg_pgid: self.fg_pgid.clone(),
                exited: self.exited.clone(),
                escalating: self.escalating.clone(),
                fallback: self.fallback.clone_killer(),
            })
        }
    }
}

// Field order is load-bearing: `sender` MUST drop before `master` so the input worker
// stops and closes its PTY writer before `master` (and ConPTY) is torn down.
pub(super) struct Controls {
    pub(super) sender: InputSender,
    pub(super) master: Box<dyn MasterPty + Send>,
    pub(super) killer: Box<dyn portable_pty::ChildKiller + Send + Sync>,
    #[cfg(not(windows))]
    pub(super) fg_pgid: Arc<std::sync::atomic::AtomicI32>,
}

impl Controls {
    fn refresh_fg_pgid(&self) {
        #[cfg(not(windows))]
        if let Some(fg) = self.master.process_group_leader() {
            self.fg_pgid.store(fg as std::ffi::c_int, Ordering::Release);
        }
    }
}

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

    fn get(&self, owner: &str, id: Uuid) -> Result<Arc<Session>> {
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

    pub fn list(&self, owner: &str) -> Vec<Record> {
        self.try_sweep();
        let sessions = lock_or_recover(&self.sessions);
        let mut r: Vec<_> = sessions
            .values()
            .map(|s| lock_or_recover(&s.record).clone())
            .filter(|r| r.owner == owner)
            .collect();
        r.sort_by_key(|r| std::cmp::Reverse(r.created_ms));
        r.truncate(100);
        r
    }

    pub async fn read(&self, owner: &str, a: ReadArgs) -> Result<ReadReceipt> {
        self.read_cancellable(owner, a, None).await
    }

    pub async fn read_cancellable(
        &self,
        owner: &str,
        a: ReadArgs,
        ct: Option<&CancellationToken>,
    ) -> Result<ReadReceipt> {
        let s = self.get(owner, a.terminal_id)?;
        s.touch();
        let deadline = tokio::time::Instant::now()
            + Duration::from_secs(a.wait_seconds.map(|n| n.get()).unwrap_or(0));
        loop {
            let notified = s.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let r = lock_or_recover(&s.record).clone();
            let (screen, stream, changed) = {
                let mut o = lock_or_recover(&s.output);
                let o=o.as_mut().ok_or_else(||Failure::new(Code::OutputExpired,"Terminal output expired or executor restarted","Use Terminals for lifecycle metadata. A previous PTY is never silently recreated."))?;
                let view = a.view.as_ref().unwrap_or(&View::Screen);
                if a.expected_screen
                    .as_deref()
                    .is_some_and(|v| v != o.screen_version())
                {
                    return Err(Failure::conflict(
                        "Terminal screen changed during pagination; start again at row 0",
                    ));
                }
                let screen = if matches!(view, View::Screen | View::Both) {
                    o.screen(
                        if a.start_row.is_some_and(|n| n.get() > 0) {
                            None
                        } else {
                            a.since_screen.as_deref()
                        },
                        a.start_row.map(|n| n.get() as u16).unwrap_or(0),
                        a.rows.map(|n| n.get() as u16).unwrap_or(120),
                        a.scrollback.map(|n| n.get() as u16).unwrap_or(0),
                    )?
                } else {
                    None
                };
                let cursor = a.cursor.unwrap_or(0);
                let stream = if matches!(view, View::Stream | View::Both) {
                    Some(o.stream(cursor, a.limit.map(|n| n.get() as usize).unwrap_or(12000))?)
                } else {
                    None
                };
                let changed =
                    screen.is_some() || (!matches!(view, View::Screen) && o.end() > cursor);
                (screen, stream, changed)
            };
            if changed
                || r.output_closed
                || tokio::time::Instant::now() >= deadline
                || ct.is_some_and(CancellationToken::is_cancelled)
            {
                return Ok(ReadReceipt {
                    terminal: r,
                    screen,
                    stream,
                });
            }
            if let Some(ct) = ct {
                tokio::select! {
                    _ = tokio::time::timeout_at(deadline, notified) => {}
                    _ = ct.cancelled() => {
                        return Ok(ReadReceipt {
                            terminal: r,
                            screen,
                            stream,
                        });
                    }
                }
            } else {
                let _ = tokio::time::timeout_at(deadline, notified).await;
            }
        }
    }

    pub async fn input(&self, owner: &str, a: InputArgs) -> Result<InputReceipt> {
        let s = self.get(owner, a.terminal_id)?;
        let explicit_id = a.input_id;
        let id = explicit_id.unwrap_or_else(Uuid::new_v4);
        let normalized = a.normalize()?;
        // Hash normalized semantic input before terminal modes encode it; retrying after a
        // mode change or alias form (e.g. `ctrl+c` vs `ctrl_c`) deduplicates identically.
        let fingerprint = hash(&serde_json::to_vec(&normalized).expect("terminal input"));
        let existing = if let Some(explicit) = explicit_id {
            lookup_input(&lock_or_recover(&s.inputs), explicit, &fingerprint)?
        } else {
            None
        };
        let sent = if let Some(sent) = existing {
            sent
        } else {
            let bytes = encode(&normalized, &s)?;
            resolve_or_enqueue_input(&s, explicit_id, fingerprint, bytes)?
        };
        s.touch();
        let notified = sent.changed.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let queued = matches!(lock_or_recover(&sent.delivery).0, Delivery::Queued);
        if queued {
            let _ = tokio::time::timeout(Duration::from_secs(5), notified).await;
        }
        let (delivery, error) = lock_or_recover(&sent.delivery).clone();
        Ok(InputReceipt {
            terminal_id: a.terminal_id,
            input_id: id,
            delivery,
            error,
        })
    }

    pub fn resize(&self, owner: &str, a: ResizeArgs) -> Result<Record> {
        let s = self.get(owner, a.terminal_id)?;
        let rows = a.rows.get() as u16;
        let cols = a.cols.get() as u16;
        {
            let controls = lock_or_recover(&s.controls);
            let c = controls.as_ref().ok_or_else(|| {
                Failure::new(
                    Code::InvalidState,
                    "Terminal is closed",
                    "Open a new terminal when appropriate.",
                )
            })?;
            c.master.resize(size(rows, cols)).map_err(Failure::from)?;
        }
        if let Some(o) = lock_or_recover(&s.output).as_mut() {
            o.resize(rows, cols);
        }
        s.update(|r| {
            r.rows = rows;
            r.cols = cols;
            r.last_client_ms = now();
        });
        let r = lock_or_recover(&s.record).clone();
        Ok(r)
    }

    pub fn close(&self, owner: &str, id: Uuid) -> Result<Record> {
        let s = self.get(owner, id)?;
        s.close(State::Closed);
        let r = lock_or_recover(&s.record).clone();
        Ok(r)
    }

    pub fn admin_close(&self, id: Uuid) -> Result<Record> {
        let s = lock_or_recover(&self.sessions)
            .get(&id)
            .cloned()
            .ok_or_else(unavailable)?;
        s.close(State::Closed);
        let r = lock_or_recover(&s.record).clone();
        Ok(r)
    }

    pub fn active_count(&self) -> usize {
        lock_or_recover(&self.sessions)
            .values()
            .filter(|s| lock_or_recover(&s.record).state.active())
            .count()
    }

    pub fn ledger_stats(&self) -> (usize, usize) {
        (lock_or_recover(&self.sessions).len(), 10000)
    }

    pub fn all_summaries(&self, limit: usize) -> Vec<Record> {
        self.try_sweep();
        let mut rows: Vec<Record> = lock_or_recover(&self.sessions)
            .values()
            .map(|s| lock_or_recover(&s.record).clone())
            .collect();
        rows.sort_by_key(|r| {
            (
                if r.state.active() { 0u8 } else { 1u8 },
                std::cmp::Reverse(r.created_ms),
            )
        });
        rows.truncate(limit);
        rows
    }

    pub fn sweep(&self) {
        let _guard = lock_or_recover(&self.sweep_lock);
        self.sweep_inner();
    }

    fn try_sweep(&self) {
        let Ok(_guard) = self.sweep_lock.try_lock() else {
            return;
        };
        self.sweep_inner();
    }

    fn sweep_inner(&self) {
        let mut entries: Vec<(u64, Arc<Session>)> = lock_or_recover(&self.sessions)
            .values()
            .map(|s| {
                let ended = lock_or_recover(&s.record).ended_ms.unwrap_or(0);
                (ended, s.clone())
            })
            .collect();
        entries.sort_by_key(|(ended, _)| std::cmp::Reverse(*ended));
        let idle_ms = u64::try_from(self.limits.idle.as_millis()).unwrap_or(u64::MAX);
        let retention_ms = u64::try_from(self.limits.retention.as_millis()).unwrap_or(u64::MAX);
        let mut total_sessions = entries.len();
        let mut retained = 0usize;
        let mut expired_ephemeral = 0usize;
        let mut reclaim: Vec<(Uuid, Arc<Session>)> = Vec::new();
        for (_, s) in entries {
            let mut r = lock_or_recover(&s.record).clone();
            if r.state == State::Running && now().saturating_sub(r.last_client_ms) > idle_ms {
                s.close(State::IdleExpired);
                r = lock_or_recover(&s.record).clone();
            }
            if !r.state.active() && r.output_closed && !r.output_expired {
                if retained >= self.limits.retained
                    || r.ended_ms
                        .is_some_and(|end| now().saturating_sub(end) > retention_ms)
                {
                    lock_or_recover(&s.output).take();
                    lock_or_recover(&s.inputs).clear();
                    s.update(|rec| rec.output_expired = true);
                    r.output_expired = true;
                } else {
                    retained += 1;
                }
            }
            if !r.state.active() && r.output_closed && r.output_expired && !r.caller_id {
                if expired_ephemeral >= MAX_EXPIRED_EPHEMERAL || total_sessions >= 9_500 {
                    reclaim.push((r.terminal_id, s));
                    total_sessions = total_sessions.saturating_sub(1);
                } else {
                    expired_ephemeral += 1;
                }
            }
        }
        if !reclaim.is_empty() {
            {
                let mut sessions = lock_or_recover(&self.sessions);
                for (id, _) in &reclaim {
                    sessions.remove(id);
                }
            }
            for (id, s) in reclaim {
                let _save = lock_or_recover(&s.save_lock);
                s.reclaimed.store(true, Ordering::Release);
                let _ = fs::remove_file(self.root.join(format!("{id}.json")));
            }
        }
    }

    pub fn shutdown(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        let active: Vec<Arc<Session>> = lock_or_recover(&self.sessions)
            .values()
            .filter(|s| lock_or_recover(&s.record).state.active())
            .cloned()
            .collect();
        for s in active {
            s.close(State::Closed);
        }
    }
}

impl Drop for Terminals {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn spawn_output_thread(
    read_session: Arc<Session>,
    mut reader: Box<dyn Read + Send>,
    responses: ResponseSender,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("reach-pty-output".into())
        .spawn(move || {
            let mut b = [0; 8192];
            let mut response_dropped = false;
            loop {
                match reader.read(&mut b) {
                    Ok(0) => break,
                    Ok(n) => {
                        let replies = lock_or_recover(&read_session.output)
                            .as_mut()
                            .map(|o| o.push(&b[..n]))
                            .unwrap_or_default();
                        read_session.changed.notify_waiters();
                        for r in replies {
                            if !responses.try_send(r) && !response_dropped {
                                response_dropped = true;
                                read_session.update(|r| {
                                    r.error = Some(Failure::new(
                                        Code::CapacityExceeded,
                                        "Terminal response queue saturated",
                                        "Reduce input traffic and inspect the screen; a terminal query response was dropped.",
                                    ));
                                });
                            }
                        }
                    }
                    Err(e) => {
                        if e.kind() != std::io::ErrorKind::BrokenPipe {
                            read_session.update(|r| {
                                r.error = Some(e.into());
                                if r.state.active() {
                                    r.state = State::Closing;
                                    r.close_reason = Some(State::Interrupted);
                                }
                            });
                            // Destroying ConPTY on its drain thread can deadlock shutdown.
                            // Terminate the child here; the exit thread owns console teardown.
                            if let Some(c) = lock_or_recover(&read_session.controls).as_mut()
                            {
                                c.refresh_fg_pgid();
                                let _ = c.killer.kill();
                            }
                        }
                        break;
                    }
                }
            }
            read_session.update(|r| r.output_closed = true);
        })
}

fn spawn_input_thread(
    mut writer: Box<dyn Write + Send>,
    receiver: InputReceiver,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("reach-pty-input".into())
        .spawn(move || {
            while let Some(message) = receiver.recv() {
                match message {
                    Message::Input(b, sent) => {
                        if !matches!(lock_or_recover(&sent.delivery).0, Delivery::Queued) {
                            continue;
                        }
                        let result = writer.write_all(&b).and_then(|()| writer.flush());
                        let mut delivery = lock_or_recover(&sent.delivery);
                        if matches!(delivery.0, Delivery::Queued) {
                            *delivery = match result {
                                Ok(()) => (Delivery::Written, None),
                                Err(e) => (
                                    Delivery::Unknown,
                                    Some(Failure::new(
                                        Code::Io,
                                        e.to_string(),
                                        "Input may have been partly delivered. Inspect the terminal; do not resend under a new ID.",
                                    )),
                                ),
                            };
                            sent.changed.notify_waiters();
                        }
                    }
                    Message::Response(b) => {
                        let _ = writer.write_all(&b).and_then(|()| writer.flush());
                    }
                }
            }
        })
}

fn spawn_exit_thread(
    exit_session: Arc<Session>,
    mut child: Box<dyn portable_pty::Child + Send + Sync>,
    #[cfg(not(windows))] pgid: std::ffi::c_int,
    #[cfg(not(windows))] fg_pgid: Arc<std::sync::atomic::AtomicI32>,
    #[cfg(not(windows))] exited: Arc<AtomicBool>,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("reach-pty-exit".into())
        .spawn(move || {
            let result = child.wait();
            let controls = lock_or_recover(&exit_session.controls).take();
            if let Some(ref c) = controls {
                c.refresh_fg_pgid();
            }
            #[cfg(not(windows))]
            {
                exited.store(true, Ordering::Release);
                if pgid > 0 {
                    let _ = unix_kill::send_pgid(pgid, unix_kill::SIGKILL);
                }
                let fg = fg_pgid.load(Ordering::Acquire);
                if fg > 0 && fg != pgid {
                    let _ = unix_kill::send_pgid(fg, unix_kill::SIGKILL);
                }
            }
            drop(controls);
            exit_session.update(|r| {
                if r.state.active() {
                    r.state = r.close_reason.unwrap_or(if result.is_ok() {
                        State::Exited
                    } else {
                        State::Interrupted
                    });
                    r.ended_ms = Some(now());
                }
                match result {
                    Ok(status) => r.exit_code = Some(status.exit_code()),
                    Err(e) => r.error = Some(e.into()),
                }
            });
        })
}

fn spawn(
    s: Arc<Session>,
    command: CommandBuilder,
    rows: u16,
    cols: u16,
    exec_limits: &crate::config::ExecLimits,
) -> Result<()> {
    let lifecycle = lock_or_recover(&s.lifecycle);
    if lock_or_recover(&s.record).state != State::Starting {
        return Err(Failure::new(
            Code::InvalidState,
            "Terminal creation was cancelled",
            "Inspect the terminal lifecycle.",
        ));
    }
    #[cfg(windows)]
    let system: Box<dyn portable_pty::PtySystem + Send> = Box::new(crate::windows_pty::System {
        limits: exec_limits.clone(),
    });
    #[cfg(not(windows))]
    let _ = exec_limits;
    #[cfg(not(windows))]
    let system = portable_pty::native_pty_system();
    let pair = system.openpty(size(rows, cols)).map_err(Failure::from)?;
    let reader = pair.master.try_clone_reader().map_err(Failure::from)?;
    let writer = pair.master.take_writer().map_err(Failure::from)?;
    // Drain output before spawning: ConPTY creation/startup can issue terminal queries.
    let (sender, responses, receiver) = input_channel();
    spawn_output_thread(s.clone(), reader, responses)?;
    spawn_input_thread(writer, receiver)?;
    let child = pair.slave.spawn_command(command).map_err(Failure::from)?;
    drop(pair.slave);
    let pid = child.process_id();
    #[cfg(not(windows))]
    let (pgid, fg_pgid, exited, killer): (
        std::ffi::c_int,
        Arc<std::sync::atomic::AtomicI32>,
        Arc<AtomicBool>,
        Box<dyn portable_pty::ChildKiller + Send + Sync>,
    ) = {
        let pgid = pid
            .and_then(|id| std::ffi::c_int::try_from(id).ok())
            .unwrap_or(0);
        let fg_pgid = Arc::new(std::sync::atomic::AtomicI32::new(
            pair.master
                .process_group_leader()
                .map_or(0, |fg| fg as std::ffi::c_int),
        ));
        let exited = Arc::new(AtomicBool::new(false));
        let killer: Box<dyn portable_pty::ChildKiller + Send + Sync> =
            Box::new(unix_kill::UnixPtyKiller::new(
                pgid,
                fg_pgid.clone(),
                exited.clone(),
                child.clone_killer(),
            ));
        (pgid, fg_pgid, exited, killer)
    };
    #[cfg(windows)]
    let killer = child.clone_killer();
    *lock_or_recover(&s.controls) = Some(Controls {
        sender,
        master: pair.master,
        killer,
        #[cfg(not(windows))]
        fg_pgid: fg_pgid.clone(),
    });
    let mut should_close = false;
    s.update(|r| {
        r.pid = pid;
        if r.state == State::Starting {
            r.state = State::Running;
        } else {
            should_close = true;
        }
    });
    drop(lifecycle);
    spawn_exit_thread(
        s.clone(),
        child,
        #[cfg(not(windows))]
        pgid,
        #[cfg(not(windows))]
        fg_pgid,
        #[cfg(not(windows))]
        exited,
    )?;
    if should_close {
        s.close(State::Interrupted);
    }
    Ok(())
}

//! Persistent PTYs are resources, not command tasks and not MCP transport sessions.
use crate::{
    error::{Code, Failure, Result},
    files::hash,
    operation::{Limit, Number, Wait},
    terminal_output::{Output, Screen, Stream},
};
use portable_pty::{CommandBuilder, MasterPty, PtySize};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::Duration,
};
use tokio::sync::Notify;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OpenArgs {
    pub cwd: Option<PathBuf>,
    pub program: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    pub rows: Option<Number<2, 120>>,
    pub cols: Option<Number<10, 240>>,
    /// Optional caller-generated retry ID. Reusing it never spawns a second terminal.
    pub operation_id: Option<Uuid>,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum View {
    Screen,
    Stream,
    Both,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReadArgs {
    pub terminal_id: Uuid,
    pub cursor: Option<u64>,
    pub view: Option<View>,
    pub since_screen: Option<String>,
    /// Require a specific screen version while paging; a changed screen returns conflict.
    pub expected_screen: Option<String>,
    pub start_row: Option<Number<0, 119>>,
    pub rows: Option<Number<1, 120>>,
    /// Include up to N lines of scrollback history above the active viewport (main screen only).
    pub scrollback: Option<Number<1, 500>>,
    pub limit: Option<Limit>,
    pub wait_seconds: Option<Wait>,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Key {
    Enter,
    Tab,
    ShiftTab,
    Space,
    Backspace,
    Escape,
    Up,
    Down,
    Left,
    Right,
    Home,
    End,
    Delete,
    PageUp,
    PageDown,
    F1,
    F2,
    F3,
    F4,
    F5,
    F6,
    F7,
    F8,
    F9,
    F10,
    F11,
    F12,
    CtrlC,
    CtrlD,
    CtrlZ,
    CtrlL,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Input {
    Text {
        text: String,
        #[serde(default)]
        paste: bool,
    },
    Key {
        key: Key,
    },
    /// Send Ctrl+<ascii letter> (a-z, e.g. `{"kind":"ctrl","key":"a"}` for Ctrl+A).
    Ctrl {
        key: String,
    },
    /// Send Alt+<single ascii char> (ESC + char, e.g. `{"kind":"alt","key":"b"}`).
    Alt {
        key: String,
    },
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InputArgs {
    pub terminal_id: Uuid,
    pub input: Input,
    pub input_id: Option<Uuid>,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResizeArgs {
    pub terminal_id: Uuid,
    pub rows: Number<2, 120>,
    pub cols: Number<10, 240>,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Id {
    pub terminal_id: Uuid,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Starting,
    Running,
    Closing,
    Exited,
    Closed,
    IdleExpired,
    Interrupted,
}
impl State {
    fn active(self) -> bool {
        matches!(self, Self::Starting | Self::Running | Self::Closing)
    }
}
use crate::util::is_false;
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Record {
    pub terminal_id: Uuid,
    pub owner: String,
    pub cwd: PathBuf,
    pub program: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    pub state: State,
    pub rows: u16,
    pub cols: u16,
    pub created_ms: u64,
    pub last_client_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<u32>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub output_closed: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub output_expired: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<Failure>,
    #[serde(skip)]
    pub fingerprint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub close_reason: Option<State>,
}
// Record's durable representation must include the fingerprint, but public responses must not.
#[derive(Serialize, Deserialize)]
struct Stored {
    record: Record,
    fingerprint: String,
}
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Delivery {
    Queued,
    Written,
    Unknown,
}
struct Sent {
    fingerprint: String,
    delivery: Mutex<(Delivery, Option<Failure>)>,
    changed: Notify,
}
#[derive(Debug, Serialize)]
pub struct InputReceipt {
    pub terminal_id: Uuid,
    pub input_id: Uuid,
    pub delivery: Delivery,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<Failure>,
}
enum Message {
    Input(Vec<u8>, Arc<Sent>),
    Response(Vec<u8>),
}
struct Controls {
    master: Box<dyn MasterPty + Send>,
    sender: mpsc::SyncSender<Message>,
    killer: Box<dyn portable_pty::ChildKiller + Send + Sync>,
}
struct Session {
    record: Mutex<Record>,
    save_lock: Mutex<()>,
    output: Mutex<Option<Output>>,
    controls: Mutex<Option<Controls>>,
    inputs: Mutex<HashMap<Uuid, Arc<Sent>>>,
    changed: Notify,
    root: PathBuf,
    lifecycle: Mutex<()>,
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
    root: PathBuf,
    sessions: Mutex<HashMap<Uuid, Arc<Session>>>,
    limits: Limits,
    stopped: AtomicBool,
}
fn now() -> u64 {
    crate::util::now_ms()
}
fn unavailable() -> Failure {
    Failure::new(
        Code::NotFound,
        "Terminal not found",
        "Use Terminals to recover owned terminal IDs.",
    )
}
fn size(rows: u16, cols: u16) -> PtySize {
    PtySize {
        rows,
        cols,
        pixel_width: 0,
        pixel_height: 0,
    }
}
fn save(root: &Path, r: &Record) -> Result<()> {
    let mut temp = tempfile::NamedTempFile::new_in(root)?;
    temp.write_all(
        &serde_json::to_vec(&Stored {
            record: r.clone(),
            fingerprint: r.fingerprint.clone(),
        })
        .map_err(|e| Failure::new(Code::Internal, e.to_string(), "Inspect terminal state."))?,
    )?;
    temp.as_file().sync_all()?;
    temp.persist(root.join(format!("{}.json", r.terminal_id)))
        .map_err(|e| Failure::from(e.error))?;
    Ok(())
}
impl Session {
    fn touch(&self) {
        self.record.lock().expect("terminal").last_client_ms = now();
    }
    /// Mutate in-memory state briefly under `record`, release `record` before disk `fsync`,
    /// and serialize disk writes with `save_lock` so readers never block on storage I/O.
    fn update(&self, f: impl FnOnce(&mut Record)) {
        let _save = self.save_lock.lock().expect("terminal save");
        let snapshot = {
            let mut r = self.record.lock().expect("terminal");
            f(&mut r);
            r.clone()
        };
        self.changed.notify_waiters();
        if let Err(e) = save(&self.root, &snapshot) {
            self.record.lock().expect("terminal").error = Some(e);
        }
    }
    fn close(&self, state: State) {
        let _lifecycle = self.lifecycle.lock().expect("terminal lifecycle");
        self.update(|r| {
            if r.state.active() {
                r.state = State::Closing;
                r.close_reason = Some(state);
            }
        });
        let controls = self.controls.lock().expect("controls").take();
        if let Some(mut c) = controls {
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
        for sent in self.inputs.lock().expect("inputs").values() {
            let mut delivery = sent.delivery.lock().expect("delivery");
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
            let mut r = stored.record;
            r.fingerprint = stored.fingerprint;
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
            sessions.insert(
                r.terminal_id,
                Arc::new(Session {
                    record: Mutex::new(r),
                    save_lock: Mutex::new(()),
                    output: Mutex::new(None),
                    controls: Mutex::new(None),
                    inputs: Mutex::new(HashMap::new()),
                    changed: Notify::new(),
                    root: root.clone(),
                    lifecycle: Mutex::new(()),
                }),
            );
        }
        let manager = Arc::new(Self {
            root,
            sessions: Mutex::new(sessions),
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
                    m.sweep();
                }
            })?;
        Ok(manager)
    }
    fn get(&self, owner: &str, id: Uuid) -> Result<Arc<Session>> {
        let s = self
            .sessions
            .lock()
            .expect("terminals")
            .get(&id)
            .cloned()
            .ok_or_else(unavailable)?;
        if s.record.lock().expect("terminal").owner != owner {
            return Err(unavailable());
        }
        Ok(s)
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
        let id = a.operation_id.take().unwrap_or_else(Uuid::new_v4);
        let fingerprint = hash(&serde_json::to_vec(&(owner, cwd, &a)).expect("terminal args"));
        let mut sessions = self.sessions.lock().expect("terminals");
        if self.stopped.load(Ordering::SeqCst) {
            return Err(Failure::new(
                Code::InvalidState,
                "Terminal system is shutting down",
                "Reconnect after restart.",
            ));
        }
        if let Some(s) = sessions.get(&id) {
            let r = s.record.lock().expect("terminal");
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
        let mut active_total = 0usize;
        let mut active_owner = 0usize;
        for s in sessions.values() {
            let r = s.record.lock().expect("terminal");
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
        let rows = a.rows.map(|n| n.get() as u16).unwrap_or(24);
        let cols = a.cols.map(|n| n.get() as u16).unwrap_or(100);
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
        let record = Record {
            terminal_id: id,
            owner: owner.into(),
            cwd: crate::policy::clean_path(cwd),
            program: program.into(),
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
        };
        // Register under the lock so duplicate operation_id and quota checks see this
        // terminal, but persist and spawn without holding the shared sessions lock.
        let s = Arc::new(Session {
            record: Mutex::new(record),
            save_lock: Mutex::new(()),
            output: Mutex::new(Some(Output::new(rows, cols, self.limits.output_bytes))),
            controls: Mutex::new(None),
            inputs: Mutex::new(HashMap::new()),
            changed: Notify::new(),
            root: self.root.clone(),
            lifecycle: Mutex::new(()),
        });
        sessions.insert(id, s.clone());
        drop(sessions);
        // The durable reservation precedes process creation, so a crash never replays an open.
        let initial_save = {
            let _save = s.save_lock.lock().expect("terminal save");
            let snapshot = s.record.lock().expect("terminal").clone();
            save(&self.root, &snapshot)
        };
        if let Err(e) = initial_save {
            s.update(|r| {
                r.state = State::Interrupted;
                r.ended_ms = Some(now());
                r.error = Some(e);
                r.output_closed = true;
            });
            return Err(s
                .record
                .lock()
                .expect("terminal")
                .error
                .clone()
                .expect("save error"));
        }
        if cancelled() {
            s.close(State::Closed);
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
        let record = s.record.lock().expect("terminal").clone();
        Ok(record)
    }
    pub fn list(&self, owner: &str) -> Vec<Record> {
        self.sweep();
        let sessions = self.sessions.lock().expect("terminals");
        let mut r: Vec<_> = sessions
            .values()
            .map(|s| s.record.lock().expect("terminal").clone())
            .filter(|r| r.owner == owner)
            .collect();
        r.sort_by_key(|r| std::cmp::Reverse(r.created_ms));
        r.truncate(100);
        r
    }
    pub async fn read(&self, owner: &str, a: ReadArgs) -> Result<ReadReceipt> {
        let s = self.get(owner, a.terminal_id)?;
        s.touch();
        let deadline = tokio::time::Instant::now()
            + Duration::from_secs(a.wait_seconds.map(|n| n.get()).unwrap_or(0));
        loop {
            let notified = s.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let r = s.record.lock().expect("terminal").clone();
            let (screen, stream, changed) = {
                let mut o = s.output.lock().expect("output");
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
            if changed || r.output_closed || tokio::time::Instant::now() >= deadline {
                return Ok(ReadReceipt {
                    terminal: r,
                    screen,
                    stream,
                });
            }
            let _ = tokio::time::timeout_at(deadline, notified).await;
        }
    }
    pub async fn input(&self, owner: &str, a: InputArgs) -> Result<InputReceipt> {
        let s = self.get(owner, a.terminal_id)?;
        let id = a.input_id.unwrap_or_else(Uuid::new_v4);
        // Hash semantic input before terminal modes encode it; retrying after a mode change
        // must recover the original delivery rather than conflict or fail on encoded size.
        let fingerprint = hash(&serde_json::to_vec(&a.input).expect("terminal input"));
        let existing = {
            let inputs = s.inputs.lock().expect("terminal inputs");
            if let Some(sent) = inputs.get(&id) {
                if sent.fingerprint != fingerprint {
                    return Err(Failure::conflict("input_id belongs to different bytes"));
                }
                Some(sent.clone())
            } else {
                None
            }
        };
        let sent = if let Some(sent) = existing {
            sent
        } else {
            let bytes = encode(&a.input, &s)?;
            if bytes.len() > 8192 {
                return Err(Failure::invalid("Terminal input exceeds 8 KiB"));
            }
            let mut inputs = s.inputs.lock().expect("terminal inputs");
            if let Some(sent) = inputs.get(&id) {
                if sent.fingerprint != fingerprint {
                    return Err(Failure::conflict("input_id belongs to different bytes"));
                }
                sent.clone()
            } else {
                if inputs.len() >= 4096 {
                    return Err(Failure::new(
                        Code::CapacityExceeded,
                        "Terminal input retry ledger reached 4096 entries",
                        "Open a new terminal when safe; previous input identities are not forgotten.",
                    ));
                }
                let r = s.record.lock().expect("terminal");
                if r.state != State::Running {
                    return Err(Failure::new(
                        Code::InvalidState,
                        "Terminal is not running",
                        "Read terminal state; input was not queued.",
                    ));
                }
                drop(r);
                let sent = Arc::new(Sent {
                    fingerprint,
                    delivery: Mutex::new((Delivery::Queued, None)),
                    changed: Notify::new(),
                });
                let controls = s.controls.lock().expect("controls");
                let c = controls.as_ref().ok_or_else(|| {
                    Failure::new(Code::InvalidState, "Terminal is closing", "Read its state.")
                })?;
                c.sender.try_send(Message::Input(bytes,sent.clone())).map_err(|_|Failure::new(Code::CapacityExceeded,"Terminal input queue is full","Read terminal state and retry later with the same input_id; this call was not queued."))?;
                inputs.insert(id, sent.clone());
                sent
            }
        };
        s.touch();
        let notified = sent.changed.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let queued = matches!(sent.delivery.lock().expect("delivery").0, Delivery::Queued);
        if queued {
            let _ = tokio::time::timeout(Duration::from_secs(5), notified).await;
        }
        let (delivery, error) = sent.delivery.lock().expect("delivery").clone();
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
        let controls = s.controls.lock().expect("controls");
        let c = controls.as_ref().ok_or_else(|| {
            Failure::new(
                Code::InvalidState,
                "Terminal is closed",
                "Open a new terminal when appropriate.",
            )
        })?;
        c.master.resize(size(rows, cols)).map_err(Failure::from)?;
        if let Some(o) = s.output.lock().expect("output").as_mut() {
            o.resize(rows, cols);
        }
        s.update(|r| {
            r.rows = rows;
            r.cols = cols;
            r.last_client_ms = now();
        });
        let r = s.record.lock().expect("terminal").clone();
        Ok(r)
    }
    pub fn close(&self, owner: &str, id: Uuid) -> Result<Record> {
        let s = self.get(owner, id)?;
        s.close(State::Closed);
        let r = s.record.lock().expect("terminal").clone();
        Ok(r)
    }
    pub fn admin_close(&self, id: Uuid) -> Result<Record> {
        let s = self
            .sessions
            .lock()
            .expect("terminals")
            .get(&id)
            .cloned()
            .ok_or_else(unavailable)?;
        s.close(State::Closed);
        let r = s.record.lock().expect("terminal").clone();
        Ok(r)
    }
    pub fn active_count(&self) -> usize {
        self.sessions
            .lock()
            .expect("terminals")
            .values()
            .filter(|s| s.record.lock().expect("terminal").state.active())
            .count()
    }
    pub fn ledger_stats(&self) -> (usize, usize) {
        (self.sessions.lock().expect("terminals").len(), 10000)
    }
    pub fn all_summaries(&self, limit: usize) -> Vec<Record> {
        self.sweep();
        let mut rows: Vec<Record> = self
            .sessions
            .lock()
            .expect("terminals")
            .values()
            .map(|s| s.record.lock().expect("terminal").clone())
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
        let mut entries: Vec<(u64, Arc<Session>)> = self
            .sessions
            .lock()
            .expect("terminals")
            .values()
            .map(|s| {
                let ended = s.record.lock().expect("terminal").ended_ms.unwrap_or(0);
                (ended, s.clone())
            })
            .collect();
        entries.sort_by_key(|(ended, _)| std::cmp::Reverse(*ended));
        let mut retained = 0;
        for (_, s) in entries {
            let r = s.record.lock().expect("terminal").clone();
            if r.state == State::Running
                && now().saturating_sub(r.last_client_ms) > self.limits.idle.as_millis() as u64
            {
                s.close(State::IdleExpired);
            }
            if !r.state.active()
                && !r.output_expired
                && (retained >= self.limits.retained
                    || r.ended_ms.is_some_and(|end| {
                        now().saturating_sub(end) > self.limits.retention.as_millis() as u64
                    }))
            {
                s.output.lock().expect("output").take();
                s.inputs.lock().expect("inputs").clear();
                s.update(|r| r.output_expired = true);
            } else if !r.state.active() && !r.output_expired {
                retained += 1;
            }
        }
    }
    pub fn shutdown(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        for s in self.sessions.lock().expect("terminals").values() {
            s.close(State::Closed);
        }
    }
}
#[derive(Debug, Serialize)]
pub struct Backend {
    pub implementation: String,
    pub available: bool,
    pub alternate_screen: bool,
    pub process_tree_owned_before_start: bool,
    pub error: Option<String>,
}
pub fn backend() -> Backend {
    #[cfg(windows)]
    {
        crate::windows_pty::capabilities()
    }
    #[cfg(not(windows))]
    {
        Backend {
            implementation: "unix_pty_unverified".into(),
            available: true,
            alternate_screen: true,
            process_tree_owned_before_start: false,
            error: None,
        }
    }
}
impl Drop for Terminals {
    fn drop(&mut self) {
        self.shutdown();
    }
}
#[derive(Debug, Serialize)]
pub struct ReadReceipt {
    pub terminal: Record,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub screen: Option<Screen>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stream: Option<Stream>,
}
fn encode(input: &Input, s: &Session) -> Result<Vec<u8>> {
    Ok(match input {
        Input::Text { text, paste } => {
            let bracketed = *paste
                && s.output
                    .lock()
                    .expect("output")
                    .as_ref()
                    .is_some_and(|o| o.bracketed_paste());
            if bracketed {
                format!("\x1b[200~{text}\x1b[201~").into_bytes()
            } else {
                text.as_bytes().to_vec()
            }
        }
        Input::Ctrl { key } => {
            let bytes = key.as_bytes();
            if bytes.len() != 1 || !bytes[0].is_ascii_alphabetic() {
                return Err(Failure::invalid(
                    "ctrl key must be a single ASCII letter (a-z)",
                ));
            }
            vec![(bytes[0].to_ascii_lowercase() - b'a') + 1]
        }
        Input::Alt { key } => {
            let bytes = key.as_bytes();
            if bytes.len() != 1 || !bytes[0].is_ascii_graphic() {
                return Err(Failure::invalid(
                    "alt key must be a single printable ASCII character",
                ));
            }
            vec![0x1b, bytes[0]]
        }
        Input::Key { key } => {
            let application_cursor = matches!(
                key,
                Key::Up | Key::Down | Key::Right | Key::Left | Key::Home | Key::End
            ) && s
                .output
                .lock()
                .expect("output")
                .as_ref()
                .is_some_and(|o| o.application_cursor());
            match key {
                Key::Up if application_cursor => b"\x1bOA" as &[u8],
                Key::Down if application_cursor => b"\x1bOB",
                Key::Right if application_cursor => b"\x1bOC",
                Key::Left if application_cursor => b"\x1bOD",
                Key::Home if application_cursor => b"\x1bOH",
                Key::End if application_cursor => b"\x1bOF",
                Key::Enter => b"\r" as &[u8],
                Key::Tab => b"\t",
                Key::ShiftTab => b"\x1b[Z",
                Key::Space => b" ",
                Key::Backspace => b"\x7f",
                Key::Escape => b"\x1b",
                Key::Up => b"\x1b[A",
                Key::Down => b"\x1b[B",
                Key::Right => b"\x1b[C",
                Key::Left => b"\x1b[D",
                Key::Home => b"\x1b[H",
                Key::End => b"\x1b[F",
                Key::Delete => b"\x1b[3~",
                Key::PageUp => b"\x1b[5~",
                Key::PageDown => b"\x1b[6~",
                Key::F1 => b"\x1bOP",
                Key::F2 => b"\x1bOQ",
                Key::F3 => b"\x1bOR",
                Key::F4 => b"\x1bOS",
                Key::F5 => b"\x1b[15~",
                Key::F6 => b"\x1b[17~",
                Key::F7 => b"\x1b[18~",
                Key::F8 => b"\x1b[19~",
                Key::F9 => b"\x1b[20~",
                Key::F10 => b"\x1b[21~",
                Key::F11 => b"\x1b[23~",
                Key::F12 => b"\x1b[24~",
                Key::CtrlC => b"\x03",
                Key::CtrlD => b"\x04",
                Key::CtrlZ => b"\x1a",
                Key::CtrlL => b"\x0c",
            }
            .to_vec()
        }
    })
}
fn spawn(
    s: Arc<Session>,
    command: CommandBuilder,
    rows: u16,
    cols: u16,
    exec_limits: &crate::config::ExecLimits,
) -> Result<()> {
    let lifecycle = s.lifecycle.lock().expect("terminal lifecycle");
    if s.record.lock().expect("terminal").state != State::Starting {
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
    let mut reader = pair.master.try_clone_reader().map_err(Failure::from)?;
    let mut writer = pair.master.take_writer().map_err(Failure::from)?;
    // Drain output before spawning: ConPTY creation/startup can issue terminal queries.
    let (sender, receiver) = mpsc::sync_channel::<Message>(32);
    let read_session = s.clone();
    let responses = sender.clone();
    std::thread::Builder::new()
        .name("reach-pty-output".into())
        .spawn(move || {
            let mut b = [0; 8192];
            loop {
                match reader.read(&mut b) {
                    Ok(0) => break,
                    Ok(n) => {
                        let replies = read_session
                            .output
                            .lock()
                            .expect("output")
                            .as_mut()
                            .map(|o| o.push(&b[..n]))
                            .unwrap_or_default();
                        read_session.changed.notify_waiters();
                        for r in replies {
                            if responses.try_send(Message::Response(r)).is_err(){read_session.update(|r|r.error=Some(Failure::new(Code::CapacityExceeded,"Terminal response queue saturated","Reduce input traffic and inspect the screen; a terminal query response was dropped.")));}
                        }
                    }
                    Err(e) => {
                        if e.kind() != std::io::ErrorKind::BrokenPipe {
                            read_session.update(|r|{r.error=Some(e.into());if r.state.active(){r.state=State::Closing;r.close_reason=Some(State::Interrupted);}});
                            // Destroying ConPTY on its drain thread can deadlock shutdown.
                            // Terminate the child here; the exit thread owns console teardown.
                            if let Some(c)=read_session.controls.lock().expect("controls").as_mut(){let _=c.killer.kill();}
                        }
                        break;
                    }
                }
            }
            read_session.update(|r| r.output_closed = true);
        })?;
    std::thread::Builder::new().name("reach-pty-input".into()).spawn(move|| {
        while let Ok(message)=receiver.recv() {
            let (b,sent)=match message {Message::Input(b,s)=>(b,Some(s)),Message::Response(b)=>(b,None)};
            let result=writer.write_all(&b).and_then(|()|writer.flush());
            if let Some(sent)=sent {
                *sent.delivery.lock().expect("delivery")=match result {Ok(())=>(Delivery::Written,None),Err(e)=>(Delivery::Unknown,Some(Failure::new(Code::Io,e.to_string(),"Input may have been partly delivered. Inspect the terminal; do not resend under a new ID.")))};
                sent.changed.notify_waiters();
            }
        }
    })?;
    let mut child = pair.slave.spawn_command(command).map_err(Failure::from)?;
    drop(pair.slave);
    let pid = child.process_id();
    *s.controls.lock().expect("controls") = Some(Controls {
        master: pair.master,
        sender,
        killer: child.clone_killer(),
    });
    s.update(|r| {
        r.state = State::Running;
        r.pid = pid;
    });
    drop(lifecycle);
    std::thread::Builder::new()
        .name("reach-pty-exit".into())
        .spawn(move || {
            let result = child.wait();
            s.controls.lock().expect("controls").take();
            s.update(|r| {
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
        })?;
    Ok(())
}

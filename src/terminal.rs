//! Persistent PTYs are resources, not command tasks and not MCP transport sessions.
use crate::{
    error::{Code, Failure, Result},
    files::hash,
    operation::{Limit, Number, Wait},
    terminal_output::{Output, Screen, Stream},
    util::{is_false, lock_or_recover},
};
use portable_pty::{CommandBuilder, MasterPty, PtySize};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
enum KeyAction {
    Key(Key),
    Ctrl(u8),
    Alt(u8),
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct NormalizedInput {
    text: Option<String>,
    paste: bool,
    key: Option<KeyAction>,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InputArgs {
    pub terminal_id: Uuid,
    /// Literal text to write to the PTY. Can be combined with `key`; when both are provided, `text` is written first followed by `key` in a single write.
    #[serde(default)]
    pub text: Option<String>,
    /// Wrap `text` in bracketed paste when supported (only valid with `text`).
    #[serde(default)]
    pub paste: bool,
    /// Named key or modifier combo (e.g. `enter`, `esc`, `tab`, `shift+tab`, `up`, `ctrl+c`, `alt+b`, `f1`..`f12`). Can be combined with `text`; when both are provided, `text` is written first followed by `key` in a single write.
    #[serde(default)]
    pub key: Option<String>,
    pub input_id: Option<Uuid>,
}

fn parse_key(raw: &str) -> Result<KeyAction> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Failure::invalid("key must not be empty"));
    }
    if trimmed.len() >= 4
        && trimmed.as_bytes()[..3].eq_ignore_ascii_case(b"alt")
        && matches!(trimmed.as_bytes()[3], b'+' | b'_')
    {
        let bytes = &trimmed.as_bytes()[4..];
        if bytes.len() == 1 && bytes[0].is_ascii_graphic() {
            return Ok(KeyAction::Alt(bytes[0]));
        }
        return Err(Failure::invalid(
            "alt key must be a single printable ASCII character",
        ));
    }
    let s = trimmed.to_ascii_lowercase();
    let mapped = match s.as_str() {
        "enter" | "return" | "cr" => Some(KeyAction::Key(Key::Enter)),
        "tab" => Some(KeyAction::Key(Key::Tab)),
        "shift+tab" | "shift_tab" | "backtab" => Some(KeyAction::Key(Key::ShiftTab)),
        "space" => Some(KeyAction::Key(Key::Space)),
        "backspace" | "bs" => Some(KeyAction::Key(Key::Backspace)),
        "esc" | "escape" => Some(KeyAction::Key(Key::Escape)),
        "up" => Some(KeyAction::Key(Key::Up)),
        "down" => Some(KeyAction::Key(Key::Down)),
        "left" => Some(KeyAction::Key(Key::Left)),
        "right" => Some(KeyAction::Key(Key::Right)),
        "home" => Some(KeyAction::Key(Key::Home)),
        "end" => Some(KeyAction::Key(Key::End)),
        "delete" | "del" => Some(KeyAction::Key(Key::Delete)),
        "pageup" | "page_up" | "pgup" => Some(KeyAction::Key(Key::PageUp)),
        "pagedown" | "page_down" | "pgdn" => Some(KeyAction::Key(Key::PageDown)),
        "f1" => Some(KeyAction::Key(Key::F1)),
        "f2" => Some(KeyAction::Key(Key::F2)),
        "f3" => Some(KeyAction::Key(Key::F3)),
        "f4" => Some(KeyAction::Key(Key::F4)),
        "f5" => Some(KeyAction::Key(Key::F5)),
        "f6" => Some(KeyAction::Key(Key::F6)),
        "f7" => Some(KeyAction::Key(Key::F7)),
        "f8" => Some(KeyAction::Key(Key::F8)),
        "f9" => Some(KeyAction::Key(Key::F9)),
        "f10" => Some(KeyAction::Key(Key::F10)),
        "f11" => Some(KeyAction::Key(Key::F11)),
        "f12" => Some(KeyAction::Key(Key::F12)),
        _ => None,
    };
    if let Some(hit) = mapped {
        return Ok(hit);
    }
    if let Some(rest) = s.strip_prefix("ctrl+").or_else(|| s.strip_prefix("ctrl_")) {
        let bytes = rest.as_bytes();
        if bytes.len() == 1 && bytes[0].is_ascii_lowercase() {
            return Ok(KeyAction::Ctrl(bytes[0]));
        }
        return Err(Failure::invalid(
            "ctrl key must be a single ASCII letter (a-z)",
        ));
    }
    Err(Failure::invalid(format!("Unknown terminal key: {raw}")))
}

impl InputArgs {
    fn normalize(&self) -> Result<NormalizedInput> {
        match (&self.text, &self.key) {
            (None, None) => Err(Failure::invalid("Provide either `text` or `key`")),
            (None, Some(_)) if self.paste => Err(Failure::invalid(
                "`paste: true` is only allowed with `text`",
            )),
            (text, key) => Ok(NormalizedInput {
                text: text.clone(),
                paste: self.paste,
                key: key.as_deref().map(parse_key).transpose()?,
            }),
        }
    }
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
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Running => "running",
            Self::Closing => "closing",
            Self::Exited => "exited",
            Self::Closed => "closed",
            Self::IdleExpired => "idle_expired",
            Self::Interrupted => "interrupted",
        }
    }
    fn active(self) -> bool {
        matches!(self, Self::Starting | Self::Running | Self::Closing)
    }
}
#[derive(Debug, Clone)]
pub struct Record {
    pub terminal_id: Uuid,
    pub owner: String,
    pub cwd: PathBuf,
    pub program: String,
    pub pid: Option<u32>,
    pub state: State,
    pub rows: u16,
    pub cols: u16,
    pub created_ms: u64,
    pub last_client_ms: u64,
    pub ended_ms: Option<u64>,
    pub exit_code: Option<u32>,
    pub output_closed: bool,
    pub output_expired: bool,
    pub error: Option<Failure>,
    pub fingerprint: String,
    pub close_reason: Option<State>,
    pub caller_id: bool,
}
impl Serialize for Record {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct WireRecord<'a> {
            terminal_id: Uuid,
            cwd: &'a Path,
            program: &'a str,
            state: State,
            rows: u16,
            cols: u16,
            #[serde(skip_serializing_if = "Option::is_none")]
            exit_code: Option<u32>,
            #[serde(skip_serializing_if = "Option::is_none")]
            error: Option<&'a Failure>,
        }
        WireRecord {
            terminal_id: self.terminal_id,
            cwd: &self.cwd,
            program: &self.program,
            state: self.state,
            rows: self.rows,
            cols: self.cols,
            exit_code: self.exit_code,
            error: self.error.as_ref(),
        }
        .serialize(serializer)
    }
}
#[derive(Serialize, Deserialize)]
struct StoredRecord {
    terminal_id: Uuid,
    owner: String,
    cwd: PathBuf,
    program: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pid: Option<u32>,
    state: State,
    rows: u16,
    cols: u16,
    created_ms: u64,
    last_client_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ended_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    exit_code: Option<u32>,
    #[serde(default, skip_serializing_if = "is_false")]
    output_closed: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    output_expired: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<Failure>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    close_reason: Option<State>,
    #[serde(default, skip_serializing_if = "is_false")]
    caller_id: bool,
}
impl From<&Record> for StoredRecord {
    fn from(r: &Record) -> Self {
        Self {
            terminal_id: r.terminal_id,
            owner: r.owner.clone(),
            cwd: r.cwd.clone(),
            program: r.program.clone(),
            pid: r.pid,
            state: r.state,
            rows: r.rows,
            cols: r.cols,
            created_ms: r.created_ms,
            last_client_ms: r.last_client_ms,
            ended_ms: r.ended_ms,
            exit_code: r.exit_code,
            output_closed: r.output_closed,
            output_expired: r.output_expired,
            error: r.error.clone(),
            close_reason: r.close_reason,
            caller_id: r.caller_id,
        }
    }
}
impl StoredRecord {
    fn into_record(self, fingerprint: String) -> Record {
        Record {
            terminal_id: self.terminal_id,
            owner: self.owner,
            cwd: self.cwd,
            program: self.program,
            pid: self.pid,
            state: self.state,
            rows: self.rows,
            cols: self.cols,
            created_ms: self.created_ms,
            last_client_ms: self.last_client_ms,
            ended_ms: self.ended_ms,
            exit_code: self.exit_code,
            output_closed: self.output_closed,
            output_expired: self.output_expired,
            error: self.error,
            fingerprint,
            close_reason: self.close_reason,
            caller_id: self.caller_id,
        }
    }
}
// Record's durable representation must include internal state & fingerprint, while wire responses omit them.
#[derive(Serialize, Deserialize)]
struct Stored {
    record: StoredRecord,
    fingerprint: String,
}
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Delivery {
    Queued,
    Written,
    Unknown,
}
impl Delivery {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Written => "written",
            Self::Unknown => "unknown",
        }
    }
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
const USER_INPUT_CAPACITY: usize = 32;
const RESPONSE_CAPACITY: usize = 32;
const MAX_EXPIRED_EPHEMERAL: usize = 512;

struct InputQueueState {
    user: VecDeque<(Vec<u8>, Arc<Sent>)>,
    responses: VecDeque<Vec<u8>>,
    closed: bool,
}
struct InputQueue {
    state: Mutex<InputQueueState>,
    ready: Condvar,
}
impl InputQueue {
    fn close_and_drain(&self) {
        let pending: Vec<Arc<Sent>> = {
            let mut q = lock_or_recover(&self.state);
            q.closed = true;
            q.responses.clear();
            self.ready.notify_all();
            q.user.drain(..).map(|(_, sent)| sent).collect()
        };
        for sent in pending {
            let mut delivery = lock_or_recover(&sent.delivery);
            if matches!(delivery.0, Delivery::Queued) {
                *delivery = (
                    Delivery::Unknown,
                    Some(Failure::new(
                        Code::Interrupted,
                        "Terminal closed before input could be written",
                        "Inspect the final screen; input may have been partly delivered and must not be blindly resent.",
                    )),
                );
                sent.changed.notify_waiters();
            }
        }
    }
}
enum TrySendInputError {
    Full,
    Disconnected,
}
struct InputSender(Arc<InputQueue>);
impl InputSender {
    fn try_send(
        &self,
        bytes: Vec<u8>,
        sent: Arc<Sent>,
    ) -> std::result::Result<(), TrySendInputError> {
        let mut q = lock_or_recover(&self.0.state);
        if q.closed {
            return Err(TrySendInputError::Disconnected);
        }
        if q.user.len() >= USER_INPUT_CAPACITY {
            return Err(TrySendInputError::Full);
        }
        q.user.push_back((bytes, sent));
        self.0.ready.notify_one();
        Ok(())
    }
}
impl Drop for InputSender {
    fn drop(&mut self) {
        self.0.close_and_drain();
    }
}
struct ResponseSender(Arc<InputQueue>);
impl ResponseSender {
    fn try_send(&self, bytes: Vec<u8>) -> bool {
        let mut q = lock_or_recover(&self.0.state);
        if q.closed || q.responses.len() >= RESPONSE_CAPACITY {
            return false;
        }
        q.responses.push_back(bytes);
        self.0.ready.notify_one();
        true
    }
}
enum Message {
    Input(Vec<u8>, Arc<Sent>),
    Response(Vec<u8>),
}
struct InputReceiver(Arc<InputQueue>);
impl InputReceiver {
    fn recv(&self) -> Option<Message> {
        let mut q = lock_or_recover(&self.0.state);
        loop {
            if q.closed {
                return None;
            }
            if let Some((b, s)) = q.user.pop_front() {
                return Some(Message::Input(b, s));
            }
            if let Some(b) = q.responses.pop_front() {
                return Some(Message::Response(b));
            }
            q = self.0.ready.wait(q).unwrap_or_else(|e| {
                self.0.state.clear_poison();
                e.into_inner()
            });
        }
    }
}
impl Drop for InputReceiver {
    fn drop(&mut self) {
        self.0.close_and_drain();
    }
}
fn input_channel() -> (InputSender, ResponseSender, InputReceiver) {
    let queue = Arc::new(InputQueue {
        state: Mutex::new(InputQueueState {
            user: VecDeque::new(),
            responses: VecDeque::new(),
            closed: false,
        }),
        ready: Condvar::new(),
    });
    (
        InputSender(queue.clone()),
        ResponseSender(queue.clone()),
        InputReceiver(queue),
    )
}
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
struct Controls {
    sender: InputSender,
    master: Box<dyn MasterPty + Send>,
    killer: Box<dyn portable_pty::ChildKiller + Send + Sync>,
    #[cfg(not(windows))]
    fg_pgid: Arc<std::sync::atomic::AtomicI32>,
}
impl Controls {
    fn refresh_fg_pgid(&self) {
        #[cfg(not(windows))]
        if let Some(fg) = self.master.process_group_leader() {
            self.fg_pgid.store(fg as std::ffi::c_int, Ordering::Release);
        }
    }
}
struct Session {
    record: Mutex<Record>,
    save_lock: Mutex<()>,
    reclaimed: AtomicBool,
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
    sweep_lock: Mutex<()>,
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
            record: StoredRecord::from(r),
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
    fn new(root: PathBuf, record: Record, output: Option<Output>) -> Arc<Self> {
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
    fn touch(&self) {
        lock_or_recover(&self.record).last_client_ms = now();
    }
    /// Mutate in-memory state briefly under `record`, release `record` before disk `fsync`,
    /// and serialize disk writes with `save_lock` so readers never block on storage I/O.
    fn update(&self, f: impl FnOnce(&mut Record)) {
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
            let mut r = stored.record.into_record(stored.fingerprint);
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
            cwd: crate::policy::clean_path(cwd),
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
#[derive(Debug, Serialize)]
pub struct Backend {
    pub implementation: String,
    pub available: bool,
    pub alternate_screen: bool,
    pub process_tree_owned_before_start: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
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
fn encode(input: &NormalizedInput, s: &Session) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    if let Some(text) = &input.text {
        if input.paste && text.contains("\x1b[201~") {
            return Err(Failure::invalid(
                "Bracketed paste text must not contain paste-end sequence",
            ));
        }
        let bracketed = input.paste
            && lock_or_recover(&s.output)
                .as_ref()
                .is_some_and(|o| o.bracketed_paste());
        if bracketed {
            out.extend_from_slice(b"\x1b[200~");
            out.extend_from_slice(text.as_bytes());
            out.extend_from_slice(b"\x1b[201~");
        } else {
            out.extend_from_slice(text.as_bytes());
        }
    }
    if let Some(key) = &input.key {
        match key {
            KeyAction::Ctrl(letter) => out.push((*letter - b'a') + 1),
            KeyAction::Alt(ch) => out.extend_from_slice(&[0x1b, *ch]),
            KeyAction::Key(key) => {
                let application_cursor = matches!(
                    key,
                    Key::Up | Key::Down | Key::Right | Key::Left | Key::Home | Key::End
                ) && lock_or_recover(&s.output)
                    .as_ref()
                    .is_some_and(|o| o.application_cursor());
                let bytes: &[u8] = match key {
                    Key::Up if application_cursor => b"\x1bOA",
                    Key::Down if application_cursor => b"\x1bOB",
                    Key::Right if application_cursor => b"\x1bOC",
                    Key::Left if application_cursor => b"\x1bOD",
                    Key::Home if application_cursor => b"\x1bOH",
                    Key::End if application_cursor => b"\x1bOF",
                    Key::Enter => b"\r",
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
                };
                out.extend_from_slice(bytes);
            }
        }
    }
    if out.len() > 8192 {
        return Err(Failure::invalid("Terminal input exceeds 8 KiB"));
    }
    Ok(out)
}
fn lookup_input(
    inputs: &HashMap<Uuid, Arc<Sent>>,
    id: Uuid,
    fingerprint: &str,
) -> Result<Option<Arc<Sent>>> {
    let Some(sent) = inputs.get(&id) else {
        return Ok(None);
    };
    if sent.fingerprint != fingerprint {
        return Err(Failure::conflict("input_id belongs to different bytes"));
    }
    Ok(Some(sent.clone()))
}
fn resolve_or_enqueue_input(
    s: &Session,
    explicit_id: Option<Uuid>,
    fingerprint: String,
    bytes: Vec<u8>,
) -> Result<Arc<Sent>> {
    let inputs = explicit_id.map(|_| lock_or_recover(&s.inputs));
    if let (Some(id), Some(ledger)) = (explicit_id, inputs.as_deref()) {
        if let Some(sent) = lookup_input(ledger, id, &fingerprint)? {
            return Ok(sent);
        }
        if ledger.len() >= 4096 {
            return Err(Failure::new(
                Code::CapacityExceeded,
                "Terminal input retry ledger reached 4096 entries",
                "Open a new terminal when safe; previous input identities are not forgotten.",
            ));
        }
    }
    let r = lock_or_recover(&s.record);
    if r.output_expired {
        return Err(Failure::new(
            Code::OutputExpired,
            "Terminal output expired or executor restarted",
            "Open a new terminal; expired terminals cannot accept input.",
        ));
    }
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
    let controls = lock_or_recover(&s.controls);
    let c = controls.as_ref().ok_or_else(|| {
        Failure::new(Code::InvalidState, "Terminal is closing", "Read its state.")
    })?;
    c.sender
        .try_send(bytes, sent.clone())
        .map_err(|err| match err {
            TrySendInputError::Full => Failure::new(
                Code::CapacityExceeded,
                "Terminal input queue is full",
                "Read terminal state and retry later with the same input_id; this call was not queued.",
            ),
            TrySendInputError::Disconnected => Failure::new(
                Code::InvalidState,
                "Terminal is closing",
                "Read terminal state; input was not queued.",
            ),
        })?;
    if let (Some(id), Some(mut ledger)) = (explicit_id, inputs) {
        ledger.insert(id, sent.clone());
    }
    Ok(sent)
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

#[cfg(test)]
mod unit_tests {
    use super::*;

    fn dummy_record(
        terminal_id: Uuid,
        owner: &str,
        cwd: &Path,
        state: State,
        ts: u64,
        fingerprint: impl Into<String>,
    ) -> Record {
        Record {
            terminal_id,
            owner: owner.into(),
            cwd: cwd.to_path_buf(),
            program: "bash".into(),
            pid: None,
            state,
            rows: 24,
            cols: 80,
            created_ms: ts,
            last_client_ms: ts,
            ended_ms: None,
            exit_code: None,
            output_closed: false,
            output_expired: false,
            error: None,
            fingerprint: fingerprint.into(),
            close_reason: None,
            caller_id: false,
        }
    }

    fn dummy_session(root: &Path, record: Record) -> Arc<Session> {
        Session::new(root.to_path_buf(), record, Some(Output::new(24, 80, 4096)))
    }

    #[test]
    fn input_channel_decouples_responses_from_user_input_and_detects_disconnect() {
        let (sender, responses, receiver) = input_channel();
        // Saturate the response queue; user Ctrl+C must still enqueue and be prioritized first.
        for _ in 0..RESPONSE_CAPACITY {
            assert!(responses.try_send(b"\x1b[0n".to_vec()));
        }
        assert!(!responses.try_send(b"\x1b[0n".to_vec()));
        let sent = Arc::new(Sent {
            fingerprint: "fp".into(),
            delivery: Mutex::new((Delivery::Queued, None)),
            changed: Notify::new(),
        });
        assert!(sender.try_send(b"\x03".to_vec(), sent).is_ok());
        match receiver.recv() {
            Some(Message::Input(b, _)) => assert_eq!(b, b"\x03"),
            _ => panic!("expected prioritized user input"),
        }
        drop(receiver);
        let sent2 = Arc::new(Sent {
            fingerprint: "fp2".into(),
            delivery: Mutex::new((Delivery::Queued, None)),
            changed: Notify::new(),
        });
        assert!(matches!(
            sender.try_send(b"x".to_vec(), sent2),
            Err(TrySendInputError::Disconnected)
        ));
    }

    #[test]
    fn normalized_input_aliases_and_validation() {
        let tid = Uuid::new_v4();
        let a: InputArgs = serde_json::from_value(serde_json::json!({
            "terminal_id": tid,
            "key": "ctrl+c"
        }))
        .unwrap();
        let b: InputArgs = serde_json::from_value(serde_json::json!({
            "terminal_id": tid,
            "key": "CTRL_C"
        }))
        .unwrap();
        let na = a.normalize().unwrap();
        let nb = b.normalize().unwrap();
        assert_eq!(na, nb);
        assert_eq!(
            na,
            NormalizedInput {
                text: None,
                paste: false,
                key: Some(KeyAction::Ctrl(b'c')),
            }
        );
        assert_eq!(
            serde_json::to_vec(&na).unwrap(),
            serde_json::to_vec(&nb).unwrap()
        );

        for (lhs, rhs) in [
            ("esc", "ESCAPE"),
            ("shift+tab", "Shift_Tab"),
            ("pageup", "page_up"),
            ("pagedown", "PAGE_DOWN"),
            ("alt+x", "ALT_x"),
            ("alt+X", "ALT_X"),
        ] {
            let la: InputArgs = serde_json::from_value(serde_json::json!({
                "terminal_id": tid,
                "key": lhs
            }))
            .unwrap();
            let ra: InputArgs = serde_json::from_value(serde_json::json!({
                "terminal_id": tid,
                "key": rhs
            }))
            .unwrap();
            assert_eq!(
                la.normalize().unwrap(),
                ra.normalize().unwrap(),
                "{lhs} vs {rhs}"
            );
        }
        assert_eq!(parse_key("alt+X").unwrap(), KeyAction::Alt(b'X'));
        assert_eq!(parse_key("alt+x").unwrap(), KeyAction::Alt(b'x'));
        assert_ne!(parse_key("alt+X").unwrap(), parse_key("alt+x").unwrap());

        // Combined text + key normalizes identically across key aliases
        let combo_a: InputArgs = serde_json::from_value(serde_json::json!({
            "terminal_id": tid,
            "text": "abc",
            "key": "ctrl+c"
        }))
        .unwrap();
        let combo_b: InputArgs = serde_json::from_value(serde_json::json!({
            "terminal_id": tid,
            "text": "abc",
            "key": "ctrl_c"
        }))
        .unwrap();
        let nca = combo_a.normalize().unwrap();
        let ncb = combo_b.normalize().unwrap();
        assert_eq!(nca, ncb);
        assert_eq!(
            nca,
            NormalizedInput {
                text: Some("abc".into()),
                paste: false,
                key: Some(KeyAction::Ctrl(b'c')),
            }
        );
        assert_eq!(
            serde_json::to_vec(&nca).unwrap(),
            serde_json::to_vec(&ncb).unwrap()
        );

        // Reject neither text nor key, and paste: true with key only
        for bad in [
            serde_json::json!({"terminal_id": tid}),
            serde_json::json!({"terminal_id": tid, "key": "enter", "paste": true}),
        ] {
            let args: InputArgs = serde_json::from_value(bad).unwrap();
            assert!(args.normalize().is_err());
        }
    }

    #[test]
    fn bracketed_paste_rejects_paste_end_escape() {
        let dir = tempfile::tempdir().unwrap();
        let rec = dummy_record(Uuid::new_v4(), "a", dir.path(), State::Running, 1, "fp");
        let s = dummy_session(dir.path(), rec);
        let err = encode(
            &NormalizedInput {
                text: Some("hello\x1b[201~evil".into()),
                paste: true,
                key: None,
            },
            &s,
        )
        .unwrap_err();
        assert_eq!(err.code, Code::InvalidArguments);
        let err_with_key = encode(
            &NormalizedInput {
                text: Some("hello\x1b[201~evil".into()),
                paste: true,
                key: Some(KeyAction::Key(Key::Enter)),
            },
            &s,
        )
        .unwrap_err();
        assert_eq!(err_with_key.code, Code::InvalidArguments);
    }

    #[test]
    fn combined_text_and_key_encoding_and_size_limit() {
        let dir = tempfile::tempdir().unwrap();
        let rec = dummy_record(Uuid::new_v4(), "a", dir.path(), State::Running, 1, "fp");
        let s = dummy_session(dir.path(), rec);
        let tid = Uuid::new_v4();

        let sql: InputArgs = serde_json::from_value(serde_json::json!({
            "terminal_id": tid,
            "text": "SELECT 1;",
            "key": "enter"
        }))
        .unwrap();
        assert_eq!(
            encode(&sql.normalize().unwrap(), &s).unwrap(),
            b"SELECT 1;\r"
        );

        // Enable bracketed paste mode on the session output VT screen.
        if let Some(o) = lock_or_recover(&s.output).as_mut() {
            o.push(b"\x1b[?2004h");
        }
        let pasted: InputArgs = serde_json::from_value(serde_json::json!({
            "terminal_id": tid,
            "text": "hello",
            "paste": true,
            "key": "enter"
        }))
        .unwrap();
        assert_eq!(
            encode(&pasted.normalize().unwrap(), &s).unwrap(),
            b"\x1b[200~hello\x1b[201~\r"
        );

        // Exact 8 KiB passes; text + key exceeding 8 KiB is rejected.
        let exact = NormalizedInput {
            text: Some("a".repeat(8191)),
            paste: false,
            key: Some(KeyAction::Key(Key::Enter)),
        };
        assert_eq!(encode(&exact, &s).unwrap().len(), 8192);

        let too_big = NormalizedInput {
            text: Some("a".repeat(8192)),
            paste: false,
            key: Some(KeyAction::Key(Key::Enter)),
        };
        let err = encode(&too_big, &s).unwrap_err();
        assert_eq!(err.code, Code::InvalidArguments);

        // With bracketed paste enabled (\x1b[?2004h), the 12-byte wrapper
        // (\x1b[200~ + \x1b[201~) counts toward the 8 KiB limit.
        let pasted_exact = NormalizedInput {
            text: Some("a".repeat(8179)),
            paste: true,
            key: Some(KeyAction::Key(Key::Enter)),
        };
        assert_eq!(encode(&pasted_exact, &s).unwrap().len(), 8192);

        let pasted_too_big = NormalizedInput {
            text: Some("a".repeat(8180)),
            paste: true,
            key: Some(KeyAction::Key(Key::Enter)),
        };
        let err = encode(&pasted_too_big, &s).unwrap_err();
        assert_eq!(err.code, Code::InvalidArguments);

        // Empty text combined with key is valid and encodes to the key sequence alone.
        let empty_text_with_key: InputArgs = serde_json::from_value(serde_json::json!({
            "terminal_id": tid,
            "text": "",
            "key": "enter"
        }))
        .unwrap();
        assert_eq!(
            encode(&empty_text_with_key.normalize().unwrap(), &s).unwrap(),
            b"\r"
        );
    }

    #[test]
    fn sweep_reclaims_expired_ephemeral_records_and_waits_for_output_closed() {
        let dir = tempfile::tempdir().unwrap();
        let m = Terminals::with_limits(
            dir.path(),
            Limits {
                retention: Duration::from_millis(1),
                retained: 1,
                ..Default::default()
            },
        )
        .unwrap();

        // 1. Exited session with output_closed == false must NOT expire output yet.
        let open_id = Uuid::new_v4();
        let mut open_rec = dummy_record(open_id, "a", dir.path(), State::Exited, 1, "open");
        open_rec.ended_ms = Some(1);
        open_rec.exit_code = Some(0);
        lock_or_recover(&m.sessions).insert(open_id, dummy_session(&m.root, open_rec));

        // 2. Caller-provided operation_id expired session must be preserved.
        let caller_uuid = Uuid::new_v4();
        let mut caller_rec = dummy_record(caller_uuid, "a", dir.path(), State::Closed, 1, "caller");
        caller_rec.ended_ms = Some(1);
        caller_rec.exit_code = Some(0);
        caller_rec.output_closed = true;
        caller_rec.output_expired = true;
        caller_rec.caller_id = true;
        save(&m.root, &caller_rec).unwrap();
        lock_or_recover(&m.sessions).insert(caller_uuid, dummy_session(&m.root, caller_rec));

        // 3. Insert MAX_EXPIRED_EPHEMERAL + 10 expired ephemeral sessions.
        let mut eph_ids = Vec::new();
        for i in 0..(MAX_EXPIRED_EPHEMERAL + 10) {
            let id = Uuid::new_v4();
            eph_ids.push(id);
            let mut rec = dummy_record(
                id,
                "a",
                dir.path(),
                State::Closed,
                (i + 2) as u64,
                format!("eph-{i}"),
            );
            rec.ended_ms = Some((i + 2) as u64);
            rec.exit_code = Some(0);
            rec.output_closed = true;
            rec.output_expired = true;
            lock_or_recover(&m.sessions).insert(id, dummy_session(&m.root, rec));
        }

        m.sweep();
        let sessions = lock_or_recover(&m.sessions);
        assert!(!lock_or_recover(&sessions.get(&open_id).unwrap().record).output_expired);
        assert!(sessions.contains_key(&caller_uuid));
        // Oldest 10 ephemeral sessions must have been reclaimed.
        assert_eq!(sessions.len(), MAX_EXPIRED_EPHEMERAL + 2);
        assert!(!sessions.contains_key(&eph_ids[0]));
        assert!(sessions.contains_key(eph_ids.last().unwrap()));
    }

    #[test]
    fn reclaimed_session_update_never_resurrects_deleted_json() {
        let dir = tempfile::tempdir().unwrap();
        let m = Terminals::with_limits(
            dir.path(),
            Limits {
                retention: Duration::from_millis(1),
                retained: 1,
                ..Default::default()
            },
        )
        .unwrap();

        let mut victims = Vec::new();
        for idx in 0..(MAX_EXPIRED_EPHEMERAL + 3) {
            let id = Uuid::new_v4();
            let mut rec = dummy_record(
                id,
                "a",
                dir.path(),
                State::Exited,
                10 + idx as u64,
                format!("reclaim-{idx}"),
            );
            rec.ended_ms = Some(10 + idx as u64);
            rec.exit_code = Some(0);
            rec.output_closed = true;
            rec.output_expired = true;
            save(&m.root, &rec).unwrap();
            let s = dummy_session(&m.root, rec);
            victims.push((id, s.clone()));
            lock_or_recover(&m.sessions).insert(id, s);
        }

        m.sweep();
        let (reclaimed_id, reclaimed_session) = &victims[0];
        let json_path = m.root.join(format!("{reclaimed_id}.json"));
        assert!(!json_path.exists(), "reclaimed json must be deleted");
        assert!(reclaimed_session.reclaimed.load(Ordering::Acquire));

        // Late background update on the reclaimed Session must NOT recreate the deleted json file.
        reclaimed_session.update(|r| r.output_closed = true);
        assert!(
            !json_path.exists(),
            "Session::update resurrected deleted json for reclaimed terminal"
        );
    }

    #[cfg(not(windows))]
    #[tokio::test]
    async fn unix_pty_kill_escalates_for_sighup_sigterm_ignoring_child_without_esrch_error() {
        let dir = tempfile::tempdir().unwrap();
        let m = Terminals::open(dir.path()).unwrap();
        let rec = m
            .create(
                "alice",
                dir.path(),
                OpenArgs {
                    cwd: None,
                    program: Some("bash".into()),
                    args: vec!["-c".into(), "trap '' HUP TERM; echo READY; sleep 30".into()],
                    env: BTreeMap::new(),
                    rows: None,
                    cols: None,
                    operation_id: None,
                },
            )
            .unwrap();
        let id = rec.terminal_id;

        // Wait until the trap is active and READY is printed.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let receipt = m
                .read(
                    "alice",
                    serde_json::from_value(serde_json::json!({
                        "terminal_id": id,
                        "view": "screen",
                        "wait_seconds": 1
                    }))
                    .unwrap(),
                )
                .await
                .unwrap();
            if receipt
                .screen
                .as_ref()
                .is_some_and(|sc| sc.lines.iter().any(|l| l.contains("READY")))
            {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for READY"
            );
        }

        m.close("alice", id).unwrap();

        // Child ignores HUP & TERM -> killer must escalate to SIGKILL after grace period
        // and reach-pty-exit must finish cleanly with no ESRCH error.
        let close_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let receipt = m
                .read(
                    "alice",
                    serde_json::from_value(serde_json::json!({
                        "terminal_id": id,
                        "view": "screen",
                        "wait_seconds": 1
                    }))
                    .unwrap(),
                )
                .await
                .unwrap();
            if !receipt.terminal.state.active() {
                assert_eq!(receipt.terminal.state, State::Closed);
                assert!(
                    receipt.terminal.error.is_none(),
                    "unexpected error on closed PTY: {:?}",
                    receipt.terminal.error
                );
                break;
            }
            assert!(
                tokio::time::Instant::now() < close_deadline,
                "SIGHUP/SIGTERM-ignoring PTY child was not killed in time"
            );
        }
    }

    #[tokio::test]
    async fn terminal_read_cancellable_exits_promptly_on_ct_cancel() {
        let dir = tempfile::tempdir().unwrap();
        let m = Terminals::open(dir.path()).unwrap();
        let id = Uuid::new_v4();
        let rec = dummy_record(id, "alice", dir.path(), State::Running, now(), "ct-read");
        lock_or_recover(&m.sessions).insert(id, dummy_session(&m.root, rec));

        let ct = CancellationToken::new();
        let trigger = ct.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            trigger.cancel();
        });
        let started = std::time::Instant::now();
        let receipt = m
            .read_cancellable(
                "alice",
                serde_json::from_value(serde_json::json!({
                    "terminal_id": id,
                    "cursor": 0,
                    "view": "stream",
                    "wait_seconds": 300
                }))
                .unwrap(),
                Some(&ct),
            )
            .await
            .unwrap();
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(receipt.terminal.terminal_id, id);
    }
    #[test]
    fn ephemeral_inputs_exceeding_4096_do_not_exhaust_retry_ledger() {
        let dir = tempfile::tempdir().unwrap();
        let id = Uuid::new_v4();
        let rec = dummy_record(
            id,
            "alice",
            dir.path(),
            State::Running,
            now(),
            "long-session",
        );
        let s = dummy_session(dir.path(), rec);
        let (sender, _responses, receiver) = input_channel();
        struct NoopMaster;
        impl MasterPty for NoopMaster {
            fn resize(&self, _size: PtySize) -> anyhow::Result<()> {
                Ok(())
            }
            fn get_size(&self) -> anyhow::Result<PtySize> {
                Ok(size(24, 80))
            }
            fn try_clone_reader(&self) -> anyhow::Result<Box<dyn Read + Send>> {
                anyhow::bail!("unused")
            }
            fn take_writer(&self) -> anyhow::Result<Box<dyn Write + Send>> {
                anyhow::bail!("unused")
            }
            #[cfg(unix)]
            fn process_group_leader(&self) -> Option<std::ffi::c_int> {
                None
            }
            #[cfg(unix)]
            fn as_raw_fd(&self) -> Option<std::os::unix::io::RawFd> {
                None
            }
            #[cfg(unix)]
            fn tty_name(&self) -> Option<PathBuf> {
                None
            }
        }
        #[derive(Debug)]
        struct NoopKiller;
        impl portable_pty::ChildKiller for NoopKiller {
            fn kill(&mut self) -> std::io::Result<()> {
                Ok(())
            }
            fn clone_killer(&self) -> Box<dyn portable_pty::ChildKiller + Send + Sync> {
                Box::new(NoopKiller)
            }
        }
        *lock_or_recover(&s.controls) = Some(Controls {
            sender,
            master: Box::new(NoopMaster),
            killer: Box::new(NoopKiller),
            #[cfg(not(windows))]
            fg_pgid: Arc::new(std::sync::atomic::AtomicI32::new(0)),
        });

        // Send 4100 ephemeral inputs (explicit_id = None): must never hit CapacityExceeded or grow s.inputs.
        for i in 0..4100usize {
            let sent =
                resolve_or_enqueue_input(&s, None, format!("fp-{i}"), b"a".to_vec()).unwrap();
            let msg = receiver.recv().expect("queued input");
            assert!(matches!(
                msg,
                Message::Input(ref bytes, ref queued) if bytes == b"a" && Arc::ptr_eq(queued, &sent)
            ));
        }
        assert_eq!(lock_or_recover(&s.inputs).len(), 0);

        // Explicit input_id still deduplicates and rejects conflicting fingerprints.
        let explicit = Uuid::new_v4();
        let first =
            resolve_or_enqueue_input(&s, Some(explicit), "fp-same".into(), b"x".to_vec()).unwrap();
        let replay =
            resolve_or_enqueue_input(&s, Some(explicit), "fp-same".into(), b"x".to_vec()).unwrap();
        assert!(Arc::ptr_eq(&first, &replay));
        assert_eq!(lock_or_recover(&s.inputs).len(), 1);
        let conflict =
            resolve_or_enqueue_input(&s, Some(explicit), "fp-other".into(), b"y".to_vec());
        assert_eq!(
            conflict.err().expect("expected conflict").code,
            Code::Conflict
        );

        lock_or_recover(&s.controls).take();
        drop(receiver);
    }

    #[cfg(not(windows))]
    #[tokio::test]
    async fn fast_exiting_command_transitions_to_exited_not_interrupted() {
        let dir = tempfile::tempdir().unwrap();
        let m = Terminals::open(dir.path()).unwrap();
        let rec = m
            .create(
                "alice",
                dir.path(),
                OpenArgs {
                    cwd: None,
                    program: Some("true".into()),
                    args: vec![],
                    env: BTreeMap::new(),
                    rows: None,
                    cols: None,
                    operation_id: None,
                },
            )
            .unwrap();
        let id = rec.terminal_id;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let receipt = m
                .read(
                    "alice",
                    serde_json::from_value(serde_json::json!({
                        "terminal_id": id,
                        "view": "screen",
                        "wait_seconds": 1
                    }))
                    .unwrap(),
                )
                .await
                .unwrap();
            if !receipt.terminal.state.active() {
                assert_eq!(receipt.terminal.state, State::Exited);
                assert_eq!(receipt.terminal.exit_code, Some(0));
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for fast-exiting command"
            );
        }
    }
}

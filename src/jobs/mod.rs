//! Durable task lifecycle, persistence, ownership, and ephemeral ledger reclamation.
mod output;
#[cfg(test)]
mod tests;

use crate::{
    changes,
    config::Durability,
    error::{Code, Failure, Result},
    operation::Kind,
    results::{CommandOutput, TaskOutput},
};
pub(crate) use output::trim_incomplete_utf8_tail;
pub use output::{
    Data, OutputEncoding, OutputPages, Page, PollReport, clean_terminal_noise, decode_text_bytes,
};
use output::{page, read_live_preview};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

#[derive(Serialize, Deserialize)]
struct RecordDelta {
    phase: Phase,
    finished_ms: Option<u64>,
}

struct Sha256Writer(Sha256);
impl Write for Sha256Writer {
    #[inline]
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }
    #[inline]
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn hash_json(val: &impl Serialize) -> Result<String> {
    let mut w = Sha256Writer(Sha256::new());
    serde_json::to_writer(&mut w, val).map_err(|e| Failure::invalid(e.to_string()))?;
    Ok(format!("{:x}", w.0.finalize()))
}

// One state definition generates durable phases, the finish-only type, and summary statuses.
macro_rules! lifecycle {
    ($($name:ident {$($field:ident:$ty:ty),*}),+ $(,)?)=>{
        #[derive(Debug,Clone,Copy,Serialize,Deserialize,PartialEq,Eq)]
        #[serde(rename_all="snake_case")] pub enum State {Queued,Running,$($name),+}
        #[derive(Debug,Clone,Serialize,Deserialize)]
        #[serde(tag="status",rename_all="snake_case")] pub enum Phase {Queued,Running,$($name{$($field:$ty),*}),+}
        #[derive(Debug,Clone)] pub enum Completion {$($name{$($field:$ty),*}),+}
        impl From<Completion> for Phase {fn from(c:Completion)->Self {match c {$(Completion::$name{$($field),*}=>Self::$name{$($field),*}),+}}}
        impl Phase {pub fn status(&self)->State {match self {Self::Queued=>State::Queued,Self::Running=>State::Running,$(Self::$name{..}=>State::$name),+}}}
    }
}
lifecycle! {
    Completed{result:TaskOutput},
    Failed{error:Failure,result:Option<TaskOutput>},
    Cancelled{result:Option<Box<CommandOutput>>,not_started:bool},
    TimedOut{result:Box<CommandOutput>},
    Interrupted{error:Failure},
    Unknown{error:Failure,result:Option<TaskOutput>},
    Expired{},
}
/// Wire status string for a task: Shell commands that ran to exit report `"exited"`,
/// while file mutations report `"completed"`.
pub fn wire_status(tool: Kind, state: State) -> &'static str {
    match (tool, state) {
        (Kind::Shell, State::Completed) => "exited",
        (_, State::Queued) => "queued",
        (_, State::Running) => "running",
        (_, State::Completed) => "completed",
        (_, State::Failed) => "failed",
        (_, State::Cancelled) => "cancelled",
        (_, State::TimedOut) => "timed_out",
        (_, State::Interrupted) => "interrupted",
        (_, State::Unknown) => "unknown",
        (_, State::Expired) => "expired",
    }
}
impl Completion {
    pub(crate) fn command_mut(&mut self) -> Option<&mut CommandOutput> {
        match self {
            Self::Completed {
                result: TaskOutput::Command(c),
            }
            | Self::Failed {
                result: Some(TaskOutput::Command(c)),
                ..
            }
            | Self::Cancelled {
                result: Some(c), ..
            }
            | Self::TimedOut { result: c } => Some(c.as_mut()),
            _ => None,
        }
    }
}
impl Phase {
    pub fn is_terminal(&self) -> bool {
        !matches!(self, Self::Queued | Self::Running)
    }
    pub fn is_failure(&self) -> bool {
        self.is_terminal() && !matches!(self, Self::Completed { .. })
    }
    pub fn command(&self) -> Option<&CommandOutput> {
        match self {
            Self::Completed {
                result: TaskOutput::Command(c),
            }
            | Self::Failed {
                result: Some(TaskOutput::Command(c)),
                ..
            }
            | Self::Cancelled {
                result: Some(c), ..
            }
            | Self::TimedOut { result: c } => Some(c.as_ref()),
            _ => None,
        }
    }
    pub(crate) fn command_mut(&mut self) -> Option<&mut CommandOutput> {
        match self {
            Self::Completed {
                result: TaskOutput::Command(c),
            }
            | Self::Failed {
                result: Some(TaskOutput::Command(c)),
                ..
            }
            | Self::Cancelled {
                result: Some(c), ..
            }
            | Self::TimedOut { result: c } => Some(c.as_mut()),
            _ => None,
        }
    }
}
fn default_true() -> bool {
    true
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Record {
    pub version: u8,
    pub owner: String,
    pub task_id: Uuid,
    pub tool: Kind,
    pub cwd: PathBuf,
    #[serde(flatten)]
    pub phase: Phase,
    pub submitted_ms: u64,
    pub finished_ms: Option<u64>,
    pub fingerprint: String,
    /// True when the caller explicitly provided `operation_id` (retains an immortal retry
    /// tombstone after expiration). False for server-generated ephemeral task IDs, which are
    /// cleanly reclaimed from disk and memory once expired so the ledger never bricks at 10,000.
    #[serde(default = "default_true")]
    pub caller_id: bool,
}
use crate::util::is_false;
/// Live non-persisted progress tail attached when returning a `running` Shell report,
/// eliminating blind `Tasks` -> `Poll` round-trips for long-running commands.
#[derive(Debug, Clone, Serialize)]
pub struct LivePreview {
    pub elapsed_ms: u64,
    pub stdout_bytes: u64,
    pub stderr_bytes: u64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub stdout_tail: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub stderr_tail: String,
}
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub task_id: Uuid,
    pub tool: Kind,
    pub cwd: PathBuf,
    #[serde(flatten)]
    pub phase: Phase,
    pub submitted_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finished_ms: Option<u64>,
    #[serde(skip_serializing_if = "is_false")]
    pub recovery_available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub live: Option<Box<LivePreview>>,
}
#[derive(Debug, Clone)]
pub struct Summary {
    pub task_id: Uuid,
    pub owner: String,
    pub tool: Kind,
    pub cwd: PathBuf,
    pub status: State,
    pub submitted_ms: u64,
    pub finished_ms: Option<u64>,
}
impl Serialize for Summary {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct WireSummary<'a> {
            task_id: Uuid,
            tool: Kind,
            cwd: &'a Path,
            status: &'static str,
        }
        WireSummary {
            task_id: self.task_id,
            tool: self.tool,
            cwd: &self.cwd,
            status: wire_status(self.tool, self.status),
        }
        .serialize(serializer)
    }
}
#[derive(Debug, Serialize)]
pub struct List {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cwd: Option<PathBuf>,
    pub tasks: Vec<Summary>,
    pub total: usize,
}
#[derive(Debug, Clone, Copy, Default)]
pub struct StreamStats {
    pub total: u64,
    pub stored: u64,
}
#[cfg(windows)]
pub struct Stdin {
    file: tokio::fs::File,
    raw_handle: usize,
}
#[cfg(windows)]
impl Stdin {
    pub(crate) fn from_std(pipe: std::fs::File) -> Self {
        use std::os::windows::io::AsRawHandle;
        let raw_handle = pipe.as_raw_handle() as usize;
        Self {
            file: tokio::fs::File::from_std(pipe),
            raw_handle,
        }
    }
    pub(crate) fn cancel_io(&self) {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn CancelIoEx(
                hfile: windows_sys::Win32::Foundation::HANDLE,
                lpoverlapped: *const std::ffi::c_void,
            ) -> i32;
        }
        unsafe {
            let _ = CancelIoEx(
                self.raw_handle as windows_sys::Win32::Foundation::HANDLE,
                std::ptr::null(),
            );
        }
    }
}
#[cfg(windows)]
impl Drop for Stdin {
    fn drop(&mut self) {
        self.cancel_io();
    }
}
#[cfg(not(windows))]
pub type Stdin = tokio::process::ChildStdin;

pub(crate) async fn write_stdin_with_deadline(
    stdin: &mut Stdin,
    bytes: &[u8],
    deadline: tokio::time::Instant,
) -> Result<()> {
    use tokio::io::AsyncWriteExt;
    #[cfg(windows)]
    let write_res = tokio::time::timeout_at(deadline, async {
        stdin.file.write_all(bytes).await?;
        stdin.file.flush().await
    })
    .await;
    #[cfg(not(windows))]
    let write_res = tokio::time::timeout_at(deadline, async {
        stdin.write_all(bytes).await?;
        stdin.flush().await
    })
    .await;
    match write_res {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(e.into()),
        Err(_) => {
            #[cfg(windows)]
            stdin.cancel_io();
            Err(Failure::new(
                Code::Io,
                "Pipe input timed out and may be partly delivered",
                "Inspect output before sending more input; do not blindly resend.",
            ))
        }
    }
}

pub struct Task {
    pub record: Mutex<Record>,
    pub cancel: CancellationToken,
    pub stdin: Arc<tokio::sync::Mutex<Option<Stdin>>>,
    pub changed: Notify,
    pub streams: Mutex<[Option<StreamStats>; 2]>,
    /// Seeded once at startup and set after a successful journal prepare, so reports
    /// never stat the recovery directory on the hot path.
    pub recovery: AtomicBool,
    /// Cached byte sizes for O(1) `cleanup_pass` accounting without per-task disk scans.
    pub log_bytes: AtomicU64,
    pub log_sizes_known: AtomicBool,
    pub recovery_bytes: AtomicU64,
    /// True once `finish()` Phase 2 (or startup recovery) has accounted this terminal task
    /// in `Registry`'s retained counters. Prevents `cleanup_pass()` / `recount_retained()`
    /// from racing with `finish()` between Phase 1 (disk persist) and Phase 2 (registry update).
    pub accounted: AtomicBool,
}

/// RAII guard that finishes an unfinished task with `Completion::Failed` on drop
/// (e.g. if a worker task panics or is aborted), preventing active-quota leaks.
#[allow(dead_code)]
pub(crate) struct ActiveTaskGuard {
    jobs: Arc<Jobs>,
    task: Option<Arc<Task>>,
}
#[allow(dead_code)]
impl ActiveTaskGuard {
    pub(crate) fn new(jobs: Arc<Jobs>, task: Arc<Task>) -> Self {
        Self {
            jobs,
            task: Some(task),
        }
    }
    pub(crate) fn disarm(&mut self) {
        self.task = None;
    }
}
impl Drop for ActiveTaskGuard {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            let terminal = task.record.lock().is_ok_and(|r| r.phase.is_terminal());
            if !terminal {
                self.jobs.finish(
                    &task,
                    Completion::Failed {
                        error: Failure::new(
                            Code::Internal,
                            "Task aborted unexpectedly before recording an outcome",
                            "Inspect files, logs, and Recover before retrying.",
                        ),
                        result: None,
                    },
                );
            }
        }
    }
}

#[derive(Clone)]
pub struct Limits {
    pub active: usize,
    pub per_owner: usize,
    pub workers: usize,
    pub ledger: usize,
    pub retained: usize,
    pub log_bytes: u64,
    pub recovery_bytes: u64,
    pub retention: Duration,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            active: 32,
            per_owner: 8,
            workers: 4,
            ledger: 10000,
            retained: 128,
            log_bytes: 256 * 1024 * 1024,
            recovery_bytes: 256 * 1024 * 1024,
            retention: Duration::from_secs(7 * 24 * 3600),
        }
    }
}
/// Compact tombstone for expired caller-provided `operation_id` tasks.
/// Avoids retaining per-task `CancellationToken`, `tokio::sync::Mutex`, `Notify`, and
/// stream locks across up to 10,000 permanent retry-ledger entries.
struct ExpiredTombstone {
    owner: String,
    tool: Kind,
    cwd: PathBuf,
    submitted_ms: u64,
    finished_ms: Option<u64>,
    fingerprint: String,
}
impl ExpiredTombstone {
    fn from_record(r: &Record) -> Self {
        Self {
            owner: r.owner.clone(),
            tool: r.tool,
            cwd: r.cwd.clone(),
            submitted_ms: r.submitted_ms,
            finished_ms: r.finished_ms,
            fingerprint: r.fingerprint.clone(),
        }
    }
    fn to_record(&self, id: Uuid) -> Record {
        Record {
            version: 3,
            owner: self.owner.clone(),
            task_id: id,
            tool: self.tool,
            cwd: self.cwd.clone(),
            phase: Phase::Expired {},
            submitted_ms: self.submitted_ms,
            finished_ms: self.finished_ms,
            fingerprint: self.fingerprint.clone(),
            caller_id: true,
        }
    }
    fn summary(&self, id: Uuid) -> Summary {
        Summary {
            task_id: id,
            owner: self.owner.clone(),
            tool: self.tool,
            cwd: crate::policy::clean_path(&self.cwd),
            status: State::Expired,
            submitted_ms: self.submitted_ms,
            finished_ms: self.finished_ms,
        }
    }
}
struct Registry {
    tasks: HashMap<Uuid, Arc<Task>>,
    tombstones: HashMap<Uuid, ExpiredTombstone>,
    active_total: usize,
    active_by_owner: HashMap<String, usize>,
    retained_count: usize,
    retained_log_bytes: u64,
    retained_recovery_bytes: u64,
    retained_oldest_ms: u64,
    unknown_log_tasks: usize,
}
impl Registry {
    fn ledger_len(&self) -> usize {
        self.tasks.len() + self.tombstones.len()
    }
    fn recount_retained(&mut self) {
        let mut count = 0usize;
        let mut log_bytes = 0u64;
        let mut rec_bytes = 0u64;
        let mut oldest = u64::MAX;
        let mut unknown = 0usize;
        for t in self.tasks.values() {
            if !t.accounted.load(Ordering::Acquire) {
                continue;
            }
            let r = t.record.lock().expect("task");
            if !r.phase.is_terminal() || matches!(r.phase, Phase::Expired { .. }) {
                continue;
            }
            let when = r.finished_ms.unwrap_or(r.submitted_ms);
            count += 1;
            log_bytes = log_bytes.saturating_add(t.log_bytes.load(Ordering::Acquire));
            if t.recovery.load(Ordering::Acquire) {
                rec_bytes = rec_bytes.saturating_add(t.recovery_bytes.load(Ordering::Acquire));
            }
            oldest = oldest.min(when);
            if !t.log_sizes_known.load(Ordering::Acquire) {
                unknown += 1;
            }
        }
        self.retained_count = count;
        self.retained_log_bytes = log_bytes;
        self.retained_recovery_bytes = rec_bytes;
        self.retained_oldest_ms = oldest;
        self.unknown_log_tasks = unknown;
    }
}
pub struct Jobs {
    root: PathBuf,
    recovery_root: PathBuf,
    durability: Durability,
    registry: Mutex<Registry>,
    cleanup_pending: Mutex<HashSet<Uuid>>,
    cleanup_lock: Mutex<()>,
    cleanup_running: AtomicBool,
    cleanup_dirty: AtomicBool,
    stopped: AtomicBool,
    limits: Limits,
    pub mutation_gate: Arc<tokio::sync::Mutex<()>>,
    pub slots: Arc<tokio::sync::Semaphore>,
}
pub fn now() -> u64 {
    crate::util::now_ms()
}
fn not_found() -> Failure {
    Failure::new(
        Code::NotFound,
        "Task not found",
        "Use Tasks to recover owned work; do not blindly repeat a lost submission.",
    )
}
fn task(record: Record) -> Arc<Task> {
    let is_shell = record.tool == Kind::Shell;
    let streams = record
        .phase
        .command()
        .map(|c| {
            [
                Some(StreamStats {
                    total: c.stdout_bytes,
                    stored: c.stdout_stored,
                }),
                Some(StreamStats {
                    total: c.stderr_bytes,
                    stored: c.stderr_stored,
                }),
            ]
        })
        .unwrap_or([None, None]);
    Arc::new(Task {
        record: Mutex::new(record),
        cancel: CancellationToken::new(),
        stdin: Arc::new(tokio::sync::Mutex::new(None)),
        changed: Notify::new(),
        streams: Mutex::new(streams),
        recovery: AtomicBool::new(false),
        log_bytes: AtomicU64::new(0),
        log_sizes_known: AtomicBool::new(!is_shell),
        recovery_bytes: AtomicU64::new(0),
        accounted: AtomicBool::new(false),
    })
}
fn load_record(path: &Path) -> Result<Record> {
    let bytes = fs::read(path)?;
    let raw_lines: Vec<&[u8]> = bytes
        .split(|&b| b == b'\n')
        .map(|l| l.trim_ascii())
        .filter(|l| !l.is_empty())
        .collect();
    let Some((&first_bytes, rest)) = raw_lines.split_first() else {
        return Err(Failure::new(
            Code::InvalidState,
            format!("Cannot recover empty task {}", path.display()),
            "Use a separate state namespace or repair the damaged record; tasks are never silently replayed.",
        ));
    };
    let first = std::str::from_utf8(first_bytes).map_err(|e| {
        Failure::new(
            Code::InvalidState,
            format!("Cannot recover task {}: {e}", path.display()),
            "Use a separate state namespace or repair the damaged record; tasks are never silently replayed.",
        )
    })?;
    let mut record: Record = serde_json::from_str(first).map_err(|e| {
        Failure::new(
            Code::InvalidState,
            format!("Cannot recover task {}: {e}", path.display()),
            "Use a separate state namespace or repair the damaged record; tasks are never silently replayed.",
        )
    })?;
    for (idx, line_bytes) in rest.iter().enumerate() {
        let is_last = idx + 1 == rest.len();
        let line = match std::str::from_utf8(line_bytes) {
            Ok(s) => s,
            Err(_) if is_last => {
                // Ignore a truncated trailing UTF-8 sequence from an abrupt crash.
                break;
            }
            Err(e) => {
                return Err(Failure::new(
                    Code::InvalidState,
                    format!("Cannot recover task {}: {e}", path.display()),
                    "Use a separate state namespace or repair the damaged record; tasks are never silently replayed.",
                ));
            }
        };
        match serde_json::from_str::<RecordDelta>(line) {
            Ok(delta) => {
                record.phase = delta.phase;
                record.finished_ms = delta.finished_ms;
            }
            Err(_) if is_last => {
                // Ignore a truncated trailing delta line from an abrupt crash.
                break;
            }
            Err(e) => {
                return Err(Failure::new(
                    Code::InvalidState,
                    format!("Cannot recover task {}: {e}", path.display()),
                    "Use a separate state namespace or repair the damaged record; tasks are never silently replayed.",
                ));
            }
        }
    }
    Ok(record)
}
impl Jobs {
    pub fn open(state: &Path) -> Result<Self> {
        Self::with_limits_and_durability(state, Limits::default(), Durability::Balanced)
    }
    pub fn open_with_durability(state: &Path, durability: Durability) -> Result<Self> {
        Self::with_limits_and_durability(state, Limits::default(), durability)
    }
    pub fn with_limits(state: &Path, limits: Limits) -> Result<Self> {
        Self::with_limits_and_durability(state, limits, Durability::Balanced)
    }
    pub fn with_limits_and_durability(
        state: &Path,
        limits: Limits,
        durability: Durability,
    ) -> Result<Self> {
        let root = state.join("tasks");
        let recovery_root = root.join("recovery");
        fs::create_dir_all(&recovery_root)?;
        let mut tasks = HashMap::new();
        let mut tombstones = HashMap::new();
        let mut retained_count = 0usize;
        let mut retained_log_bytes = 0u64;
        let mut retained_recovery_bytes = 0u64;
        let mut retained_oldest_ms = u64::MAX;
        let mut cleanup_pending = HashSet::new();
        for entry in fs::read_dir(&root)? {
            let path = entry?.path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            if tasks.len() + tombstones.len() >= limits.ledger {
                return Err(Failure::new(
                    Code::CapacityExceeded,
                    "Task ledger exceeds configured capacity",
                    "Archive this state namespace before accepting new work.",
                ));
            }
            if fs::metadata(&path)?.len() > 2 * 1024 * 1024 {
                return Err(Failure::new(
                    Code::InvalidState,
                    "Oversized task record",
                    "Inspect state storage before starting.",
                ));
            }
            let mut record = load_record(&path)?;
            if record.version != 3 {
                return Err(Failure::new(
                    Code::InvalidState,
                    "Unsupported task storage version",
                    "Use the matching executor or a fresh state directory.",
                ));
            }
            if !record.phase.is_terminal() {
                record.phase = Phase::Interrupted {
                    error: Failure::new(
                        Code::Interrupted,
                        "Executor stopped before a durable outcome was recorded",
                        "Inspect logs and Recover before deciding whether to retry; this operation will not replay.",
                    ),
                };
                record.finished_ms = Some(now());
                Self::persist_rewrite(&root, &record, durability)?;
            }
            let id = record.task_id;
            let is_expired = matches!(record.phase, Phase::Expired { .. });
            if is_expired && record.caller_id {
                tombstones.insert(id, ExpiredTombstone::from_record(&record));
                cleanup_pending.insert(id);
                continue;
            }
            let is_shell = record.tool == Kind::Shell;
            let when = record.finished_ms.unwrap_or(record.submitted_ms);
            let t = task(record);
            if is_expired {
                cleanup_pending.insert(id);
            } else {
                let has_rec = crate::journal::exists(&recovery_root, id);
                t.recovery.store(has_rec, Ordering::Release);
                let rec_bytes = if has_rec {
                    crate::journal::disk_usage_for(&recovery_root, id).unwrap_or(0)
                } else {
                    0
                };
                t.recovery_bytes.store(rec_bytes, Ordering::Release);
                let log_bytes = if is_shell {
                    let out = root.join(format!("{id}.stdout.log"));
                    let err = root.join(format!("{id}.stderr.log"));
                    fs::metadata(&out).map_or(0, |m| m.len())
                        + fs::metadata(&err).map_or(0, |m| m.len())
                } else {
                    0
                };
                t.log_bytes.store(log_bytes, Ordering::Release);
                t.log_sizes_known.store(true, Ordering::Release);
                t.accounted.store(true, Ordering::Release);
                retained_count += 1;
                retained_log_bytes += log_bytes;
                retained_recovery_bytes += rec_bytes;
                retained_oldest_ms = retained_oldest_ms.min(when);
            }
            tasks.insert(id, t);
        }
        let known_live_ids: std::collections::HashSet<Uuid> = tasks
            .iter()
            .filter_map(|(&id, t)| {
                let expired = matches!(t.record.lock().expect("task").phase, Phase::Expired { .. });
                (!expired).then_some(id)
            })
            .collect();
        crate::journal::sweep_orphans(&root, &recovery_root, &known_live_ids);
        let jobs = Self {
            root,
            recovery_root,
            durability,
            registry: Mutex::new(Registry {
                tasks,
                tombstones,
                active_total: 0,
                active_by_owner: HashMap::new(),
                retained_count,
                retained_log_bytes,
                retained_recovery_bytes,
                retained_oldest_ms,
                unknown_log_tasks: 0,
            }),
            cleanup_pending: Mutex::new(cleanup_pending),
            cleanup_lock: Mutex::new(()),
            cleanup_running: AtomicBool::new(false),
            cleanup_dirty: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            slots: Arc::new(tokio::sync::Semaphore::new(limits.workers)),
            mutation_gate: Arc::new(tokio::sync::Mutex::new(())),
            limits,
        };
        jobs.cleanup()?;
        Ok(jobs)
    }
    fn persist_rewrite(root: &Path, r: &Record, durability: Durability) -> Result<()> {
        let strict = durability.is_strict();
        let mut bytes = serde_json::to_vec(r)
            .map_err(|e| Failure::new(Code::Internal, e.to_string(), "Inspect task storage."))?;
        bytes.push(b'\n');
        let (tmp, mut f) = changes::create_temp_file(root)?;
        let write_res = f
            .write_all(&bytes)
            .and_then(|()| if strict { f.sync_all() } else { Ok(()) });
        drop(f);
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
        let target = root.join(format!("{}.json", r.task_id));
        #[cfg(windows)]
        let move_res = changes::atomic_replace_existing(&target, &tmp, strict);
        #[cfg(not(windows))]
        let move_res = fs::rename(&tmp, &target);
        if let Err(e) = move_res {
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
        #[cfg(not(windows))]
        if strict {
            fs::File::open(root)?.sync_all()?;
        }
        Ok(())
    }
    fn persist_new(&self, r: &Record) -> Result<()> {
        if self.durability.is_strict() {
            return Self::persist_rewrite(&self.root, r, self.durability);
        }
        let mut bytes = serde_json::to_vec(r)
            .map_err(|e| Failure::new(Code::Internal, e.to_string(), "Inspect task storage."))?;
        bytes.push(b'\n');
        struct TempCleanup(Option<PathBuf>);
        impl Drop for TempCleanup {
            fn drop(&mut self) {
                if let Some(p) = self.0.take() {
                    let _ = fs::remove_file(p);
                }
            }
        }
        let (tmp, mut f) = changes::create_temp_file(&self.root)?;
        let mut guard = TempCleanup(Some(tmp.clone()));
        let write_res = f.write_all(&bytes);
        drop(f);
        write_res?;
        let target = self.root.join(format!("{}.json", r.task_id));
        fs::rename(&tmp, &target)?;
        guard.0 = None;
        Ok(())
    }
    fn persist_delta(&self, r: &Record) -> Result<()> {
        if self.durability.is_strict() {
            return Self::persist_rewrite(&self.root, r, self.durability);
        }
        let mut bytes = serde_json::to_vec(&RecordDelta {
            phase: r.phase.clone(),
            finished_ms: r.finished_ms,
        })
        .map_err(|e| Failure::new(Code::Internal, e.to_string(), "Inspect task storage."))?;
        bytes.push(b'\n');
        let target = self.root.join(format!("{}.json", r.task_id));
        let mut f = OpenOptions::new().append(true).open(&target)?;
        let prev_len = f.metadata()?.len();
        if let Err(e) = f.write_all(&bytes) {
            let _ = f.set_len(prev_len);
            return Err(e.into());
        }
        Ok(())
    }
    pub fn start_owned(
        &self,
        owner: &str,
        tool: Kind,
        cwd: &Path,
        args: &impl Serialize,
        id: Option<Uuid>,
    ) -> Result<(Arc<Task>, bool)> {
        self.start_owned_with_phase(owner, tool, cwd, args, id, false)
    }
    /// Reserve a new task or deduplicate an existing `operation_id`.
    /// When `start_running` is true (worker slot + mutation gate already acquired), reserves
    /// directly in `Phase::Running` to avoid a redundant `Queued -> Running` fsync pair.
    pub fn start_owned_with_phase(
        &self,
        owner: &str,
        tool: Kind,
        cwd: &Path,
        args: &impl Serialize,
        id: Option<Uuid>,
        start_running: bool,
    ) -> Result<(Arc<Task>, bool)> {
        self.start_owned_with_phase_internal(owner, tool, cwd, args, id, None, start_running)
    }
    /// Like `start_owned_with_phase`, allowing an internal tracking `internal_id` when the caller
    /// did not supply an explicit `operation_id` so the task remains ephemeral (`caller_id = false`)
    /// and can be reclaimed after expiry instead of consuming permanent retry-ledger quota.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn start_owned_with_phase_internal(
        &self,
        owner: &str,
        tool: Kind,
        cwd: &Path,
        args: &impl Serialize,
        id: Option<Uuid>,
        internal_id: Option<Uuid>,
        start_running: bool,
    ) -> Result<(Arc<Task>, bool)> {
        if !self
            .cleanup_pending
            .lock()
            .expect("cleanup queue")
            .is_empty()
        {
            self.cleanup()?;
        }
        let fingerprint = hash_json(&(owner, tool, cwd, args))?;
        let caller_id = id.is_some();
        let id = id.or(internal_id).unwrap_or_else(Uuid::new_v4);
        let mut retried_cleanup = false;
        loop {
            let mut reg = self.registry.lock().expect("task registry");
            if self.stopped.load(Ordering::Acquire) {
                return Err(Failure::new(
                    Code::InvalidState,
                    "Executor is shutting down",
                    "Reconnect after the executor restarts.",
                ));
            }
            if let Some(t) = reg.tasks.get(&id) {
                let r = t.record.lock().expect("task");
                if r.owner != owner {
                    return Err(not_found());
                }
                if r.fingerprint != fingerprint {
                    return Err(Failure::conflict(
                        "operation_id belongs to different arguments; nothing was executed",
                    ));
                }
                return Ok((t.clone(), false));
            }
            if let Some(tomb) = reg.tombstones.get(&id) {
                if tomb.owner != owner {
                    return Err(not_found());
                }
                if tomb.fingerprint != fingerprint {
                    return Err(Failure::conflict(
                        "operation_id belongs to different arguments; nothing was executed",
                    ));
                }
                return Ok((task(tomb.to_record(id)), false));
            }
            let owned = reg.active_by_owner.get(owner).copied().unwrap_or(0);
            if reg.ledger_len() >= self.limits.ledger
                && reg.active_total < self.limits.active
                && owned < self.limits.per_owner
                && !retried_cleanup
            {
                let retention_ms = self.limits.retention.as_millis() as u64;
                let now_ms = now();
                let has_reclaimable = self.cleanup_running.load(Ordering::Acquire)
                    || !self
                        .cleanup_pending
                        .lock()
                        .expect("cleanup queue")
                        .is_empty()
                    || reg.retained_count > self.limits.retained
                    || reg.retained_log_bytes > self.limits.log_bytes
                    || reg.retained_recovery_bytes > self.limits.recovery_bytes
                    || now_ms.saturating_sub(reg.retained_oldest_ms) > retention_ms
                    || reg.tasks.values().any(|t| {
                        let r = t.record.lock().expect("task");
                        !r.caller_id && matches!(r.phase, Phase::Expired { .. })
                    });
                if has_reclaimable {
                    retried_cleanup = true;
                    drop(reg);
                    let _ = self.cleanup_sync();
                    continue;
                }
            }
            if reg.ledger_len() >= self.limits.ledger
                || reg.active_total >= self.limits.active
                || owned >= self.limits.per_owner
            {
                return Err(Failure::new(
                    Code::CapacityExceeded,
                    "Task or durable retry-ledger capacity reached",
                    "Wait/cancel pending work. A full identity ledger requires an explicitly new state namespace; old IDs must not be retried there.",
                ));
            }
            let r = Record {
                version: 3,
                owner: owner.into(),
                task_id: id,
                tool,
                cwd: cwd.to_owned(),
                phase: if start_running {
                    Phase::Running
                } else {
                    Phase::Queued
                },
                submitted_ms: now(),
                finished_ms: None,
                fingerprint,
                caller_id,
            };
            self.persist_new(&r)?;
            let t = task(r);
            reg.tasks.insert(id, t.clone());
            reg.active_total += 1;
            *reg.active_by_owner.entry(owner.to_owned()).or_insert(0) += 1;
            return Ok((t, true));
        }
    }
    pub fn running(&self, t: &Task) -> Result<bool> {
        let mut r = t.record.lock().expect("task");
        if !matches!(r.phase, Phase::Queued) {
            return Err(Failure::new(
                Code::InvalidState,
                "Task is not queued",
                "Inspect its state.",
            ));
        }
        if t.cancel.is_cancelled() {
            return Ok(false);
        }
        let mut next = r.clone();
        next.phase = Phase::Running;
        self.persist_delta(&next)?;
        r.phase = Phase::Running;
        t.changed.notify_waiters();
        Ok(true)
    }
    pub fn finish(&self, t: &Task, completion: Completion) {
        if matches!(
            completion,
            Completion::Cancelled {
                not_started: true,
                ..
            }
        ) {
            t.log_sizes_known.store(true, Ordering::Release);
        }
        let (owner, when) = {
            let mut r = t.record.lock().expect("task");
            if r.phase.is_terminal() {
                return;
            }
            let finished = now();
            r.phase = completion.into();
            r.finished_ms = Some(finished);
            if let Err(e) = self.persist_delta(&r) {
                let result = match &r.phase {
                    Phase::Completed { result }
                    | Phase::Failed {
                        result: Some(result),
                        ..
                    }
                    | Phase::Unknown {
                        result: Some(result),
                        ..
                    } => Some(result.clone()),
                    Phase::Cancelled {
                        result: Some(c), ..
                    }
                    | Phase::TimedOut { result: c } => Some(TaskOutput::Command(c.clone())),
                    _ => None,
                };
                r.phase = Phase::Unknown {
                    error: Failure::new(
                        Code::DurabilityLost,
                        format!("Outcome could not be saved: {e}"),
                        "Inspect files, logs and Recover. Never blindly resubmit unknown work.",
                    ),
                    result,
                };
            }
            (r.owner.clone(), finished)
        };
        {
            let mut reg = self.registry.lock().expect("task registry");
            reg.active_total = reg.active_total.saturating_sub(1);
            if let Some(cnt) = reg.active_by_owner.get_mut(&owner) {
                *cnt = cnt.saturating_sub(1);
                if *cnt == 0 {
                    reg.active_by_owner.remove(&owner);
                }
            }
            if !t.accounted.swap(true, Ordering::AcqRel) {
                reg.retained_count += 1;
                reg.retained_log_bytes += t.log_bytes.load(Ordering::Acquire);
                reg.retained_recovery_bytes += t.recovery_bytes.load(Ordering::Acquire);
                reg.retained_oldest_ms = reg.retained_oldest_ms.min(when);
                if !t.log_sizes_known.load(Ordering::Acquire) {
                    reg.unknown_log_tasks += 1;
                }
            }
        }
        t.changed.notify_waiters();
        if let Err(e) = self.cleanup() {
            eprintln!("Task cleanup failed: {e}");
        }
    }
    pub(crate) fn finish_and_snapshot(&self, t: &Task, completion: Completion) -> Report {
        self.finish(t, completion);
        self.snapshot(t)
    }
    pub fn get(&self, id: Uuid) -> Result<Arc<Task>> {
        let reg = self.registry.lock().expect("task registry");
        if let Some(t) = reg.tasks.get(&id) {
            return Ok(t.clone());
        }
        if let Some(tomb) = reg.tombstones.get(&id) {
            return Ok(task(tomb.to_record(id)));
        }
        Err(not_found())
    }
    pub fn get_owned(&self, owner: &str, id: Uuid) -> Result<Arc<Task>> {
        let t = self.get(id)?;
        if t.record.lock().expect("task").owner != owner {
            return Err(not_found());
        }
        Ok(t)
    }
    pub fn owned_tool(&self, owner: &str, id: Uuid) -> Option<Kind> {
        let t = self.get(id).ok()?;
        let r = t.record.lock().expect("task");
        (r.owner == owner).then_some(r.tool)
    }
    fn snapshot(&self, t: &Task) -> Report {
        let r = t.record.lock().expect("task");
        Report {
            task_id: r.task_id,
            tool: r.tool,
            cwd: crate::policy::clean_path(&r.cwd),
            phase: r.phase.clone(),
            submitted_ms: r.submitted_ms,
            finished_ms: r.finished_ms,
            recovery_available: t.recovery.load(Ordering::Acquire),
            live: None,
        }
    }
    pub async fn report(&self, t: &Task, wait: u64) -> Report {
        self.report_cancellable(t, wait, None).await
    }
    pub async fn report_cancellable(
        &self,
        t: &Task,
        wait: u64,
        ct: Option<&CancellationToken>,
    ) -> Report {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(wait);
        let mut r = loop {
            let notified = t.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let r = self.snapshot(t);
            if r.phase.is_terminal()
                || tokio::time::Instant::now() >= deadline
                || ct.is_some_and(CancellationToken::is_cancelled)
            {
                break r;
            }
            if let Some(ct) = ct {
                tokio::select! {
                    _ = tokio::time::timeout_at(deadline, notified) => {}
                    _ = ct.cancelled() => break self.snapshot(t),
                }
            } else {
                let _ = tokio::time::timeout_at(deadline, notified).await;
            }
        };
        if r.tool == Kind::Shell
            && matches!(r.phase, Phase::Running)
            && !ct.is_some_and(CancellationToken::is_cancelled)
        {
            let paths = self.logs(r.task_id);
            let streams = *t.streams.lock().expect("streams");
            let submitted_ms = r.submitted_ms;
            if let Ok(live) = tokio::task::spawn_blocking(move || {
                read_live_preview(&paths.0, &paths.1, streams, submitted_ms)
            })
            .await
            {
                r.live = Some(Box::new(live));
            }
        }
        r
    }
    fn summary(r: &Record) -> Summary {
        Summary {
            task_id: r.task_id,
            owner: r.owner.clone(),
            tool: r.tool,
            cwd: crate::policy::clean_path(&r.cwd),
            status: r.phase.status(),
            submitted_ms: r.submitted_ms,
            finished_ms: r.finished_ms,
        }
    }
    pub fn list(&self, owner: &str, cwd: Option<&Path>, limit: usize) -> List {
        let reg = self.registry.lock().expect("task registry");
        let mut records: Vec<Summary> = reg
            .tasks
            .values()
            .filter_map(|t| {
                let r = t.record.lock().expect("task");
                (r.owner == owner && cwd.is_none_or(|cwd| r.cwd == cwd)).then(|| Self::summary(&r))
            })
            .chain(
                reg.tombstones
                    .iter()
                    .filter(|&(&_, tomb)| {
                        tomb.owner == owner && cwd.is_none_or(|cwd| tomb.cwd == cwd)
                    })
                    .map(|(&id, tomb)| tomb.summary(id)),
            )
            .collect();
        drop(reg);
        records.sort_by_key(|r| std::cmp::Reverse(r.submitted_ms));
        let total = records.len();
        records.truncate(limit);
        List {
            cwd: cwd.map(crate::policy::clean_path),
            tasks: records,
            total,
        }
    }
    pub fn summaries(&self, limit: usize) -> Vec<Summary> {
        let reg = self.registry.lock().expect("task registry");
        let mut rows: Vec<Summary> = reg
            .tasks
            .values()
            .map(|t| Self::summary(&t.record.lock().expect("task")))
            .chain(reg.tombstones.iter().map(|(&id, tomb)| tomb.summary(id)))
            .collect();
        drop(reg);
        rows.sort_by_key(|r| {
            (
                matches!(r.status, State::Queued | State::Running)
                    .then_some(0)
                    .unwrap_or(1),
                std::cmp::Reverse(r.submitted_ms),
            )
        });
        rows.truncate(limit);
        rows
    }
    pub fn logs(&self, id: Uuid) -> (PathBuf, PathBuf) {
        (
            self.root.join(format!("{id}.stdout.log")),
            self.root.join(format!("{id}.stderr.log")),
        )
    }
    pub fn recovery_root(&self) -> PathBuf {
        self.recovery_root.clone()
    }
    pub fn durability(&self) -> Durability {
        self.durability
    }
    pub async fn input(&self, t: &Task, text: &str, eof: bool) -> Result<()> {
        self.input_with_timeout(t, text, eof, Duration::from_secs(5))
            .await
    }
    pub(crate) async fn input_with_timeout(
        &self,
        t: &Task,
        text: &str,
        eof: bool,
        timeout: Duration,
    ) -> Result<()> {
        if text.len() > 64 * 1024 {
            return Err(Failure::invalid("Pipe input exceeds 64 KiB"));
        }
        let deadline = tokio::time::Instant::now() + timeout;
        let mut input = tokio::time::timeout_at(deadline, t.stdin.lock())
            .await
            .map_err(|_| {
                Failure::new(
                    Code::Io,
                    "Pipe input timed out waiting for stdin lock",
                    "Inspect output before sending more input; a previous write may still be draining.",
                )
            })?;
        let stdin = input.as_mut().ok_or_else(|| {
            Failure::new(
                Code::InvalidState,
                "Pipe stdin is not available",
                "Use keep_stdin when submitting Shell and wait for process startup; read task state before retrying input.",
            )
        })?;
        if !text.is_empty() {
            write_stdin_with_deadline(stdin, text.as_bytes(), deadline).await?;
        }
        if eof {
            input.take();
        }
        Ok(())
    }
    #[allow(clippy::too_many_arguments)]
    pub async fn poll(
        &self,
        t: &Task,
        wait: u64,
        out: Option<u64>,
        err: Option<u64>,
        limit: usize,
        tail: bool,
        encoding: OutputEncoding,
    ) -> Result<PollReport> {
        self.poll_cancellable(t, wait, out, err, limit, tail, encoding, None)
            .await
    }
    #[allow(clippy::too_many_arguments)]
    pub async fn poll_cancellable(
        &self,
        t: &Task,
        wait: u64,
        out: Option<u64>,
        err: Option<u64>,
        limit: usize,
        tail: bool,
        encoding: OutputEncoding,
        ct: Option<&CancellationToken>,
    ) -> Result<PollReport> {
        let (id, tool) = {
            let r = t.record.lock().expect("task");
            (r.task_id, r.tool)
        };
        if tool != Kind::Shell {
            return Err(Failure::invalid(
                "stdout/stderr polling options only apply to Shell tasks; omit them when calling Tasks({ task_id }) for file mutation outcomes",
            ));
        }
        let paths = self.logs(id);
        let (watch_out, watch_err) = match (out, err) {
            (Some(o), Some(e)) => (Some(o), Some(e)),
            (Some(o), None) => (Some(o), None),
            (None, Some(e)) => (None, Some(e)),
            (None, None) if tail => {
                let s = t.streams.lock().expect("streams");
                (
                    Some(s[0].map_or(0, |st| st.stored)),
                    Some(s[1].map_or(0, |st| st.stored)),
                )
            }
            (None, None) => (Some(0), Some(0)),
        };
        let deadline = tokio::time::Instant::now() + Duration::from_secs(wait);
        loop {
            let notified = t.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let done = t.record.lock().expect("task").phase.is_terminal();
            let ready = {
                let s = t.streams.lock().expect("streams");
                watch_out.is_some_and(|w| s[0].is_some_and(|st| st.stored > w))
                    || watch_err.is_some_and(|w| s[1].is_some_and(|st| st.stored > w))
            };
            if done
                || ready
                || tokio::time::Instant::now() >= deadline
                || ct.is_some_and(CancellationToken::is_cancelled)
            {
                break;
            }
            if let Some(ct) = ct {
                tokio::select! {
                    _ = tokio::time::timeout_at(deadline, notified) => {}
                    _ = ct.cancelled() => break,
                }
            } else {
                let _ = tokio::time::timeout_at(deadline, notified).await;
            }
        }
        if ct.is_some_and(CancellationToken::is_cancelled) {
            return Err(Failure::new(
                Code::Interrupted,
                "Request cancelled by client",
                "Retry Poll if task output is still needed.",
            ));
        }
        let mut report = self.snapshot(t);
        if matches!(report.phase, Phase::Expired { .. }) {
            return Err(Failure::new(
                Code::OutputExpired,
                "Task result and logs expired",
                "The retry identity is retained and cannot execute again. Submit distinct new work only when intentional.",
            ));
        }
        // Poll returns each output page once, without repeating the stored preview as well.
        if let Some(c) = report.phase.command_mut() {
            c.stdout.clear();
            c.stderr.clear();
            c.stdout_tail = None;
            c.stderr_tail = None;
        }
        let running = !report.phase.is_terminal();
        let streams = *t.streams.lock().expect("streams");
        // Page reads touch the log files; keep blocking I/O off the async runtime.
        let pages = tokio::task::spawn_blocking(move || {
            Ok::<_, Failure>(OutputPages {
                stdout: page(&paths.0, out, limit, tail, streams[0], encoding, running)?,
                stderr: page(&paths.1, err, limit, tail, streams[1], encoding, running)?,
            })
        })
        .await
        .map_err(|e| {
            Failure::new(
                Code::Internal,
                e.to_string(),
                "Inspect task state before repeating mutating work.",
            )
        })??;
        Ok(PollReport {
            task: report,
            output: pages,
        })
    }
    pub fn cancel(&self, t: &Task) -> Result<()> {
        let r = t.record.lock().expect("task");
        if matches!(r.phase, Phase::Running) && r.tool != Kind::Shell {
            return Err(Failure::new(
                Code::InvalidState,
                "A running file commit cannot be cancelled",
                "Wait for its per-file outcome and inspect Recover if interrupted.",
            ));
        }
        t.cancel.cancel();
        Ok(())
    }
    pub fn cancel_all(&self) {
        for t in self.registry.lock().expect("task registry").tasks.values() {
            t.cancel.cancel();
        }
    }
    pub fn shutdown(&self) {
        let reg = self.registry.lock().expect("task registry");
        self.stopped.store(true, Ordering::Release);
        self.slots.close();
        for t in reg.tasks.values() {
            t.cancel.cancel();
        }
    }
    pub fn active_count(&self) -> usize {
        self.registry.lock().expect("task registry").active_total
    }
    pub fn ledger_stats(&self) -> (usize, usize) {
        (
            self.registry.lock().expect("task registry").ledger_len(),
            self.limits.ledger,
        )
    }
    /// Expire payloads before deleting data. Retry fingerprints remain durable tombstones.
    /// Serialized via `cleanup_lock` + `cleanup_dirty` so concurrent callers coalesce with zero lost wakeups.
    pub fn cleanup(&self) -> Result<()> {
        struct ResetRunning<'a>(&'a AtomicBool);
        impl Drop for ResetRunning<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        self.cleanup_dirty.store(true, Ordering::Release);
        loop {
            let Ok(_guard) = self.cleanup_lock.try_lock() else {
                return Ok(());
            };
            self.cleanup_running.store(true, Ordering::Release);
            let _reset = ResetRunning(&self.cleanup_running);
            let mut res = Ok(());
            while self.cleanup_dirty.swap(false, Ordering::AcqRel) {
                if let Err(e) = self.cleanup_pass() {
                    res = Err(e);
                    break;
                }
            }
            drop(_reset);
            drop(_guard);
            if res.is_err() || !self.cleanup_dirty.load(Ordering::Acquire) {
                return res;
            }
        }
    }
    fn cleanup_sync(&self) -> Result<()> {
        struct ResetRunning<'a>(&'a AtomicBool);
        impl Drop for ResetRunning<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        self.cleanup_dirty.store(true, Ordering::Release);
        let _guard = self.cleanup_lock.lock().expect("cleanup lock");
        self.cleanup_running.store(true, Ordering::Release);
        let _reset = ResetRunning(&self.cleanup_running);
        let mut res = Ok(());
        while self.cleanup_dirty.swap(false, Ordering::AcqRel) {
            if let Err(e) = self.cleanup_pass() {
                res = Err(e);
                break;
            }
        }
        res
    }
    fn remove_task_artifacts(
        &self,
        id: Uuid,
        remove_logs: bool,
        remove_recovery: bool,
    ) -> Result<()> {
        if remove_logs {
            let paths = self.logs(id);
            for p in [paths.0, paths.1] {
                if let Err(e) = fs::remove_file(p)
                    && e.kind() != std::io::ErrorKind::NotFound
                {
                    return Err(e.into());
                }
            }
        }
        if remove_recovery {
            crate::journal::remove(&self.recovery_root, id)?;
        }
        Ok(())
    }
    /// Registry access happens in one short snapshot; size accounting uses cached per-task byte
    /// totals (avoiding O(N) disk stats on every finish), ephemeral evictions delete files BEFORE
    /// dropping from memory, and retained counters are always recounted under lock so concurrent
    /// `finish()` calls can never be overwritten with stale snapshots.
    fn cleanup_pass(&self) -> Result<()> {
        let has_pending = !self
            .cleanup_pending
            .lock()
            .expect("cleanup queue")
            .is_empty();
        let retention_ms = self.limits.retention.as_millis() as u64;
        let now_ms = now();
        let ended = {
            let reg = self.registry.lock().expect("task registry");
            if !has_pending
                && reg.unknown_log_tasks == 0
                && reg.retained_count <= self.limits.retained
                && reg.retained_log_bytes <= self.limits.log_bytes
                && reg.retained_recovery_bytes <= self.limits.recovery_bytes
                && now_ms.saturating_sub(reg.retained_oldest_ms) <= retention_ms
            {
                return Ok(());
            }
            let mut ended: Vec<_> =
                reg.tasks
                    .values()
                    .filter_map(|t| {
                        if !t.accounted.load(Ordering::Acquire) {
                            return None;
                        }
                        let r = t.record.lock().expect("task");
                        (r.phase.is_terminal() && !matches!(r.phase, Phase::Expired { .. }))
                            .then_some((
                                r.finished_ms.unwrap_or(r.submitted_ms),
                                r.task_id,
                                t.clone(),
                            ))
                    })
                    .collect();
            ended.sort_by_key(|(when, id, _)| (std::cmp::Reverse(*when), *id));
            ended
        };

        let mut first_err: Option<Failure> = None;
        let mut logs = 0u64;
        let mut recovery = 0u64;
        let mut retained = 0usize;
        let mut expired_tombstones: Vec<(Uuid, ExpiredTombstone)> = Vec::new();
        let mut ephemeral_evict: Vec<(Uuid, Arc<Task>)> = Vec::new();

        for (when, id, t) in ended {
            let log_size = if t.log_sizes_known.load(Ordering::Acquire) {
                t.log_bytes.load(Ordering::Acquire)
            } else {
                let paths = self.logs(id);
                let sz = fs::metadata(&paths.0).map_or(0, |m| m.len())
                    + fs::metadata(&paths.1).map_or(0, |m| m.len());
                t.log_bytes.store(sz, Ordering::Release);
                t.log_sizes_known.store(true, Ordering::Release);
                sz
            };
            let had_recovery = t.recovery.load(Ordering::Acquire);
            let recovery_size = if had_recovery {
                t.recovery_bytes.load(Ordering::Acquire)
            } else {
                0
            };
            if retained >= self.limits.retained
                || logs + log_size > self.limits.log_bytes
                || recovery + recovery_size > self.limits.recovery_bytes
                || now_ms.saturating_sub(when) > retention_ms
            {
                // Clone and drop `t.record.lock()` BEFORE `persist_rewrite` so readers/waiters
                // never block on disk I/O, and never early-return on error.
                let expired_candidate = {
                    let r = t.record.lock().expect("task");
                    if r.caller_id {
                        let mut expired_record = r.clone();
                        expired_record.phase = Phase::Expired {};
                        Some(expired_record)
                    } else {
                        None
                    }
                };
                if let Some(expired_record) = expired_candidate {
                    if let Err(e) =
                        Self::persist_rewrite(&self.root, &expired_record, self.durability)
                    {
                        if first_err.is_none() {
                            first_err = Some(e);
                        }
                        continue;
                    }
                    let tomb = ExpiredTombstone::from_record(&expired_record);
                    {
                        let mut r = t.record.lock().expect("task");
                        *r = expired_record;
                    }
                    t.recovery.store(false, Ordering::Release);
                    expired_tombstones.push((id, tomb));
                    t.changed.notify_waiters();
                } else {
                    ephemeral_evict.push((id, t.clone()));
                }
            } else {
                logs += log_size;
                recovery += recovery_size;
                retained += 1;
            }
        }

        // Convert expired caller-ID tasks into lightweight tombstones immediately.
        let mut expired_ids = Vec::with_capacity(expired_tombstones.len());
        if !expired_tombstones.is_empty() {
            let mut reg = self.registry.lock().expect("task registry");
            for (id, tomb) in expired_tombstones {
                reg.tasks.remove(&id);
                reg.tombstones.insert(id, tomb);
                expired_ids.push(id);
            }
        }

        // Directly reclaim ephemeral tasks: enqueue `cleanup_pending` and mark `Expired` /
        // `recovery = false` BEFORE deleting from disk, then evict from memory on success.
        let mut just_failed = HashSet::new();
        for (id, t) in ephemeral_evict {
            self.cleanup_pending
                .lock()
                .expect("cleanup queue")
                .insert(id);
            {
                let mut r = t.record.lock().expect("task");
                r.phase = Phase::Expired {};
            }
            t.recovery.store(false, Ordering::Release);
            t.changed.notify_waiters();
            let res = (|| -> Result<()> {
                self.remove_task_artifacts(id, true, true)?;
                let record_path = self.root.join(format!("{id}.json"));
                if let Err(e) = fs::remove_file(&record_path)
                    && e.kind() != std::io::ErrorKind::NotFound
                {
                    return Err(e.into());
                }
                Ok(())
            })();
            match res {
                Ok(()) => {
                    self.cleanup_pending
                        .lock()
                        .expect("cleanup queue")
                        .remove(&id);
                    self.registry
                        .lock()
                        .expect("task registry")
                        .tasks
                        .remove(&id);
                }
                Err(e) => {
                    just_failed.insert(id);
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
        }

        // Finish deletions for caller-ID tombstones and any pending/failed tasks.
        if !expired_ids.is_empty() || has_pending {
            let pending_ids: Vec<Uuid> = {
                let mut pending = self.cleanup_pending.lock().expect("cleanup queue");
                pending.extend(expired_ids);
                pending
                    .iter()
                    .copied()
                    .filter(|id| !just_failed.contains(id))
                    .collect()
            };
            for id in pending_ids {
                let res = (|| -> Result<()> {
                    self.remove_task_artifacts(id, true, true)?;
                    let is_ephemeral = self
                        .registry
                        .lock()
                        .expect("task registry")
                        .tasks
                        .get(&id)
                        .is_some_and(|t| !t.record.lock().expect("task").caller_id);
                    if is_ephemeral {
                        let record_path = self.root.join(format!("{id}.json"));
                        if let Err(e) = fs::remove_file(&record_path)
                            && e.kind() != std::io::ErrorKind::NotFound
                        {
                            return Err(e.into());
                        }
                        if let Some(t) = self
                            .registry
                            .lock()
                            .expect("task registry")
                            .tasks
                            .remove(&id)
                        {
                            t.record.lock().expect("task").phase = Phase::Expired {};
                            t.recovery.store(false, Ordering::Release);
                            t.changed.notify_waiters();
                        }
                    }
                    Ok(())
                })();
                match res {
                    Ok(()) => {
                        self.cleanup_pending
                            .lock()
                            .expect("cleanup queue")
                            .remove(&id);
                    }
                    Err(e) => {
                        if first_err.is_none() {
                            first_err = Some(e);
                        }
                    }
                }
            }
        }

        // Recount retained stats under lock from live `reg.tasks` (which excludes tombstones)
        // so concurrent `finish()` calls during disk I/O are never lost or drifted.
        self.registry
            .lock()
            .expect("task registry")
            .recount_retained();

        if let Some(err) = first_err {
            Err(err)
        } else {
            Ok(())
        }
    }
}

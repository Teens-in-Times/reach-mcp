use crate::{
    error::{Code, Failure, Result},
    operation::Kind,
    results::{CommandOutput, TaskOutput},
};
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    fs,
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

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
impl Phase {
    pub fn is_terminal(&self) -> bool {
        !matches!(self, Self::Queued | Self::Running)
    }
    pub fn is_failure(&self) -> bool {
        self.is_terminal() && !matches!(self, Self::Completed { .. })
    }
    fn command(&self) -> Option<&CommandOutput> {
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
fn is_false(b: &bool) -> bool {
    !*b
}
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
#[derive(Debug, Clone, Serialize)]
pub struct Summary {
    pub task_id: Uuid,
    pub owner: String,
    pub tool: Kind,
    pub cwd: PathBuf,
    pub status: State,
    pub submitted_ms: u64,
    pub finished_ms: Option<u64>,
}
#[derive(Debug, Serialize)]
pub struct List {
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
pub type Stdin = tokio::fs::File;
#[cfg(not(windows))]
pub type Stdin = tokio::process::ChildStdin;

pub struct Task {
    pub record: Mutex<Record>,
    pub cancel: CancellationToken,
    pub stdin: tokio::sync::Mutex<Option<Stdin>>,
    pub changed: Notify,
    pub streams: Mutex<[Option<StreamStats>; 2]>,
    /// Seeded once at startup and set after a successful journal prepare, so reports
    /// never stat the recovery directory on the hot path.
    pub recovery: AtomicBool,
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
pub struct Jobs {
    root: PathBuf,
    tasks: Mutex<HashMap<Uuid, Arc<Task>>>,
    cleanup_pending: Mutex<HashSet<Uuid>>,
    cleanup_running: AtomicBool,
    limits: Limits,
    pub mutation_gate: Arc<tokio::sync::Mutex<()>>,
    pub slots: Arc<tokio::sync::Semaphore>,
}
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
fn not_found() -> Failure {
    Failure::new(
        Code::NotFound,
        "Task not found",
        "Use Tasks to recover owned work; do not blindly repeat a lost submission.",
    )
}
fn task(record: Record) -> Arc<Task> {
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
        stdin: tokio::sync::Mutex::new(None),
        changed: Notify::new(),
        streams: Mutex::new(streams),
        recovery: AtomicBool::new(false),
    })
}
impl Jobs {
    pub fn open(state: &Path) -> Result<Self> {
        Self::with_limits(state, Limits::default())
    }
    pub fn with_limits(state: &Path, limits: Limits) -> Result<Self> {
        let root = state.join("tasks");
        fs::create_dir_all(&root)?;
        let mut tasks = HashMap::new();
        for entry in fs::read_dir(&root)? {
            let path = entry?.path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            if tasks.len() >= limits.ledger {
                return Err(Failure::new(
                    Code::CapacityExceeded,
                    "Task ledger exceeds configured capacity",
                    "Archive this state namespace before accepting new work.",
                ));
            }
            if fs::metadata(&path)?.len() > 1024 * 1024 {
                return Err(Failure::new(
                    Code::InvalidState,
                    "Oversized task record",
                    "Inspect state storage before starting.",
                ));
            }
            let mut record:Record=serde_json::from_slice(&fs::read(&path)?).map_err(|e|Failure::new(Code::InvalidState,format!("Cannot recover task {}: {e}",path.display()),"Use a separate state namespace or repair the damaged record; tasks are never silently replayed."))?;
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
                Self::persist_at(&root, &record)?;
            }
            let id = record.task_id;
            let t = task(record);
            t.recovery.store(
                root.join("recovery")
                    .join(id.to_string())
                    .join("manifest.json")
                    .is_file(),
                Ordering::Release,
            );
            tasks.insert(id, t);
        }
        let cleanup_pending = tasks
            .values()
            .filter_map(|t| {
                let r = t.record.lock().expect("task");
                matches!(r.phase, Phase::Expired { .. }).then_some(r.task_id)
            })
            .collect();
        let jobs = Self {
            root,
            tasks: Mutex::new(tasks),
            cleanup_pending: Mutex::new(cleanup_pending),
            cleanup_running: AtomicBool::new(false),
            slots: Arc::new(tokio::sync::Semaphore::new(limits.workers)),
            mutation_gate: Arc::new(tokio::sync::Mutex::new(())),
            limits,
        };
        jobs.cleanup()?;
        Ok(jobs)
    }
    fn persist_at(root: &Path, r: &Record) -> Result<()> {
        let mut f = tempfile::NamedTempFile::new_in(root)?;
        let bytes = serde_json::to_vec(r)
            .map_err(|e| Failure::new(Code::Internal, e.to_string(), "Inspect task storage."))?;
        f.write_all(&bytes)?;
        f.as_file().sync_all()?;
        f.persist(root.join(format!("{}.json", r.task_id)))
            .map_err(|e| e.error)?;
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
        if !self
            .cleanup_pending
            .lock()
            .expect("cleanup queue")
            .is_empty()
        {
            self.cleanup()?;
        }
        let fingerprint = crate::files::hash(
            &serde_json::to_vec(&(owner, tool, cwd, args))
                .map_err(|e| Failure::invalid(e.to_string()))?,
        );
        let caller_id = id.is_some();
        let id = id.unwrap_or_else(Uuid::new_v4);
        let mut tasks = self.tasks.lock().expect("task registry");
        if let Some(t) = tasks.get(&id) {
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
        let mut active = 0usize;
        let mut owned = 0usize;
        for t in tasks.values() {
            let r = t.record.lock().expect("task");
            if !r.phase.is_terminal() {
                active += 1;
                if r.owner == owner {
                    owned += 1;
                }
            }
        }
        if tasks.len() >= self.limits.ledger
            || active >= self.limits.active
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
        Self::persist_at(&self.root, &r)?;
        let t = task(r);
        tasks.insert(id, t.clone());
        Ok((t, true))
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
        r.phase = Phase::Running;
        Self::persist_at(&self.root, &r)?;
        t.changed.notify_waiters();
        Ok(true)
    }
    pub fn finish(&self, t: &Task, completion: Completion) {
        let mut r = t.record.lock().expect("task");
        if r.phase.is_terminal() {
            return;
        }
        r.phase = completion.into();
        r.finished_ms = Some(now());
        if let Err(e) = Self::persist_at(&self.root, &r) {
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
        drop(r);
        t.changed.notify_waiters();
        if let Err(e) = self.cleanup() {
            eprintln!("Task cleanup failed: {e}");
        }
    }
    pub fn get(&self, id: Uuid) -> Result<Arc<Task>> {
        self.tasks
            .lock()
            .expect("task registry")
            .get(&id)
            .cloned()
            .ok_or_else(not_found)
    }
    pub fn get_owned(&self, owner: &str, id: Uuid) -> Result<Arc<Task>> {
        let t = self.get(id)?;
        if t.record.lock().expect("task").owner != owner {
            return Err(not_found());
        }
        Ok(t)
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
        let deadline = tokio::time::Instant::now() + Duration::from_secs(wait);
        let mut r = loop {
            let notified = t.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let r = self.snapshot(t);
            if r.phase.is_terminal() || tokio::time::Instant::now() >= deadline {
                break r;
            }
            let _ = tokio::time::timeout_at(deadline, notified).await;
        };
        if r.tool == Kind::Shell && matches!(r.phase, Phase::Running) {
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
        let mut records = self
            .tasks
            .lock()
            .expect("task registry")
            .values()
            .filter_map(|t| {
                let r = t.record.lock().expect("task");
                (r.owner == owner && cwd.is_none_or(|cwd| r.cwd == cwd)).then(|| Self::summary(&r))
            })
            .collect::<Vec<_>>();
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
        let mut rows = self
            .tasks
            .lock()
            .expect("task registry")
            .values()
            .map(|t| Self::summary(&t.record.lock().expect("task")))
            .collect::<Vec<_>>();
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
        self.root.join("recovery")
    }
    pub async fn input(&self, t: &Task, text: &str, eof: bool) -> Result<()> {
        use tokio::io::AsyncWriteExt;
        if text.len() > 64 * 1024 {
            return Err(Failure::invalid("Pipe input exceeds 64 KiB"));
        }
        let mut input = t.stdin.lock().await;
        let stdin=input.as_mut().ok_or_else(||Failure::new(Code::InvalidState,"Pipe stdin is not available","Use keep_stdin when submitting Shell and wait for process startup; read task state before retrying input."))?;
        tokio::time::timeout(Duration::from_secs(5), async {
            stdin.write_all(text.as_bytes()).await?;
            stdin.flush().await
        })
        .await
        .map_err(|_| {
            Failure::new(
                Code::Io,
                "Pipe input timed out and may be partly delivered",
                "Inspect output before sending more input; do not blindly resend.",
            )
        })??;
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
        let (id, tool) = {
            let r = t.record.lock().expect("task");
            (r.task_id, r.tool)
        };
        if tool != Kind::Shell {
            return Err(Failure::invalid(
                "Poll only reads Shell stdout/stderr; use Tasks for file mutation outcomes",
            ));
        }
        let paths = self.logs(id);
        let wait_out = out.unwrap_or(0);
        let wait_err = err.unwrap_or(0);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(wait);
        loop {
            let notified = t.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let done = t.record.lock().expect("task").phase.is_terminal();
            let ready = {
                let s = t.streams.lock().expect("streams");
                s[0].is_some_and(|st| st.stored > wait_out)
                    || s[1].is_some_and(|st| st.stored > wait_err)
            };
            if done || ready || tokio::time::Instant::now() >= deadline {
                break;
            }
            let _ = tokio::time::timeout_at(deadline, notified).await;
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
        match &mut report.phase {
            Phase::Completed {
                result: TaskOutput::Command(c),
            }
            | Phase::Failed {
                result: Some(TaskOutput::Command(c)),
                ..
            }
            | Phase::Cancelled {
                result: Some(c), ..
            }
            | Phase::TimedOut { result: c } => {
                c.stdout.clear();
                c.stderr.clear();
                c.stdout_tail = None;
                c.stderr_tail = None;
            }
            _ => {}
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
        for t in self.tasks.lock().expect("task registry").values() {
            t.cancel.cancel();
        }
    }
    pub fn active_count(&self) -> usize {
        self.tasks
            .lock()
            .expect("task registry")
            .values()
            .filter(|t| !t.record.lock().expect("task").phase.is_terminal())
            .count()
    }
    pub fn ledger_stats(&self) -> (usize, usize) {
        (
            self.tasks.lock().expect("task registry").len(),
            self.limits.ledger,
        )
    }
    /// Expire payloads before deleting data. Retry fingerprints remain durable tombstones.
    /// Overlapping runs are skipped, not queued: expiry is idempotent and the next
    /// finish/submit/maintenance pass completes whatever this run leaves behind.
    pub fn cleanup(&self) -> Result<()> {
        if self
            .cleanup_running
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return Ok(());
        }
        let result = self.cleanup_pass();
        self.cleanup_running.store(false, Ordering::Release);
        result
    }
    /// Registry access happens in one short snapshot; size accounting, tombstone
    /// writes and deletions run on that snapshot so task lookups never wait on
    /// filesystem I/O. Only cleanup itself sets Expired and runs are exclusive,
    /// so a snapshotted terminal record cannot change underneath this pass.
    fn cleanup_pass(&self) -> Result<()> {
        let ended = {
            let tasks = self.tasks.lock().expect("task registry");
            let mut ended: Vec<_> = tasks
                .values()
                .filter_map(|t| {
                    let r = t.record.lock().expect("task");
                    (r.phase.is_terminal() && !matches!(r.phase, Phase::Expired { .. })).then_some(
                        (
                            r.finished_ms.unwrap_or(r.submitted_ms),
                            r.task_id,
                            t.clone(),
                        ),
                    )
                })
                .collect();
            ended.sort_by_key(|(when, id, _)| (std::cmp::Reverse(*when), *id));
            ended
        };
        let mut logs = 0;
        let mut recovery = 0;
        let mut retained = 0;
        let mut expired = Vec::new();
        for (when, id, t) in ended {
            let paths = self.logs(id);
            let log_size = fs::metadata(&paths.0).map_or(0, |m| m.len())
                + fs::metadata(&paths.1).map_or(0, |m| m.len());
            let recovery_size =
                crate::journal::disk_usage(&self.recovery_root().join(id.to_string()))?;
            if retained >= self.limits.retained
                || logs + log_size > self.limits.log_bytes
                || recovery + recovery_size > self.limits.recovery_bytes
                || now().saturating_sub(when) > self.limits.retention.as_millis() as u64
            {
                let mut r = t.record.lock().expect("task");
                let mut expired_record = r.clone();
                expired_record.phase = Phase::Expired {};
                Self::persist_at(&self.root, &expired_record)?;
                *r = expired_record;
                expired.push(id);
                t.changed.notify_waiters();
            } else {
                logs += log_size;
                recovery += recovery_size;
                retained += 1;
            }
        }
        // Finish deletions interrupted after writing the expiration tombstone.
        // Ephemeral tasks (server-generated IDs without a caller `operation_id`) are fully
        // reclaimed once their payloads are removed so the ledger never fills up permanently.
        let mut pending = self.cleanup_pending.lock().expect("cleanup queue");
        pending.extend(expired);
        let mut reclaim_ephemeral = Vec::new();
        for id in pending.iter().copied().collect::<Vec<_>>() {
            let paths = self.logs(id);
            for p in [paths.0, paths.1] {
                if let Err(e) = fs::remove_file(p)
                    && e.kind() != std::io::ErrorKind::NotFound
                {
                    return Err(e.into());
                }
            }
            crate::journal::remove(&self.recovery_root(), id)?;
            pending.remove(&id);
            reclaim_ephemeral.push(id);
        }
        drop(pending);
        for id in reclaim_ephemeral {
            let is_ephemeral = self
                .tasks
                .lock()
                .expect("task registry")
                .get(&id)
                .is_some_and(|t| {
                    let r = t.record.lock().expect("task");
                    !r.caller_id && matches!(r.phase, Phase::Expired {})
                });
            if is_ephemeral {
                let record_path = self.root.join(format!("{id}.json"));
                if let Err(e) = fs::remove_file(&record_path)
                    && e.kind() != std::io::ErrorKind::NotFound
                {
                    return Err(e.into());
                }
                self.tasks.lock().expect("task registry").remove(&id);
            }
        }
        Ok(())
    }
}
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OutputEncoding {
    #[default]
    Text,
    Base64,
}
#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum Data {
    Text {
        text: String,
        #[serde(skip_serializing_if = "is_false")]
        encoding_errors: bool,
    },
    Base64 {
        data_base64: String,
    },
}
#[derive(Debug, Serialize)]
pub struct Page {
    #[serde(flatten)]
    pub data: Data,
    pub next_offset: u64,
    pub available_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_bytes: Option<u64>,
    #[serde(skip_serializing_if = "is_false")]
    pub has_more: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub truncated: Option<bool>,
}
#[derive(Debug, Serialize)]
pub struct OutputPages {
    pub stdout: Page,
    pub stderr: Page,
}
#[derive(Debug, Serialize)]
pub struct PollReport {
    #[serde(flatten)]
    pub task: Report,
    pub output: OutputPages,
}
/// Trim up to 3 trailing bytes if they form an incomplete UTF-8 sequence split
/// across a chunk boundary, even when earlier bytes contain invalid UTF-8 (e.g. OEM output).
pub(crate) fn trim_incomplete_utf8_tail(bytes: &[u8]) -> &[u8] {
    let len = bytes.len();
    if len == 0 {
        return bytes;
    }
    let start = len.saturating_sub(3);
    for i in (start..len).rev() {
        let b = bytes[i];
        if b < 0x80 {
            return bytes;
        }
        if (b & 0xC0) != 0x80 {
            let expected = if (b & 0xE0) == 0xC0 {
                2
            } else if (b & 0xF0) == 0xE0 {
                3
            } else if (b & 0xF8) == 0xF0 {
                4
            } else {
                return bytes;
            };
            if len - i < expected
                && std::str::from_utf8(&bytes[i..]).is_err_and(|e| e.error_len().is_none())
            {
                return &bytes[..i];
            }
            return bytes;
        }
    }
    bytes
}

fn page(
    path: &Path,
    requested_offset: Option<u64>,
    limit: usize,
    tail: bool,
    stats: Option<StreamStats>,
    encoding: OutputEncoding,
    running: bool,
) -> Result<Page> {
    let mut file = match fs::File::open(path) {
        Ok(f) => Some(f),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    let len = file
        .as_ref()
        .map(|f| f.metadata())
        .transpose()?
        .map_or(0, |m| m.len());
    let (mut offset, from_tail) = match requested_offset {
        Some(o) => (o, false),
        None if tail => (len.saturating_sub(limit as u64), true),
        None => (0, false),
    };
    if offset > len {
        return Err(Failure::new(
            Code::CursorInvalid,
            "Output offset exceeds retained log length",
            "Use a cursor returned by this task. Expired output is not reset to offset zero.",
        ));
    }
    let mut data = vec![0; limit];
    let n = if let Some(f) = file.as_mut() {
        f.seek(SeekFrom::Start(offset))?;
        f.read(&mut data)?
    } else {
        0
    };
    data.truncate(n);
    if from_tail && offset > 0 && matches!(encoding, OutputEncoding::Text) {
        let mut lead = 0usize;
        while lead < data.len().min(3) && (data[lead] & 0xC0) == 0x80 {
            lead += 1;
        }
        if lead > 0 {
            data.drain(..lead);
            offset += lead as u64;
        }
    }
    if matches!(encoding, OutputEncoding::Text) && (offset + (data.len() as u64) < len || running) {
        let trimmed = trim_incomplete_utf8_tail(&data).len();
        if trimmed > 0 {
            data.truncate(trimmed);
        }
    }
    let next_offset = offset + data.len() as u64;
    let data = match encoding {
        OutputEncoding::Text => {
            let (raw_text, encoding_errors) = decode_text_bytes(&data);
            Data::Text {
                encoding_errors,
                text: clean_terminal_noise(&raw_text),
            }
        }
        OutputEncoding::Base64 => Data::Base64 {
            data_base64: base64::engine::general_purpose::STANDARD.encode(data),
        },
    };
    Ok(Page {
        data,
        next_offset,
        available_bytes: len,
        total_bytes: stats.map(|s| s.total),
        has_more: next_offset < len,
        truncated: stats.map(|s| s.total > s.stored),
    })
}

/// Decode command output bytes as UTF-8, falling back on Windows to the active ANSI/OEM codepage
/// (e.g. CP936 GBK on Chinese Windows) so localized error messages remain human-readable while
/// still flagging `encoding_errors = true` to indicate non-UTF-8 raw bytes.
pub fn decode_text_bytes(bytes: &[u8]) -> (String, bool) {
    if let Ok(s) = std::str::from_utf8(bytes) {
        return (s.to_owned(), false);
    }
    #[cfg(windows)]
    if let Some(decoded) = decode_windows_codepage(bytes) {
        return (decoded, true);
    }
    (String::from_utf8_lossy(bytes).into_owned(), true)
}

#[cfg(windows)]
fn decode_windows_codepage(bytes: &[u8]) -> Option<String> {
    const CP_ACP: u32 = 0;
    const CP_OEMCP: u32 = 1;
    const MB_ERR_INVALID_CHARS: u32 = 0x0000_0008;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn MultiByteToWideChar(
            code_page: u32,
            flags: u32,
            multi_byte_str: *const u8,
            multi_byte_len: i32,
            wide_char_str: *mut u16,
            wide_char_len: i32,
        ) -> i32;
    }
    if bytes.is_empty() {
        return Some(String::new());
    }
    let len = i32::try_from(bytes.len()).ok()?;
    for cp in [CP_ACP, CP_OEMCP] {
        unsafe {
            let needed = MultiByteToWideChar(
                cp,
                MB_ERR_INVALID_CHARS,
                bytes.as_ptr(),
                len,
                std::ptr::null_mut(),
                0,
            );
            if needed > 0 {
                let mut wide = vec![0u16; needed as usize];
                let written = MultiByteToWideChar(
                    cp,
                    MB_ERR_INVALID_CHARS,
                    bytes.as_ptr(),
                    len,
                    wide.as_mut_ptr(),
                    needed,
                );
                if written > 0 {
                    wide.truncate(written as usize);
                    return Some(String::from_utf16_lossy(&wide));
                }
            }
        }
    }
    None
}

/// Strip ANSI CSI/OSC escape sequences and collapse bare `\r` carriage-return progress-bar
/// overwrites (preserving normal `\r\n` newlines) for clean LLM text output; raw log bytes
/// remain untouched for `Poll(encoding="base64")`.
pub fn clean_terminal_noise(input: &str) -> String {
    if !input.contains('\x1b') && !input.contains('\r') {
        return input.to_owned();
    }
    // Pass 1: strip ANSI CSI / OSC / short ESC sequences.
    let mut stripped = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1B {
            if i + 1 < bytes.len() {
                match bytes[i + 1] {
                    b'[' => {
                        // CSI: ESC [ <params 0x30..=0x3F>* <interm 0x20..=0x2F>* <final 0x40..=0x7E>
                        i += 2;
                        while i < bytes.len() && !(0x40..=0x7E).contains(&bytes[i]) {
                            i += 1;
                        }
                        if i < bytes.len() {
                            i += 1;
                        }
                        continue;
                    }
                    b']' => {
                        // OSC: ESC ] ... (BEL | ESC \)
                        i += 2;
                        while i < bytes.len() {
                            if bytes[i] == 0x07 {
                                i += 1;
                                break;
                            }
                            if bytes[i] == 0x1B && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                                i += 2;
                                break;
                            }
                            i += 1;
                        }
                        continue;
                    }
                    0x40..=0x5F => {
                        i += 2;
                        continue;
                    }
                    _ => {}
                }
            }
            i += 1;
            continue;
        }
        let ch = input[i..].chars().next().expect("utf8 char");
        stripped.push(ch);
        i += ch.len_utf8();
    }
    if !stripped.contains('\r') {
        return stripped;
    }
    // Pass 2: collapse bare `\r` progress overwrites while preserving ordinary `\r\n`.
    let mut out = String::with_capacity(stripped.len());
    for segment in stripped.split_inclusive('\n') {
        let (body, ending) = if let Some(b) = segment.strip_suffix("\r\n") {
            (b, "\r\n")
        } else if let Some(b) = segment.strip_suffix('\n') {
            (b, "\n")
        } else {
            (segment, "")
        };
        if body.contains('\r') {
            let kept = body
                .split('\r')
                .rfind(|part| !part.is_empty())
                .unwrap_or("");
            out.push_str(kept);
            out.push_str(ending);
        } else {
            out.push_str(segment);
        }
    }
    out
}

fn read_tail_snippet(path: &Path, max_bytes: usize) -> String {
    let Ok(mut f) = fs::File::open(path) else {
        return String::new();
    };
    let Ok(meta) = f.metadata() else {
        return String::new();
    };
    let len = meta.len();
    if len == 0 {
        return String::new();
    }
    let start = len.saturating_sub(max_bytes as u64);
    if f.seek(SeekFrom::Start(start)).is_err() {
        return String::new();
    }
    let mut buf = vec![0u8; (len - start) as usize];
    let Ok(n) = f.read(&mut buf) else {
        return String::new();
    };
    buf.truncate(n);
    if start > 0 {
        let mut lead = 0usize;
        while lead < buf.len().min(3) && (buf[lead] & 0xC0) == 0x80 {
            lead += 1;
        }
        if lead > 0 {
            buf.drain(..lead);
        }
    }
    let trimmed = trim_incomplete_utf8_tail(&buf);
    let slice = if trimmed.is_empty() { &buf } else { trimmed };
    clean_terminal_noise(&decode_text_bytes(slice).0)
}

fn read_live_preview(
    stdout_path: &Path,
    stderr_path: &Path,
    streams: [Option<StreamStats>; 2],
    submitted_ms: u64,
) -> LivePreview {
    const LIVE_TAIL_BYTES: usize = 2048;
    let stdout_bytes = streams[0].map_or_else(
        || fs::metadata(stdout_path).map_or(0, |m| m.len()),
        |s| s.total,
    );
    let stderr_bytes = streams[1].map_or_else(
        || fs::metadata(stderr_path).map_or(0, |m| m.len()),
        |s| s.total,
    );
    LivePreview {
        elapsed_ms: now().saturating_sub(submitted_ms),
        stdout_bytes,
        stderr_bytes,
        stdout_tail: if stdout_bytes > 0 {
            read_tail_snippet(stdout_path, LIVE_TAIL_BYTES)
        } else {
            String::new()
        },
        stderr_tail: if stderr_bytes > 0 {
            read_tail_snippet(stderr_path, LIVE_TAIL_BYTES)
        } else {
            String::new()
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn success() -> Completion {
        Completion::Completed {
            result: TaskOutput::Files(crate::changes::Receipt {
                preview: false,
                success: true,
                crash_atomic: false,
                files: vec![],
                error: None,
            }),
        }
    }
    #[tokio::test]
    async fn durable_retry_identity_ownership_cancel_and_restart_never_replay() {
        let d = tempfile::tempdir().unwrap();
        let jobs = Jobs::open(d.path()).unwrap();
        let (first, new) = jobs
            .start_owned("a", Kind::Write, d.path(), &("write", 1), None)
            .unwrap();
        assert!(new);
        let id = first.record.lock().unwrap().task_id;
        assert!(
            !jobs
                .start_owned("a", Kind::Write, d.path(), &("write", 1), Some(id))
                .unwrap()
                .1
        );
        assert_eq!(
            jobs.start_owned("a", Kind::Write, d.path(), &("write", 2), Some(id))
                .err()
                .unwrap()
                .code,
            Code::Conflict
        );
        assert_eq!(
            jobs.start_owned("b", Kind::Write, d.path(), &("write", 1), Some(id))
                .err()
                .unwrap()
                .code,
            Code::NotFound
        );
        let (queued, _) = jobs
            .start_owned("a", Kind::Write, d.path(), &("write", 2), None)
            .unwrap();
        jobs.cancel(&queued).unwrap();
        assert!(!jobs.running(&queued).unwrap());
        jobs.finish(
            &queued,
            Completion::Cancelled {
                result: None,
                not_started: true,
            },
        );
        let (unfinished, _) = jobs
            .start_owned("a", Kind::Shell, d.path(), &"command", None)
            .unwrap();
        let unfinished_id = unfinished.record.lock().unwrap().task_id;
        jobs.running(&first).unwrap();
        jobs.finish(&first, success());
        drop(jobs);
        let recovered = Jobs::open(d.path()).unwrap();
        assert!(matches!(
            recovered.report(&recovered.get(id).unwrap(), 0).await.phase,
            Phase::Completed { .. }
        ));
        let (retried, new) = recovered
            .start_owned("a", Kind::Shell, d.path(), &"command", Some(unfinished_id))
            .unwrap();
        assert!(!new);
        assert!(matches!(
            retried.record.lock().unwrap().phase,
            Phase::Interrupted { .. }
        ));
    }
    #[tokio::test]
    async fn expiration_bounds_logs_and_recovery_but_retains_retry_tombstones() {
        let d = tempfile::tempdir().unwrap();
        let limits = Limits {
            retained: 1,
            ledger: 3,
            log_bytes: 4,
            ..Default::default()
        };
        let jobs = Jobs::with_limits(d.path(), limits.clone()).unwrap();
        let first_id = Uuid::new_v4();
        let (first, _) = jobs
            .start_owned("a", Kind::Shell, d.path(), &1, Some(first_id))
            .unwrap();
        let id = first.record.lock().unwrap().task_id;
        let path = jobs.logs(id).0;
        fs::write(&path, b"too large").unwrap();
        jobs.finish(&first, success());
        assert!(matches!(
            jobs.report(&first, 0).await.phase,
            Phase::Expired {}
        ));
        assert!(!path.exists());
        assert!(
            !jobs
                .start_owned("a", Kind::Shell, d.path(), &1, Some(id))
                .unwrap()
                .1
        );
        let journal_dir = jobs.recovery_root().join(id.to_string());
        fs::create_dir_all(&journal_dir).unwrap();
        fs::write(journal_dir.join("abandoned.before"), b"before").unwrap();
        drop(jobs);
        let recovered = Jobs::with_limits(d.path(), limits).unwrap();
        assert!(!journal_dir.exists());
        assert!(
            !recovered
                .start_owned("a", Kind::Shell, d.path(), &1, Some(id))
                .unwrap()
                .1
        );
        for n in 2..=3 {
            let (t, _) = recovered
                .start_owned("a", Kind::Write, d.path(), &n, Some(Uuid::new_v4()))
                .unwrap();
            recovered.finish(&t, success());
        }
        assert_eq!(
            recovered
                .start_owned("a", Kind::Write, d.path(), &4, Some(Uuid::new_v4()))
                .err()
                .unwrap()
                .code,
            Code::CapacityExceeded
        );
    }
    #[tokio::test]
    async fn ephemeral_expired_tasks_are_reclaimed_without_bricking_ledger() {
        let d = tempfile::tempdir().unwrap();
        let limits = Limits {
            retained: 1,
            ledger: 3,
            ..Default::default()
        };
        let jobs = Jobs::with_limits(d.path(), limits).unwrap();
        for n in 0..8 {
            let (t, _) = jobs
                .start_owned("a", Kind::Write, d.path(), &n, None)
                .unwrap();
            jobs.finish(&t, success());
        }
        let (used, cap) = jobs.ledger_stats();
        assert_eq!(cap, 3);
        assert!(
            used <= 1,
            "expired ephemeral records should be reclaimed: {used}"
        );
    }
    #[tokio::test]
    async fn output_wait_wakes_on_new_bytes_and_utf8_pages_keep_source_cursors() {
        let d = tempfile::tempdir().unwrap();
        let jobs = Arc::new(Jobs::open(d.path()).unwrap());
        let (task, _) = jobs
            .start_owned("a", Kind::Shell, d.path(), &"command", None)
            .unwrap();
        jobs.running(&task).unwrap();
        let j = jobs.clone();
        let t = task.clone();
        let waiting = tokio::spawn(async move {
            j.poll(&t, 5, Some(0), Some(0), 4, false, OutputEncoding::Text)
                .await
        });
        tokio::task::yield_now().await;
        let id = task.record.lock().unwrap().task_id;
        fs::write(jobs.logs(id).0, "ab中").unwrap();
        task.streams.lock().unwrap()[0] = Some(StreamStats {
            total: 5,
            stored: 5,
        });
        task.changed.notify_waiters();
        let first = tokio::time::timeout(Duration::from_secs(2), waiting)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(first.output.stdout.next_offset, 2);
        assert!(matches!(first.output.stdout.data,Data::Text{text,..}if text=="ab"));
        assert!(matches!(first.task.phase, Phase::Running));
        let second = jobs
            .poll(&task, 0, Some(2), Some(0), 4, false, OutputEncoding::Text)
            .await
            .unwrap();
        assert!(matches!(second.output.stdout.data,Data::Text{text,..}if text=="中"));
        assert_eq!(second.output.stdout.next_offset, 5);
    }
    #[test]
    fn utf8_tail_trim_preserves_multibyte_char_after_invalid_prefix() {
        // 0xff invalid prefix + "a" + first 2 bytes of '中' (0xe4, 0xb8, 0xad)
        let mixed = [0xff, b'a', 0xe4, 0xb8];
        assert_eq!(trim_incomplete_utf8_tail(&mixed), &[0xff, b'a']);
        // Complete '中' stays untouched
        let complete = [0xff, b'a', 0xe4, 0xb8, 0xad];
        assert_eq!(trim_incomplete_utf8_tail(&complete), &complete);
    }
    #[cfg(windows)]
    #[tokio::test]
    async fn failed_durable_outcome_becomes_unknown_and_restart_is_interrupted() {
        use std::os::windows::fs::OpenOptionsExt;
        let d = tempfile::tempdir().unwrap();
        let jobs = Jobs::open(d.path()).unwrap();
        let (task, _) = jobs
            .start_owned("a", Kind::Write, d.path(), &1, None)
            .unwrap();
        let id = task.record.lock().unwrap().task_id;
        let lock = fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(jobs.root.join(format!("{id}.json")))
            .unwrap();
        jobs.finish(&task, success());
        assert!(matches!(
            jobs.report(&task, 0).await.phase,
            Phase::Unknown {
                error: Failure {
                    code: Code::DurabilityLost,
                    ..
                },
                ..
            }
        ));
        drop(lock);
        drop(jobs);
        let recovered = Jobs::open(d.path()).unwrap();
        assert!(matches!(
            recovered.report(&recovered.get(id).unwrap(), 0).await.phase,
            Phase::Interrupted { .. }
        ));
        assert!(
            !recovered
                .start_owned("a", Kind::Write, d.path(), &1, Some(id))
                .unwrap()
                .1
        );
    }

    #[test]
    fn clean_terminal_noise_strips_ansi_and_collapses_cr_progress_bars() {
        let noisy =
            "\x1b[32mBuilding\x1b[0m\r\nframe=10\rframe=50\rframe=100\r\n\x1b]0;title\x07done\n";
        let cleaned = clean_terminal_noise(noisy);
        assert_eq!(cleaned, "Building\r\nframe=100\r\ndone\n");
        // Plain CRLF text without ANSI or interior CR stays identical
        assert_eq!(clean_terminal_noise("a\r\nb\r\n"), "a\r\nb\r\n");
    }
}

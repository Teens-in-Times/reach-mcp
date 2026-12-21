//! Task records, lifecycle phases, wire projections, and compact retry tombstones.
use crate::{
    changes,
    error::{Code, Failure, Result},
    operation::Kind,
    util::is_false,
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandOutput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default)]
    pub stdout: String,
    #[serde(default)]
    pub stderr: String,
    /// Rolling tail snippet captured when stdout exceeded the head preview cap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdout_tail: Option<String>,
    /// Rolling tail snippet captured when stderr exceeded the head preview cap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stderr_tail: Option<String>,
    pub stdout_bytes: u64,
    pub stderr_bytes: u64,
    pub stdout_stored: u64,
    pub stderr_stored: u64,
    pub stdout_next_offset: u64,
    pub stderr_next_offset: u64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub stdout_encoding_errors: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub stderr_encoding_errors: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub output_truncated: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub logs_truncated: bool,
    /// Auto-attached bounded source snippets referenced by a non-zero exit (with 16-hex SHA-256).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub error_context: Vec<crate::context::ErrorSnippet>,
    /// Concise deterministic diagnostic hint for cross-shell syntax misuse or missing POSIX tools.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum TaskOutput {
    Command(Box<CommandOutput>),
    Files(changes::Receipt),
}

#[derive(Serialize, Deserialize)]
pub(super) struct RecordDelta {
    pub(super) phase: Phase,
    pub(super) finished_ms: Option<u64>,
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
    #[allow(dead_code)]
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

/// Compact tombstone for expired caller-provided `operation_id` tasks.
/// Avoids retaining per-task `CancellationToken`, `tokio::sync::Mutex`, `Notify`, and
/// stream locks across up to 10,000 permanent retry-ledger entries.
pub(crate) struct ExpiredTombstone {
    pub(super) owner: String,
    pub(super) tool: Kind,
    pub(super) cwd: PathBuf,
    pub(super) submitted_ms: u64,
    pub(super) finished_ms: Option<u64>,
    pub(super) fingerprint: String,
}

impl ExpiredTombstone {
    pub(super) fn from_record(r: &Record) -> Self {
        Self {
            owner: r.owner.clone(),
            tool: r.tool,
            cwd: r.cwd.clone(),
            submitted_ms: r.submitted_ms,
            finished_ms: r.finished_ms,
            fingerprint: r.fingerprint.clone(),
        }
    }
    pub(super) fn to_record(&self, id: Uuid) -> Record {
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
    pub(super) fn summary(&self, id: Uuid) -> Summary {
        Summary {
            task_id: id,
            owner: self.owner.clone(),
            tool: self.tool,
            cwd: crate::util::clean_path(&self.cwd),
            status: State::Expired,
            submitted_ms: self.submitted_ms,
            finished_ms: self.finished_ms,
        }
    }
}

pub(super) fn summary_of(r: &Record) -> Summary {
    Summary {
        task_id: r.task_id,
        owner: r.owner.clone(),
        tool: r.tool,
        cwd: crate::util::clean_path(&r.cwd),
        status: r.phase.status(),
        submitted_ms: r.submitted_ms,
        finished_ms: r.finished_ms,
    }
}

pub fn now() -> u64 {
    crate::util::now_ms()
}

pub(super) fn not_found() -> Failure {
    Failure::new(
        Code::NotFound,
        "Task not found",
        "Use Tasks to recover owned work; do not blindly repeat a lost submission.",
    )
}

pub(super) fn verify_operation_dedup(
    record_owner: &str,
    record_fingerprint: &str,
    owner: &str,
    fingerprint: &str,
) -> Result<()> {
    if record_owner != owner {
        return Err(not_found());
    }
    if record_fingerprint != fingerprint {
        return Err(Failure::conflict(
            "operation_id belongs to different arguments; nothing was executed",
        ));
    }
    Ok(())
}

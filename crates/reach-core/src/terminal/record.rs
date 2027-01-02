use crate::{
    error::{Code, Failure, Result},
    terminal_output::{Screen, Stream},
    types::format_proc_id,
    util::is_false,
};
use serde::{Deserialize, Serialize};
use std::{
    io::Write,
    path::{Path, PathBuf},
};
use uuid::Uuid;

fn default_true() -> bool {
    true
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

    pub fn active(self) -> bool {
        matches!(self, Self::Starting | Self::Running | Self::Closing)
    }
}

#[derive(Debug, Clone)]
pub struct Record {
    pub terminal_id: Uuid,
    pub pty: bool,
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
    /// Optional drained screen snapshot attached when a PTY `proc_open` fast-exits.
    pub screen: Option<Box<Screen>>,
    /// Optional drained stream snapshot attached when a piped `proc_open` fast-exits.
    pub stream: Option<Box<Stream>>,
}

impl Record {
    pub fn proc_id(&self) -> String {
        format_proc_id(self.terminal_id)
    }
}

impl Serialize for Record {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct WireRecord<'a> {
            id: String,
            #[serde(skip_serializing_if = "is_false")]
            pty: bool,
            cwd: &'a Path,
            program: &'a str,
            state: State,
            #[serde(skip_serializing_if = "Option::is_none")]
            pid: Option<u32>,
            #[serde(skip_serializing_if = "Option::is_none")]
            rows: Option<u16>,
            #[serde(skip_serializing_if = "Option::is_none")]
            cols: Option<u16>,
            #[serde(skip_serializing_if = "Option::is_none")]
            exit_code: Option<u32>,
            #[serde(skip_serializing_if = "Option::is_none")]
            screen: Option<&'a Screen>,
            #[serde(skip_serializing_if = "Option::is_none")]
            stream: Option<&'a Stream>,
            #[serde(skip_serializing_if = "Option::is_none")]
            error: Option<&'a Failure>,
        }
        WireRecord {
            id: self.proc_id(),
            pty: self.pty,
            cwd: &self.cwd,
            program: &self.program,
            state: self.state,
            pid: self.pid,
            rows: self.pty.then_some(self.rows),
            cols: self.pty.then_some(self.cols),
            exit_code: self.exit_code,
            screen: self.screen.as_deref(),
            stream: self.stream.as_deref(),
            error: self.error.as_ref(),
        }
        .serialize(serializer)
    }
}

#[derive(Serialize, Deserialize)]
struct StoredRecord {
    terminal_id: Uuid,
    #[serde(default = "default_true")]
    pty: bool,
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
            pty: r.pty,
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
    pub(super) fn into_record(self, fingerprint: String) -> Record {
        Record {
            terminal_id: self.terminal_id,
            pty: self.pty,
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
            screen: None,
            stream: None,
        }
    }
}

// Record's durable representation must include internal state & fingerprint, while wire responses omit them.
#[derive(Serialize, Deserialize)]
pub(super) struct Stored {
    record: StoredRecord,
    pub(super) fingerprint: String,
}

impl Stored {
    pub(super) fn into_record(self) -> Record {
        self.record.into_record(self.fingerprint)
    }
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

#[derive(Debug, Serialize)]
pub struct SendReceipt {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delivery: Option<Delivery>,
    #[serde(skip_serializing_if = "is_false")]
    pub resized: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub eof_sent: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<Failure>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<State>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub screen: Option<Screen>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stream: Option<Stream>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_for_matched: Option<bool>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub(crate) conpty_newline_rewritten: bool,
}

#[derive(Debug, Serialize)]
pub struct ReadReceipt {
    pub id: String,
    #[serde(skip_serializing_if = "is_false")]
    pub pty: bool,
    pub state: State,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<Failure>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub screen: Option<Screen>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stream: Option<Stream>,
    /// Milliseconds elapsed since the last output byte was received from this process.
    #[serde(default)]
    pub idle_ms: u64,
    /// Bytes dropped before the requested cursor due to ring-buffer wraparound (omitted when 0).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub dropped_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_for_matched: Option<bool>,
    /// Wall-clock wait duration in ms (populated when `>= 5,000` ms for throughput headers).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub waited_ms: u64,
    /// Raw (pre-fold) stream/output bytes delivered in this read window (populated with `waited_ms`).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub delta_bytes: u64,
    /// Raw (pre-fold) line count delivered in this read window (populated with `waited_ms`).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub delta_lines: u64,
    #[serde(skip)]
    pub terminal: Record,
    #[serde(skip)]
    pub end_cursor: u64,
}

pub(super) fn save(root: &Path, r: &Record) -> Result<()> {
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
    #[cfg(unix)]
    if let Ok(dir) = std::fs::File::open(root) {
        let _ = dir.sync_all();
    }
    Ok(())
}

fn is_zero_u64(n: &u64) -> bool {
    *n == 0
}

use crate::{
    error::{Code, Failure, Result},
    terminal_output::{Screen, Stream},
    util::is_false,
};
use serde::{Deserialize, Serialize};
use std::{
    io::Write,
    path::{Path, PathBuf},
};
use uuid::Uuid;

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

    pub(super) fn active(self) -> bool {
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
    pub(super) fn into_record(self, fingerprint: String) -> Record {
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
pub struct InputReceipt {
    pub terminal_id: Uuid,
    pub input_id: Uuid,
    pub delivery: Delivery,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<Failure>,
}

#[derive(Debug, Serialize)]
pub struct ReadReceipt {
    pub terminal: Record,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub screen: Option<Screen>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stream: Option<Stream>,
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
    Ok(())
}

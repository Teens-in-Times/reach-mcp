//! Typed wire results. JSON conversion happens at the transport boundary.
use crate::util::is_false;
use crate::{
    changes::{FileReceipt, Outcome, Receipt, wire_hash},
    error::Failure,
    files::WireCwd,
    jobs::{Phase, Report},
    terminal,
};
use serde::{Serialize, Serializer};
use std::path::PathBuf;

fn phase_error(phase: &Phase) -> Option<Failure> {
    match phase {
        Phase::Failed { error, .. }
        | Phase::Interrupted { error }
        | Phase::Unknown { error, .. } => Some(error.clone()),
        _ => None,
    }
}

fn phase_files_receipt(phase: &Phase) -> Option<&Receipt> {
    match phase {
        Phase::Completed {
            result: TaskOutput::Files(rec),
        }
        | Phase::Failed {
            result: Some(TaskOutput::Files(rec)),
            ..
        }
        | Phase::Unknown {
            result: Some(TaskOutput::Files(rec)),
            ..
        } => Some(rec),
        _ => None,
    }
}

fn project_wire_files(
    files: &[FileReceipt],
    cwd: Option<&std::path::Path>,
) -> (Vec<WireFileReceipt>, Option<String>, Option<Outcome>) {
    let wire_cwd = cwd.map(WireCwd::new);
    let single_file = files.len() == 1;
    let projected: Vec<WireFileReceipt> = files
        .iter()
        .map(|f| WireFileReceipt::from_internal(f, wire_cwd.as_ref(), single_file))
        .collect();
    let sha256 = (projected.len() == 1)
        .then(|| projected[0].sha256.clone())
        .flatten();
    let outcome = (projected.len() == 1).then(|| projected[0].outcome);
    (projected, sha256, outcome)
}

pub use crate::jobs::TaskOutput;

#[derive(Debug, Clone, Serialize)]
pub struct WireFileReceipt {
    pub path: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    pub outcome: Outcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_by: Option<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub diff: String,
    #[serde(skip_serializing_if = "is_false")]
    pub diff_truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_lines: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line_delta: Option<isize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub edit_spans: Option<Vec<crate::changes::EditSpan>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seam_preview: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<Failure>,
}

impl WireFileReceipt {
    fn from_internal(f: &FileReceipt, cwd: Option<&WireCwd>, include_seam: bool) -> Self {
        let path = match cwd {
            Some(c) => crate::files::wire_path_pre(c, &f.path),
            None => crate::util::clean_path(&f.path),
        };
        Self {
            path,
            sha256: f.sha256.as_deref().map(|h| wire_hash(h).to_owned()),
            outcome: f.outcome,
            matched_by: f.matched_by.clone(),
            diff: f.diff.clone(),
            diff_truncated: f.diff_truncated,
            total_lines: f.total_lines,
            line_delta: f.line_delta,
            edit_spans: f.edit_spans.clone(),
            seam_preview: if include_seam {
                f.seam_preview.clone()
            } else {
                None
            },
            error: f.error.clone(),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct WireMutationReply {
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<uuid::Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub success: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<Outcome>,
    #[serde(skip_serializing_if = "is_false")]
    pub recovery_available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub files: Option<Vec<WireFileReceipt>>,
    #[serde(skip_serializing_if = "is_false")]
    pub not_found: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<Failure>,
}

#[derive(Debug)]
pub enum MutationReply {
    Preview(Receipt),
    Task(Report),
}

impl MutationReply {
    pub fn failed(&self) -> bool {
        match self {
            Self::Preview(r) => !r.success,
            Self::Task(r) => r.phase.is_failure(),
        }
    }

    pub fn to_wire(&self) -> WireMutationReply {
        match self {
            Self::Preview(rec) => Self::preview_to_wire(rec),
            Self::Task(report) => Self::task_to_wire(report),
        }
    }

    fn preview_to_wire(rec: &Receipt) -> WireMutationReply {
        let (files, sha256, outcome) = project_wire_files(&rec.files, rec.cwd.as_deref());
        let status = if rec.preview {
            "preview"
        } else if rec.success {
            "completed"
        } else {
            "failed"
        };
        WireMutationReply {
            status,
            id: None,
            success: Some(rec.success),
            sha256,
            outcome,
            recovery_available: false,
            files: Some(files),
            not_found: rec.not_found,
            error: rec.error.clone(),
        }
    }

    fn task_to_wire(report: &Report) -> WireMutationReply {
        let status = crate::jobs::wire_status(report.tool, report.phase.status());
        let success = match &report.phase {
            Phase::Queued | Phase::Running => None,
            Phase::Completed { .. } => Some(true),
            _ => Some(false),
        };
        let (files, sha256, outcome, not_found) = match phase_files_receipt(&report.phase) {
            Some(rec) => {
                let (files, sha256, outcome) =
                    project_wire_files(&rec.files, Some(report.cwd.as_path()));
                (Some(files), sha256, outcome, rec.not_found)
            }
            None => (None, None, None, false),
        };
        WireMutationReply {
            status,
            id: Some(report.task_id),
            success,
            sha256,
            outcome,
            recovery_available: report.recovery_available,
            files,
            not_found,
            error: phase_error(&report.phase),
        }
    }
}

impl Serialize for MutationReply {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_wire().serialize(serializer)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ShellReply {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub stdout: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub stderr: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spill_key: Option<String>,
    #[serde(skip_serializing_if = "is_false")]
    pub truncated: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub error_context: Vec<crate::context::ErrorSnippet>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<Failure>,
}

impl ShellReply {
    pub fn failed(&self) -> bool {
        self.error.is_some()
    }
}

#[derive(Serialize)]
pub struct Info {
    pub server: &'static str,
    pub version: &'static str,
    pub os: &'static str,
    pub shell: &'static str,
    pub available_shells: Vec<&'static str>,
    pub default_cwd: PathBuf,
    pub path_mode: crate::auth::PathMode,
    pub roots: Vec<PathBuf>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub denied_paths: Vec<PathBuf>,
    pub prompt_mode: crate::config::PromptMode,
    pub tool_surface: crate::types::ToolSurface,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_label: Option<String>,
    pub principal: String,
    pub scopes: Vec<String>,
    pub js_engine: &'static str,
    pub stateless_http: bool,
    pub pty: bool,
    pub terminal_backend: terminal::Backend,
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum RecoveryReply {
    Inspection(crate::journal::Inspection),
    Mutation(MutationReply),
}

pub fn terminal_failed(r: &terminal::Record) -> bool {
    r.state == terminal::State::Interrupted
}

pub fn proc_send_failed(r: &terminal::SendReceipt) -> bool {
    r.error.is_some() || matches!(r.delivery, Some(terminal::Delivery::Unknown))
}

pub fn recovery_failed(r: &RecoveryReply) -> bool {
    match r {
        RecoveryReply::Inspection(_) => false,
        RecoveryReply::Mutation(r) => r.failed(),
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct TransferReply {
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ticket: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub download_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_in_s: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked: Option<bool>,
}

#[derive(Serialize)]
#[serde(untagged)]
pub enum Reply {
    Read(crate::files::ReadEntry),
    Glob(crate::files::SearchResult),
    Grep(crate::files::SearchResult),
    Shell(ShellReply),
    ProcOpen(terminal::Record),
    ProcRead(Box<terminal::ReadReceipt>),
    ProcSend(terminal::SendReceipt),
    Recover(RecoveryReply),
    Info(Info),
    Transfer(TransferReply),
    Git(crate::files::git::GitReply),
    Write(MutationReply),
    Edit(MutationReply),
    Delete(MutationReply),
    Rename(MutationReply),
    ApplyPatch(MutationReply),
}

impl Reply {
    pub fn execution_failed(&self) -> bool {
        match self {
            Self::Shell(r) => r.failed(),
            Self::ProcOpen(r) => terminal_failed(r),
            Self::ProcSend(r) => proc_send_failed(r),
            Self::Recover(r) => recovery_failed(r),
            Self::Write(r)
            | Self::Edit(r)
            | Self::ApplyPatch(r)
            | Self::Delete(r)
            | Self::Rename(r) => r.failed(),
            Self::ProcRead(r) => {
                r.error.is_some() || r.state == crate::terminal::State::Interrupted
            }
            Self::Read(_)
            | Self::Glob(_)
            | Self::Grep(_)
            | Self::Info(_)
            | Self::Transfer(_)
            | Self::Git(_) => false,
        }
    }

    pub fn images(&self) -> Vec<&crate::image::Image> {
        match self {
            Self::Read(crate::files::ReadEntry::Image(i)) => vec![i],
            _ => Vec::new(),
        }
    }

    pub fn audio(&self) -> Option<&crate::files::AudioFile> {
        match self {
            Self::Read(crate::files::ReadEntry::Audio(a)) => Some(a),
            _ => None,
        }
    }

    pub fn blob(&self) -> Option<&crate::files::BlobFile> {
        match self {
            Self::Read(crate::files::ReadEntry::Blob(b)) => Some(b),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CellStatus {
    Yielded,
    Completed,
    Failed,
    Terminated,
}

impl CellStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Yielded => "yielded",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Terminated => "terminated",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct CellSummary {
    pub id: String,
    pub status: CellStatus,
    pub wall_time_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_summary: Option<String>,
}

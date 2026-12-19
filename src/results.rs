//! Typed wire results. JSON conversion happens at the transport boundary.
use crate::util::is_false;
use crate::{
    changes::{FileReceipt, Outcome, Receipt, wire_hash},
    error::Failure,
    files::WireCwd,
    jobs::{List, LivePreview, Phase, Report},
    operation::Kind,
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

fn phase_not_started(phase: &Phase) -> bool {
    matches!(
        phase,
        Phase::Cancelled {
            not_started: true,
            ..
        }
    )
}

fn running_live(r: &Report) -> Option<LivePreview> {
    if matches!(r.phase, Phase::Running) {
        r.live.as_deref().cloned()
    } else {
        None
    }
}

fn project_wire_files(
    files: &[FileReceipt],
    cwd: Option<&std::path::Path>,
) -> (Vec<WireFileReceipt>, Option<String>, Option<Outcome>) {
    let wire_cwd = cwd.map(WireCwd::new);
    let projected: Vec<WireFileReceipt> = files
        .iter()
        .map(|f| WireFileReceipt::from_internal(f, wire_cwd.as_ref()))
        .collect();
    let sha256 = (projected.len() == 1)
        .then(|| projected[0].sha256.clone())
        .flatten();
    let outcome = (projected.len() == 1).then(|| projected[0].outcome);
    (projected, sha256, outcome)
}

pub use crate::jobs::{CommandOutput, TaskOutput};

#[derive(Debug, Clone, Serialize)]
pub struct WireFileReceipt {
    pub path: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    pub outcome: Outcome,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub diff: String,
    #[serde(skip_serializing_if = "is_false")]
    pub diff_truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<Failure>,
}

impl WireFileReceipt {
    fn from_internal(f: &FileReceipt, cwd: Option<&WireCwd>) -> Self {
        let path = match cwd {
            Some(c) => crate::files::wire_path_pre(c, &f.path),
            None => crate::util::clean_path(&f.path),
        };
        Self {
            path,
            sha256: f.sha256.as_deref().map(|h| wire_hash(h).to_owned()),
            outcome: f.outcome,
            diff: f.diff.clone(),
            diff_truncated: f.diff_truncated,
            error: f.error.clone(),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct WireMutationReply {
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub task_id: Option<uuid::Uuid>,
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
            task_id: None,
            success: Some(rec.success),
            sha256,
            outcome,
            recovery_available: false,
            files: Some(files),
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
        let (files, sha256, outcome) = match phase_files_receipt(&report.phase) {
            Some(rec) => {
                let (files, sha256, outcome) =
                    project_wire_files(&rec.files, Some(report.cwd.as_path()));
                (Some(files), sha256, outcome)
            }
            None => (None, None, None),
        };
        WireMutationReply {
            status,
            task_id: Some(report.task_id),
            success,
            sha256,
            outcome,
            recovery_available: report.recovery_available,
            files,
            error: phase_error(&report.phase),
        }
    }
}

impl Serialize for MutationReply {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_wire().serialize(serializer)
    }
}

#[derive(Debug, Serialize)]
pub struct WireShellReply {
    pub task_id: uuid::Uuid,
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stdout_tail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stderr_tail: Option<String>,
    pub stdout_bytes: u64,
    pub stderr_bytes: u64,
    pub stdout_next_offset: u64,
    pub stderr_next_offset: u64,
    #[serde(skip_serializing_if = "is_false")]
    pub output_truncated: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub error_context: Vec<crate::context::ErrorSnippet>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub live: Option<LivePreview>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<Failure>,
}

#[derive(Clone, Debug)]
pub struct ShellReply(pub Report);

impl ShellReply {
    pub fn to_wire(&self) -> WireShellReply {
        let r = &self.0;
        let status = crate::jobs::wire_status(Kind::Shell, r.phase.status());
        let live = running_live(r);
        let error = phase_error(&r.phase);
        if let Some(c) = r.phase.command() {
            WireShellReply {
                task_id: r.task_id,
                status,
                exit_code: c.exit_code,
                stdout: c.stdout.clone(),
                stderr: c.stderr.clone(),
                stdout_tail: c.stdout_tail.clone(),
                stderr_tail: c.stderr_tail.clone(),
                stdout_bytes: c.stdout_bytes,
                stderr_bytes: c.stderr_bytes,
                stdout_next_offset: c.stdout_next_offset,
                stderr_next_offset: c.stderr_next_offset,
                output_truncated: c.output_truncated,
                error_context: c.error_context.clone(),
                hint: c.hint.clone(),
                live: None,
                error,
            }
        } else {
            let stdout_bytes = live.as_ref().map_or(0, |l| l.stdout_bytes);
            let stderr_bytes = live.as_ref().map_or(0, |l| l.stderr_bytes);
            WireShellReply {
                task_id: r.task_id,
                status,
                exit_code: None,
                stdout: String::new(),
                stderr: String::new(),
                stdout_tail: None,
                stderr_tail: None,
                stdout_bytes,
                stderr_bytes,
                stdout_next_offset: 0,
                stderr_next_offset: 0,
                output_truncated: false,
                error_context: Vec::new(),
                hint: None,
                live,
                error,
            }
        }
    }
}

impl Serialize for ShellReply {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_wire().serialize(serializer)
    }
}

#[derive(Debug, Serialize)]
pub struct WireTaskReport {
    pub task_id: uuid::Uuid,
    pub tool: Kind,
    pub status: &'static str,
    #[serde(skip_serializing_if = "is_false")]
    pub not_started: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub recovery_available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stdout: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stderr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stdout_tail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stderr_tail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stdout_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stderr_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stdout_next_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stderr_next_offset: Option<u64>,
    #[serde(skip_serializing_if = "is_false")]
    pub output_truncated: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub error_context: Vec<crate::context::ErrorSnippet>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub live: Option<LivePreview>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub success: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub files: Option<Vec<WireFileReceipt>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<Failure>,
}

impl WireTaskReport {
    fn base(r: &Report) -> Self {
        Self {
            task_id: r.task_id,
            tool: r.tool,
            status: crate::jobs::wire_status(r.tool, r.phase.status()),
            not_started: phase_not_started(&r.phase),
            recovery_available: r.recovery_available,
            exit_code: None,
            stdout: None,
            stderr: None,
            stdout_tail: None,
            stderr_tail: None,
            stdout_bytes: None,
            stderr_bytes: None,
            stdout_next_offset: None,
            stderr_next_offset: None,
            output_truncated: false,
            error_context: Vec::new(),
            hint: None,
            live: None,
            success: None,
            sha256: None,
            files: None,
            error: phase_error(&r.phase),
        }
    }

    pub fn from_report(r: &Report) -> Self {
        if let Some(c) = r.phase.command() {
            return Self {
                exit_code: c.exit_code,
                stdout: Some(c.stdout.clone()),
                stderr: Some(c.stderr.clone()),
                stdout_tail: c.stdout_tail.clone(),
                stderr_tail: c.stderr_tail.clone(),
                stdout_bytes: Some(c.stdout_bytes),
                stderr_bytes: Some(c.stderr_bytes),
                stdout_next_offset: Some(c.stdout_next_offset),
                stderr_next_offset: Some(c.stderr_next_offset),
                output_truncated: c.output_truncated,
                error_context: c.error_context.clone(),
                hint: c.hint.clone(),
                ..Self::base(r)
            };
        }
        if let Some(rec) = phase_files_receipt(&r.phase) {
            let (files, sha256, _) = project_wire_files(&rec.files, Some(r.cwd.as_path()));
            return Self {
                success: Some(rec.success),
                sha256,
                files: Some(files),
                ..Self::base(r)
            };
        }
        let live = running_live(r);
        let stdout_bytes = live.as_ref().map(|l| l.stdout_bytes);
        let stderr_bytes = live.as_ref().map(|l| l.stderr_bytes);
        Self {
            stdout_bytes,
            stderr_bytes,
            live,
            ..Self::base(r)
        }
    }
}

#[derive(Debug, Serialize)]
pub struct WireCancelReply {
    pub task_id: uuid::Uuid,
    pub tool: Kind,
    pub status: &'static str,
    #[serde(skip_serializing_if = "is_false")]
    pub not_started: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<Failure>,
}

#[derive(Clone, Debug)]
pub struct CancelReply(pub Report);

impl CancelReply {
    pub fn to_wire(&self) -> WireCancelReply {
        let r = &self.0;
        let status = crate::jobs::wire_status(r.tool, r.phase.status());
        let not_started = phase_not_started(&r.phase);
        let exit_code = r.phase.command().and_then(|c| c.exit_code);
        let error = phase_error(&r.phase);
        WireCancelReply {
            task_id: r.task_id,
            tool: r.tool,
            status,
            not_started,
            exit_code,
            error,
        }
    }
}

impl Serialize for CancelReply {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_wire().serialize(serializer)
    }
}

#[derive(Debug)]
pub enum TasksReply {
    Task(Box<Report>),
    List(List),
}

impl Serialize for TasksReply {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Task(report) => WireTaskReport::from_report(report).serialize(serializer),
            Self::List(list) => list.serialize(serializer),
        }
    }
}
#[derive(Debug, Serialize)]
pub struct InputReceipt {
    pub task_id: uuid::Uuid,
    pub accepted_bytes: usize,
    pub stdin_closed: bool,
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
pub struct TerminalList {
    pub terminals: Vec<terminal::Record>,
}
#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum RecoveryReply {
    Inspection(crate::journal::Inspection),
    Mutation(MutationReply),
}
pub fn shell_failed(r: &ShellReply) -> bool {
    r.0.phase.is_failure()
}
pub fn terminal_failed(r: &terminal::Record) -> bool {
    r.state == terminal::State::Interrupted
}
pub fn terminal_input_failed(r: &terminal::InputReceipt) -> bool {
    r.error.is_some() || matches!(r.delivery, terminal::Delivery::Unknown)
}
pub fn recovery_failed(r: &RecoveryReply) -> bool {
    match r {
        RecoveryReply::Inspection(_) => false,
        RecoveryReply::Mutation(r) => r.failed(),
    }
}

#[derive(Serialize)]
#[serde(untagged)]
pub enum Reply {
    Read(crate::files::ReadEntry),
    ReadMany(crate::files::ReadBatch),
    Glob(crate::files::SearchResult),
    Grep(crate::files::SearchResult),
    Shell(ShellReply),
    Tasks(TasksReply),
    Cancel(CancelReply),
    Poll(crate::jobs::PollReport),
    Input(InputReceipt),
    Info(Info),
    TerminalOpen(terminal::Record),
    TerminalRead(terminal::ReadReceipt),
    TerminalInput(terminal::InputReceipt),
    TerminalResize(terminal::Record),
    TerminalClose(terminal::Record),
    Terminals(TerminalList),
    Recover(RecoveryReply),
    Write(MutationReply),
    Edit(MutationReply),
    ApplyPatch(MutationReply),
    Delete(MutationReply),
    Rename(MutationReply),
}

impl Reply {
    pub fn execution_failed(&self) -> bool {
        match self {
            Self::Shell(r) => shell_failed(r),
            Self::TerminalOpen(r) | Self::TerminalClose(r) => terminal_failed(r),
            Self::TerminalInput(r) => terminal_input_failed(r),
            Self::Recover(r) => recovery_failed(r),
            Self::Write(r)
            | Self::Edit(r)
            | Self::ApplyPatch(r)
            | Self::Delete(r)
            | Self::Rename(r) => r.failed(),
            Self::Read(_)
            | Self::ReadMany(_)
            | Self::Glob(_)
            | Self::Grep(_)
            | Self::Tasks(_)
            | Self::Cancel(_)
            | Self::Poll(_)
            | Self::Input(_)
            | Self::Info(_)
            | Self::TerminalRead(_)
            | Self::TerminalResize(_)
            | Self::Terminals(_) => false,
        }
    }

    pub fn images(&self) -> Vec<&crate::image::Image> {
        match self {
            Self::Read(crate::files::ReadEntry::Image(i)) => vec![i],
            Self::ReadMany(batch) => batch
                .files
                .iter()
                .filter_map(|e| match e {
                    crate::files::ReadEntry::Image(i) => Some(i),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        }
    }
}

#[cfg(test)]
mod stage1_tests {
    use super::*;
    use crate::changes::{FileReceipt, Outcome, Receipt};
    use crate::jobs::{LivePreview, Phase, Report};
    use crate::operation::Kind;
    use std::path::PathBuf;
    use uuid::Uuid;

    #[test]
    fn mutation_reply_flat_wire_projection() {
        let d = tempfile::tempdir().unwrap();
        let cwd = std::fs::canonicalize(d.path()).unwrap();
        let full_before = "a".repeat(64);
        let full_after = "b".repeat(64);
        let file = FileReceipt {
            path: cwd.join("src/main.rs"),
            before_sha256: Some(full_before.clone()),
            sha256: Some(full_after.clone()),
            outcome: Outcome::Planned,
            error: None,
            diff: "@@ -1 +1 @@\n-a\n+b\n".into(),
            diff_truncated: false,
            added_lines: 1,
            removed_lines: 1,
        };
        let preview = MutationReply::Preview(Receipt {
            preview: true,
            success: true,
            crash_atomic: false,
            files: vec![file.clone()],
            error: None,
            cwd: Some(cwd.clone()),
        });
        let pv = serde_json::to_value(&preview).unwrap();
        assert_eq!(pv["status"], "preview");
        assert!(pv.get("task_id").is_none());
        assert_eq!(pv["success"], true);
        assert_eq!(pv["sha256"], &full_after[..16]);
        assert!(
            pv.get("diff").is_none(),
            "must not duplicate diff at top level"
        );
        assert!(pv.get("recovery_available").is_none());
        assert_eq!(pv["files"][0]["path"], "src/main.rs");
        assert_eq!(pv["files"][0]["sha256"], &full_after[..16]);
        assert!(pv["files"][0].get("before_sha256").is_none());
        assert!(pv["files"][0].get("added_lines").is_none());
        assert!(pv["files"][0].get("removed_lines").is_none());
        assert!(pv["files"][0]["diff"].as_str().unwrap().contains("+b"));
        // Internal receipt retains full 64-char sha256 and absolute path.
        assert_eq!(file.sha256.as_deref().unwrap().len(), 64);

        let tid = Uuid::new_v4();
        let queued = MutationReply::Task(Report {
            task_id: tid,
            tool: Kind::Edit,
            cwd: cwd.clone(),
            submitted_ms: 1,
            finished_ms: None,
            phase: Phase::Queued,
            live: None,
            recovery_available: false,
        });
        let qv = serde_json::to_value(&queued).unwrap();
        assert_eq!(qv["status"], "queued");
        assert_eq!(qv["task_id"], tid.to_string());
        assert!(qv.get("success").is_none());
        assert!(qv.get("sha256").is_none());
    }

    #[test]
    fn shell_reply_flat_wire_projection_and_exited_status() {
        let tid = Uuid::new_v4();
        let cmd = CommandOutput {
            exit_code: Some(1),
            pid: None,
            stdout: "out\n".into(),
            stderr: "err\n".into(),
            stdout_tail: None,
            stderr_tail: None,
            stdout_bytes: 4,
            stderr_bytes: 4,
            stdout_next_offset: 4,
            stderr_next_offset: 4,
            stdout_stored: 4,
            stderr_stored: 4,
            stdout_encoding_errors: false,
            stderr_encoding_errors: false,
            output_truncated: false,
            logs_truncated: false,
            error_context: vec![],
            hint: None,
        };
        let exited = ShellReply(Report {
            task_id: tid,
            tool: Kind::Shell,
            cwd: PathBuf::from("/tmp"),
            submitted_ms: 100,
            finished_ms: Some(200),
            phase: Phase::Completed {
                result: TaskOutput::Command(Box::new(cmd)),
            },
            live: None,
            recovery_available: false,
        });
        assert!(!shell_failed(&exited));
        let ev = serde_json::to_value(&exited).unwrap();
        assert_eq!(ev["status"], "exited");
        assert_eq!(ev["exit_code"], 1);
        assert_eq!(ev["stdout"], "out\n");
        assert_eq!(ev["stderr"], "err\n");
        assert!(ev.get("stdout_stored").is_none());
        assert!(ev.get("submitted_ms").is_none());
        assert!(ev.get("last_client_ms").is_none());
        assert!(ev.get("live").is_none());

        let running = ShellReply(Report {
            task_id: tid,
            tool: Kind::Shell,
            cwd: PathBuf::from("/tmp"),
            submitted_ms: 100,
            finished_ms: Some(200),
            phase: Phase::Running,
            live: Some(Box::new(LivePreview {
                elapsed_ms: 500,
                stdout_bytes: 12,
                stderr_bytes: 0,
                stdout_tail: "working...".into(),
                stderr_tail: String::new(),
            })),
            recovery_available: false,
        });
        assert!(!shell_failed(&running));
        let rv = serde_json::to_value(&running).unwrap();
        assert_eq!(rv["status"], "running");
        assert_eq!(rv["live"]["stdout_tail"], "working...");
        assert!(
            rv.get("stdout_tail").is_none(),
            "never merge live.stdout_tail into top-level"
        );

        let failed = ShellReply(Report {
            task_id: tid,
            tool: Kind::Shell,
            cwd: PathBuf::from("/tmp"),
            submitted_ms: 100,
            finished_ms: Some(200),
            phase: Phase::Failed {
                error: Failure::new(crate::error::Code::ExecutionFailed, "spawn failed", "retry"),
                result: None,
            },
            live: None,
            recovery_available: false,
        });
        assert!(shell_failed(&failed));
        let fv = serde_json::to_value(&failed).unwrap();
        assert_eq!(fv["status"], "failed");
        assert_eq!(fv["error"]["code"], "execution_failed");
    }

    #[test]
    fn tasks_and_cancel_wire_projection_matches_protocol() {
        let d = tempfile::tempdir().unwrap();
        let cwd = std::fs::canonicalize(d.path()).unwrap();
        let tid_shell = Uuid::new_v4();
        let tid_edit = Uuid::new_v4();

        // Tasks list: Shell completed serializes as "exited", Edit completed as "completed".
        let list = TasksReply::List(crate::jobs::List {
            cwd: Some(cwd.clone()),
            tasks: vec![
                crate::jobs::Summary {
                    task_id: tid_shell,
                    owner: "u".into(),
                    tool: Kind::Shell,
                    cwd: cwd.clone(),
                    status: crate::jobs::State::Completed,
                    submitted_ms: 10,
                    finished_ms: Some(20),
                },
                crate::jobs::Summary {
                    task_id: tid_edit,
                    owner: "u".into(),
                    tool: Kind::Edit,
                    cwd: cwd.clone(),
                    status: crate::jobs::State::Completed,
                    submitted_ms: 11,
                    finished_ms: Some(21),
                },
            ],
            total: 2,
        });
        let lv = serde_json::to_value(&list).unwrap();
        assert_eq!(lv["tasks"][0]["status"], "exited");
        assert_eq!(lv["tasks"][1]["status"], "completed");
        assert!(lv["tasks"][0].get("owner").is_none());
        assert!(lv["tasks"][0].get("submitted_ms").is_none());
        assert!(lv["tasks"][0].get("finished_ms").is_none());

        // Tasks single task (Shell completed): flat command fields, status="exited", no internal telemetry.
        let cmd = CommandOutput {
            exit_code: Some(0),
            pid: None,
            stdout: "ok\n".into(),
            stderr: String::new(),
            stdout_tail: None,
            stderr_tail: None,
            stdout_bytes: 3,
            stderr_bytes: 0,
            stdout_next_offset: 3,
            stderr_next_offset: 0,
            stdout_stored: 3,
            stderr_stored: 0,
            stdout_encoding_errors: false,
            stderr_encoding_errors: false,
            output_truncated: false,
            logs_truncated: false,
            error_context: vec![],
            hint: None,
        };
        let shell_task = TasksReply::Task(Box::new(Report {
            task_id: tid_shell,
            tool: Kind::Shell,
            cwd: cwd.clone(),
            submitted_ms: 100,
            finished_ms: Some(200),
            phase: Phase::Completed {
                result: TaskOutput::Command(Box::new(cmd.clone())),
            },
            live: None,
            recovery_available: false,
        }));
        let sv = serde_json::to_value(&shell_task).unwrap();
        assert_eq!(sv["status"], "exited");
        assert_eq!(sv["exit_code"], 0);
        assert_eq!(sv["stdout"], "ok\n");
        assert!(sv.get("submitted_ms").is_none());
        assert!(sv.get("stdout_stored").is_none());
        assert!(sv.get("stderr_stored").is_none());
        assert!(sv.get("result").is_none());

        // Tasks single task (Files): 16-hex sha256 + POSIX relative path, no 64-char or abs path leaks.
        let full_before = "a".repeat(64);
        let full_after = "b".repeat(64);
        let edit_task = TasksReply::Task(Box::new(Report {
            task_id: tid_edit,
            tool: Kind::Edit,
            cwd: cwd.clone(),
            submitted_ms: 100,
            finished_ms: Some(200),
            phase: Phase::Completed {
                result: TaskOutput::Files(Receipt {
                    preview: false,
                    success: true,
                    crash_atomic: true,
                    files: vec![FileReceipt {
                        path: cwd.join("src/lib.rs"),
                        before_sha256: Some(full_before.clone()),
                        sha256: Some(full_after.clone()),
                        outcome: Outcome::Applied,
                        error: None,
                        diff: "@@ -1 +1 @@\n-a\n+b\n".into(),
                        diff_truncated: false,
                        added_lines: 1,
                        removed_lines: 1,
                    }],
                    error: None,
                    cwd: Some(cwd.clone()),
                }),
            },
            live: None,
            recovery_available: true,
        }));
        let ev = serde_json::to_value(&edit_task).unwrap();
        assert_eq!(ev["status"], "completed");
        assert_eq!(ev["sha256"], &full_after[..16]);
        assert_eq!(ev["files"][0]["path"], "src/lib.rs");
        assert_eq!(ev["files"][0]["sha256"], &full_after[..16]);
        assert!(ev["files"][0].get("before_sha256").is_none());
        assert!(ev["files"][0].get("added_lines").is_none());
        assert!(ev["files"][0].get("removed_lines").is_none());
        assert!(ev.get("submitted_ms").is_none());
        assert!(ev.get("result").is_none());

        // CancelReply: clean flat wire projection matching Cancel TS 1-to-1.
        let cancelled = CancelReply(Report {
            task_id: tid_shell,
            tool: Kind::Shell,
            cwd: cwd.clone(),
            submitted_ms: 100,
            finished_ms: Some(150),
            phase: Phase::Cancelled {
                result: Some(Box::new(cmd)),
                not_started: true,
            },
            live: None,
            recovery_available: false,
        });
        let cv = serde_json::to_value(&cancelled).unwrap();
        assert_eq!(cv["status"], "cancelled");
        assert_eq!(cv["not_started"], true);
        assert_eq!(cv["exit_code"], 0);
        assert!(cv.get("stdout").is_none());
        assert!(cv.get("submitted_ms").is_none());
        assert!(cv.get("stdout_stored").is_none());
        assert!(cv.get("stderr_stored").is_none());
    }

    #[test]
    fn terminal_record_wire_projection_and_schema_alignment() {
        let tid = Uuid::new_v4();
        let rec = crate::terminal::Record {
            terminal_id: tid,
            owner: "alice".into(),
            cwd: PathBuf::from("/tmp"),
            program: "/bin/sh".into(),
            pid: Some(4242),
            state: crate::terminal::State::Running,
            rows: 24,
            cols: 80,
            created_ms: 100,
            last_client_ms: 200,
            ended_ms: Some(300),
            exit_code: Some(0),
            output_closed: true,
            output_expired: true,
            error: None,
            fingerprint: "secret".into(),
            close_reason: Some(crate::terminal::State::Closed),
            caller_id: true,
        };
        let v = serde_json::to_value(&rec).unwrap();
        let obj = v.as_object().unwrap();
        let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            vec![
                "cols",
                "cwd",
                "exit_code",
                "program",
                "rows",
                "state",
                "terminal_id"
            ]
        );

        // Verify Explore/Exec TS alignment and terminal_input logical field order.
        let p = crate::auth::Principal::full("test");
        let tools = crate::catalog::exposed_with_env(
            &p,
            Some(std::path::Path::new("/tmp")),
            crate::ShellKind::Auto,
        );
        let explore = tools.iter().find(|t| t.name == "Explore").unwrap();
        let exec = tools.iter().find(|t| t.name == "Exec").unwrap();
        let explore_desc = explore.description.as_deref().unwrap();
        let exec_desc = exec.description.as_deref().unwrap();
        assert!(
            !explore_desc.contains("type FileRes="),
            "Explore should not emit unused FileRes"
        );
        assert!(
            !explore_desc.contains("type LivePreview="),
            "Explore should not emit unused LivePreview"
        );
        assert!(
            explore_desc.contains("tasks(a?:{limit?:number}):Promise<{tasks:{task_id:string;tool:string;cwd:string;status:string}[];total:number;cwd?:string}>"),
            "Explore tasks must be monomorphic list-only: {explore_desc}"
        );
        assert!(
            exec_desc.contains("terminal_input(a:{terminal_id:string;text?:string;key?:string/*enter|esc|shift+tab|up|f1..f12|ctrl+c|alt+b*/;paste?:boolean;input_id?:string}):"),
            "terminal_input field order/hint mismatch: {exec_desc}"
        );
        assert!(
            exec_desc.contains("/*default:create/replace;auto-mkdir*/"),
            "write.mode hint missing: {exec_desc}"
        );
        assert!(
            exec_desc.contains("argv?:string[]/*direct exec, no shell quoting*/"),
            "shell.argv hint missing: {exec_desc}"
        );
        assert!(
            explore_desc.contains("/*wait if since_screen matches/cursor at end*/"),
            "terminal_read.wait_seconds hint missing: {explore_desc}"
        );
        assert!(
            exec_desc.contains("error_context?:ErrCtx[];hint?:string;"),
            "ShellRes missing hint?:string;: {exec_desc}"
        );
    }

    #[test]
    fn shell_and_task_wire_projection_includes_hint_when_present() {
        let tid = Uuid::new_v4();
        let cmd = CommandOutput {
            exit_code: Some(1),
            pid: None,
            stdout: String::new(),
            stderr: "The token '&&' is not a valid statement separator in this version.\n".into(),
            stdout_tail: None,
            stderr_tail: None,
            stdout_bytes: 0,
            stderr_bytes: 66,
            stdout_next_offset: 0,
            stderr_next_offset: 66,
            stdout_stored: 0,
            stderr_stored: 66,
            stdout_encoding_errors: false,
            stderr_encoding_errors: false,
            output_truncated: false,
            logs_truncated: false,
            error_context: vec![],
            hint: Some(
                "PowerShell 5.1 does not support '&&'; use ';' or set shell: \"pwsh\" / \"bash\"."
                    .into(),
            ),
        };
        let report = Report {
            task_id: tid,
            tool: Kind::Shell,
            cwd: PathBuf::from("/tmp"),
            submitted_ms: 100,
            finished_ms: Some(200),
            phase: Phase::Completed {
                result: TaskOutput::Command(Box::new(cmd)),
            },
            live: None,
            recovery_available: false,
        };
        let sv = serde_json::to_value(ShellReply(report.clone())).unwrap();
        assert_eq!(
            sv["hint"],
            "PowerShell 5.1 does not support '&&'; use ';' or set shell: \"pwsh\" / \"bash\"."
        );
        let tv = serde_json::to_value(TasksReply::Task(Box::new(report))).unwrap();
        assert_eq!(
            tv["hint"],
            "PowerShell 5.1 does not support '&&'; use ';' or set shell: \"pwsh\" / \"bash\"."
        );
    }

    #[test]
    fn v102_shell_stdout_stderr_always_string_mut_outcome_and_backend_error() {
        let d = tempfile::tempdir().unwrap();
        let cwd = std::fs::canonicalize(d.path()).unwrap();
        let tid = Uuid::new_v4();

        // 1. ShellReply always serializes stdout & stderr as strings (even when empty or running/queued).
        let empty_cmd = CommandOutput {
            exit_code: Some(0),
            pid: None,
            stdout: String::new(),
            stderr: String::new(),
            stdout_tail: None,
            stderr_tail: None,
            stdout_bytes: 0,
            stderr_bytes: 0,
            stdout_next_offset: 0,
            stderr_next_offset: 0,
            stdout_stored: 0,
            stderr_stored: 0,
            stdout_encoding_errors: false,
            stderr_encoding_errors: false,
            output_truncated: false,
            logs_truncated: false,
            error_context: vec![],
            hint: None,
        };
        let exited = ShellReply(Report {
            task_id: tid,
            tool: Kind::Shell,
            cwd: cwd.clone(),
            submitted_ms: 1,
            finished_ms: Some(2),
            phase: Phase::Completed {
                result: TaskOutput::Command(Box::new(empty_cmd.clone())),
            },
            live: None,
            recovery_available: false,
        });
        let ev = serde_json::to_value(&exited).unwrap();
        assert_eq!(ev["stdout"], "");
        assert_eq!(ev["stderr"], "");

        let running = ShellReply(Report {
            task_id: tid,
            tool: Kind::Shell,
            cwd: cwd.clone(),
            submitted_ms: 1,
            finished_ms: None,
            phase: Phase::Running,
            live: None,
            recovery_available: false,
        });
        let rv = serde_json::to_value(&running).unwrap();
        assert_eq!(rv["stdout"], "");
        assert_eq!(rv["stderr"], "");

        // WireTaskReport keeps empty stdout/stderr as "" for shell commands, omits for non-shell tasks.
        let shell_task = TasksReply::Task(Box::new(Report {
            task_id: tid,
            tool: Kind::Shell,
            cwd: cwd.clone(),
            submitted_ms: 1,
            finished_ms: Some(2),
            phase: Phase::Completed {
                result: TaskOutput::Command(Box::new(empty_cmd)),
            },
            live: None,
            recovery_available: false,
        }));
        let stv = serde_json::to_value(&shell_task).unwrap();
        assert_eq!(stv["stdout"], "");
        assert_eq!(stv["stderr"], "");

        let file1 = FileReceipt {
            path: cwd.join("a.txt"),
            before_sha256: None,
            sha256: Some("a".repeat(64)),
            outcome: Outcome::Applied,
            error: None,
            diff: String::new(),
            diff_truncated: false,
            added_lines: 1,
            removed_lines: 0,
        };
        let file2 = FileReceipt {
            path: cwd.join("b.txt"),
            before_sha256: None,
            sha256: Some("b".repeat(64)),
            outcome: Outcome::Applied,
            error: None,
            diff: String::new(),
            diff_truncated: false,
            added_lines: 1,
            removed_lines: 0,
        };
        let file_task = TasksReply::Task(Box::new(Report {
            task_id: tid,
            tool: Kind::Write,
            cwd: cwd.clone(),
            submitted_ms: 1,
            finished_ms: Some(2),
            phase: Phase::Completed {
                result: TaskOutput::Files(Receipt {
                    preview: false,
                    success: true,
                    crash_atomic: true,
                    files: vec![file1.clone()],
                    error: None,
                    cwd: Some(cwd.clone()),
                }),
            },
            live: None,
            recovery_available: true,
        }));
        let ftv = serde_json::to_value(&file_task).unwrap();
        assert!(ftv.get("stdout").is_none());
        assert!(ftv.get("stderr").is_none());

        // 2. WireMutationReply hoists top-level outcome for single-file, omits for multi-file.
        let single_preview = MutationReply::Preview(Receipt {
            preview: true,
            success: true,
            crash_atomic: false,
            files: vec![FileReceipt {
                outcome: Outcome::Planned,
                ..file1.clone()
            }],
            error: None,
            cwd: Some(cwd.clone()),
        });
        let spv = serde_json::to_value(&single_preview).unwrap();
        assert_eq!(spv["outcome"], "planned");

        let single_applied = MutationReply::Task(Report {
            task_id: tid,
            tool: Kind::Write,
            cwd: cwd.clone(),
            submitted_ms: 1,
            finished_ms: Some(2),
            phase: Phase::Completed {
                result: TaskOutput::Files(Receipt {
                    preview: false,
                    success: true,
                    crash_atomic: true,
                    files: vec![file1.clone()],
                    error: None,
                    cwd: Some(cwd.clone()),
                }),
            },
            live: None,
            recovery_available: true,
        });
        let sav = serde_json::to_value(&single_applied).unwrap();
        assert_eq!(sav["outcome"], "applied");

        let multi_applied = MutationReply::Task(Report {
            task_id: tid,
            tool: Kind::ApplyPatch,
            cwd: cwd.clone(),
            submitted_ms: 1,
            finished_ms: Some(2),
            phase: Phase::Completed {
                result: TaskOutput::Files(Receipt {
                    preview: false,
                    success: true,
                    crash_atomic: true,
                    files: vec![file1, file2],
                    error: None,
                    cwd: Some(cwd),
                }),
            },
            live: None,
            recovery_available: true,
        });
        let mav = serde_json::to_value(&multi_applied).unwrap();
        assert!(
            mav.get("outcome").is_none(),
            "multi-file must omit top-level outcome: {mav}"
        );
        assert!(
            mav.get("sha256").is_none(),
            "multi-file must omit top-level sha256: {mav}"
        );
        assert_eq!(mav["files"][0]["outcome"], "applied");
        assert_eq!(mav["files"][1]["outcome"], "applied");

        // 3. terminal::Backend omits error when None, includes when Some.
        let ok_backend = terminal::Backend {
            implementation: "unix_pty".into(),
            available: true,
            alternate_screen: true,
            process_tree_owned_before_start: false,
            error: None,
        };
        let bv = serde_json::to_value(&ok_backend).unwrap();
        assert!(
            bv.get("error").is_none(),
            "Backend.error=None must be omitted: {bv}"
        );

        let err_backend = terminal::Backend {
            implementation: "conpty".into(),
            available: false,
            alternate_screen: false,
            process_tree_owned_before_start: false,
            error: Some("unavailable".into()),
        };
        let ebv = serde_json::to_value(&err_backend).unwrap();
        assert_eq!(ebv["error"], "unavailable");
    }
}

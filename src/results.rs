//! Typed wire results. JSON conversion happens at the transport boundary.
use crate::util::is_false;
use crate::{
    auth::Profile,
    changes::Receipt,
    jobs::{List, Report},
    terminal,
};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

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
    /// Auto-attached bounded source snippets referenced by a non-zero exit (with short SHA-256).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub error_context: Vec<crate::context::ErrorSnippet>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum TaskOutput {
    Command(Box<CommandOutput>),
    Files(Receipt),
}
#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum MutationReply {
    Preview(Receipt),
    Task(Report),
}
#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum TasksReply {
    Task(Report),
    List(List),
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
    pub roots: Vec<PathBuf>,
    pub principal: String,
    pub scopes: Vec<String>,
    pub profile: Profile,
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
impl MutationReply {
    pub fn failed(&self) -> bool {
        match self {
            Self::Preview(r) => !r.success,
            Self::Task(r) => r.phase.is_failure(),
        }
    }
}
pub fn task_failed(r: &Report) -> bool {
    match &r.phase {
        // A shell command that ran cleanly to exit (even exit != 0, e.g. pytest/rg/cargo check)
        // is a valid observation, not a tool crash. Avoid marking MCP isError=true so agent
        // hosts don't treat routine exit-1 commands as failed tool executions.
        crate::jobs::Phase::Failed {
            error,
            result: Some(TaskOutput::Command(c)),
        } if error.code == crate::error::Code::ExecutionFailed && c.exit_code.is_some() => false,
        other => other.is_failure(),
    }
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

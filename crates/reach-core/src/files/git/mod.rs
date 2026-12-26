//! Cold read-only `git` structured primitive (`status`, `diff`, `log`, `blame`).
//!
//! Hardened against untrusted repository config/hooks/filters/fsmonitor/ext-diff/commondir
//! escapes and bounded by a strict 15-second timeout and 512 KiB stdout cap.
//!
//! ## Module Responsibility Map
//! - [`exec`]: Hardened subprocess invocation, timeout/cap enforcement, repository policy
//!   containment checks, untrusted filter/textconv neutralization, and path validation.
//! - [`parse`]: Pure output parsers for `status --porcelain=v1 -z`, `diff`, `log`, and
//!   `blame --line-porcelain` (folding contiguous same-commit lines into spans).
//! - [`ops`]: Public `run_git_op` dispatcher and command argument builders per action.

mod exec;
mod ops;
mod parse;

use crate::util::is_false;
use serde::{Deserialize, Serialize};

pub use ops::run_git_op;

#[cfg(test)]
use crate::{operation::GitArgs, policy::Policy};
#[cfg(test)]
use exec::filter_disable_args;
#[cfg(test)]
use parse::parse_git_status_output;
#[cfg(test)]
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum GitReply {
    Status(GitStatusReply),
    Diff(GitDiffReply),
    Log(GitLogReply),
    Blame(GitBlameReply),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitStatusReply {
    pub repo: String,
    pub branch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ahead: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub behind: Option<usize>,
    pub clean: bool,
    pub staged: Vec<GitStatusItem>,
    pub unstaged: Vec<GitStatusItem>,
    pub untracked: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unmerged: Vec<GitStatusItem>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitStatusItem {
    pub status: String,
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitDiffReply {
    pub repo: String,
    pub staged: bool,
    pub unified: usize,
    pub files: usize,
    pub insertions: usize,
    pub deletions: usize,
    pub diff: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitLogReply {
    pub repo: String,
    pub commits: Vec<GitCommitItem>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitCommitItem {
    pub hash: String,
    pub author: String,
    pub date: String,
    pub subject: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitBlameReply {
    pub repo: String,
    pub path: String,
    pub spans: Vec<GitBlameSpan>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitBlameSpan {
    pub start_line: usize,
    pub end_line: usize,
    pub hash: String,
    pub author: String,
    pub date: String,
}

#[cfg(test)]
#[path = "../git_tests.rs"]
mod tests;

//! Cold read-only `git` structured primitive (`status`, `diff`, `log`, `blame`).
//!
//! Hardened against untrusted repository config/hooks/filters/fsmonitor/ext-diff/commondir
//! escapes and bounded by a strict 15-second timeout and 512 KiB stdout cap.
use crate::{
    error::{Code, Failure, Result},
    files::resolve,
    operation::GitArgs,
    policy::Policy,
    util::is_false,
};
use serde::{Deserialize, Serialize};
use std::{path::Path, process::Stdio, time::Duration};
use tokio::io::AsyncReadExt;

const GIT_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_GIT_STDOUT_BYTES: usize = 512 * 1024;
const MAX_GIT_STDERR_BYTES: usize = 64 * 1024;
const DEFAULT_LOG_LIMIT: usize = 20;
const MAX_LOG_LIMIT: usize = 100;
const DEFAULT_DIFF_UNIFIED: usize = 3;
const MAX_DIFF_UNIFIED: usize = 20;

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

pub async fn run_git_op(cwd: &Path, policy: &Policy, args: &GitArgs) -> Result<GitReply> {
    let action = args.op.trim().to_ascii_lowercase();
    let repo_dir = cwd.to_path_buf();
    let canonical_repo = policy.check_canonical(&repo_dir)?;
    verify_repo_within_policy(&canonical_repo, policy).await?;

    match action.as_str() {
        "status" => git_status(&canonical_repo, policy, args).await,
        "diff" => git_diff(&canonical_repo, policy, args).await,
        "log" => git_log(&canonical_repo, policy, args).await,
        "blame" => git_blame(&canonical_repo, policy, args).await,
        other => Err(Failure::invalid(format!(
            "unknown git action '{other}'; expected one of: status, diff, log, blame"
        ))),
    }
}

async fn verify_repo_within_policy(repo_dir: &Path, policy: &Policy) -> Result<()> {
    let (stdout, _stderr, code, _) = run_git(
        repo_dir,
        &[
            "rev-parse",
            "--path-format=absolute",
            "--git-dir",
            "--git-common-dir",
            "--show-toplevel",
        ],
    )
    .await?;
    if code != 0 {
        return Err(Failure::new(
            Code::InvalidState,
            "target directory is not inside a git repository",
            "Pass `repo` pointing to a git repository inside an allowed workspace root.",
        ));
    }
    let text = String::from_utf8_lossy(&stdout);
    for line in text.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            policy.check_canonical(Path::new(trimmed))?;
        }
    }
    Ok(())
}

/// Discovers any `filter.<name>.(clean|smudge|process)` and `diff.<driver>.(textconv|command)`
/// config keys in the repo so we can neutralize them on the CLI with `-c <key>=` before running
/// `status`, `diff`, or `blame`.
async fn filter_disable_args(repo_dir: &Path) -> Result<Vec<String>> {
    let (stdout, stderr, code, truncated) = run_git(
        repo_dir,
        &[
            "config",
            "--includes",
            "--name-only",
            "--get-regexp",
            r"^(filter\..*\.(clean|smudge|process)|diff\..*\.(textconv|command))$",
        ],
    )
    .await?;
    if truncated {
        return Err(Failure::new(
            Code::InvalidState,
            "repository filter config exceeded safety cap; refusing to run git",
            "Inspect repository git config for excessive filter.* or diff.* entries.",
        ));
    }
    if code == 1 {
        return Ok(Vec::new());
    }
    if code != 0 {
        return Err(git_failure("config", code, &stderr));
    }
    let mut out = Vec::new();
    for line in String::from_utf8_lossy(&stdout).lines() {
        let key = line.trim();
        if !key.is_empty() {
            out.push("-c".to_owned());
            out.push(format!("{key}="));
        }
    }
    Ok(out)
}

fn validate_optional_path(
    repo_dir: &Path,
    policy: &Policy,
    raw: Option<&str>,
) -> Result<Option<String>> {
    let Some(p) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if p.contains('\0') {
        return Err(Failure::invalid("git path must not contain NUL bytes"));
    }
    if p.starts_with(':') {
        return Err(Failure::invalid(
            "git path must not start with ':' (pathspec magic is disallowed)",
        ));
    }
    let resolved = resolve(repo_dir, p);
    if resolved.exists() {
        policy.check_canonical(&resolved)?;
    } else {
        policy.check_canonical_no_follow_leaf(&resolved)?;
    }
    Ok(Some(p.to_owned()))
}

async fn git_status(repo_dir: &Path, policy: &Policy, args: &GitArgs) -> Result<GitReply> {
    let path_filter = validate_optional_path(repo_dir, policy, args.path.as_deref())?;
    let mut cmd_args = filter_disable_args(repo_dir).await?;
    cmd_args.extend(
        [
            "status",
            "--porcelain=v1",
            "-b",
            "-z",
            "--untracked-files=normal",
        ]
        .into_iter()
        .map(str::to_owned),
    );
    if let Some(p) = path_filter {
        cmd_args.push("--".to_owned());
        cmd_args.push(p);
    }
    let refs: Vec<&str> = cmd_args.iter().map(String::as_str).collect();
    let (stdout, stderr, code, truncated) = run_git(repo_dir, &refs).await?;
    if code != 0 {
        return Err(git_failure("status", code, &stderr));
    }

    Ok(parse_git_status_output(repo_dir, &stdout, truncated))
}

fn parse_git_status_output(repo_dir: &Path, stdout: &[u8], truncated: bool) -> GitReply {
    let mut records: Vec<&[u8]> = stdout.split(|&b| b == 0).collect();
    // Drop trailing empty element after final NUL, or partial truncated trailing record.
    if truncated && !stdout.ends_with(&[0]) {
        records.pop();
    }
    while records.last().is_some_and(|r| r.is_empty()) {
        records.pop();
    }

    let mut branch = String::new();
    let mut ahead = None;
    let mut behind = None;
    let mut staged = Vec::new();
    let mut unstaged = Vec::new();
    let mut untracked = Vec::new();
    let mut unmerged = Vec::new();

    let mut i = 0;
    while i < records.len() {
        let raw = records[i];
        i += 1;
        if let Some(rest) = raw.strip_prefix(b"## ") {
            let rest_str = String::from_utf8_lossy(rest);
            parse_branch_header(&rest_str, &mut branch, &mut ahead, &mut behind);
            continue;
        }
        if raw.len() < 4 || raw[2] != b' ' {
            continue;
        }
        let x = raw[0] as char;
        let y = raw[1] as char;
        let mut path = String::from_utf8_lossy(&raw[3..]).into_owned();
        // In -z porcelain v1, renames/copies include a second NUL-delimited original path.
        if matches!(x, 'R' | 'C') && i < records.len() {
            let orig = String::from_utf8_lossy(records[i]);
            i += 1;
            path = format!("{orig} -> {path}");
        }
        if x == '?' && y == '?' {
            untracked.push(path);
        } else if matches!((x, y), ('U', _) | (_, 'U') | ('A', 'A') | ('D', 'D')) {
            unmerged.push(GitStatusItem {
                status: format!("{x}{y}"),
                path,
            });
        } else {
            if x != ' ' {
                staged.push(GitStatusItem {
                    status: x.to_string(),
                    path: path.clone(),
                });
            }
            if y != ' ' {
                unstaged.push(GitStatusItem {
                    status: y.to_string(),
                    path,
                });
            }
        }
    }

    let clean = staged.is_empty()
        && unstaged.is_empty()
        && untracked.is_empty()
        && unmerged.is_empty()
        && !truncated;
    GitReply::Status(GitStatusReply {
        repo: repo_dir.display().to_string(),
        branch,
        ahead,
        behind,
        clean,
        staged,
        unstaged,
        untracked,
        unmerged,
        truncated,
    })
}

fn parse_branch_header(
    rest: &str,
    branch: &mut String,
    ahead: &mut Option<usize>,
    behind: &mut Option<usize>,
) {
    if let Some((head, bracket)) = rest.split_once(" [") {
        *branch = head.split("...").next().unwrap_or(head).trim().to_owned();
        let inner = bracket.trim_end_matches(']');
        for part in inner.split(',') {
            let p = part.trim();
            if let Some(n) = p.strip_prefix("ahead ") {
                *ahead = n.parse().ok();
            } else if let Some(n) = p.strip_prefix("behind ") {
                *behind = n.parse().ok();
            }
        }
    } else {
        *branch = rest.split("...").next().unwrap_or(rest).trim().to_owned();
    }
}

async fn git_diff(repo_dir: &Path, policy: &Policy, args: &GitArgs) -> Result<GitReply> {
    let path_filter = validate_optional_path(repo_dir, policy, args.path.as_deref())?;
    let unified = args
        .unified
        .map(|n| n.get() as usize)
        .unwrap_or(DEFAULT_DIFF_UNIFIED)
        .min(MAX_DIFF_UNIFIED);
    let mut cmd_args = filter_disable_args(repo_dir).await?;
    cmd_args.extend(
        [
            "diff",
            "--no-color",
            "--no-ext-diff",
            "--no-textconv",
            &format!("-U{unified}"),
        ]
        .into_iter()
        .map(str::to_owned),
    );
    if args.staged {
        cmd_args.push("--cached".to_owned());
    }

    if let Some(p) = path_filter {
        cmd_args.push("--".to_owned());
        cmd_args.push(p);
    }
    let refs: Vec<&str> = cmd_args.iter().map(String::as_str).collect();
    let (stdout, stderr, code, truncated) = run_git(repo_dir, &refs).await?;
    if code != 0 {
        return Err(git_failure("diff", code, &stderr));
    }
    let diff_text = String::from_utf8_lossy(&stdout).into_owned();
    let mut files = 0usize;
    let mut insertions = 0usize;
    let mut deletions = 0usize;
    for line in diff_text.lines() {
        if line.starts_with("diff --git ") {
            files += 1;
        } else if line.starts_with('+') && !line.starts_with("+++") {
            insertions += 1;
        } else if line.starts_with('-') && !line.starts_with("---") {
            deletions += 1;
        }
    }
    Ok(GitReply::Diff(GitDiffReply {
        repo: repo_dir.display().to_string(),
        staged: args.staged,
        unified,
        files,
        insertions,
        deletions,
        diff: diff_text,
        truncated,
    }))
}

async fn git_log(repo_dir: &Path, policy: &Policy, args: &GitArgs) -> Result<GitReply> {
    let path_filter = validate_optional_path(repo_dir, policy, args.path.as_deref())?;
    let limit = args
        .limit
        .map(|n| n.get() as usize)
        .unwrap_or(DEFAULT_LOG_LIMIT)
        .clamp(1, MAX_LOG_LIMIT);
    let mut cmd_args = vec![
        "log".to_owned(),
        format!("-n{limit}"),
        "--date=short".to_owned(),
        "--pretty=format:%h%x1f%an%x1f%ad%x1f%s".to_owned(),
    ];

    if let Some(p) = path_filter {
        cmd_args.push("--".to_owned());
        cmd_args.push(p);
    }
    let refs: Vec<&str> = cmd_args.iter().map(String::as_str).collect();
    let (stdout, stderr, code, truncated) = run_git(repo_dir, &refs).await?;
    if code != 0 {
        return Err(git_failure("log", code, &stderr));
    }
    let raw = String::from_utf8_lossy(&stdout);
    let mut lines: Vec<&str> = raw.lines().collect();
    if truncated && !stdout.ends_with(b"\n") {
        lines.pop();
    }
    let mut commits = Vec::new();
    for line in lines {
        let mut parts = line.splitn(4, '\x1f');
        if let (Some(hash), Some(author), Some(date), Some(subject)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        {
            commits.push(GitCommitItem {
                hash: hash.to_owned(),
                author: author.to_owned(),
                date: date.to_owned(),
                subject: subject.to_owned(),
            });
        }
    }
    Ok(GitReply::Log(GitLogReply {
        repo: repo_dir.display().to_string(),
        commits,
        truncated,
    }))
}

async fn git_blame(repo_dir: &Path, policy: &Policy, args: &GitArgs) -> Result<GitReply> {
    let Some(path) = validate_optional_path(repo_dir, policy, args.path.as_deref())? else {
        return Err(Failure::invalid("git blame requires `path`"));
    };
    let mut cmd_args = filter_disable_args(repo_dir).await?;
    cmd_args.push("blame".to_owned());
    cmd_args.push("--no-textconv".to_owned());
    cmd_args.push("--line-porcelain".to_owned());
    let start_line = args.start_line.map(|n| n.get() as usize);
    let end_line = args.end_line.map(|n| n.get() as usize);
    if let (Some(start), Some(end)) = (start_line, end_line) {
        if start == 0 || end < start {
            return Err(Failure::invalid(
                "git blame requires 1-based start_line <= end_line",
            ));
        }
        cmd_args.push(format!("-L{start},{end}"));
    } else if let Some(start) = start_line {
        if start == 0 {
            return Err(Failure::invalid("git blame start_line must be >= 1"));
        }
        cmd_args.push(format!("-L{start},+100"));
    } else if end_line.is_some() {
        return Err(Failure::invalid(
            "git blame requires `start_line` when `end_line` is specified",
        ));
    }
    cmd_args.push("--".to_owned());
    cmd_args.push(path.clone());
    let refs: Vec<&str> = cmd_args.iter().map(String::as_str).collect();
    let (stdout, stderr, code, truncated) = run_git(repo_dir, &refs).await?;
    if code != 0 {
        return Err(git_failure("blame", code, &stderr));
    }

    let spans = parse_and_fold_blame(&String::from_utf8_lossy(&stdout));
    Ok(GitReply::Blame(GitBlameReply {
        repo: repo_dir.display().to_string(),
        path,
        spans,
        truncated,
    }))
}

fn parse_and_fold_blame(raw: &str) -> Vec<GitBlameSpan> {
    let mut spans: Vec<GitBlameSpan> = Vec::new();
    let mut commit_meta: std::collections::HashMap<String, (String, String)> =
        std::collections::HashMap::new();
    let mut cur_hash = String::new();
    let mut cur_line: usize = 0;
    let mut cur_author = String::new();
    let mut cur_date = String::new();

    for line in raw.lines() {
        if line.starts_with('\t') {
            if !cur_hash.is_empty() && cur_line > 0 {
                if !cur_author.is_empty() || !cur_date.is_empty() {
                    let entry = commit_meta.entry(cur_hash.clone()).or_default();
                    if !cur_author.is_empty() {
                        entry.0.clone_from(&cur_author);
                    }
                    if !cur_date.is_empty() {
                        entry.1.clone_from(&cur_date);
                    }
                }
                let (author, date) = commit_meta
                    .get(&cur_hash)
                    .cloned()
                    .unwrap_or_else(|| (cur_author.clone(), cur_date.clone()));
                let short_hash = cur_hash.chars().take(8).collect::<String>();
                if let Some(last) = spans.last_mut()
                    && last.hash == short_hash
                    && last.end_line + 1 == cur_line
                {
                    last.end_line = cur_line;
                } else {
                    spans.push(GitBlameSpan {
                        start_line: cur_line,
                        end_line: cur_line,
                        hash: short_hash,
                        author,
                        date,
                    });
                }
            }
            cur_hash.clear();
            cur_line = 0;
            cur_author.clear();
            cur_date.clear();
            continue;
        }
        if cur_hash.is_empty() {
            let mut parts = line.split_whitespace();
            if let (Some(hash), Some(_orig), Some(final_l)) =
                (parts.next(), parts.next(), parts.next())
                && hash.len() >= 7
                && hash.bytes().all(|b| b.is_ascii_hexdigit())
            {
                cur_hash = hash.to_owned();
                cur_line = final_l.parse().unwrap_or(0);
            }
        } else if let Some(a) = line.strip_prefix("author ") {
            cur_author = a.to_owned();
        } else if let Some(ts) = line.strip_prefix("author-time ") {
            cur_date = ts.to_owned();
        }
    }
    spans
}

async fn run_git(repo_dir: &Path, args: &[&str]) -> Result<(Vec<u8>, String, i32, bool)> {
    let mut cmd = tokio::process::Command::new("git");
    for var in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_COUNT",
        "GIT_EXTERNAL_DIFF",
        "GIT_SSH",
        "GIT_SSH_COMMAND",
        "GIT_PAGER",
        "PAGER",
    ] {
        cmd.env_remove(var);
    }
    cmd.current_dir(repo_dir)
        .args([
            "--no-pager",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "diff.external=",
            "-c",
            "core.attributesFile=/dev/null",
            "-c",
            "core.untrackedCache=false",
            "-c",
            "protocol.allow=never",
            "-c",
            "core.sshCommand=false",
        ])
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_LITERAL_PATHSPECS", "1")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = cmd.spawn().map_err(|e| {
        Failure::new(
            Code::ExecutionFailed,
            format!("failed to spawn git: {e}"),
            "Ensure `git` is installed and available on PATH.",
        )
    })?;

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();

    let run = async {
        let out_fut = async {
            let mut buf = Vec::new();
            let mut truncated = false;
            if let Some(mut r) = stdout_pipe.take() {
                let mut tmp = [0u8; 8192];
                loop {
                    let n = r.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    let remain = MAX_GIT_STDOUT_BYTES.saturating_sub(buf.len());
                    if remain > 0 {
                        buf.extend_from_slice(&tmp[..n.min(remain)]);
                    }
                    if n > remain {
                        truncated = true;
                    }
                }
            }
            (buf, truncated)
        };
        let err_fut = async {
            let mut buf = Vec::new();
            if let Some(mut r) = stderr_pipe.take() {
                let mut tmp = [0u8; 8192];
                loop {
                    let n = r.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    let remain = MAX_GIT_STDERR_BYTES.saturating_sub(buf.len());
                    if remain > 0 {
                        buf.extend_from_slice(&tmp[..n.min(remain)]);
                    }
                }
            }
            String::from_utf8_lossy(&buf).into_owned()
        };
        let ((stdout, truncated), stderr, status) = tokio::join!(out_fut, err_fut, child.wait());
        let code = status.ok().and_then(|s| s.code()).unwrap_or(-1);
        (stdout, stderr, code, truncated)
    };

    tokio::time::timeout(GIT_TIMEOUT, run).await.map_err(|_| {
        Failure::new(
            Code::Interrupted,
            "git command timed out after 15s",
            "Narrow the git query with `path`, `limit`, or a line range.",
        )
    })
}

fn git_failure(action: &str, code: i32, stderr: &str) -> Failure {
    let msg = stderr.trim();
    Failure::new(
        Code::ExecutionFailed,
        if msg.is_empty() {
            format!("git {action} failed with exit code {code}")
        } else {
            format!("git {action} failed (exit {code}): {msg}")
        },
        "Verify the repository state, ref name, and file path.",
    )
}

#[cfg(test)]
#[path = "git_tests.rs"]
mod tests;

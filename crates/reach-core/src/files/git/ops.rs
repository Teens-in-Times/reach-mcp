//! High-level read-only git operation dispatch and command argument construction.

use super::{
    GitBlameReply, GitReply,
    exec::{
        filter_disable_args, git_failure, run_git, validate_optional_path,
        verify_repo_within_policy,
    },
    parse::{
        parse_and_fold_blame, parse_git_diff_output, parse_git_log_output, parse_git_status_output,
    },
};
use crate::{
    error::{Failure, Result},
    operation::GitArgs,
    policy::Policy,
};
use std::path::Path;

const DEFAULT_LOG_LIMIT: usize = 20;
const MAX_LOG_LIMIT: usize = 100;
const DEFAULT_DIFF_UNIFIED: usize = 3;
const MAX_DIFF_UNIFIED: usize = 20;
const DEFAULT_BLAME_WINDOW: usize = 100;

/// Execute a read-only git primitive (`status`, `diff`, `log`, or `blame`) inside `cwd`.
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
    append_path_filter(&mut cmd_args, path_filter);

    let refs: Vec<&str> = cmd_args.iter().map(String::as_str).collect();
    let (stdout, stderr, code, truncated) = run_git(repo_dir, &refs).await?;
    if code != 0 {
        return Err(git_failure("status", code, &stderr));
    }

    Ok(parse_git_status_output(repo_dir, &stdout, truncated))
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
    append_path_filter(&mut cmd_args, path_filter);

    let refs: Vec<&str> = cmd_args.iter().map(String::as_str).collect();
    let (stdout, stderr, code, truncated) = run_git(repo_dir, &refs).await?;
    if code != 0 {
        return Err(git_failure("diff", code, &stderr));
    }

    Ok(parse_git_diff_output(
        repo_dir,
        args.staged,
        unified,
        &stdout,
        truncated,
    ))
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
    append_path_filter(&mut cmd_args, path_filter);

    let refs: Vec<&str> = cmd_args.iter().map(String::as_str).collect();
    let (stdout, stderr, code, truncated) = run_git(repo_dir, &refs).await?;
    if code != 0 {
        return Err(git_failure("log", code, &stderr));
    }

    Ok(parse_git_log_output(repo_dir, &stdout, truncated))
}

async fn git_blame(repo_dir: &Path, policy: &Policy, args: &GitArgs) -> Result<GitReply> {
    let Some(path) = validate_optional_path(repo_dir, policy, args.path.as_deref())? else {
        return Err(Failure::invalid("git blame requires `path`"));
    };
    let mut cmd_args = filter_disable_args(repo_dir).await?;
    cmd_args.push("blame".to_owned());
    cmd_args.push("--no-textconv".to_owned());
    cmd_args.push("--line-porcelain".to_owned());
    if let Some(range_arg) = build_blame_line_range(args)? {
        cmd_args.push(range_arg);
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

fn build_blame_line_range(args: &GitArgs) -> Result<Option<String>> {
    let start_line = args.start_line.map(|n| n.get() as usize);
    let end_line = args.end_line.map(|n| n.get() as usize);
    match (start_line, end_line) {
        (Some(start), Some(end)) => {
            if start == 0 || end < start {
                return Err(Failure::invalid(
                    "git blame requires 1-based start_line <= end_line",
                ));
            }
            Ok(Some(format!("-L{start},{end}")))
        }
        (Some(start), None) => {
            if start == 0 {
                return Err(Failure::invalid("git blame start_line must be >= 1"));
            }
            Ok(Some(format!("-L{start},+{DEFAULT_BLAME_WINDOW}")))
        }
        (None, Some(_)) => Err(Failure::invalid(
            "git blame requires `start_line` when `end_line` is specified",
        )),
        (None, None) => Ok(None),
    }
}

fn append_path_filter(cmd_args: &mut Vec<String>, path_filter: Option<String>) {
    if let Some(p) = path_filter {
        cmd_args.push("--".to_owned());
        cmd_args.push(p);
    }
}

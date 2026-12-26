//! Hardened `git` subprocess execution, policy containment checks, and path validation.

use crate::{
    error::{Code, Failure, Result},
    files::resolve,
    policy::Policy,
};
use std::{path::Path, process::Stdio, time::Duration};
use tokio::io::AsyncReadExt;

const GIT_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_GIT_STDOUT_BYTES: usize = 512 * 1024;
const MAX_GIT_STDERR_BYTES: usize = 64 * 1024;

const STRIPPED_GIT_ENV_VARS: &[&str] = &[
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
];

const HARDENED_GIT_ARGS: &[&str] = &[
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
];

pub(super) async fn verify_repo_within_policy(repo_dir: &Path, policy: &Policy) -> Result<()> {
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
pub(super) async fn filter_disable_args(repo_dir: &Path) -> Result<Vec<String>> {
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

pub(super) fn validate_optional_path(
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

pub(super) async fn run_git(
    repo_dir: &Path,
    args: &[&str],
) -> Result<(Vec<u8>, String, i32, bool)> {
    let mut cmd = tokio::process::Command::new("git");
    for var in STRIPPED_GIT_ENV_VARS {
        cmd.env_remove(var);
    }
    cmd.current_dir(repo_dir)
        .args(HARDENED_GIT_ARGS)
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
        let out_fut = read_bounded_pipe(stdout_pipe.take(), MAX_GIT_STDOUT_BYTES);
        let err_fut = read_bounded_pipe(stderr_pipe.take(), MAX_GIT_STDERR_BYTES);
        let ((stdout, truncated), (stderr_bytes, _), status) =
            tokio::join!(out_fut, err_fut, child.wait());
        let stderr = String::from_utf8_lossy(&stderr_bytes).into_owned();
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

async fn read_bounded_pipe<R: tokio::io::AsyncRead + Unpin>(
    pipe: Option<R>,
    cap: usize,
) -> (Vec<u8>, bool) {
    let mut buf = Vec::new();
    let mut truncated = false;
    if let Some(mut reader) = pipe {
        let mut tmp = [0u8; 8192];
        loop {
            let n = reader.read(&mut tmp).await.unwrap_or(0);
            if n == 0 {
                break;
            }
            let remain = cap.saturating_sub(buf.len());
            if remain > 0 {
                buf.extend_from_slice(&tmp[..n.min(remain)]);
            }
            if n > remain {
                truncated = true;
            }
        }
    }
    (buf, truncated)
}

pub(super) fn git_failure(action: &str, code: i32, stderr: &str) -> Failure {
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

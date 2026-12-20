use super::{Context, blocking, schedule::Work};
use crate::{
    error::{Failure, Result},
    jobs::{Completion, Jobs},
    operation::ShellArgs,
    policy::Policy,
    results::{self, MutationReply},
};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

impl Context<'_> {
    pub(crate) async fn shell(self, a: ShellArgs) -> Result<results::ShellReply> {
        validate_shell_args(&a)?;
        let MutationReply::Task(r) = self
            .hand
            .submit_with_cancel_ct(
                self.principal,
                Work::Shell(a),
                self.cancel.clone(),
                self.request_ct.clone(),
                self.internal_task_id,
                self.default_cwd.map(Path::to_path_buf),
                self.default_shell_wait_secs,
            )
            .await?
        else {
            unreachable!("command has no preview")
        };
        if report_has_shell_hint(&r.phase) {
            self.hand.audit.telemetry().record_shell_hint();
        }
        Ok(results::ShellReply(r))
    }
}

fn report_has_shell_hint(phase: &crate::jobs::Phase) -> bool {
    use crate::{jobs::Phase, results::TaskOutput};
    match phase {
        Phase::Completed {
            result: TaskOutput::Command(c),
        }
        | Phase::Failed {
            result: Some(TaskOutput::Command(c)),
            ..
        }
        | Phase::Unknown {
            result: Some(TaskOutput::Command(c)),
            ..
        }
        | Phase::TimedOut { result: c } => c.hint.is_some(),
        _ => false,
    }
}

fn validate_shell_args(a: &ShellArgs) -> Result<()> {
    let has_cmd = a.command.as_deref().is_some_and(|s| !s.trim().is_empty());
    let has_argv = a.argv.is_some();
    match (has_cmd, has_argv) {
        (true, true) => {
            return Err(Failure::invalid(
                "Provide either `command` or `argv`, not both",
            ));
        }
        (false, false) => {
            return Err(Failure::invalid(
                "Provide either a non-blank `command` or `argv`",
            ));
        }
        (false, true) => {
            if a.argv.as_ref().is_some_and(|v| v[0].trim().is_empty()) {
                return Err(Failure::invalid("argv[0] executable must not be blank"));
            }
            if a.shell.is_some() {
                return Err(Failure::invalid(
                    "`shell` override cannot be combined with direct `argv` execution",
                ));
            }
        }
        (true, false) => {}
    }
    if a.env.len() > 128
        || a.env.iter().map(|(k, v)| k.len() + v.len()).sum::<usize>() > 16384
        || a.env
            .iter()
            .any(|(k, v)| k.is_empty() || k.contains(['=', '\0']) || v.contains('\0'))
    {
        return Err(Failure::invalid(
            "Invalid shell environment variables (max 128 entries / 16 KiB)",
        ));
    }
    if let Some(cmd) = &a.command {
        if cmd.contains('\0') {
            return Err(Failure::invalid("Shell command must not contain NUL bytes"));
        }
        if cmd.len() > 256 * 1024 {
            return Err(Failure::invalid("Shell command exceeds 256 KiB"));
        }
    }
    if let Some(argv) = &a.argv {
        let total: usize = argv.iter().map(String::len).sum();
        if argv.iter().any(|arg| arg.contains('\0')) {
            return Err(Failure::invalid("Shell argv must not contain NUL bytes"));
        }
        if total > 256 * 1024 {
            return Err(Failure::invalid("Shell argv exceeds 256 KiB"));
        }
    }
    if a.stdin.as_ref().is_some_and(|s| s.len() > 256 * 1024) {
        return Err(Failure::invalid("Shell stdin exceeds 256 KiB"));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_shell_work(
    jobs: Arc<Jobs>,
    task: Arc<crate::jobs::Task>,
    args: ShellArgs,
    cwd: PathBuf,
    policy: Option<Policy>,
    shell_kind: crate::ShellKind,
    exec_limits: crate::config::ExecLimits,
    pwsh_pool: Arc<crate::process::PwshPool>,
    can_read: bool,
) -> Result<Completion> {
    let effective_shell = args
        .command
        .as_ref()
        .map(|_| args.shell.unwrap_or(shell_kind).resolve());
    let cmd_text = args.command.clone();
    let mut res = crate::process::shell(jobs, task, args, shell_kind, exec_limits, pwsh_pool)
        .await
        .map_err(Failure::from);
    if let Ok(ref mut comp) = res
        && !matches!(comp, Completion::Cancelled { .. })
        && let Some(cmd) = comp.command_mut()
        && cmd.exit_code.is_some_and(|c| c != 0)
        && cmd.hint.is_none()
    {
        let diag_stderr = match cmd.stderr_tail.as_deref() {
            Some(tail) if !tail.is_empty() => format!("{}\n{tail}", cmd.stderr),
            _ => cmd.stderr.clone(),
        };
        cmd.hint = crate::context::diagnose_shell_error(
            effective_shell,
            cmd_text.as_deref(),
            cmd.exit_code,
            &diag_stderr,
        );
    }
    if can_read
        && let Some(policy) = policy
        && let Ok(ref mut comp) = res
        && !matches!(comp, Completion::Cancelled { .. })
        && let Some(cmd) = comp.command_mut()
        && cmd.exit_code.is_some_and(|c| c != 0)
        && cmd.error_context.is_empty()
    {
        let stdout = cmd.stdout.clone();
        let stderr = cmd.stderr.clone();
        let stdout_tail = cmd.stdout_tail.clone();
        let stderr_tail = cmd.stderr_tail.clone();
        if let Ok(snippets) = blocking(move || {
            Ok(crate::context::extract_error_context(
                &cwd,
                &policy,
                &stdout,
                &stderr,
                stdout_tail.as_deref(),
                stderr_tail.as_deref(),
            ))
        })
        .await
        {
            cmd.error_context = snippets;
        }
    }
    res
}

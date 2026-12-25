use super::{Context, blocking};
use crate::{
    error::{Code, Failure, Result},
    operation::ShellArgs,
    policy::Policy,
    process::{ShRequest, ShRunOutcome},
    results::ShellReply,
};
use std::{
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio_util::sync::CancellationToken;

const SH_INLINE_STREAM_LIMIT: usize = 64 * 1024;
const SH_QUIET_TAIL_LINES: usize = 5;

struct PreparedShell {
    req: ShRequest,
    cwd: PathBuf,
    effective_shell: Option<crate::config::ShellKind>,
    cmd_text: Option<String>,
    compact_hint: String,
    quiet: bool,
    raw_ansi: bool,
    compact_auto: bool,
    timeout_s: u64,
}

struct WatcherGuard {
    ct: CancellationToken,
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for WatcherGuard {
    fn drop(&mut self) {
        self.ct.cancel();
        if let Some(h) = self.handle.take() {
            h.abort();
        }
    }
}

struct FormattedStreams {
    stdout: String,
    stderr: String,
    stdout_tail: Option<String>,
    stderr_tail: Option<String>,
    spill_key: Option<String>,
    truncated: bool,
}

impl Context<'_> {
    pub(crate) async fn shell(self, a: ShellArgs) -> Result<ShellReply> {
        let prepared = self.prepare_shell_request(a).await?;
        let (cancel_ct, _watcher_guard) =
            spawn_cancel_watcher(self.cancel.clone(), self.request_ct.clone());

        let outcome = crate::process::run_sh(
            prepared.req,
            self.hand.config.shell,
            self.hand.config.exec_limits(),
            self.hand.pwsh_pool.clone(),
            cancel_ct,
            self.live_tail.clone(),
        )
        .await
        .map_err(Failure::from)?;
        drop(_watcher_guard);

        let streams = self.finalize_shell_streams(
            &outcome,
            prepared.quiet,
            prepared.raw_ansi,
            prepared.compact_auto,
            &prepared.compact_hint,
        );
        let (hint, error_context) = self
            .collect_failure_diagnostics(
                &outcome,
                prepared.effective_shell,
                prepared.cmd_text.as_deref(),
                &prepared.cwd,
                &streams,
            )
            .await;
        let error = map_outcome_error(
            outcome.timed_out,
            outcome.cancelled,
            outcome.io_error,
            prepared.timeout_s,
            outcome.idle_ms,
        );

        Ok(ShellReply {
            exit_code: outcome.exit_code,
            stdout: streams.stdout,
            stderr: streams.stderr,
            spill_key: streams.spill_key,
            truncated: streams.truncated,
            error_context,
            hint,
            error,
        })
    }

    async fn prepare_shell_request(&self, a: ShellArgs) -> Result<PreparedShell> {
        if self
            .cancel
            .as_ref()
            .is_some_and(|f| f.load(Ordering::Acquire))
            || self.request_ct.as_ref().is_some_and(|ct| ct.is_cancelled())
        {
            return Err(Failure::new(
                Code::Interrupted,
                "Command cancelled",
                "Start a new call if the command is still needed.",
            ));
        }
        validate_sh_args(&a)?;
        let cwd = self.cwd(a.cwd.clone()).await?;
        let timeout_s = a.timeout_s.map(|n| n.get()).unwrap_or(300).clamp(1, 86400);
        let effective_shell = a
            .command
            .as_ref()
            .map(|_| a.shell.unwrap_or(self.hand.config.shell).resolve());
        let cmd_text = a.command.clone();
        let compact_hint = cmd_text
            .clone()
            .unwrap_or_else(|| a.argv.as_ref().map(|v| v.join(" ")).unwrap_or_default());
        let quiet = a.quiet;
        let raw_ansi = a.raw_ansi;
        let compact_auto = match a
            .compact
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            None => false,
            Some(v) if v.eq_ignore_ascii_case("off") => false,
            Some(v) if v.eq_ignore_ascii_case("auto") => true,
            Some(other) => {
                return Err(Failure::invalid(format!(
                    "invalid sh `compact` value '{other}'; expected 'auto' or 'off'"
                )));
            }
        };
        let req = ShRequest {
            cwd: cwd.clone(),
            command: a.command,
            argv: a.argv.map(|s| s.to_vec()),
            env: a.env,
            stdin: a.stdin,
            shell: a.shell,
            timeout_s,
        };
        Ok(PreparedShell {
            req,
            cwd,
            effective_shell,
            cmd_text,
            compact_hint,
            quiet,
            raw_ansi,
            compact_auto,
            timeout_s,
        })
    }

    fn finalize_shell_streams(
        &self,
        outcome: &ShRunOutcome,
        quiet: bool,
        raw_ansi: bool,
        compact_auto: bool,
        command_hint: &str,
    ) -> FormattedStreams {
        let (raw_stdout, _) = crate::jobs::decode_text_bytes(&outcome.stdout_raw);
        let (raw_stderr, _) = crate::jobs::decode_text_bytes(&outcome.stderr_raw);

        let mut stdout = if raw_ansi {
            raw_stdout.clone()
        } else {
            clean_piped_output(&raw_stdout)
        };
        let mut stderr = if raw_ansi {
            raw_stderr.clone()
        } else {
            clean_piped_output(&raw_stderr)
        };

        let mut truncated = outcome.stdout_bytes > outcome.stdout_raw.len() as u64
            || outcome.stderr_bytes > outcome.stderr_raw.len() as u64;
        let mut spill_key: Option<String> = None;
        let mut stdout_tail: Option<String> = None;
        let mut stderr_tail: Option<String> = None;

        // Quiet mode: on exit_code == 0 with >5 stdout lines, spill full stdout and return last 5 lines.
        let mut quiet_applied = false;
        if quiet
            && outcome.exit_code == Some(0)
            && !outcome.timed_out
            && !outcome.cancelled
            && stdout.lines().count() > SH_QUIET_TAIL_LINES
        {
            let raw_spill = if stderr.len() > SH_INLINE_STREAM_LIMIT {
                combine_spill_streams(&raw_stdout, &raw_stderr)
            } else {
                raw_stdout.clone()
            };
            if let Some(key) = self
                .hand
                .code_mode
                .spill_text(&self.principal.credential_id, &raw_spill)
            {
                self.hand.audit.telemetry().record_spill_to_store();
                spill_key = Some(key);
            } else {
                truncated = true;
            }
            stdout = last_n_lines(&stdout, SH_QUIET_TAIL_LINES);
            quiet_applied = true;
        }
        if !quiet_applied && compact_auto && !outcome.timed_out && !outcome.cancelled {
            let comp_out =
                crate::process::compact_shell_output(command_hint, &stdout, outcome.exit_code);
            let comp_err =
                crate::process::compact_shell_output(command_hint, &stderr, outcome.exit_code);
            let saved = comp_out.bytes_saved.saturating_add(comp_err.bytes_saved);
            if comp_out.compacted || comp_err.compacted {
                let raw_spill = combine_spill_streams(&raw_stdout, &raw_stderr);
                if let Some(key) = self
                    .hand
                    .code_mode
                    .spill_text(&self.principal.credential_id, &raw_spill)
                {
                    self.hand.audit.telemetry().record_spill_to_store();
                    spill_key = Some(key);
                }
                if comp_out.compacted {
                    stdout = comp_out.text;
                    if let Some(ref key) = spill_key {
                        let hint_line = format!("\n[compacted; full output: load(\"{key}\")]");
                        if stdout.len() + hint_line.len() < SH_INLINE_STREAM_LIMIT {
                            stdout.push_str(&hint_line);
                        }
                    }
                }
                if comp_err.compacted {
                    stderr = comp_err.text;
                    if !comp_out.compacted
                        && let Some(ref key) = spill_key
                    {
                        let hint_line = format!("\n[compacted; full output: load(\"{key}\")]");
                        if stderr.len() + hint_line.len() < SH_INLINE_STREAM_LIMIT {
                            stderr.push_str(&hint_line);
                        }
                    }
                }
                if saved > 0 {
                    self.hand
                        .audit
                        .telemetry()
                        .record_shell_compact_bytes_saved(saved as u64);
                }
            }
        }
        if !quiet_applied
            && spill_key.is_none()
            && (stdout.len() > SH_INLINE_STREAM_LIMIT || stderr.len() > SH_INLINE_STREAM_LIMIT)
        {
            let raw_spill = combine_spill_streams(&raw_stdout, &raw_stderr);
            if let Some(key) = self
                .hand
                .code_mode
                .spill_text(&self.principal.credential_id, &raw_spill)
            {
                self.hand.audit.telemetry().record_spill_to_store();
                spill_key = Some(key);
            }
        }
        apply_inline_stream_limit(
            &mut stdout,
            &mut stdout_tail,
            &mut truncated,
            spill_key.as_deref(),
        );
        apply_inline_stream_limit(
            &mut stderr,
            &mut stderr_tail,
            &mut truncated,
            spill_key.as_deref(),
        );

        FormattedStreams {
            stdout,
            stderr,
            stdout_tail,
            stderr_tail,
            spill_key,
            truncated,
        }
    }

    async fn collect_failure_diagnostics(
        &self,
        outcome: &ShRunOutcome,
        effective_shell: Option<crate::config::ShellKind>,
        cmd_text: Option<&str>,
        cwd: &Path,
        streams: &FormattedStreams,
    ) -> (Option<String>, Vec<crate::context::ErrorSnippet>) {
        if outcome.cancelled || !outcome.exit_code.is_some_and(|c| c != 0) {
            return (None, Vec::new());
        }
        let hint = crate::context::diagnose_shell_error(
            effective_shell,
            cmd_text,
            outcome.exit_code,
            &streams.stderr,
        );
        if hint.is_some() {
            self.hand.audit.telemetry().record_shell_hint();
        }
        let mut error_context = Vec::new();
        if self.principal.allows("Read") {
            let base_policy = self.hand.base_policy.clone();
            let config = self.hand.config.clone();
            let principal = self.principal.clone();
            let out_s = streams.stdout.clone();
            let err_s = streams.stderr.clone();
            let out_t = streams.stdout_tail.clone();
            let err_t = streams.stderr_tail.clone();
            let cwd_c = cwd.to_path_buf();
            if let Ok(snippets) = blocking(move || {
                let policy = Policy::with_base(&base_policy, &config, &principal)?;
                Ok(crate::context::extract_error_context(
                    &cwd_c,
                    &policy,
                    &out_s,
                    &err_s,
                    out_t.as_deref(),
                    err_t.as_deref(),
                ))
            })
            .await
            {
                error_context = snippets;
            }
        }
        (hint, error_context)
    }
}

fn spawn_cancel_watcher(
    flag: Option<Arc<AtomicBool>>,
    req_ct: Option<CancellationToken>,
) -> (CancellationToken, WatcherGuard) {
    let cancel_ct = CancellationToken::new();
    let watcher = if flag.is_some() || req_ct.is_some() {
        let ct = cancel_ct.clone();
        Some(tokio::spawn(async move {
            loop {
                if flag.as_ref().is_some_and(|f| f.load(Ordering::Acquire)) {
                    ct.cancel();
                    break;
                }
                tokio::select! {
                    _ = ct.cancelled() => break,
                    _ = async {
                        if let Some(ref r) = req_ct {
                            r.cancelled().await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    } => {
                        ct.cancel();
                        break;
                    }
                    _ = tokio::time::sleep(std::time::Duration::from_millis(25)) => {}
                }
            }
        }))
    } else {
        None
    };
    let guard = WatcherGuard {
        ct: cancel_ct.clone(),
        handle: watcher,
    };
    (cancel_ct, guard)
}

fn apply_inline_stream_limit(
    stream: &mut String,
    tail: &mut Option<String>,
    truncated: &mut bool,
    spill_key: Option<&str>,
) {
    if stream.len() > SH_INLINE_STREAM_LIMIT {
        *tail = Some(tail_utf8(stream, SH_INLINE_STREAM_LIMIT));
        head_tail_truncate(stream, SH_INLINE_STREAM_LIMIT, spill_key);
        *truncated = true;
    }
}

fn map_outcome_error(
    timed_out: bool,
    cancelled: bool,
    io_error: Option<String>,
    timeout_s: u64,
    idle_ms: u64,
) -> Option<Failure> {
    if timed_out {
        Some(Failure::new(
            Code::ExecutionFailed,
            format!(
                "Command timed out after {timeout_s}s (idle_ms={idle_ms}; {})",
                if idle_ms < 5_000 {
                    "still producing output"
                } else {
                    "silent/possibly hung"
                }
            ),
            "Increase timeout_s or use proc_open for long-running processes.",
        ))
    } else if cancelled {
        Some(Failure::new(
            Code::Interrupted,
            "Command cancelled",
            "Start a new call if the command is still needed.",
        ))
    } else {
        io_error.map(|io_err| Failure::new(Code::Io, io_err, "Inspect command output or retry."))
    }
}

fn validate_sh_args(a: &ShellArgs) -> Result<()> {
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
            return Err(Failure::invalid("Command must not contain NUL bytes"));
        }
        if cmd.len() > 256 * 1024 {
            return Err(Failure::invalid("Command exceeds 256 KiB"));
        }
    }
    if let Some(argv) = &a.argv {
        let total: usize = argv.iter().map(String::len).sum();
        if argv.iter().any(|arg| arg.contains('\0')) {
            return Err(Failure::invalid("argv must not contain NUL bytes"));
        }
        if total > 256 * 1024 {
            return Err(Failure::invalid("argv exceeds 256 KiB"));
        }
    }
    if a.stdin.as_ref().is_some_and(|s| s.len() > 256 * 1024) {
        return Err(Failure::invalid("stdin exceeds 256 KiB"));
    }
    Ok(())
}

/// Strip decorative ANSI SGR sequences (`\x1b\[[0-9;]*m`) and normalize `\r` progress-bar
/// overwrites (keeping final overwritten text per line).
pub(crate) fn clean_piped_output(raw: &str) -> String {
    let stripped = strip_ansi_sgr(raw);
    if !stripped.contains('\r') {
        return stripped;
    }
    let normalized = stripped.replace("\r\n", "\n");
    let mut out = String::with_capacity(normalized.len());
    for chunk in normalized.split_inclusive('\n') {
        let (line, nl) = match chunk.strip_suffix('\n') {
            Some(l) => (l, "\n"),
            None => (chunk, ""),
        };
        if line.contains('\r') {
            let final_seg = line.rsplit('\r').find(|s| !s.is_empty()).unwrap_or("");
            out.push_str(final_seg);
        } else {
            out.push_str(line);
        }
        out.push_str(nl);
    }
    out
}

fn strip_ansi_sgr(s: &str) -> String {
    if !s.contains('\x1b') {
        return s.to_owned();
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'[' {
            let mut j = i + 2;
            while j < bytes.len() && (bytes[j].is_ascii_digit() || bytes[j] == b';') {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'm' {
                i = j + 1;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(&e.into_bytes()).into_owned())
}

fn last_n_lines(s: &str, n: usize) -> String {
    let lines: Vec<&str> = s.lines().collect();
    let start = lines.len().saturating_sub(n);
    let mut out = lines[start..].join("\n");
    if s.ends_with('\n') && !out.is_empty() {
        out.push('\n');
    }
    out
}

fn head_tail_truncate(s: &mut String, max_bytes: usize, spill_key: Option<&str>) {
    if s.len() <= max_bytes {
        return;
    }
    let marker_est = 96usize;
    if max_bytes <= marker_est + 64 {
        truncate_utf8(s, max_bytes);
        return;
    }
    let head_target = ((max_bytes - marker_est) * 2) / 5;
    let mut head_end = head_target.min(s.len());
    while head_end > 0 && !s.is_char_boundary(head_end) {
        head_end -= 1;
    }
    if let Some(nl) = s[..head_end].rfind('\n')
        && nl >= head_end.saturating_sub(256)
    {
        head_end = nl + 1;
    }
    let head = &s[..head_end];
    let tail_budget = max_bytes.saturating_sub(head.len() + marker_est);
    let mut tail_start = s.len().saturating_sub(tail_budget).max(head_end);
    while tail_start < s.len() && !s.is_char_boundary(tail_start) {
        tail_start += 1;
    }
    if let Some(nl) = s[tail_start..].find('\n')
        && nl < 256
        && tail_start + nl + 1 < s.len()
    {
        tail_start += nl + 1;
    }
    let tail = &s[tail_start..];
    let omitted = s.len().saturating_sub(head.len() + tail.len());
    let marker = match spill_key {
        Some(k) => format!("\n... [{omitted} bytes omitted; full output in load(\"{k}\")] ...\n"),
        None => format!("\n... [{omitted} bytes omitted] ...\n"),
    };
    let mut combined = String::with_capacity(head.len() + marker.len() + tail.len());
    combined.push_str(head);
    combined.push_str(&marker);
    combined.push_str(tail);
    if combined.len() > max_bytes {
        truncate_utf8(&mut combined, max_bytes);
    }
    *s = combined;
}

fn tail_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut start = s.len() - max_bytes;
    while start < s.len() && !s.is_char_boundary(start) {
        start += 1;
    }
    s[start..].to_owned()
}

fn combine_spill_streams(stdout: &str, stderr: &str) -> String {
    if stderr.is_empty() {
        return stdout.to_owned();
    }
    if stdout.is_empty() {
        return stderr.to_owned();
    }
    const SEP: &str = "\n--- stderr ---\n";
    const MAX_COMBINED: usize = crate::code_mode::store::MAX_SPILL_BYTES;
    if stdout.len() + SEP.len() + stderr.len() <= MAX_COMBINED {
        return format!("{stdout}{SEP}{stderr}");
    }
    let stderr_cap = (MAX_COMBINED / 4).min(stderr.len());
    let stderr_slice = tail_utf8(stderr, stderr_cap);
    let stdout_cap = MAX_COMBINED.saturating_sub(SEP.len() + stderr_slice.len());
    let mut out = stdout.to_owned();
    truncate_utf8(&mut out, stdout_cap);
    format!("{out}{SEP}{stderr_slice}")
}

fn truncate_utf8(s: &mut String, max_bytes: usize) {
    if s.len() <= max_bytes {
        return;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
}

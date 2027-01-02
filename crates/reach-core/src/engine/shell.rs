use super::{Context, Hand, blocking};
use crate::{
    error::{Code, Failure, Result},
    operation::ShellArgs,
    policy::Policy,
    process::ShRequest,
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

#[path = "shell_hints.rs"]
mod shell_hints;

pub(crate) use super::shell_helpers::clean_piped_output;
use super::shell_helpers::{
    SH_INLINE_STREAM_LIMIT, SH_JSON_COMPACT_EXEMPT_LIMIT, SH_JSON_INLINE_LIMIT,
    SH_QUIET_TAIL_LINES, combine_spill_streams, head_tail_truncate, is_port_in_use_error,
    is_valid_json_stdout, is_valid_ndjson_stdout, last_n_lines, strip_powershell_posix_env_prefix,
    tail_utf8, tail_utf8_slice,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ShellCompactMode {
    Off,
    /// Implicit default when `compact` is omitted: engages at `>= 2 KiB` on non-JSON output.
    DefaultAuto,
    /// Explicit `compact: "auto"`: engages at `>= 512 B` on non-JSON output.
    ExplicitAuto,
}

impl ShellCompactMode {
    const fn min_bytes(self) -> Option<usize> {
        match self {
            Self::Off => None,
            Self::DefaultAuto => Some(crate::process::COMPACT_DEFAULT_AUTO_MIN_BYTES),
            Self::ExplicitAuto => Some(crate::process::COMPACT_EXPLICIT_AUTO_MIN_BYTES),
        }
    }
}

struct PreparedShell {
    req: ShRequest,
    cwd: PathBuf,
    effective_shell: Option<crate::config::ShellKind>,
    cmd_text: Option<String>,
    compact_argv: Option<Vec<String>>,
    quiet: bool,
    raw_ansi: bool,
    compact_mode: ShellCompactMode,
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
    raw_stdout_tail: String,
    raw_stderr_tail: String,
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

        let exit_code = outcome.exit_code;
        let timed_out = outcome.timed_out;
        let cancelled = outcome.cancelled;
        let idle_ms = outcome.idle_ms;
        let io_error = outcome.io_error;
        let stdout_bytes = outcome.stdout_bytes;
        let stderr_bytes = outcome.stderr_bytes;
        let stdout_raw = outcome.stdout_raw;
        let stderr_raw = outcome.stderr_raw;

        let finalize_ctx = ShellFinalizeCtx {
            hand: self.hand.clone(),
            credential_id: self.principal.credential_id.clone(),
            client_kind: self.principal.client_kind,
            is_direct_outer: self.cell_id.is_none(),
            shell_saved_bytes: self.shell_saved_bytes.clone(),
            redact_secrets: self.hand.config.advanced.redact_secrets,
            quiet: prepared.quiet,
            raw_ansi: prepared.raw_ansi,
            compact_mode: prepared.compact_mode,
            exit_code,
            timed_out,
            cancelled,
            stdout_bytes,
            stderr_bytes,
        };

        // Offload multi-tens-of-KiB stream decoding, ANSI stripping, compaction, and secret
        // redaction off the Tokio async worker thread (`L-2`), while keeping tiny outputs inline.
        let streams = if stdout_raw.len().saturating_add(stderr_raw.len()) >= 32 * 1024 {
            let cmd_owned = prepared.cmd_text.clone();
            let argv_owned = prepared.compact_argv.clone();
            blocking(move || {
                let hint_ref = match (cmd_owned.as_deref(), argv_owned.as_deref()) {
                    (Some(cmd), _) => crate::process::ShellCommandHint::Shell(cmd),
                    (None, Some(argv)) => crate::process::ShellCommandHint::Argv(argv),
                    (None, None) => crate::process::ShellCommandHint::Shell(""),
                };
                Ok(finalize_shell_streams_owned(
                    &finalize_ctx,
                    stdout_raw,
                    stderr_raw,
                    hint_ref,
                ))
            })
            .await?
        } else {
            let compact_hint = match (
                prepared.cmd_text.as_deref(),
                prepared.compact_argv.as_deref(),
            ) {
                (Some(cmd), _) => crate::process::ShellCommandHint::Shell(cmd),
                (None, Some(argv)) => crate::process::ShellCommandHint::Argv(argv),
                (None, None) => crate::process::ShellCommandHint::Shell(""),
            };
            finalize_shell_streams_owned(&finalize_ctx, stdout_raw, stderr_raw, compact_hint)
        };

        let compact_hint = match (
            prepared.cmd_text.as_deref(),
            prepared.compact_argv.as_deref(),
        ) {
            (Some(cmd), _) => crate::process::ShellCommandHint::Shell(cmd),
            (None, Some(argv)) => crate::process::ShellCommandHint::Argv(argv),
            (None, None) => crate::process::ShellCommandHint::Shell(""),
        };
        let (mut hint, error_context) = self
            .collect_failure_diagnostics(
                exit_code,
                timed_out,
                cancelled,
                prepared.effective_shell,
                prepared.cmd_text.as_deref(),
                &prepared.cwd,
                &streams,
            )
            .await;
        if !cancelled
            && !timed_out
            && let Some((norm_cmd, parsed_run)) = super::test_delta::parse_test_run_tail(
                compact_hint,
                exit_code,
                &streams.raw_stdout_tail,
                &streams.raw_stderr_tail,
            )
        {
            let store = Arc::clone(&self.hand.test_deltas);
            let owner_id = self.principal.id.clone();
            let cwd_c = prepared.cwd.clone();
            if let Ok(Some(delta_line)) = blocking(move || {
                Ok(store.record_parsed_run(&owner_id, &cwd_c, norm_cmd, parsed_run))
            })
            .await
            {
                let had_hint = hint.is_some();
                hint = Some(match hint {
                    Some(existing) => format!("{existing}\n{delta_line}"),
                    None => delta_line,
                });
                if !had_hint {
                    self.hand.audit.telemetry().record_shell_hint();
                }
            }
        }
        let error = map_outcome_error(timed_out, cancelled, io_error, prepared.timeout_s, idle_ms);

        Ok(ShellReply {
            exit_code,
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
        let timeout_s = a
            .timeout_ms
            .map(|n| n.get().div_ceil(1_000))
            .unwrap_or(300)
            .clamp(1, 86_400);
        let effective_shell = a
            .command
            .as_ref()
            .map(|_| a.shell.unwrap_or(self.hand.config.shell).resolve());
        let mut env = a.env;
        let command = match a.command {
            Some(cmd)
                if matches!(
                    effective_shell,
                    Some(crate::config::ShellKind::Pwsh | crate::config::ShellKind::Powershell)
                ) =>
            {
                Some(strip_powershell_posix_env_prefix(&cmd, &mut env))
            }
            other => other,
        };
        let cmd_text = command.clone();
        let argv_vec = a.argv.map(|s| s.to_vec());
        let compact_argv = argv_vec.clone();
        let quiet = a.quiet;
        let raw_ansi = a.raw_ansi;
        let compact_mode = match a.compact {
            None => ShellCompactMode::DefaultAuto,
            Some(false) => ShellCompactMode::Off,
            Some(true) => ShellCompactMode::ExplicitAuto,
        };
        let req = ShRequest {
            cwd: cwd.clone(),
            command,
            argv: argv_vec,
            env,
            stdin: a.stdin,
            shell: a.shell,
            timeout_s,
        };
        Ok(PreparedShell {
            req,
            cwd,
            effective_shell,
            cmd_text,
            compact_argv,
            quiet,
            raw_ansi,
            compact_mode,
            timeout_s,
        })
    }

    fn check_port_in_use_hint_inner(&self, streams: &FormattedStreams) -> Option<String> {
        self.check_port_in_use_hint(streams)
    }

    fn check_port_in_use_hint(&self, streams: &FormattedStreams) -> Option<String> {
        if !is_port_in_use_error(&streams.stdout, &streams.stderr) {
            return None;
        }
        let active = self.hand.terminals.list_active_owned(&self.principal.id);
        Some(if active.is_empty() {
            "Port already in use (EADDRINUSE); check running servers or use another port."
                .to_owned()
        } else {
            let procs: Vec<String> = active
                .into_iter()
                .take(4)
                .map(|(pid, prog)| format!("{pid} ({prog})"))
                .collect();
            format!(
                "Port already in use (EADDRINUSE). Active background processes you own: {}. Stop a conflicting one via tools.proc_send({{ id, close: true }}) or Cancel({{ id }}).",
                procs.join(", ")
            )
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn collect_failure_diagnostics(
        &self,
        exit_code: Option<i32>,
        timed_out: bool,
        cancelled: bool,
        effective_shell: Option<crate::config::ShellKind>,
        cmd_text: Option<&str>,
        cwd: &Path,
        streams: &FormattedStreams,
    ) -> (Option<String>, Vec<crate::context::ErrorSnippet>) {
        if cancelled {
            return (None, Vec::new());
        }
        if timed_out {
            let hint = self.check_port_in_use_hint_inner(streams);
            if hint.is_some() {
                self.hand.audit.telemetry().record_shell_hint();
            }
            return (hint, Vec::new());
        }
        if exit_code == Some(0) {
            if let Some(tip) = shell_hints::maybe_replaceable_hint(cmd_text) {
                self.hand.audit.telemetry().record_shell_hint();
                return (Some(tip), Vec::new());
            }
            return (None, Vec::new());
        }
        if !exit_code.is_some_and(|c| c != 0)
            || shell_hints::is_non_error_exit_one(cmd_text, exit_code, &streams.stderr)
        {
            return (None, Vec::new());
        }
        let mut hint = crate::context::diagnose_shell_error(
            effective_shell,
            cmd_text,
            exit_code,
            &streams.stderr,
        )
        .or_else(|| {
            shell_hints::diagnose_dialect_misuse(
                effective_shell,
                cmd_text,
                exit_code,
                &streams.stderr,
            )
        })
        .or_else(|| shell_hints::diagnose_python_encoding_error(&streams.stderr, &streams.stdout));
        if hint.is_none() {
            hint = self.check_port_in_use_hint(streams);
        }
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
            if let Ok((snippets, observed_hashes, more_locations)) = blocking(move || {
                let policy = Policy::with_base(&base_policy, &config, &principal)?;
                Ok(crate::context::extract_error_context_full(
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
                for (canon, full_sha) in observed_hashes {
                    self.hand.snapshots.record_observed_sha256_canonical(
                        &self.principal.id,
                        &canon,
                        &full_sha,
                    );
                }
                error_context = snippets;
                if let Some(more) = crate::context::format_more_locations(&more_locations) {
                    hint = match hint {
                        Some(existing) => Some(format!("{existing}\n{more}")),
                        None => Some(more),
                    };
                }
            }
        }
        (hint, error_context)
    }
}

struct ShellFinalizeCtx {
    hand: Hand,
    credential_id: String,
    client_kind: crate::types::CodingAgentKind,
    is_direct_outer: bool,
    shell_saved_bytes: Option<Arc<std::sync::atomic::AtomicU64>>,
    redact_secrets: bool,
    quiet: bool,
    raw_ansi: bool,
    compact_mode: ShellCompactMode,
    exit_code: Option<i32>,
    timed_out: bool,
    cancelled: bool,
    stdout_bytes: u64,
    stderr_bytes: u64,
}

fn spill_shell_stream_with_ctx(ctx: &ShellFinalizeCtx, raw: &str) -> Option<String> {
    let scrubbed = if ctx.redact_secrets {
        crate::util::redact::redact_secrets(raw)
    } else {
        std::borrow::Cow::Borrowed(raw)
    };
    let key = ctx
        .hand
        .code_mode
        .spill_text(&ctx.credential_id, &scrubbed)?;
    ctx.hand.audit.telemetry().record_spill_to_store();
    Some(key)
}

fn finalize_shell_streams_owned(
    ctx: &ShellFinalizeCtx,
    stdout_raw: Vec<u8>,
    stderr_raw: Vec<u8>,
    command_hint: crate::process::ShellCommandHint<'_>,
) -> FormattedStreams {
    let stdout_raw_len = stdout_raw.len() as u64;
    let stderr_raw_len = stderr_raw.len() as u64;
    let (raw_stdout, _) = crate::jobs::decode_text_vec(stdout_raw);
    let (raw_stderr, _) = crate::jobs::decode_text_vec(stderr_raw);
    let raw_stdout_tail = last_n_lines(
        tail_utf8_slice(&raw_stdout, super::test_delta::MAX_TEST_DELTA_TAIL_BYTES),
        super::test_delta::MAX_TEST_DELTA_TAIL_LINES,
    );
    let raw_stderr_tail = last_n_lines(
        tail_utf8_slice(&raw_stderr, super::test_delta::MAX_TEST_DELTA_TAIL_BYTES),
        super::test_delta::MAX_TEST_DELTA_TAIL_LINES,
    );

    let mut stdout = if ctx.raw_ansi {
        raw_stdout.clone()
    } else {
        clean_piped_output(&raw_stdout)
    };
    let mut stderr = if ctx.raw_ansi {
        raw_stderr.clone()
    } else {
        clean_piped_output(&raw_stderr)
    };

    let mut truncated = ctx.stdout_bytes > stdout_raw_len || ctx.stderr_bytes > stderr_raw_len;
    let mut spill_key: Option<String> = None;
    let mut stdout_tail: Option<String> = None;
    let mut stderr_tail: Option<String> = None;

    // Quiet mode: on exit_code == 0 with >5 stdout lines, spill full stdout and return last 5 lines.
    let mut quiet_applied = false;
    if ctx.quiet
        && ctx.exit_code == Some(0)
        && !ctx.timed_out
        && !ctx.cancelled
        && stdout.lines().count() > SH_QUIET_TAIL_LINES
    {
        let raw_spill: std::borrow::Cow<'_, str> = if stderr.len() > SH_INLINE_STREAM_LIMIT {
            std::borrow::Cow::Owned(combine_spill_streams(&raw_stdout, &raw_stderr))
        } else {
            std::borrow::Cow::Borrowed(&raw_stdout)
        };
        if let Some(key) = spill_shell_stream_with_ctx(ctx, &raw_spill) {
            spill_key = Some(key);
        } else {
            truncated = true;
        }
        stdout = last_n_lines(&stdout, SH_QUIET_TAIL_LINES);
        quiet_applied = true;
    }
    // Preserve valid JSON and NDJSON stdout untouched (e.g. `gh --json`, `cargo metadata`,
    // `cargo test --message-format=json`, `jq -c`) so `r.json()` / `JSON.parse()` line loops
    // never break under default `"auto"` compaction.
    let stdout_is_valid_json = !quiet_applied
        && stdout.len() <= SH_JSON_COMPACT_EXEMPT_LIMIT
        && is_valid_json_stdout(&stdout);
    let stdout_is_exempt_ndjson = !quiet_applied
        && !stdout_is_valid_json
        && ctx.compact_mode == ShellCompactMode::DefaultAuto
        && stdout.len() <= SH_JSON_COMPACT_EXEMPT_LIMIT
        && is_valid_ndjson_stdout(&stdout);
    let mut compact_saved_bytes = 0usize;
    if !quiet_applied
        && let Some(min_bytes) = ctx.compact_mode.min_bytes()
        && !ctx.timed_out
        && !ctx.cancelled
    {
        let comp_out = (!stdout_is_valid_json && !stdout_is_exempt_ndjson).then(|| {
            crate::process::compact_shell_stream_for_hint(
                command_hint,
                &stdout,
                ctx.exit_code,
                false,
                min_bytes,
            )
        });
        let comp_err = crate::process::compact_shell_stream_for_hint(
            command_hint,
            &stderr,
            ctx.exit_code,
            true,
            min_bytes,
        );
        let out_compacted = comp_out.as_ref().is_some_and(|c| c.compacted);
        let saved = comp_out
            .as_ref()
            .map_or(0, |c| c.bytes_saved)
            .saturating_add(comp_err.bytes_saved);
        if out_compacted || comp_err.compacted {
            let raw_spill: std::borrow::Cow<'_, str> =
                if comp_err.compacted || stderr.len() > SH_INLINE_STREAM_LIMIT {
                    std::borrow::Cow::Owned(combine_spill_streams(&raw_stdout, &raw_stderr))
                } else {
                    std::borrow::Cow::Borrowed(&raw_stdout)
                };
            if let Some(key) = spill_shell_stream_with_ctx(ctx, &raw_spill) {
                spill_key = Some(key);
            } else {
                truncated = true;
            }
            if let Some(co) = comp_out
                && co.compacted
            {
                stdout = co.text;
                rewrite_diag_fold_spill_placeholder(&mut stdout, spill_key.as_deref(), false);
                if let Some(ref key) = spill_key {
                    let hint_line = format!("\n[compacted; full output: load(\"{key}\")]");
                    if stdout.len() + hint_line.len() < SH_INLINE_STREAM_LIMIT {
                        stdout.push_str(&hint_line);
                    }
                }
            }
            if comp_err.compacted {
                stderr = comp_err.text;
                rewrite_diag_fold_spill_placeholder(&mut stderr, spill_key.as_deref(), true);
                if let Some(ref key) = spill_key {
                    let hint_line = format!("\n[compacted; full output: load(\"{key}\")]");
                    if stderr.len() + hint_line.len() < SH_INLINE_STREAM_LIMIT {
                        stderr.push_str(&hint_line);
                    }
                }
            }
            compact_saved_bytes = saved;
        }
    }
    let json_inline_passthrough = stdout_is_valid_json
        && stdout.len() > SH_INLINE_STREAM_LIMIT
        && stdout.len() <= SH_JSON_INLINE_LIMIT;
    let stdout_limit = if json_inline_passthrough {
        SH_JSON_INLINE_LIMIT
    } else {
        SH_INLINE_STREAM_LIMIT
    };
    if !quiet_applied
        && spill_key.is_none()
        && (stdout.len() > stdout_limit || stderr.len() > SH_INLINE_STREAM_LIMIT)
    {
        let raw_spill: std::borrow::Cow<'_, str> = if stderr.len() <= SH_INLINE_STREAM_LIMIT {
            std::borrow::Cow::Borrowed(&raw_stdout)
        } else {
            std::borrow::Cow::Owned(combine_spill_streams(&raw_stdout, &raw_stderr))
        };
        if let Some(key) = spill_shell_stream_with_ctx(ctx, &raw_spill) {
            spill_key = Some(key);
        }
    }
    drop(raw_stdout);
    drop(raw_stderr);
    if !json_inline_passthrough {
        apply_inline_stream_limit(
            &mut stdout,
            &mut stdout_tail,
            &mut truncated,
            spill_key.as_deref(),
        );
    }
    apply_inline_stream_limit(
        &mut stderr,
        &mut stderr_tail,
        &mut truncated,
        spill_key.as_deref(),
    );
    if compact_saved_bytes > 0 {
        if let Some(ref sink) = ctx.shell_saved_bytes {
            sink.fetch_add(
                compact_saved_bytes as u64,
                std::sync::atomic::Ordering::Relaxed,
            );
        }
        let direct_delivered = ctx
            .is_direct_outer
            .then(|| stdout.len().saturating_add(stderr.len()) as u64);
        ctx.hand
            .audit
            .telemetry()
            .record_shell_compact_bytes_saved_for_agent(
                ctx.client_kind,
                compact_saved_bytes as u64,
                direct_delivered,
            );
    }

    FormattedStreams {
        stdout,
        stderr,
        raw_stdout_tail,
        raw_stderr_tail,
        stdout_tail,
        stderr_tail,
        spill_key,
        truncated,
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

fn rewrite_diag_fold_spill_placeholder(
    stream: &mut String,
    spill_key: Option<&str>,
    is_stderr: bool,
) {
    if !stream.contains("[compact: omitted ") || !stream.contains("load(\"_out_N\")") {
        return;
    }
    let mut out = String::with_capacity(stream.len() + 32);
    for seg in stream.split_inclusive('\n') {
        if seg.starts_with("[compact: omitted ") && seg.contains("load(\"_out_N\")") {
            let rewritten = match (spill_key, is_stderr) {
                (Some(key), true) => {
                    seg.replace("raw_stdout / load(\"_out_N\")", &format!("load(\"{key}\")"))
                }
                (Some(key), false) => seg.replace("load(\"_out_N\")", &format!("load(\"{key}\")")),
                (None, _) => seg.replace(
                    "; full output in raw_stdout / load(\"_out_N\")",
                    "; full output truncated",
                ),
            };
            out.push_str(&rewritten);
        } else {
            out.push_str(seg);
        }
    }
    *stream = out;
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
            "Increase timeout_ms or use proc_open for long-running processes.",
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
                return Err(Failure::new(
                    Code::InvalidArguments,
                    "`shell` override cannot be combined with direct `argv` execution",
                    "Omit `shell` for direct `argv` execution, or pass a string `command` when selecting `shell` (e.g. \"bash\"/\"pwsh\").",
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

#[cfg(test)]
mod diag_fold_rewrite_tests {
    use super::rewrite_diag_fold_spill_placeholder;

    #[test]
    fn rewrite_only_mutates_compact_omitted_lines() {
        let mut s = concat!(
            "448 | let msg = \"load(\\\"_out_N\\\")\";\n",
            "[compact: omitted 2 cascading error(s) in src/a.rs; full output in raw_stdout / load(\"_out_N\")]\n",
        )
        .to_owned();
        rewrite_diag_fold_spill_placeholder(&mut s, Some("_out_7"), true);
        assert!(
            s.contains("448 | let msg = \"load(\\\"_out_N\\\")\";\n"),
            "{s}"
        );
        assert!(
            s.contains("[compact: omitted 2 cascading error(s) in src/a.rs; full output in load(\"_out_7\")]\n"),
            "{s}"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::validate_sh_args;
    use crate::error::Code;
    use crate::operation::Operation;
    use serde_json::json;

    #[test]
    fn shell_argv_plus_shell_override_fails_closed_with_actionable_hint() {
        for payload in [
            json!({ "argv": ["git", "status"], "shell": "bash" }),
            json!({ "command": ["git", "status"], "shell": "bash" }),
        ] {
            let Operation::Shell(args) = Operation::decode("Shell", payload).unwrap() else {
                panic!("expected Shell");
            };
            let err = validate_sh_args(&args).unwrap_err();
            assert_eq!(err.code, Code::InvalidArguments);
            assert!(
                err.message
                    .contains("cannot be combined with direct `argv` execution"),
                "msg={}",
                err.message
            );
            assert!(
                err.recovery
                    .contains("Omit `shell` for direct `argv` execution")
                    && err.recovery.contains("string `command`"),
                "recovery={}",
                err.recovery
            );
        }
    }
}

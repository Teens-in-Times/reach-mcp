// Adapted in part from QwinkleTee/fastsh (src/runner_win.rs), Copyright (c) 2026 fastsh contributors, licensed under MIT.
//! Unified Windows IOCP loop for `sh`: Job Object events, overlapped named-pipe
//! stdout/stderr reads, and an abort event on one IOCP with 150ms orphan-pipe cutoff.

use std::time::{Duration, Instant};

pub(crate) const LEFT_OPEN_GRACE: Duration = Duration::from_millis(150);
pub(crate) const LEFT_OPEN_LIMIT: Duration = Duration::from_secs(2);
pub(crate) const JOB_EXIT_GRACE: Duration = Duration::from_millis(30);
pub(crate) const JOB_POLL_INTERVAL: Duration = Duration::from_millis(200);

#[cfg(windows)]
pub(crate) const IOCP_KEY_STDOUT: usize = 1;
#[cfg(windows)]
pub(crate) const IOCP_KEY_STDERR: usize = 2;
#[cfg(windows)]
pub(crate) const IOCP_KEY_JOB: usize = 3;
#[cfg(windows)]
pub(crate) const IOCP_KEY_ABORT: usize = 4;

/// Returns `true` for Windows console host helpers ignored during tree-exit checks.
pub(crate) fn is_ignored_helper_process(exe_name: &str) -> bool {
    let base = exe_name.rsplit(['\\', '/']).next().unwrap_or(exe_name);
    base.eq_ignore_ascii_case("conhost.exe") || base.eq_ignore_ascii_case("openconsole.exe")
}

/// Formats a unique high-entropy named-pipe path to prevent local name squatting.
pub(crate) fn format_pipe_name(pid: u32, entropy: &[u8; 16]) -> String {
    let mut hex = String::with_capacity(32);
    for b in entropy {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    format!(r"\\.\pipe\reach-iocp-{pid}-{hex}")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IocpDecision {
    Wait(Duration),
    TerminateJob,
    CancelAndFinish,
    Done,
}

/// Pure-Rust state machine for root exit, job termination, and orphan-pipe draining.
#[derive(Debug, Clone)]
pub(crate) struct DrainState {
    pub(crate) stdout_eof: bool,
    pub(crate) stderr_eof: bool,
    pub(crate) root_exited_at: Option<Instant>,
    pub(crate) job_zero_at: Option<Instant>,
    pub(crate) last_output_at: Instant,
    pub(crate) job_terminated: bool,
    pub(crate) aborted: bool,
    #[cfg(windows)]
    pub(crate) timed_out: bool,
}

impl DrainState {
    pub(crate) fn new(started_at: Instant) -> Self {
        Self {
            stdout_eof: false,
            stderr_eof: false,
            root_exited_at: None,
            job_zero_at: None,
            last_output_at: started_at,
            job_terminated: false,
            aborted: false,
            #[cfg(windows)]
            timed_out: false,
        }
    }
    pub(crate) fn on_root_exited(&mut self, now: Instant) {
        self.root_exited_at.get_or_insert(now);
    }
    pub(crate) fn on_job_zero(&mut self, now: Instant) {
        if self.job_zero_at.is_none() {
            self.job_zero_at = Some(now);
            self.last_output_at = self.last_output_at.max(now);
        }
    }
    pub(crate) fn on_stdout_eof(&mut self) {
        self.stdout_eof = true;
    }
    pub(crate) fn on_stderr_eof(&mut self) {
        self.stderr_eof = true;
    }
    pub(crate) fn on_pipe_bytes(&mut self, now: Instant) {
        self.last_output_at = self.last_output_at.max(now);
    }
    pub(crate) fn on_abort(&mut self) {
        self.aborted = true;
    }
    pub(crate) fn on_job_terminated(&mut self) {
        self.job_terminated = true;
    }
    pub(crate) fn next_action(&self, now: Instant, timeout_at: Option<Instant>) -> IocpDecision {
        let pipes_done = self.stdout_eof && self.stderr_eof;
        if pipes_done && (self.job_zero_at.is_some() || self.root_exited_at.is_some()) {
            return IocpDecision::Done;
        }
        if self.aborted || timeout_at.is_some_and(|d| now >= d) {
            return if !self.job_terminated {
                IocpDecision::TerminateJob
            } else if pipes_done {
                IocpDecision::Done
            } else {
                IocpDecision::CancelAndFinish
            };
        }
        if let Some(zero_at) = self.job_zero_at {
            let idle = now.saturating_duration_since(self.last_output_at);
            let open = now.saturating_duration_since(zero_at);
            if idle >= LEFT_OPEN_GRACE || open >= LEFT_OPEN_LIMIT {
                return IocpDecision::CancelAndFinish;
            }
            let wait = LEFT_OPEN_GRACE
                .saturating_sub(idle)
                .min(LEFT_OPEN_LIMIT.saturating_sub(open));
            return IocpDecision::Wait(cap_to_deadline(wait, now, timeout_at));
        }
        if let Some(exit_at) = self.root_exited_at {
            let since = now.saturating_duration_since(exit_at);
            if !self.job_terminated && since >= JOB_EXIT_GRACE {
                return IocpDecision::TerminateJob;
            }
            let wait = if !self.job_terminated {
                JOB_EXIT_GRACE.saturating_sub(since)
            } else {
                JOB_POLL_INTERVAL
            };
            return IocpDecision::Wait(cap_to_deadline(wait, now, timeout_at));
        }
        IocpDecision::Wait(cap_to_deadline(JOB_POLL_INTERVAL, now, timeout_at))
    }
}

fn cap_to_deadline(wait: Duration, now: Instant, timeout_at: Option<Instant>) -> Duration {
    timeout_at.map_or(wait, |d| wait.min(d.saturating_duration_since(now)))
}

#[cfg(windows)]
#[path = "iocp_win.rs"]
mod win;

#[cfg(windows)]
pub(crate) use win::{
    AbortSignal, IocpStreamArgs, create_overlapped_pipe_pair, create_overlapped_stdin_pipe_pair,
    run_iocp_stream,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ignored_helper_process_matches_conhost_and_openconsole() {
        assert!(is_ignored_helper_process("conhost.exe"));
        assert!(is_ignored_helper_process("CONHOST.EXE"));
        assert!(is_ignored_helper_process(
            r"C:\Windows\System32\conhost.exe"
        ));
        assert!(is_ignored_helper_process("OpenConsole.exe"));
        assert!(is_ignored_helper_process("/tools/openconsole.exe"));
        assert!(!is_ignored_helper_process("node.exe"));
        assert!(!is_ignored_helper_process("pwsh.exe"));
    }

    #[test]
    fn format_pipe_name_is_unique_and_hex_encoded() {
        let e1 = [0x0au8; 16];
        let e2 = [0x0bu8; 16];
        let n1 = format_pipe_name(42, &e1);
        let n2 = format_pipe_name(42, &e2);
        assert!(n1.starts_with(r"\\.\pipe\reach-iocp-42-"));
        assert_eq!(n1.len(), r"\\.\pipe\reach-iocp-42-".len() + 32);
        assert_ne!(n1, n2);
    }

    #[test]
    fn drain_state_truncates_orphan_pipe_after_150ms_idle_or_2s_limit() {
        let t0 = Instant::now();
        let mut st = DrainState::new(t0);
        assert_eq!(
            st.next_action(t0, None),
            IocpDecision::Wait(JOB_POLL_INTERVAL)
        );
        st.on_root_exited(t0);
        assert_eq!(
            st.next_action(t0 + Duration::from_millis(10), None),
            IocpDecision::Wait(Duration::from_millis(20))
        );
        assert_eq!(
            st.next_action(t0 + JOB_EXIT_GRACE, None),
            IocpDecision::TerminateJob
        );
        st.on_job_terminated();
        let z = t0 + Duration::from_millis(40);
        st.on_job_zero(z);
        assert_eq!(
            st.next_action(z + Duration::from_millis(100), None),
            IocpDecision::Wait(Duration::from_millis(50))
        );
        assert_eq!(
            st.next_action(z + LEFT_OPEN_GRACE, None),
            IocpDecision::CancelAndFinish
        );

        let mut sustained = DrainState::new(t0);
        sustained.on_job_zero(t0);
        let mut now = t0;
        while now.saturating_duration_since(t0) < LEFT_OPEN_LIMIT {
            now += Duration::from_millis(100);
            sustained.on_pipe_bytes(now);
            if now.saturating_duration_since(t0) < LEFT_OPEN_LIMIT {
                assert!(matches!(
                    sustained.next_action(now, None),
                    IocpDecision::Wait(_)
                ));
            }
        }
        assert_eq!(
            sustained.next_action(now, None),
            IocpDecision::CancelAndFinish
        );
    }

    #[test]
    fn drain_state_done_abort_and_timeout() {
        let t0 = Instant::now();
        let mut st = DrainState::new(t0);
        st.on_job_zero(t0);
        st.on_stdout_eof();
        st.on_stderr_eof();
        assert_eq!(st.next_action(t0, None), IocpDecision::Done);

        let mut aborted = DrainState::new(t0);
        aborted.on_abort();
        assert_eq!(aborted.next_action(t0, None), IocpDecision::TerminateJob);
        aborted.on_job_terminated();
        assert_eq!(aborted.next_action(t0, None), IocpDecision::CancelAndFinish);

        let mut timed = DrainState::new(t0);
        let deadline = t0 + Duration::from_millis(50);
        assert_eq!(
            timed.next_action(deadline, Some(deadline)),
            IocpDecision::TerminateJob
        );
        timed.on_job_terminated();
        assert_eq!(
            timed.next_action(deadline, Some(deadline)),
            IocpDecision::CancelAndFinish
        );
    }

    #[cfg(windows)]
    #[test]
    fn real_windows_iocp_reaps_fast_exit_cancels_cleanly_and_cuts_orphan_pipe() {
        use std::collections::BTreeMap;

        let cwd = std::env::temp_dir();
        let limits = crate::types::ExecLimits::default();
        let env = BTreeMap::new();

        // 1. Rapid exits must reliably return exact exit codes (never None).
        for expected in [0, 7, 42] {
            let cmd = format!("/d /s /c \"echo fast_{expected} & exit {expected}\"");
            let proc = super::super::spawn_piped_in_job_iocp(
                "cmd.exe",
                super::super::CommandLine::Raw(&cmd),
                &cwd,
                &env,
                false,
                &limits,
            )
            .unwrap();
            let mut out = Vec::new();
            let outcome = run_iocp_stream(
                IocpStreamArgs {
                    process: proc.process,
                    job: proc.job,
                    root_pid: proc.pid,
                    stdout: proc.stdout,
                    stderr: proc.stderr,
                    abort_signal: AbortSignal::new().unwrap(),
                    timeout: Duration::from_secs(10),
                },
                |chunk, is_err| {
                    if !is_err {
                        out.extend_from_slice(chunk);
                    }
                },
            )
            .unwrap();
            assert_eq!(outcome.exit_code, Some(expected), "out={out:?}");
            assert!(!outcome.timed_out && !outcome.cancelled);
            let s = String::from_utf8_lossy(&out);
            assert!(s.contains(&format!("fast_{expected}")), "{s}");
        }

        // 2. AbortSignal cancels an active sleeping child without deadlocking.
        let proc = super::super::spawn_piped_in_job_iocp(
            "cmd.exe",
            super::super::CommandLine::Raw("/d /s /c \"ping -n 30 127.0.0.1 >nul\""),
            &cwd,
            &env,
            false,
            &limits,
        )
        .unwrap();
        let abort = AbortSignal::new().unwrap();
        let abort_trigger = abort.clone();
        let trigger_thread = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(120));
            abort_trigger.trigger();
        });
        let t_cancel = Instant::now();
        let cancelled = run_iocp_stream(
            IocpStreamArgs {
                process: proc.process,
                job: proc.job,
                root_pid: proc.pid,
                stdout: proc.stdout,
                stderr: proc.stderr,
                abort_signal: abort,
                timeout: Duration::from_secs(20),
            },
            |_, _| {},
        )
        .unwrap();
        let _ = trigger_thread.join();
        assert!(cancelled.cancelled, "expected cancelled=true");
        assert!(
            t_cancel.elapsed() < Duration::from_secs(3),
            "abort took {:?}",
            t_cancel.elapsed()
        );

        // 3. Orphan pipe held open after job empties is cut off after ~150ms grace.
        let (out_read, mut out_write) = create_overlapped_pipe_pair().unwrap();
        let (err_read, err_write) = create_overlapped_pipe_pair().unwrap();
        let proc = super::super::spawn_piped_in_job_iocp(
            "cmd.exe",
            super::super::CommandLine::Raw("/d /s /c \"exit 0\""),
            &cwd,
            &env,
            false,
            &limits,
        )
        .unwrap();
        use std::io::Write;
        out_write.write_all(b"orphan-buffered\n").unwrap();
        out_write.flush().unwrap();
        // Keep `out_write` & `err_write` alive on purpose so neither pipe reaches EOF!
        let mut captured = Vec::new();
        let t_orphan = Instant::now();
        let orphan_out = run_iocp_stream(
            IocpStreamArgs {
                process: proc.process,
                job: proc.job,
                root_pid: proc.pid,
                stdout: out_read,
                stderr: err_read,
                abort_signal: AbortSignal::new().unwrap(),
                timeout: Duration::from_secs(10),
            },
            |chunk, is_err| {
                if !is_err {
                    captured.extend_from_slice(chunk);
                }
            },
        )
        .unwrap();
        let orphan_elapsed = t_orphan.elapsed();
        drop(out_write);
        drop(err_write);
        assert_eq!(orphan_out.exit_code, Some(0));
        assert!(!orphan_out.timed_out && !orphan_out.cancelled);
        assert!(
            orphan_elapsed < Duration::from_secs(2),
            "orphan pipe was not cut off promptly: {orphan_elapsed:?}"
        );
        assert!(
            String::from_utf8_lossy(&captured).contains("orphan-buffered"),
            "{captured:?}"
        );
    }
}

#[cfg(windows)]
use super::*;
#[cfg(not(windows))]
use crate::config::ShellKind;

#[cfg(any(windows, test))]
const PWSH_WARM_BACKOFF_BASE: std::time::Duration = std::time::Duration::from_secs(1);
#[cfg(any(windows, test))]
const PWSH_WARM_BACKOFF_CAP: std::time::Duration = std::time::Duration::from_secs(60);
#[cfg(any(windows, test))]
const PWSH_WARM_BACKOFF_MAX_EXP: u32 = 16;

#[cfg(any(windows, test))]
fn compute_warm_backoff(consecutive_failures: u32) -> std::time::Duration {
    let exp = consecutive_failures
        .saturating_sub(1)
        .min(PWSH_WARM_BACKOFF_MAX_EXP);
    let mult = 1u32 << exp;
    PWSH_WARM_BACKOFF_BASE
        .saturating_mul(mult)
        .min(PWSH_WARM_BACKOFF_CAP)
}

#[cfg(any(windows, test))]
#[derive(Default)]
struct WarmBackoff {
    consecutive_failures: u32,
    backoff_until: Option<std::time::Instant>,
}

#[cfg(any(windows, test))]
impl WarmBackoff {
    fn should_skip(&self, now: std::time::Instant) -> bool {
        self.backoff_until.is_some_and(|until| now < until)
    }

    fn record_failure(&mut self, now: std::time::Instant) -> std::time::Duration {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        let delay = compute_warm_backoff(self.consecutive_failures);
        self.backoff_until = Some(now + delay);
        delay
    }

    fn record_success(&mut self) {
        self.consecutive_failures = 0;
        self.backoff_until = None;
    }
}

#[cfg(windows)]
mod win {
    use super::*;
    use std::io::{Read, Write};
    use std::os::windows::io::AsRawHandle;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    const PWSH_IDLE_TTL: Duration = Duration::from_secs(90);

    struct WarmPwsh {
        proc: crate::windows_pty::PipedProcess,
        ctrl_write: std::fs::File,
        ready_at: Instant,
    }

    #[derive(Default)]
    struct State {
        standby: Option<WarmPwsh>,
        in_flight_job: Option<Arc<crate::windows_pty::Job>>,
        spawning: bool,
        closed: bool,
        backoff: WarmBackoff,
    }

    /// One-shot warm standby pool for `pwsh.exe`.
    /// Keeps at most 1 pre-initialized `pwsh.exe` (in its own Job Object, parked in `temp_dir()`
    /// so it never locks workspace directories) waiting on a private control pipe while keeping
    /// stdin/stdout/stderr completely untouched. Each acquired `pwsh.exe` executes a single command
    /// and exits immediately (never reused across commands).
    pub(crate) struct PwshPool {
        proactive_warm: bool,
        exec_limits: crate::config::ExecLimits,
        state: Arc<Mutex<State>>,
    }

    impl PwshPool {
        pub(crate) fn new(
            default_shell: ShellKind,
            exec_limits: crate::config::ExecLimits,
        ) -> Self {
            let has_pwsh = crate::config::detected_shells().pwsh_path.is_some();
            Self {
                proactive_warm: has_pwsh && default_shell.resolve() == ShellKind::Pwsh,
                exec_limits,
                state: Arc::new(Mutex::new(State::default())),
            }
        }

        pub(crate) fn warm(&self) {
            if self.proactive_warm {
                self.ensure_warm();
            }
        }

        #[cfg(test)]
        pub(crate) fn has_standby(&self) -> bool {
            crate::util::lock_or_recover(&self.state).standby.is_some()
        }

        pub(crate) fn evict_idle(&self) {
            let stale = {
                let mut s = crate::util::lock_or_recover(&self.state);
                if s.standby
                    .as_ref()
                    .is_some_and(|w| w.ready_at.elapsed() >= PWSH_IDLE_TTL)
                {
                    s.standby.take()
                } else {
                    None
                }
            };
            if let Some(w) = stale {
                let _ = w.proc.job.terminate();
            }
        }

        pub(crate) fn shutdown(&self) {
            let (standby, in_flight) = {
                let mut s = crate::util::lock_or_recover(&self.state);
                s.closed = true;
                (s.standby.take(), s.in_flight_job.take())
            };
            if let Some(w) = standby {
                let _ = w.proc.job.terminate();
            }
            if let Some(job) = in_flight {
                let _ = job.terminate();
            }
        }

        fn ensure_warm(&self) {
            if crate::config::detected_shells().pwsh_path.is_none() {
                return;
            }
            {
                let mut s = crate::util::lock_or_recover(&self.state);
                let now = Instant::now();
                if s.closed || s.spawning || s.standby.is_some() || s.backoff.should_skip(now) {
                    return;
                }
                s.spawning = true;
            }
            let state = self.state.clone();
            let limits = self.exec_limits.clone();
            let spawned = std::thread::Builder::new()
                .name("reach-pwsh-warm".into())
                .spawn(move || {
                    let warm = spawn_warm_pwsh(&limits, &state);
                    let mut discard: Option<WarmPwsh> = None;
                    {
                        let mut s = crate::util::lock_or_recover(&state);
                        s.spawning = false;
                        s.in_flight_job = None;
                        if let Some(w) = warm {
                            s.backoff.record_success();
                            if s.closed || s.standby.is_some() {
                                discard = Some(w);
                            } else {
                                s.standby = Some(w);
                            }
                        } else if !s.closed {
                            s.backoff.record_failure(Instant::now());
                        }
                    }
                    if let Some(w) = discard {
                        let _ = w.proc.job.terminate();
                    }
                });
            if spawned.is_err() {
                let mut s = crate::util::lock_or_recover(&self.state);
                s.spawning = false;
                if !s.closed {
                    s.backoff.record_failure(Instant::now());
                }
            }
        }

        pub(crate) fn acquire(
            &self,
            cwd: &std::path::Path,
            extra_env: &BTreeMap<String, String>,
            command: &str,
        ) -> Option<crate::windows_pty::PipedProcess> {
            // Check all cold-start conditions BEFORE taking the warm standby so we never waste it.
            if crate::config::detected_shells().pwsh_path.is_none()
                || env_affects_pwsh_startup(extra_env)
                || extra_env.values().any(|v| v.is_empty())
            {
                return None;
            }
            let clean_cwd = crate::windows_pty::process_cwd(cwd);
            let cwd_str = clean_cwd.to_str()?;
            if cwd_str.starts_with(r"\\?\") {
                return None;
            }
            let estimated = cwd_str.len()
                + command.len()
                + extra_env
                    .iter()
                    .map(|(k, v)| k.len() + v.len() + 8)
                    .sum::<usize>()
                + 64;
            if estimated > 48 * 1024 {
                return None;
            }
            {
                let s = crate::util::lock_or_recover(&self.state);
                if s.closed || s.standby.is_none() {
                    return None;
                }
            }
            // Deduplicate case-insensitively by uppercase key to match `piped.rs` env block semantics.
            let mut dedup_upper: BTreeMap<String, (&str, &str)> = BTreeMap::new();
            for (k, v) in extra_env {
                dedup_upper.insert(k.to_uppercase(), (k.as_str(), v.as_str()));
            }
            let dedup_env: BTreeMap<&str, &str> = dedup_upper.into_values().collect();
            #[derive(serde::Serialize)]
            struct Payload<'a> {
                cwd: &'a str,
                cmd: &'a str,
                env: BTreeMap<&'a str, &'a str>,
            }
            let bytes = serde_json::to_vec(&Payload {
                cwd: cwd_str,
                cmd: command,
                env: dedup_env,
            })
            .ok()?;
            if bytes.len() > 48 * 1024 {
                return None;
            }
            let warm = {
                let mut s = crate::util::lock_or_recover(&self.state);
                if s.closed {
                    return None;
                }
                s.standby.take()
            };
            // Always replenish asynchronously in the background after a pwsh invocation.
            self.ensure_warm();
            let mut warm = warm?;
            if !crate::windows_pty::is_process_alive(&warm.proc.process) {
                let _ = warm.proc.job.terminate();
                return None;
            }
            if warm.ctrl_write.write_all(&bytes).is_err() {
                let _ = warm.proc.job.terminate();
                return None;
            }
            drop(warm.ctrl_write);
            Some(warm.proc)
        }
    }

    impl Drop for PwshPool {
        fn drop(&mut self) {
            self.shutdown();
        }
    }

    pub(in crate::process) fn env_affects_pwsh_startup(
        extra_env: &BTreeMap<String, String>,
    ) -> bool {
        extra_env.keys().any(|k| {
            let upper = k.to_ascii_uppercase();
            upper.starts_with("PS")
                || upper.starts_with("POWERSHELL_")
                || upper.starts_with("DOTNET_")
                || upper.starts_with("COMPLUS_")
                || upper.starts_with("XDG_")
                || matches!(
                    upper.as_str(),
                    "USERPROFILE" | "HOME" | "NO_COLOR" | "TERM" | "APPDATA" | "LOCALAPPDATA"
                )
        })
    }

    pub(in crate::process) fn warm_pwsh_bootstrap(
        ready_handle: usize,
        ctrl_handle: usize,
    ) -> String {
        format!(
            concat!(
                "$global:ProgressPreference='SilentlyContinue';",
                "$global:OutputEncoding=[System.Text.UTF8Encoding]::new($false);",
                "[Console]::OutputEncoding=$global:OutputEncoding;",
                "try{{[Console]::InputEncoding=$global:OutputEncoding}}catch{{}};",
                "&(&{{",
                "$d=[System.Text.Json.JsonDocument]::Parse('{{}}');$d.Dispose();",
                "$null=[ScriptBlock]::Create('');",
                "Set-Location -LiteralPath ([System.IO.Directory]::GetCurrentDirectory());",
                "$rf=[System.IO.FileStream]::new([Microsoft.Win32.SafeHandles.SafeFileHandle]::new([IntPtr]{ready_h},$true),[System.IO.FileAccess]::Write);",
                "$rf.WriteByte(82);$rf.Dispose();",
                "$cf=[System.IO.FileStream]::new([Microsoft.Win32.SafeHandles.SafeFileHandle]::new([IntPtr]{ctrl_h},$true),[System.IO.FileAccess]::Read);",
                "$sr=[System.IO.StreamReader]::new($cf,$global:OutputEncoding);",
                "$raw=$sr.ReadToEnd();$sr.Dispose();",
                "if([string]::IsNullOrEmpty($raw)){{exit 0}}",
                "$j=[System.Text.Json.JsonDocument]::Parse($raw);$r=$j.RootElement;",
                "$cwd=$r.GetProperty('cwd').GetString();",
                "$cmd=$r.GetProperty('cmd').GetString();",
                "foreach($p in $r.GetProperty('env').EnumerateObject()){{[System.Environment]::SetEnvironmentVariable($p.Name,$p.Value.GetString())}}",
                "$j.Dispose();",
                "$psCwd=if($cwd.StartsWith('\\\\?\\')){{'Microsoft.PowerShell.Core\\FileSystem::'+$cwd}}else{{$cwd}};",
                "try{{Set-Location -LiteralPath $psCwd -ErrorAction Stop;[System.IO.Directory]::SetCurrentDirectory($cwd)}}catch{{[Console]::Error.WriteLine($_.Exception.Message);exit 1}};",
                "try{{[ScriptBlock]::Create(\"`$global:LASTEXITCODE=0`n\"+$cmd+\"`nif (-not `$?) {{ if (`$LASTEXITCODE) {{ exit `$LASTEXITCODE }} else {{ exit 1 }} }}\")}}",
                "catch{{[Console]::Error.WriteLine($_.Exception.Message);exit 1}}",
                "}});",
                "if(-not $?){{if($LASTEXITCODE){{exit $LASTEXITCODE}}else{{exit 1}}}}"
            ),
            ready_h = ready_handle,
            ctrl_h = ctrl_handle
        )
    }

    fn spawn_warm_pwsh(
        limits: &crate::config::ExecLimits,
        state: &Arc<Mutex<State>>,
    ) -> Option<WarmPwsh> {
        let pwsh = crate::config::detected_shells().pwsh_path.as_ref()?;
        let (ctrl_read, ctrl_write) = crate::windows_pty::pipe().ok()?;
        let (mut ready_read, ready_write) = crate::windows_pty::pipe().ok()?;
        crate::windows_pty::set_inheritable(&ctrl_read).ok()?;
        crate::windows_pty::set_inheritable(&ready_write).ok()?;
        let ctrl_raw = ctrl_read.as_raw_handle();
        let ready_raw = ready_write.as_raw_handle();
        let script = warm_pwsh_bootstrap(ready_raw as usize, ctrl_raw as usize);
        let encoded = encode_utf16le_base64(&script);
        let argv = [
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-OutputFormat",
            "Text",
            "-EncodedCommand",
            &encoded,
        ];
        let program = pwsh.to_string_lossy();
        let temp_cwd = std::env::temp_dir();
        let empty_env = BTreeMap::new();
        let proc = crate::windows_pty::spawn_piped_in_job_extra(
            &program,
            crate::windows_pty::CommandLine::Args(&argv),
            &temp_cwd,
            &empty_env,
            false,
            limits,
            &[ctrl_raw as _, ready_raw as _],
        )
        .ok()?;
        // Drop child-side handles in parent so EOF propagates cleanly on exit.
        drop(ctrl_read);
        drop(ready_write);
        {
            let mut s = crate::util::lock_or_recover(state);
            if s.closed {
                drop(s);
                let _ = proc.job.terminate();
                return None;
            }
            s.in_flight_job = Some(proc.job.clone());
        }
        const PWSH_WARM_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
        let (done_tx, done_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let timed_out = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let watchdog_job = proc.job.clone();
        let watchdog_timed_out = Arc::clone(&timed_out);
        let Ok(watchdog_handle) = std::thread::Builder::new()
            .name("reach-pwsh-warm-watchdog".into())
            .spawn(move || {
                if matches!(
                    done_rx.recv_timeout(PWSH_WARM_HANDSHAKE_TIMEOUT),
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout)
                ) {
                    watchdog_timed_out.store(true, std::sync::atomic::Ordering::Release);
                    let _ = watchdog_job.terminate();
                }
            })
        else {
            let _ = proc.job.terminate();
            return None;
        };
        let mut ready = [0u8; 1];
        let handshake_ok = ready_read.read(&mut ready).ok() == Some(1) && ready[0] == b'R';
        drop(done_tx);
        let _ = watchdog_handle.join();
        if !handshake_ok || timed_out.load(std::sync::atomic::Ordering::Acquire) {
            let _ = proc.job.terminate();
            return None;
        }
        drop(ready_read);
        Some(WarmPwsh {
            proc,
            ctrl_write,
            ready_at: Instant::now(),
        })
    }
}

#[cfg(windows)]
pub(crate) use win::PwshPool;
#[cfg(all(windows, test))]
pub(super) use win::{env_affects_pwsh_startup, warm_pwsh_bootstrap};

#[cfg(not(windows))]
pub(crate) struct PwshPool;

#[cfg(not(windows))]
impl PwshPool {
    pub(crate) fn new(_default_shell: ShellKind, _exec_limits: crate::config::ExecLimits) -> Self {
        Self
    }
    pub(crate) fn warm(&self) {}
    pub(crate) fn evict_idle(&self) {}
    pub(crate) fn shutdown(&self) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn warm_backoff_grows_exponentially_and_caps() {
        let mut backoff = WarmBackoff::default();
        let base = Instant::now();
        assert_eq!(backoff.record_failure(base), Duration::from_secs(1));
        assert_eq!(backoff.consecutive_failures, 1);
        assert_eq!(backoff.record_failure(base), Duration::from_secs(2));
        assert_eq!(backoff.record_failure(base), Duration::from_secs(4));
        assert_eq!(backoff.record_failure(base), Duration::from_secs(8));
        assert_eq!(backoff.record_failure(base), Duration::from_secs(16));
        assert_eq!(backoff.record_failure(base), Duration::from_secs(32));
        assert_eq!(backoff.record_failure(base), Duration::from_secs(60));
        assert_eq!(backoff.record_failure(base), Duration::from_secs(60));
        assert_eq!(backoff.backoff_until, Some(base + Duration::from_secs(60)));
    }

    #[test]
    fn warm_backoff_skips_within_window_and_resets_on_success() {
        let mut backoff = WarmBackoff::default();
        let t0 = Instant::now();
        assert!(!backoff.should_skip(t0));
        let delay = backoff.record_failure(t0);
        assert!(backoff.should_skip(t0));
        assert!(backoff.should_skip(t0 + delay - Duration::from_millis(1)));
        assert!(!backoff.should_skip(t0 + delay));

        backoff.record_success();
        assert_eq!(backoff.consecutive_failures, 0);
        assert_eq!(backoff.backoff_until, None);
        assert!(!backoff.should_skip(t0));
    }

    #[test]
    fn warm_backoff_handles_u32_max_without_overflow() {
        assert_eq!(compute_warm_backoff(u32::MAX), PWSH_WARM_BACKOFF_CAP);
        assert_eq!(compute_warm_backoff(0), PWSH_WARM_BACKOFF_BASE);
    }
}

//! Subcommand implementations for `reach-connect serve --background`, `stop`, and `status`.

#[cfg(windows)]
use super::{lock_files::write_shutdown_request, win_spawn};
use super::{
    lock_files::{
        is_lock_held, read_pid_file, remove_pid_file_if_matches_unlocked, write_reload_request,
    },
    log_writer::append_daemon_log_line,
    process::{self, ProcessOwnership, check_process_ownership, is_connect_process_alive},
};
use crate::{
    home::ReachHome,
    sanitize::sanitize_tunnel_error,
    status::now_unix,
    status_file::{STATUS_STALE_SECS, read_status_snapshot},
};
use anyhow::{Context, Result, bail, ensure};
use serde_json::json;
use std::{
    fs,
    path::Path,
    time::{Duration, Instant},
};

const STOP_GRACE_WAIT: Duration = Duration::from_secs(10);
const STOP_POLL_INTERVAL: Duration = Duration::from_millis(100);
#[cfg(not(windows))]
const STOP_KILL_WAIT: Duration = Duration::from_secs(5);

const LOG_TAIL_MAX_BYTES: u64 = 64 * 1024;

fn read_log_tail(log_path: &Path) -> String {
    use std::io::{Read as _, Seek as _, SeekFrom};
    let Ok((mut file, meta)) = crate::fs_util::open_regular_file_read(log_path, true, "daemon log")
    else {
        return String::new();
    };
    let len = meta.len();
    let start_offset = len.saturating_sub(LOG_TAIL_MAX_BYTES);
    if start_offset > 0 && file.seek(SeekFrom::Start(start_offset)).is_err() {
        return String::new();
    }
    let mut buf = Vec::with_capacity(usize::try_from(len.min(LOG_TAIL_MAX_BYTES)).unwrap_or(0));
    if file.take(LOG_TAIL_MAX_BYTES).read_to_end(&mut buf).is_err() {
        return String::new();
    }
    // When seeking into the middle of a multi-line file, drop the leading partial line.
    // For single-line logs exceeding LOG_TAIL_MAX_BYTES, advance past any leading UTF-8
    // continuation bytes so multi-byte characters are not split into U+FFFD.
    let slice = if start_offset > 0 {
        match buf.iter().position(|&b| b == b'\n') {
            Some(idx) if idx + 1 < buf.len() => &buf[idx + 1..],
            _ => {
                let mut offset = 0;
                while offset < buf.len() && (buf[offset] & 0b1100_0000) == 0b1000_0000 {
                    offset += 1;
                }
                &buf[offset..]
            }
        }
    } else {
        &buf[..]
    };
    let raw = String::from_utf8_lossy(slice);
    let lines: Vec<&str> = raw.lines().collect();
    let start = lines.len().saturating_sub(10);
    lines[start..]
        .iter()
        .map(|line| sanitize_tunnel_error(line))
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn cmd_serve_background(home: &ReachHome, config_path: &Path) -> Result<()> {
    let pid_file = home.connect_pid_file();
    if is_lock_held(home) {
        let pid_hint = read_pid_file(&pid_file)
            .map(|p| format!(" (PID {p})"))
            .unwrap_or_default();
        bail!("Another reach-connect daemon is already running{pid_hint}; stop it first");
    }

    let log_path = home.connect_log_file();
    if let Some(parent) = log_path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create state dir '{}'", parent.display()))?;
    }

    // Pass `--background-child` so the daemon owns `RotatingLogWriter` exclusively and rotates
    // `connect.log` -> `connect.log.1` at runtime without Windows sharing violations.
    let exe = std::env::current_exe().context("failed to locate current reach-connect binary")?;
    let child_args: Vec<std::ffi::OsString> = vec![
        "--home".into(),
        home.root().as_os_str().to_os_string(),
        "--config".into(),
        config_path.as_os_str().to_os_string(),
        "serve".into(),
        "--background-child".into(),
    ];

    #[cfg(windows)]
    let child = {
        let null_out = fs::OpenOptions::new()
            .write(true)
            .open("NUL")
            .context("failed to open Windows NUL device for background child stdout")?;
        let null_err = null_out
            .try_clone()
            .context("failed to duplicate Windows NUL device handle")?;
        win_spawn::spawn_detached_with_stdio(&exe, &child_args, null_out, null_err)
            .context("failed to spawn detached background reach-connect process")?
    };

    #[cfg(not(windows))]
    let mut child = {
        use std::{os::unix::process::CommandExt as _, process::Stdio};
        std::process::Command::new(&exe)
            .args(&child_args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .context("failed to spawn background reach-connect process")?
    };

    let pid = child.id();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut ready = false;
    while Instant::now() < deadline {
        #[cfg(windows)]
        let exited = child.try_wait()?.map(|code| format!("exit code {code}"));
        #[cfg(not(windows))]
        let exited = child.try_wait()?.map(|st| st.to_string());

        if let Some(status) = exited {
            let tail = read_log_tail(&log_path);
            let detail = tail.trim();
            bail!(
                "reach-connect exited immediately ({status}){}",
                if detail.is_empty() {
                    String::new()
                } else {
                    format!(": {detail}")
                }
            );
        }
        if read_pid_file(&pid_file) == Some(pid) && is_lock_held(home) {
            ready = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    if !ready {
        bail!(
            "reach-connect (PID {pid}) did not acquire {} within 5s; check {}",
            home.connect_lock_file().display(),
            log_path.display()
        );
    }

    // Do not open/rotate connect.log from the parent while the child owns RotatingLogWriter.
    println!(
        "reach-connect started in background, PID {pid} (ready). Stop it with: reach-connect --home {} stop",
        home.root().display()
    );
    Ok(())
}

/// Trigger a live config & TLS hot reload on the running `reach-connect` daemon.
pub fn cmd_reload(home: &ReachHome) -> Result<()> {
    let pid_file = home.connect_pid_file();
    let Some(pid) = read_pid_file(&pid_file) else {
        bail!(
            "reach-connect is not running (no PID file at {})",
            pid_file.display()
        );
    };
    match check_process_ownership(pid)? {
        ProcessOwnership::NotRunning => {
            bail!("reach-connect PID {pid} is not running");
        }
        ProcessOwnership::OtherProgram => {
            bail!(
                "PID {pid} now belongs to another program; inspect {}",
                pid_file.display()
            );
        }
        ProcessOwnership::Owned => {}
    }
    ensure!(
        is_lock_held(home),
        "reach-connect PID {pid} does not hold daemon lock {}",
        home.connect_lock_file().display()
    );

    write_reload_request(&home.connect_reload_req_file(), pid)?;
    #[cfg(not(windows))]
    {
        let _ = process::send_unix_signal(pid, process::SIGHUP);
    }
    println!("Triggered hot reload for reach-connect PID {pid}");
    Ok(())
}

pub fn cmd_stop(home: &ReachHome) -> Result<()> {
    let pid_file = home.connect_pid_file();
    let req_path = home.connect_shutdown_req_file();
    let log_path = home.connect_log_file();
    let Some(pid) = read_pid_file(&pid_file) else {
        println!(
            "reach-connect is not running (no PID file at {})",
            pid_file.display()
        );
        return Ok(());
    };
    match check_process_ownership(pid)? {
        ProcessOwnership::NotRunning => {
            let _ = remove_pid_file_if_matches_unlocked(home, pid);
            println!("reach-connect PID {pid} is not running");
            return Ok(());
        }
        ProcessOwnership::OtherProgram => {
            bail!(
                "PID {pid} now belongs to another program; inspect {}",
                pid_file.display()
            );
        }
        ProcessOwnership::Owned => {}
    }

    #[cfg(windows)]
    {
        if write_shutdown_request(&req_path, pid).is_ok() {
            let deadline = Instant::now() + STOP_GRACE_WAIT;
            while Instant::now() < deadline {
                if !process::is_windows_process_running(pid) {
                    let _ = fs::remove_file(&req_path);
                    let _ = remove_pid_file_if_matches_unlocked(home, pid);
                    append_daemon_log_line(
                        &log_path,
                        &format!("[daemon] stopped reach-connect PID {pid}"),
                    );
                    println!("Stopped reach-connect PID {pid}");
                    return Ok(());
                }
                std::thread::sleep(STOP_POLL_INTERVAL);
            }
        }
        // Pin the OS process handle with TERMINATE + SYNCHRONIZE + QUERY rights before re-checking
        // ownership and invoking taskkill.exe so Windows cannot recycle `pid` for an unrelated
        // process before either taskkill.exe or the TerminateProcess fallback completes.
        struct PinGuard(windows_sys::Win32::Foundation::HANDLE);
        impl Drop for PinGuard {
            fn drop(&mut self) {
                if !self.0.is_null() {
                    unsafe {
                        windows_sys::Win32::Foundation::CloseHandle(self.0);
                    }
                }
            }
        }
        let pinned_handle = {
            use windows_sys::Win32::System::Threading::{
                OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
                PROCESS_TERMINATE,
            };
            let h = unsafe {
                OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE | PROCESS_TERMINATE,
                    0,
                    pid,
                )
            };
            if h.is_null() {
                unsafe {
                    OpenProcess(
                        PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                        0,
                        pid,
                    )
                }
            } else {
                h
            }
        };
        let pinned = PinGuard(pinned_handle);
        if pinned.0.is_null()
            || !matches!(check_process_ownership(pid), Ok(ProcessOwnership::Owned))
            || !is_lock_held(home)
        {
            drop(pinned);
            let _ = fs::remove_file(&req_path);
            let _ = remove_pid_file_if_matches_unlocked(home, pid);
            println!("Stopped reach-connect PID {pid}");
            return Ok(());
        }
        let _ = process::windows_system32_cmd("taskkill.exe")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .output();
        let still_running = {
            use windows_sys::Win32::{
                Foundation::WAIT_TIMEOUT,
                System::Threading::{TerminateProcess, WaitForSingleObject},
            };
            if unsafe { WaitForSingleObject(pinned.0, 0) } == WAIT_TIMEOUT && is_lock_held(home) {
                let _ = unsafe { TerminateProcess(pinned.0, 1) };
                let _ = unsafe { WaitForSingleObject(pinned.0, 5_000) };
            }
            let wait = unsafe { WaitForSingleObject(pinned.0, 0) };
            wait == WAIT_TIMEOUT
        };
        drop(pinned);
        let _ = fs::remove_file(&req_path);
        let _ = remove_pid_file_if_matches_unlocked(home, pid);
        ensure!(
            !still_running,
            "could not terminate reach-connect PID {pid}"
        );
        append_daemon_log_line(
            &log_path,
            &format!("[daemon] stopped reach-connect PID {pid}"),
        );
        println!("Stopped reach-connect PID {pid}");
    }

    #[cfg(not(windows))]
    {
        let _ = fs::remove_file(&req_path);
        if !is_lock_held(home) {
            let _ = remove_pid_file_if_matches_unlocked(home, pid);
            println!("reach-connect PID {pid} is not holding daemon lock (removed stale PID file)");
            return Ok(());
        }
        if !matches!(check_process_ownership(pid), Ok(ProcessOwnership::Owned)) {
            let _ = remove_pid_file_if_matches_unlocked(home, pid);
            bail!(
                "PID {pid} no longer belongs to reach-connect; inspect {}",
                pid_file.display()
            );
        }
        process::send_unix_signal(pid, process::SIGTERM)
            .with_context(|| format!("could not send SIGTERM to reach-connect PID {pid}"))?;
        let deadline = Instant::now() + STOP_GRACE_WAIT;
        let mut exited = false;
        while Instant::now() < deadline {
            if !process::is_unix_pid_alive(pid) {
                exited = true;
                break;
            }
            std::thread::sleep(STOP_POLL_INTERVAL);
        }
        if !exited {
            let still_owned = matches!(check_process_ownership(pid), Ok(ProcessOwnership::Owned));
            if still_owned && is_lock_held(home) {
                let _ = process::send_unix_signal(pid, process::SIGKILL);
                let kill_deadline = Instant::now() + STOP_KILL_WAIT;
                while Instant::now() < kill_deadline {
                    if !process::is_unix_pid_alive(pid) {
                        exited = true;
                        break;
                    }
                    std::thread::sleep(STOP_POLL_INTERVAL);
                }
            } else {
                exited = true;
            }
        }
        ensure!(
            exited,
            "reach-connect PID {pid} did not exit after SIGTERM and SIGKILL"
        );
        let _ = remove_pid_file_if_matches_unlocked(home, pid);
        append_daemon_log_line(
            &log_path,
            &format!("[daemon] stopped reach-connect PID {pid}"),
        );
        println!("Stopped reach-connect PID {pid}");
    }

    Ok(())
}

pub fn cmd_status(home: &ReachHome) -> Result<()> {
    let pid_file = home.connect_pid_file();
    let pid = read_pid_file(&pid_file);
    let running = pid.is_some_and(is_connect_process_alive) && is_lock_held(home);
    let status_file = home.connect_status_file();

    let (snapshot, status_error) = if status_file.is_file() {
        match read_status_snapshot(&status_file) {
            Ok(snap) => (snap, None),
            Err(err) => (None, Some(err.to_string())),
        }
    } else {
        (None, None)
    };

    let now_s = now_unix();
    let age_secs = snapshot
        .as_ref()
        .map(|s| now_s.saturating_sub(s.updated_at_unix));
    let stale = age_secs.is_some_and(|age| age > STATUS_STALE_SECS);

    let out = json!({
        "running": running,
        "pid": pid,
        "pid_file": pid_file,
        "status_file": status_file,
        "stale": stale,
        "age_secs": age_secs,
        "status_error": status_error,
        "snapshot": snapshot,
    });
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static CMD_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_home(tag: &str) -> ReachHome {
        let seq = CMD_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "reach-connect-daemon-cmd-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        ReachHome::new(dir)
    }

    #[test]
    fn read_log_tail_sanitizes_sensitive_tokens() {
        let home = temp_home("log-tail");
        let log = home.connect_log_file();
        fs::create_dir_all(log.parent().unwrap()).unwrap();
        fs::write(
            &log,
            "ok line\nsocks5://alice:supersecret@127.0.0.1:7890 failed on /home/alice/.ssh/id_ed25519\n",
        )
        .unwrap();

        let tail = read_log_tail(&log);
        assert!(tail.contains("ok line"));
        assert!(
            !tail.contains("supersecret"),
            "tail leaked password: {tail}"
        );
        assert!(!tail.contains("/home/alice"), "tail leaked path: {tail}");
        let _ = fs::remove_dir_all(home.root());
    }

    #[test]
    fn read_log_tail_aligns_utf8_on_long_single_line_and_rejects_non_regular() {
        let home = temp_home("log-tail-utf8");
        let log = home.connect_log_file();
        fs::create_dir_all(log.parent().unwrap()).unwrap();
        // 30,000 * 3 bytes = 90,000 bytes > 64 KiB LOG_TAIL_MAX_BYTES; 90000 - 65536 = 24464,
        // and 24464 % 3 == 2 (lands mid-UTF-8 character).
        let huge_single_line = "中".repeat(30_000);
        fs::write(&log, &huge_single_line).unwrap();

        let tail = read_log_tail(&log);
        assert!(!tail.is_empty());
        assert!(
            !tail.contains('\u{FFFD}'),
            "read_log_tail emitted U+FFFD on mid-UTF-8 seek"
        );
        assert!(tail.chars().all(|c| c == '中'));

        // Directories must be refused (return empty string).
        assert!(read_log_tail(home.root()).is_empty());
        let _ = fs::remove_dir_all(home.root());
    }

    #[cfg(not(windows))]
    #[test]
    fn cmd_stop_does_not_kill_unlocked_process() {
        let home = temp_home("stop-unlocked");
        let pid_file = home.connect_pid_file();
        // Write our own PID with NO daemon lock held; cmd_stop must NOT send SIGTERM to self.
        let my_pid = std::process::id();
        super::super::lock_files::write_pid_file_atomic(&pid_file, my_pid).unwrap();
        let res = cmd_stop(&home);
        assert!(res.is_ok(), "cmd_stop should succeed cleanly: {res:?}");
        assert!(
            !pid_file.exists(),
            "matching stale PID file should be removed"
        );
        let _ = fs::remove_dir_all(home.root());
    }
}

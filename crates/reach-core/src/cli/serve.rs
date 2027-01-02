//! Core server lifecycle, background daemon spawning with rotating logs, and graceful stop.
use anyhow::{Context, Result};
use reach_core::{
    Config, ReachHome,
    engine::Hand,
    ops::logs::{DEFAULT_MAX_LOG_BYTES, open_rotating_log_append, tail_log_file},
};
#[cfg(any(windows, test))]
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::time::Duration;
use tokio_util::sync::CancellationToken;

#[cfg(windows)]
pub(crate) use reach_core::ops::connect_bridge::windows_system32_cmd;

pub(crate) fn secure_directory(path: &Path) -> Result<()> {
    reach_core::auth::ensure_private_dir(path)?;
    Ok(())
}

/// Read the first whitespace-delimited token of a PID file as `u32` (backward-compatible with
/// `"<pid>"` as well as `"<pid> <start_token>"` formats).
pub(crate) fn read_pid_file(path: &Path) -> Option<u32> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse().ok())
}

#[cfg(not(windows))]
fn read_pid_file_with_start_token(path: &Path) -> Option<(u32, Option<String>)> {
    let raw = std::fs::read_to_string(path).ok()?;
    let mut parts = raw.split_whitespace();
    let pid: u32 = parts.next()?.parse().ok()?;
    let token = parts.next().map(str::to_owned);
    Some((pid, token))
}

#[cfg(not(windows))]
fn parse_linux_proc_stat_starttime(stat_content: &str) -> Option<String> {
    // `/proc/<pid>/stat` format: `<pid> (<comm>) <state> <ppid> ...` where `<comm>` may contain
    // spaces or parentheses; locate the LAST `)` and take field index 19 (0-based after `)`),
    // which is field 22 (`starttime` in clock ticks since boot).
    let (_, after_comm) = stat_content.rsplit_once(')')?;
    after_comm
        .split_whitespace()
        .nth(19)
        .filter(|tok| !tok.is_empty() && tok.bytes().all(|b| b.is_ascii_digit()))
        .map(|tok| format!("linux_ticks:{tok}"))
}

#[cfg(not(windows))]
fn query_unix_process_start_token(pid: u32) -> Option<String> {
    if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat"))
        && let Some(tok) = parse_linux_proc_stat_starttime(&stat)
    {
        return Some(tok);
    }
    let out = std::process::Command::new("ps")
        .env("LC_ALL", "C")
        .args(["-p", &pid.to_string(), "-o", "lstart="])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let lstart = String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join("_");
    (!lstart.is_empty()).then(|| format!("ps_lstart:{lstart}"))
}

fn acquire_core_lock(home: &ReachHome, busy_msg: &'static str) -> Result<std::fs::File> {
    reach_core::auth::try_acquire_lock_file(&home.core_lock_file(), busy_msg)
}

pub(crate) fn is_core_lock_held(home: &ReachHome) -> bool {
    reach_core::auth::is_lock_file_held(&home.core_lock_file())
}

fn write_pid_file_atomic(state_dir: &Path, pid_file: &Path, pid: u32) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut tmp = tempfile::NamedTempFile::new_in(state_dir)?;
    #[cfg(not(windows))]
    let payload = match query_unix_process_start_token(pid) {
        Some(tok) => format!("{pid} {tok}\n"),
        None => pid.to_string(),
    };
    #[cfg(windows)]
    let payload = pid.to_string();
    tmp.write_all(payload.as_bytes())?;
    tmp.as_file().sync_all()?;
    tmp.persist(pid_file).map_err(|e| e.error)?;
    #[cfg(unix)]
    if let Ok(dir) = std::fs::File::open(state_dir) {
        let _ = dir.sync_all();
    }
    Ok(())
}

struct PidFileGuard {
    path: PathBuf,
    pid: u32,
}

impl Drop for PidFileGuard {
    fn drop(&mut self) {
        if read_pid_file(&self.path) == Some(self.pid) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

pub(crate) fn cmd_stop(home: &ReachHome) -> Result<()> {
    let pid_file = home.core_pid_file();
    let pid = read_pid_file(&pid_file)
        .context("No background Reach daemon recorded for this REACH_HOME")?;
    stop_daemon_process(&home.state_dir(), pid)?;
    if read_pid_file(&pid_file) == Some(pid) && !is_core_lock_held(home) {
        let _ = std::fs::remove_file(&pid_file);
    }
    Ok(())
}

/// Stop core if running; returns `Ok(true)` if a running daemon was stopped, `Ok(false)` if not running.
pub(crate) fn stop_core_if_running(home: &ReachHome) -> Result<bool> {
    let pid_file = home.core_pid_file();
    let Some(pid) = read_pid_file(&pid_file) else {
        return Ok(false);
    };
    stop_daemon_process(&home.state_dir(), pid)?;
    if read_pid_file(&pid_file) == Some(pid) && !is_core_lock_held(home) {
        let _ = std::fs::remove_file(&pid_file);
    }
    Ok(true)
}

#[cfg(windows)]
struct ProcessHandle(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl Drop for ProcessHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.0);
            }
        }
    }
}

#[cfg(windows)]
fn open_windows_daemon_handle(pid: u32) -> Option<ProcessHandle> {
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    };
    let handle = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            pid,
        )
    };
    if handle.is_null() {
        None
    } else {
        Some(ProcessHandle(handle))
    }
}

#[cfg(windows)]
fn is_handle_still_running(handle: &ProcessHandle) -> bool {
    use windows_sys::Win32::{Foundation::WAIT_TIMEOUT, System::Threading::WaitForSingleObject};
    unsafe { WaitForSingleObject(handle.0, 0) == WAIT_TIMEOUT }
}

#[cfg(windows)]
fn stop_daemon_process(state_dir: &Path, pid: u32) -> Result<()> {
    use windows_sys::Win32::{Foundation::WAIT_OBJECT_0, System::Threading::WaitForSingleObject};
    let listing = windows_system32_cmd("tasklist.exe")
        .args(["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"])
        .output()?;
    let row = String::from_utf8_lossy(&listing.stdout)
        .lines()
        .next()
        .unwrap_or_default()
        .trim_start()
        .to_owned();
    let expected_image = std::env::current_exe()
        .ok()
        .and_then(|p| {
            p.file_name()
                .map(|n| n.to_string_lossy().to_ascii_lowercase())
        })
        .unwrap_or_else(|| "reach.exe".to_owned());
    let expected_csv = format!("\"{expected_image}\"");
    if row.to_ascii_lowercase().starts_with(&expected_csv)
        || row.to_ascii_lowercase().starts_with("\"reach.exe\"")
    {
        // Hold the OS process handle before signaling shutdown so the PID cannot be reused
        // between graceful-wait expiry and the forced `taskkill /T /F` fallback.
        let Some(handle) = open_windows_daemon_handle(pid) else {
            let _ = std::fs::remove_file(shutdown_req_path(state_dir));
            println!("Daemon PID {pid} is not running");
            return Ok(());
        };
        if !is_handle_still_running(&handle) {
            let _ = std::fs::remove_file(shutdown_req_path(state_dir));
            println!("Daemon PID {pid} is not running");
            return Ok(());
        }
        if write_shutdown_request(state_dir, pid).is_ok() {
            let wait_ms = u32::try_from(GRACEFUL_STOP_WAIT.as_millis()).unwrap_or(u32::MAX);
            if unsafe { WaitForSingleObject(handle.0, wait_ms) } == WAIT_OBJECT_0 {
                let _ = std::fs::remove_file(shutdown_req_path(state_dir));
                println!("Stopped Reach daemon PID {pid}");
                return Ok(());
            }
        }
        if is_handle_still_running(&handle) {
            let out = windows_system32_cmd("taskkill.exe")
                .args(["/PID", &pid.to_string(), "/T", "/F"])
                .output()?;
            if !out.status.success() && is_handle_still_running(&handle) {
                anyhow::bail!("Could not stop daemon PID {pid}");
            }
        }
        let _ = std::fs::remove_file(shutdown_req_path(state_dir));
        println!("Stopped Reach daemon PID {pid}");
    } else if row.starts_with('"') {
        anyhow::bail!("PID {pid} now belongs to another program; inspect core.pid");
    } else {
        println!("Daemon PID {pid} is not running");
    }
    Ok(())
}

#[cfg(not(windows))]
fn is_reach_process_name(base: &str, expected_name: &str) -> bool {
    base == expected_name || base == "reach"
}

#[cfg(not(windows))]
fn cmdline_is_reach_serve_for_state(
    raw_cmdline: &[u8],
    expected_name: &str,
    state_dir: &Path,
) -> bool {
    let args: Vec<String> = raw_cmdline
        .split(|&b| b == 0)
        .filter(|seg| !seg.is_empty())
        .map(|seg| String::from_utf8_lossy(seg).into_owned())
        .collect();
    let Some(arg0) = args.first() else {
        return false;
    };
    let exe = Path::new(arg0)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    if !is_reach_process_name(&exe, expected_name) {
        return false;
    }
    if !args.iter().skip(1).any(|a| a == "serve") {
        return false;
    }
    // If `--home` is present on the daemon cmdline and `state_dir` has a parent (`REACH_HOME`),
    // verify they resolve to the same directory so a recycled PID running another `reach` instance
    // is never killed.
    if let Some(expected_home) = state_dir.parent() {
        let mut actual_home: Option<&str> = None;
        let mut idx = 1usize;
        while idx < args.len() {
            let arg = args[idx].as_str();
            if arg == "--" {
                break;
            }
            if arg == "--home" || arg == "-H" {
                if let Some(val) = args.get(idx + 1) {
                    actual_home = Some(val.as_str());
                }
                idx += 2;
                continue;
            }
            if let Some(val) = arg
                .strip_prefix("--home=")
                .or_else(|| arg.strip_prefix("-H="))
            {
                actual_home = Some(val);
            } else if let Some(val) = arg.strip_prefix("-H")
                && !val.is_empty()
            {
                actual_home = Some(val);
            }
            idx += 1;
        }
        if let Some(actual_home) = actual_home {
            let exp_canon = std::fs::canonicalize(expected_home)
                .unwrap_or_else(|_| expected_home.to_path_buf());
            let act_canon =
                std::fs::canonicalize(actual_home).unwrap_or_else(|_| PathBuf::from(actual_home));
            if exp_canon != act_canon {
                return false;
            }
        }
    }
    true
}

#[cfg(not(windows))]
fn stop_daemon_process(state_dir: &Path, pid: u32) -> Result<()> {
    anyhow::ensure!(
        pid > 1 && i32::try_from(pid).is_ok_and(|p| p > 1),
        "Refusing to signal invalid daemon PID {pid} in core.pid"
    );
    let pid_file = state_dir.join("core.pid");
    let recorded_start_token = read_pid_file_with_start_token(&pid_file)
        .filter(|(recorded_pid, _)| *recorded_pid == pid)
        .and_then(|(_, tok)| tok);

    let expected_name = std::env::current_exe()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_else(|| "reach".to_owned());
    let ps_out = std::process::Command::new("ps")
        .args(["-p", &pid.to_string(), "-o", "comm="])
        .output()?;
    let comm = String::from_utf8_lossy(&ps_out.stdout).trim().to_owned();
    if comm.is_empty() {
        println!("Daemon PID {pid} is not running");
        return Ok(());
    }

    let base = Path::new(&comm)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| comm.clone());
    let proc_cmdline = std::fs::read(format!("/proc/{pid}/cmdline")).ok();
    let is_reach = match proc_cmdline.as_deref() {
        Some(raw) if !raw.is_empty() => {
            cmdline_is_reach_serve_for_state(raw, &expected_name, state_dir)
        }
        _ => is_reach_process_name(&base, &expected_name),
    };
    anyhow::ensure!(
        is_reach,
        "PID {pid} now belongs to another program ({comm}); inspect core.pid"
    );

    // Verify start-time fingerprint when recorded in `core.pid` to defeat same-binary PID reuse.
    // Fail closed if `core.pid` recorded a start token but live lookup returned `None`.
    let live_start_token = query_unix_process_start_token(pid);
    if let Some(expected_tok) = recorded_start_token.as_deref() {
        let Some(actual_tok) = live_start_token.as_deref() else {
            anyhow::bail!(
                "Could not verify start time for PID {pid} (expected {expected_tok}); refusing to signal"
            );
        };
        anyhow::ensure!(
            expected_tok == actual_tok,
            "PID {pid} start time changed (expected {expected_tok}, got {actual_tok}); refusing to signal recycled PID"
        );
    }

    // Require `core.lock` to be actively held by the target daemon before sending SIGTERM so
    // stale `core.pid` files left after a crash never kill a recycled `reach` process.
    let lock_path = state_dir.join("core.lock");
    if !reach_core::auth::is_lock_file_held(&lock_path) {
        println!("Daemon PID {pid} is not holding core.lock (already exited)");
        return Ok(());
    }

    // Re-check start-time token immediately before signaling to shrink the TOCTOU window.
    let pre_signal_token = query_unix_process_start_token(pid);
    let anchor_token = recorded_start_token.or(live_start_token);
    if let Some(anchor) = anchor_token.as_deref() {
        let Some(now_tok) = pre_signal_token.as_deref() else {
            anyhow::bail!(
                "PID {pid} exited or became unreadable before signal delivery; aborting stop"
            );
        };
        anyhow::ensure!(
            anchor == now_tok,
            "PID {pid} was recycled before signal delivery; aborting stop"
        );
    }

    let status = std::process::Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()?;
    anyhow::ensure!(status.success(), "Could not stop daemon PID {pid}");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    let mut exited = false;
    while std::time::Instant::now() < deadline {
        let alive = std::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if !alive {
            exited = true;
            break;
        }
        // If `pid` was immediately recycled by the OS after exiting, its start token will differ
        // and `core.lock` will be released; treat the original daemon as exited cleanly.
        if let (Some(anchor), Some(cur_tok)) = (
            anchor_token.as_deref(),
            query_unix_process_start_token(pid).as_deref(),
        ) && anchor != cur_tok
        {
            exited = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    anyhow::ensure!(
        exited,
        "Daemon PID {pid} did not exit within 20s after SIGTERM"
    );
    println!("Stopped Reach daemon PID {pid}");
    Ok(())
}

fn acquire_startup_lock(home: &ReachHome) -> Result<std::fs::File> {
    reach_core::auth::try_acquire_lock_file(
        &home.state_dir().join("up.lock"),
        "Another reach startup is already in progress for this REACH_HOME",
    )
}

pub(crate) fn cmd_serve_background(
    home: &ReachHome,
    config: &Config,
    config_path: &Path,
) -> Result<()> {
    super::upgrade::cleanup_current_exe_stale_artifacts();
    reach_core::ops::upgrade_status::cleanup_stale_home_upgrade_artifacts(home);
    let _up_lock = acquire_startup_lock(home)?;
    let probe = acquire_core_lock(
        home,
        "Another reach instance owns this REACH_HOME; stop it first or inspect state/core.pid",
    )?;
    drop(probe);
    let exe = std::env::current_exe()?;
    let mut args: Vec<std::ffi::OsString> = vec![
        std::ffi::OsString::from("--home"),
        home.root().as_os_str().to_os_string(),
    ];
    if config_path != home.config_file() {
        args.push(std::ffi::OsString::from("--config"));
        args.push(config_path.as_os_str().to_os_string());
    }
    args.push(std::ffi::OsString::from("serve"));

    let log_path = home.core_log_file();
    let stdout_log = open_rotating_log_append(&log_path, DEFAULT_MAX_LOG_BYTES)?;
    let stderr_log = stdout_log
        .try_clone()
        .context("Failed to clone core.log handle")?;

    #[cfg(windows)]
    let child = reach_core::spawn_detached_with_stdio(&exe, &args, stdout_log, stderr_log)?;
    #[cfg(not(windows))]
    let mut child = {
        let mut cmd = std::process::Command::new(&exe);
        cmd.args(&args)
            .stdin(std::process::Stdio::null())
            .stdout(stdout_log)
            .stderr(stderr_log);
        cmd.spawn()?
    };
    #[cfg(windows)]
    let pid = child.pid();
    #[cfg(not(windows))]
    let pid = child.id();

    let pid_file = home.core_pid_file();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut ready = false;
    while std::time::Instant::now() < deadline {
        #[cfg(windows)]
        let exited = child.try_wait()?.map(|code| format!("exit code: {code}"));
        #[cfg(not(windows))]
        let exited = child.try_wait()?.map(|status| status.to_string());
        if let Some(status) = exited {
            let tail = tail_log_file(&log_path, 20, 8192, None)
                .unwrap_or_default()
                .join("\n");
            let detail = tail.trim();
            anyhow::bail!(
                "Reach exited immediately ({status}){}",
                if detail.is_empty() {
                    String::new()
                } else {
                    format!(": {detail}")
                }
            );
        }
        let pid_matches = read_pid_file(&pid_file) == Some(pid);
        if pid_matches
            && std::net::TcpStream::connect_timeout(
                &config.listen,
                std::time::Duration::from_millis(80),
            )
            .is_ok()
        {
            ready = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    if !ready {
        let tail = tail_log_file(&log_path, 20, 8192, None)
            .unwrap_or_default()
            .join("\n");
        let detail = tail.trim();
        anyhow::bail!(
            "Reach PID {pid} did not become ready on {} within 5s{}",
            config.listen,
            if detail.is_empty() {
                String::new()
            } else {
                format!(": {detail}")
            }
        );
    }
    println!(
        "Reach started in background, PID {pid} (listening) (home: {}).",
        home.root().display()
    );
    Ok(())
}

fn spawn_maintenance_task(hand: Hand, stop: CancellationToken) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(30));
        loop {
            tokio::select! {
                _ = stop.cancelled() => break,
                _ = interval.tick() => {
                    hand.evict_idle_shell_pool();
                    hand.code_mode.evict_idle();
                    let jobs = hand.jobs.clone();
                    if let Err(error) = tokio::task::spawn_blocking(move || jobs.cleanup())
                        .await
                        .unwrap_or_else(|e| {
                            Err(reach_core::error::Failure::new(
                                reach_core::error::Code::Internal,
                                e.to_string(),
                                "Inspect cleanup worker.",
                            ))
                        })
                    {
                        eprintln!("Background task cleanup failed: {error}");
                    }
                }
            }
        }
    })
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut sigterm) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = sigterm.recv() => {}
            }
        } else {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

const HTTP_HEADER_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
const MAX_CONCURRENT_CONNS: usize = 256;

async fn serve_router_with_limits(
    listener: tokio::net::TcpListener,
    router: axum::Router,
    shutdown: CancellationToken,
    header_read_timeout: std::time::Duration,
    max_conns: usize,
) -> std::io::Result<()> {
    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(max_conns));
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            accepted = listener.accept() => {
                let (stream, peer_addr) = match accepted {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("Accept error: {e}");
                        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                        continue;
                    }
                };
                while tasks.try_join_next().is_some() {}
                let Ok(permit) = std::sync::Arc::clone(&sem).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let _ = stream.set_nodelay(true);
                let svc = hyper_util::service::TowerToHyperService::new(
                    router
                        .clone()
                        .layer(axum::Extension(axum::extract::ConnectInfo(peer_addr))),
                );
                let conn_stop = shutdown.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    let io = hyper_util::rt::TokioIo::new(stream);
                    let conn = hyper::server::conn::http1::Builder::new()
                        .timer(hyper_util::rt::TokioTimer::new())
                        .header_read_timeout(header_read_timeout)
                        .serve_connection(io, svc)
                        .with_upgrades();
                    tokio::pin!(conn);
                    tokio::select! {
                        _ = conn.as_mut() => {}
                        _ = conn_stop.cancelled() => {
                            conn.as_mut().graceful_shutdown();
                            let _ = conn.await;
                        }
                    }
                });
                while tasks.try_join_next().is_some() {}
            }
        }
    }
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while tasks.join_next().await.is_some() {}
    })
    .await;
    Ok(())
}

pub(crate) async fn cmd_serve_foreground(home: &ReachHome, config: Config) -> Result<()> {
    super::upgrade::cleanup_current_exe_stale_artifacts();
    reach_core::ops::upgrade_status::cleanup_stale_home_upgrade_artifacts(home);
    let _lock = acquire_core_lock(home, "Another reach instance owns this REACH_HOME")?;
    let stop = CancellationToken::new();
    let hand = Hand::open(config.clone())?;
    let jobs = hand.jobs.clone();
    let terminals = hand.terminals.clone();
    let code_mode = hand.code_mode.clone();
    let shutdown_hand = hand.clone();
    let maintenance = spawn_maintenance_task(hand.clone(), stop.clone());

    let listener = tokio::net::TcpListener::bind(config.listen).await?;
    let admin_server = if let Some(admin_listen) = config.admin_listen {
        let listener = tokio::net::TcpListener::bind(admin_listen).await?;
        let router = reach_core::admin::router(hand.clone(), admin_listen);
        let shutdown = stop.clone();
        Some(tokio::spawn(async move {
            serve_router_with_limits(
                listener,
                router,
                shutdown,
                HTTP_HEADER_READ_TIMEOUT,
                MAX_CONCURRENT_CONNS,
            )
            .await
        }))
    } else {
        None
    };
    let pid_file = home.core_pid_file();
    let my_pid = std::process::id();
    if let Err(err) = write_pid_file_atomic(&home.state_dir(), &pid_file, my_pid) {
        eprintln!("Warning: failed to write {}: {err}", pid_file.display());
    }
    let _pid_guard = PidFileGuard {
        path: pid_file,
        pid: my_pid,
    };
    #[cfg(windows)]
    let shutdown_req_watcher = spawn_shutdown_req_watcher(home.state_dir(), my_pid, stop.clone());
    let server_stop = stop.clone();
    let sig_stop = stop.clone();
    let sig_task = tokio::spawn(async move {
        tokio::select! {
            () = wait_for_shutdown_signal() => {
                sig_stop.cancel();
            }
            () = sig_stop.cancelled() => {}
        }
    });
    let (result, subsystems_shut_down) = {
        let mut serve_fut = std::pin::pin!(serve_router_with_limits(
            listener,
            reach_core::http::router(hand, stop.clone()),
            server_stop,
            HTTP_HEADER_READ_TIMEOUT,
            MAX_CONCURRENT_CONNS,
        ));
        tokio::select! {
            res = &mut serve_fut => (Some(res), false),
            _ = stop.cancelled() => {
                code_mode.shutdown();
                shutdown_hand.shutdown_shell_pool();
                jobs.shutdown();
                let terms_for_drain = terminals.clone();
                let _ = tokio::task::spawn_blocking(move || terms_for_drain.shutdown()).await;
                let res = tokio::time::timeout(std::time::Duration::from_secs(5), &mut serve_fut)
                    .await
                    .ok();
                (res, true)
            }
        }
    };
    stop.cancel();
    sig_task.abort();
    if !subsystems_shut_down {
        code_mode.shutdown();
        shutdown_hand.shutdown_shell_pool();
        jobs.shutdown();
    }
    maintenance.await?;
    #[cfg(windows)]
    let _ = shutdown_req_watcher.await;
    if !subsystems_shut_down {
        tokio::task::spawn_blocking(move || terminals.shutdown()).await?;
    }
    for _ in 0..100 {
        if jobs.active_count() == 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    if let Some(admin) = admin_server
        && let Ok(res) = tokio::time::timeout(std::time::Duration::from_secs(5), admin).await
    {
        res.map_err(anyhow::Error::from)
            .and_then(|r| r.map_err(anyhow::Error::from))?;
    }
    let audit_for_flush = shutdown_hand.audit.clone();
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        tokio::task::spawn_blocking(move || audit_for_flush.flush()),
    )
    .await;
    if let Some(res) = result {
        res?;
    }
    Ok(())
}

pub(crate) fn open_browser(url: &str) -> Result<()> {
    #[cfg(windows)]
    {
        windows_system32_cmd("rundll32.exe")
            .args(["url.dll,FileProtocolHandler", url])
            .spawn()?;
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open").arg(url).spawn()?;
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        std::process::Command::new("xdg-open").arg(url).spawn()?;
    }
    Ok(())
}

#[cfg(any(windows, test))]
pub(crate) const SHUTDOWN_REQ_FILE: &str = "core.shutdown.req";

#[cfg(windows)]
pub(crate) const SHUTDOWN_POLL_INTERVAL: Duration = Duration::from_millis(250);

#[cfg(windows)]
pub(crate) const GRACEFUL_STOP_WAIT: Duration = Duration::from_secs(20);

#[cfg(any(windows, test))]
const MAX_SHUTDOWN_REQ_BYTES: u64 = 16;

#[cfg(any(windows, test))]
pub(crate) fn shutdown_req_path(state_dir: &Path) -> PathBuf {
    state_dir.join(SHUTDOWN_REQ_FILE)
}

/// Atomically write `pid` to `state_dir/shutdown.req` via a same-directory temp file + rename.
#[cfg(any(windows, test))]
pub(crate) fn write_shutdown_request(state_dir: &Path, pid: u32) -> io::Result<PathBuf> {
    let target = shutdown_req_path(state_dir);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let tmp_path = state_dir.join(format!(".shutdown.req.{}.{nanos}.tmp", std::process::id()));
    let write_res = (|| -> io::Result<()> {
        let mut tmp = reach_core::auth::create_owner_only_file(&tmp_path)?;
        writeln!(tmp, "{pid}")?;
        tmp.flush()?;
        drop(tmp);
        std::fs::rename(&tmp_path, &target)
    })();
    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res?;
    Ok(target)
}

#[cfg(windows)]
fn is_transient_share_or_lock_err(err: &io::Error) -> bool {
    use windows_sys::Win32::Foundation::{ERROR_LOCK_VIOLATION, ERROR_SHARING_VIOLATION};
    matches!(
        err.raw_os_error().map(|c| c as u32),
        Some(ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION)
    )
}

#[cfg(all(not(windows), test))]
fn is_transient_share_or_lock_err(_err: &io::Error) -> bool {
    false
}

/// Open and parse `shutdown.req` (max 16 bytes), returning `Ok(None)` when absent, transient
/// Windows sharing/lock violation (`32`/`33`), symlink/reparse point, or invalid content.
#[cfg(any(windows, test))]
pub(crate) fn read_shutdown_request_pid(path: &Path) -> io::Result<Option<u32>> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) if is_transient_share_or_lock_err(&e) => return Ok(None),
        Err(e) => return Err(e),
    };
    if meta.file_type().is_symlink() {
        return Ok(None);
    }

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        const O_NONBLOCK: i32 = 0x800;
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        ))]
        const O_NONBLOCK: i32 = 0x4;
        #[cfg(not(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        )))]
        const O_NONBLOCK: i32 = 0;

        #[cfg(all(
            any(target_os = "linux", target_os = "android"),
            any(target_arch = "aarch64", target_arch = "arm")
        ))]
        const O_NOFOLLOW: i32 = 0x8000;
        #[cfg(all(
            any(target_os = "linux", target_os = "android"),
            not(any(target_arch = "aarch64", target_arch = "arm"))
        ))]
        const O_NOFOLLOW: i32 = 0x20000;
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        ))]
        const O_NOFOLLOW: i32 = 0x100;
        #[cfg(not(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        )))]
        const O_NOFOLLOW: i32 = 0;

        let flags = O_NOFOLLOW | O_NONBLOCK;
        if flags != 0 {
            opts.custom_flags(flags);
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        };
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE);
    }

    let file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) if is_transient_share_or_lock_err(&e) => return Ok(None),
        #[cfg(unix)]
        Err(e) if reach_core::ops::logs::is_eloop(&e) => return Ok(None),
        Err(e) => return Err(e),
    };
    #[cfg(unix)]
    if !file.metadata().map(|m| m.is_file()).unwrap_or(false) {
        return Ok(None);
    }

    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, GetFileInformationByHandle,
        };
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
            return Ok(None);
        }
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Ok(None);
        }
    }

    let mut buf = Vec::with_capacity((MAX_SHUTDOWN_REQ_BYTES + 1) as usize);
    if let Err(e) = file.take(MAX_SHUTDOWN_REQ_BYTES + 1).read_to_end(&mut buf) {
        if is_transient_share_or_lock_err(&e) || e.kind() == io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(e);
    }
    if buf.len() > MAX_SHUTDOWN_REQ_BYTES as usize {
        return Ok(None);
    }
    let parsed = std::str::from_utf8(&buf)
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok());
    Ok(parsed)
}

/// Check `shutdown.req`; if the stored PID strictly matches `expected_pid`, remove the file
/// and return `true`.
#[cfg(any(windows, test))]
pub(crate) fn check_and_consume_shutdown_request(state_dir: &Path, expected_pid: u32) -> bool {
    let path = shutdown_req_path(state_dir);
    match read_shutdown_request_pid(&path) {
        Ok(Some(pid)) if pid == expected_pid => {
            let _ = std::fs::remove_file(&path);
            true
        }
        _ => false,
    }
}

/// Spawn the daemon-side `shutdown.req` watcher on Windows (polls every `250ms`).
#[cfg(windows)]
pub(crate) fn spawn_shutdown_req_watcher(
    state_dir: PathBuf,
    expected_pid: u32,
    stop: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(SHUTDOWN_POLL_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Consume the immediate initial tick so we wait one full interval before checking.
        interval.tick().await;
        loop {
            tokio::select! {
                _ = stop.cancelled() => break,
                _ = interval.tick() => {
                    let dir = state_dir.clone();
                    let triggered = tokio::task::spawn_blocking(move || {
                        check_and_consume_shutdown_request(&dir, expected_pid)
                    })
                    .await
                    .unwrap_or(false);
                    if triggered {
                        stop.cancel();
                        break;
                    }
                }
            }
        }
    })
}

#[cfg(test)]
mod serve_tests {
    use super::*;

    #[cfg(not(windows))]
    #[test]
    fn is_reach_process_name_requires_exact_match() {
        assert!(is_reach_process_name("reach", "reach"));
        assert!(is_reach_process_name("reach-custom", "reach-custom"));
        assert!(is_reach_process_name("reach", "reach-custom"));
        assert!(!is_reach_process_name("reach-other", "reach"));
        assert!(!is_reach_process_name("reach-helper", "reach-custom"));
        assert!(!is_reach_process_name("python3", "reach"));
    }

    #[cfg(not(windows))]
    #[test]
    fn proc_stat_starttime_and_pid_start_token_protect_against_pid_reuse() {
        // Comm containing spaces and parentheses must still extract field 22 (starttime = 987654).
        let sample_stat = "12345 (reach (worker) 1) S 1 12345 12345 0 -1 4194304 100 0 0 0 10 5 0 0 20 0 4 0 987654 12345678 1024 18446744073709551615";
        assert_eq!(
            parse_linux_proc_stat_starttime(sample_stat).as_deref(),
            Some("linux_ticks:987654")
        );

        let tmp = tempfile::tempdir().expect("tempdir");
        let state_dir = tmp.path().join("home").join("state");
        std::fs::create_dir_all(&state_dir).expect("mkdir state");
        let pid_file = state_dir.join("core.pid");
        let my_pid = std::process::id();
        write_pid_file_atomic(&state_dir, &pid_file, my_pid).expect("write pid");
        assert_eq!(read_pid_file(&pid_file), Some(my_pid));
        let (parsed_pid, tok) = read_pid_file_with_start_token(&pid_file).expect("read with tok");
        assert_eq!(parsed_pid, my_pid);
        assert!(tok.is_some(), "expected start token in core.pid");

        // Cmdline check rejects non-serve subcommands and mismatched --home directories.
        let home_a = tmp.path().join("home");
        let home_b = tmp.path().join("other_home");
        std::fs::create_dir_all(&home_b).expect("mkdir home_b");
        let ok_cmd = format!("/usr/bin/reach\0--home\0{}\0serve\0", home_a.display());
        assert!(cmdline_is_reach_serve_for_state(
            ok_cmd.as_bytes(),
            "reach",
            &state_dir
        ));
        let wrong_subcmd = format!("/usr/bin/reach\0--home\0{}\0status\0", home_a.display());
        assert!(!cmdline_is_reach_serve_for_state(
            wrong_subcmd.as_bytes(),
            "reach",
            &state_dir
        ));
        let wrong_home = format!("/usr/bin/reach\0--home\0{}\0serve\0", home_b.display());
        assert!(!cmdline_is_reach_serve_for_state(
            wrong_home.as_bytes(),
            "reach",
            &state_dir
        ));
        let wrong_home_eq = format!("/usr/bin/reach\0--home={}\0serve\0", home_b.display());
        assert!(!cmdline_is_reach_serve_for_state(
            wrong_home_eq.as_bytes(),
            "reach",
            &state_dir
        ));
        let ok_home_eq = format!("/usr/bin/reach\0--home={}\0serve\0", home_a.display());
        assert!(cmdline_is_reach_serve_for_state(
            ok_home_eq.as_bytes(),
            "reach",
            &state_dir
        ));

        // Mismatched start token on a live PID must be refused before signaling.
        std::fs::write(&pid_file, format!("{my_pid} linux_ticks:1\n")).expect("tamper token");
        let err = stop_daemon_process(&state_dir, my_pid).expect_err("must reject start mismatch");
        assert!(
            err.to_string().contains("start time")
                || err.to_string().contains("belongs to another"),
            "unexpected error: {err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn is_core_lock_held_returns_false_for_symlink_and_fifo_without_blocking() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = ReachHome::new(tmp.path().join("home"));
        std::fs::create_dir_all(home.state_dir()).expect("mkdir state");

        let real = tmp.path().join("real.lock");
        std::fs::write(&real, b"").expect("write real");
        std::os::unix::fs::symlink(&real, home.core_lock_file()).expect("symlink lock");
        assert!(!is_core_lock_held(&home));
        std::fs::remove_file(home.core_lock_file()).expect("rm symlink");

        let status = std::process::Command::new("mkfifo")
            .arg(home.core_lock_file())
            .status()
            .expect("mkfifo");
        assert!(status.success());
        let (tx, rx) = std::sync::mpsc::channel();
        let home_clone = home.clone();
        std::thread::spawn(move || {
            let _ = tx.send(is_core_lock_held(&home_clone));
        });
        let held = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("FIFO lock check must not block");
        assert!(!held);
    }

    #[tokio::test]
    async fn serve_router_times_out_partial_header_and_preserves_connect_info() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let router = axum::Router::new().route(
            "/whoami",
            axum::routing::get(
                |axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<
                    std::net::SocketAddr,
                >| async move { peer.ip().to_string() },
            ),
        );
        let stop = CancellationToken::new();
        let srv = tokio::spawn(serve_router_with_limits(
            listener,
            router,
            stop.clone(),
            std::time::Duration::from_millis(250),
            8,
        ));

        // 1. Normal request succeeds and extracts ConnectInfo<SocketAddr>.
        let mut ok_stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
        ok_stream
            .write_all(b"GET /whoami HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .await
            .expect("write ok");
        let mut resp = String::new();
        ok_stream.read_to_string(&mut resp).await.expect("read ok");
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "resp: {resp}");
        assert!(resp.contains("127.0.0.1"), "resp: {resp}");

        // 2. Partial slow header times out and server closes the connection.
        let mut slow_stream = tokio::net::TcpStream::connect(addr)
            .await
            .expect("connect slow");
        slow_stream
            .write_all(b"GET /whoami HTTP/1.1\r\nHost: 127.0.0.1\r\n")
            .await
            .expect("write partial");
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            slow_stream.read(&mut buf),
        )
        .await
        .expect("partial header must close within timeout")
        .expect("read slow");
        assert_eq!(n, 0, "expected EOF on header read timeout");

        stop.cancel();
        let _ = srv.await.expect("join server");
    }
}

#[cfg(test)]
mod shutdown_tests {
    use super::*;

    #[test]
    fn write_and_consume_matching_pid() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = write_shutdown_request(dir.path(), 4242).expect("write shutdown.req");
        assert_eq!(path, shutdown_req_path(dir.path()));
        assert_eq!(read_shutdown_request_pid(&path).expect("read"), Some(4242));
        assert!(check_and_consume_shutdown_request(dir.path(), 4242));
        assert!(!path.exists(), "matching shutdown.req must be removed");
        assert!(!check_and_consume_shutdown_request(dir.path(), 4242));
    }

    #[test]
    fn mismatched_pid_is_ignored_and_preserved() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = write_shutdown_request(dir.path(), 9999).expect("write shutdown.req");
        assert!(!check_and_consume_shutdown_request(dir.path(), 1234));
        assert!(path.exists(), "mismatched shutdown.req must remain");
        assert_eq!(read_shutdown_request_pid(&path).expect("read"), Some(9999));
    }

    #[test]
    fn oversized_or_invalid_payload_is_ignored() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = shutdown_req_path(dir.path());
        std::fs::write(&path, "12345678901234567890\n").expect("write oversized");
        assert_eq!(read_shutdown_request_pid(&path).expect("read"), None);

        std::fs::write(&path, "1234            extra_bytes_beyond_limit\n").expect("write padded");
        assert_eq!(read_shutdown_request_pid(&path).expect("read"), None);
        assert!(!check_and_consume_shutdown_request(dir.path(), 1234));

        std::fs::write(&path, "not-a-pid\n").expect("write invalid");
        assert_eq!(read_shutdown_request_pid(&path).expect("read"), None);
        assert!(!check_and_consume_shutdown_request(dir.path(), 0));
    }

    #[cfg(unix)]
    #[test]
    fn symlink_shutdown_request_is_ignored() {
        let dir = tempfile::tempdir().expect("tempdir");
        let real = dir.path().join("real.txt");
        std::fs::write(&real, "5555\n").expect("write real");
        let link = shutdown_req_path(dir.path());
        std::os::unix::fs::symlink(&real, &link).expect("create symlink");
        assert_eq!(read_shutdown_request_pid(&link).expect("read"), None);
        assert!(!check_and_consume_shutdown_request(dir.path(), 5555));
        assert!(link.exists(), "symlink must not be consumed");
    }
}

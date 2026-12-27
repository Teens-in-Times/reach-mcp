//! Core server lifecycle, background daemon spawning with rotating logs, and graceful stop.
#[path = "serve_shutdown.rs"]
mod serve_shutdown;
use anyhow::{Context, Result};
use reach_core::{
    Config, ReachHome,
    engine::Hand,
    ops::logs::{DEFAULT_MAX_LOG_BYTES, open_rotating_log_append, tail_log_file},
};
use std::path::{Path, PathBuf};
use tokio_util::sync::CancellationToken;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[cfg(windows)]
pub(crate) fn windows_system32_exe(name: &str) -> PathBuf {
    std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
        .join("System32")
        .join(name)
}

#[cfg(windows)]
pub(crate) fn windows_system32_cmd(name: &str) -> std::process::Command {
    use std::os::windows::process::CommandExt;
    let mut cmd = std::process::Command::new(windows_system32_exe(name));
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

pub(crate) fn secure_directory(path: &Path) -> Result<()> {
    reach_core::auth::ensure_private_dir(path)?;
    Ok(())
}

pub(crate) fn read_pid_file(path: &Path) -> Option<u32> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| s.trim().parse().ok())
}

fn acquire_core_lock(home: &ReachHome, busy_msg: &'static str) -> Result<std::fs::File> {
    reach_core::auth::try_acquire_lock_file(&home.core_lock_file(), busy_msg)
}

pub(crate) fn is_core_lock_held(home: &ReachHome) -> bool {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(home.core_lock_file())
        .ok()
        .is_some_and(|f| fs2::FileExt::try_lock_exclusive(&f).is_err())
}

fn write_pid_file_atomic(state_dir: &Path, pid_file: &Path, pid: u32) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut tmp = tempfile::NamedTempFile::new_in(state_dir)?;
    tmp.write_all(pid.to_string().as_bytes())?;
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
    let _ = std::fs::remove_file(&pid_file);
    Ok(())
}

/// Stop core if running; returns `Ok(true)` if a running daemon was stopped, `Ok(false)` if not running.
pub(crate) fn stop_core_if_running(home: &ReachHome) -> Result<bool> {
    let pid_file = home.core_pid_file();
    let Some(pid) = read_pid_file(&pid_file) else {
        return Ok(false);
    };
    stop_daemon_process(&home.state_dir(), pid)?;
    let _ = std::fs::remove_file(&pid_file);
    Ok(true)
}

#[cfg(windows)]
fn is_windows_daemon_running(pid: u32) -> bool {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, WAIT_TIMEOUT},
        System::Threading::{
            OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
            WaitForSingleObject,
        },
    };
    let handle = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            pid,
        )
    };
    if handle.is_null() {
        return false;
    }
    let alive = unsafe { WaitForSingleObject(handle, 0) } == WAIT_TIMEOUT;
    unsafe {
        CloseHandle(handle);
    }
    alive
}

#[cfg(windows)]
fn stop_daemon_process(state_dir: &Path, pid: u32) -> Result<()> {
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
        if serve_shutdown::write_shutdown_request(state_dir, pid).is_ok() {
            let deadline = std::time::Instant::now() + serve_shutdown::GRACEFUL_STOP_WAIT;
            while std::time::Instant::now() < deadline {
                if !is_windows_daemon_running(pid) {
                    let _ = std::fs::remove_file(serve_shutdown::shutdown_req_path(state_dir));
                    println!("Stopped Reach daemon PID {pid}");
                    return Ok(());
                }
                std::thread::sleep(serve_shutdown::SHUTDOWN_POLL_INTERVAL);
            }
        }
        let out = windows_system32_cmd("taskkill.exe")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .output()?;
        if !out.status.success() && is_windows_daemon_running(pid) {
            anyhow::bail!("Could not stop daemon PID {pid}");
        }
        let _ = std::fs::remove_file(serve_shutdown::shutdown_req_path(state_dir));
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
fn stop_daemon_process(_state_dir: &Path, pid: u32) -> Result<()> {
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
    } else {
        let base = Path::new(&comm)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| comm.clone());
        let is_reach = is_reach_process_name(&base, &expected_name)
            || std::fs::read(format!("/proc/{pid}/cmdline"))
                .ok()
                .is_some_and(|raw| {
                    let first = raw.split(|&b| b == 0).next().unwrap_or_default();
                    let arg0 = String::from_utf8_lossy(first);
                    let exe = Path::new(arg0.as_ref())
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    is_reach_process_name(&exe, &expected_name)
                });
        anyhow::ensure!(
            is_reach,
            "PID {pid} now belongs to another program ({comm}); inspect core.pid"
        );
        let status = std::process::Command::new("kill")
            .arg(pid.to_string())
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
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        anyhow::ensure!(
            exited,
            "Daemon PID {pid} did not exit within 20s after SIGTERM"
        );
        println!("Stopped Reach daemon PID {pid}");
    }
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

pub(crate) async fn cmd_serve_foreground(home: &ReachHome, config: Config) -> Result<()> {
    super::upgrade::cleanup_current_exe_stale_artifacts();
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
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .with_graceful_shutdown(shutdown.cancelled_owned())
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
    let shutdown_req_watcher =
        serve_shutdown::spawn_shutdown_req_watcher(home.state_dir(), my_pid, stop.clone());
    let server_stop = stop.clone();
    let (result, subsystems_shut_down) = {
        use std::future::IntoFuture;
        let mut serve_fut = std::pin::pin!(
            axum::serve(
                listener,
                reach_core::http::router(hand, stop.clone())
                    .into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                tokio::select! {
                    () = wait_for_shutdown_signal() => {
                        server_stop.cancel();
                    }
                    () = server_stop.cancelled() => {}
                }
            })
            .into_future()
        );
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

#[cfg(all(test, not(windows)))]
mod tests {
    use super::is_reach_process_name;

    #[test]
    fn is_reach_process_name_requires_exact_match() {
        assert!(is_reach_process_name("reach", "reach"));
        assert!(is_reach_process_name("reach-custom", "reach-custom"));
        assert!(is_reach_process_name("reach", "reach-custom"));
        assert!(!is_reach_process_name("reach-other", "reach"));
        assert!(!is_reach_process_name("reach-helper", "reach-custom"));
        assert!(!is_reach_process_name("python3", "reach"));
    }
}

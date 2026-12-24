//! Server lifecycle, background daemon spawning, Windows ACL/SID helpers, and shutdown.
use super::args::JsEngineArg;
#[path = "serve_shutdown.rs"]
mod serve_shutdown;
use anyhow::{Context, Result};
use reach_mcp::{Config, engine::Hand};
use std::path::{Path, PathBuf};
use tokio_util::sync::CancellationToken;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[cfg(windows)]
fn windows_system32_exe(name: &str) -> PathBuf {
    std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
        .join("System32")
        .join(name)
}

#[cfg(windows)]
fn windows_system32_cmd(name: &str) -> std::process::Command {
    use std::os::windows::process::CommandExt;
    let mut cmd = std::process::Command::new(windows_system32_exe(name));
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

pub(crate) fn secure_directory(path: &Path) -> Result<()> {
    reach_mcp::auth::ensure_private_dir(path)?;
    Ok(())
}

pub(crate) fn read_pid_file(path: &Path) -> Option<u32> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| s.trim().parse().ok())
}

fn acquire_instance_lock(state_dir: &Path, busy_msg: &'static str) -> Result<std::fs::File> {
    std::fs::create_dir_all(state_dir)?;
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(state_dir.join("instance.lock"))?;
    fs2::FileExt::try_lock_exclusive(&lock).context(busy_msg)?;
    Ok(lock)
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

pub(crate) fn cmd_stop(config: &Config) -> Result<()> {
    let pid_file = config.state_dir.join("daemon.pid");
    let pid = read_pid_file(&pid_file)
        .context("No background daemon recorded for this state directory")?;
    stop_daemon_process(&config.state_dir, pid)?;
    let _ = std::fs::remove_file(&pid_file);
    Ok(())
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
    // Locale-independent: a found process is a CSV row beginning with the image name.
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
        // Ask the daemon to shut down gracefully (flush audit, close SSH -R, clean workers).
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
        anyhow::bail!("PID {pid} now belongs to another program; inspect daemon.pid");
    } else {
        println!("Daemon PID {pid} is not running");
    }
    Ok(())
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
        let base = std::path::Path::new(&comm)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| comm.clone());
        let is_reach = base == expected_name
            || base == "reach"
            || base.starts_with("reach-")
            || std::fs::read(format!("/proc/{pid}/cmdline"))
                .ok()
                .is_some_and(|raw| {
                    let first = raw.split(|&b| b == 0).next().unwrap_or_default();
                    let arg0 = String::from_utf8_lossy(first);
                    let exe = std::path::Path::new(arg0.as_ref())
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    exe == expected_name || exe == "reach"
                });
        anyhow::ensure!(
            is_reach,
            "PID {pid} now belongs to another program ({comm}); inspect daemon.pid"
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

pub(crate) fn cmd_serve_background(
    config: &Config,
    config_path: &Path,
    js_engine: Option<JsEngineArg>,
) -> Result<()> {
    let probe = acquire_instance_lock(
        &config.state_dir,
        "Another reach owns this state directory; stop it first or inspect daemon.pid",
    )?;
    drop(probe);
    let exe = std::env::current_exe()?;
    let mut args: Vec<std::ffi::OsString> = vec![
        std::ffi::OsString::from("--config"),
        config_path.as_os_str().to_os_string(),
        std::ffi::OsString::from("serve"),
    ];
    if let Some(eng) = js_engine {
        let eng: reach_mcp::JsEngine = eng.into();
        args.push(std::ffi::OsString::from("--js-engine"));
        args.push(std::ffi::OsString::from(eng.as_str()));
    }
    let open_log = |path: PathBuf| -> Result<std::fs::File> {
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        Ok(opts.open(path)?)
    };
    let stdout_log = open_log(config.state_dir.join("server.stdout.log"))?;
    let stderr_log = open_log(config.state_dir.join("server.stderr.log"))?;
    #[cfg(windows)]
    let child = reach_mcp::spawn_detached_with_stdio(&exe, &args, stdout_log, stderr_log)?;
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
    let pid_file = config.state_dir.join("daemon.pid");
    // Wait until the child acquires instance.lock, binds sockets, writes daemon.pid,
    // and accepts a connection (or exits with an error).
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut ready = false;
    while std::time::Instant::now() < deadline {
        #[cfg(windows)]
        let exited = child.try_wait()?.map(|code| format!("exit code: {code}"));
        #[cfg(not(windows))]
        let exited = child.try_wait()?.map(|status| status.to_string());
        if let Some(status) = exited {
            let err_tail = std::fs::read_to_string(config.state_dir.join("server.stderr.log"))
                .unwrap_or_default();
            let detail = err_tail.trim();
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
    println!(
        "Reach started in background, PID {pid}{}. Stop it with: reach --config {} stop",
        if ready { " (listening)" } else { "" },
        config_path.display()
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
                            Err(reach_mcp::error::Failure::new(
                                reach_mcp::error::Code::Internal,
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

pub(crate) async fn cmd_serve_foreground(config: Config) -> Result<()> {
    let _lock =
        acquire_instance_lock(&config.state_dir, "Another reach owns this state directory")?;
    let stop = CancellationToken::new();
    let hand = Hand::open(config.clone())?;
    let jobs = hand.jobs.clone();
    let terminals = hand.terminals.clone();
    let code_mode = hand.code_mode.clone();
    let shutdown_hand = hand.clone();
    let tunnel_status = hand.tunnel_status();
    let maintenance = spawn_maintenance_task(hand.clone(), stop.clone());

    let listener = tokio::net::TcpListener::bind(config.listen).await?;
    let admin_server = if let Some(admin) = config.admin.clone() {
        let listener = tokio::net::TcpListener::bind(admin.listen).await?;
        let router = reach_mcp::admin::router(hand.clone(), admin);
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
    let pid_file = config.state_dir.join("daemon.pid");
    let my_pid = std::process::id();
    if let Err(err) = write_pid_file_atomic(&config.state_dir, &pid_file, my_pid) {
        eprintln!("Warning: failed to write {}: {err}", pid_file.display());
    }
    let _pid_guard = PidFileGuard {
        path: pid_file,
        pid: my_pid,
    };
    #[cfg(windows)]
    let shutdown_req_watcher =
        serve_shutdown::spawn_shutdown_req_watcher(config.state_dir.clone(), my_pid, stop.clone());
    let tunnel = config.ssh.clone().map(|ssh| {
        tokio::spawn(reach_mcp::process::tunnel(
            ssh,
            config.listen.port(),
            stop.clone(),
            tunnel_status,
        ))
    });
    let server_stop = stop.clone();
    let (result, subsystems_shut_down) = {
        use std::future::IntoFuture;
        let mut serve_fut = std::pin::pin!(
            axum::serve(
                listener,
                reach_mcp::http::router(hand, stop.clone())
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
    let tunnel_fut = async {
        if let Some(tunnel) = tunnel {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(5), tunnel).await;
        }
    };
    let admin_fut = async {
        if let Some(admin) = admin_server
            && let Ok(res) = tokio::time::timeout(std::time::Duration::from_secs(5), admin).await
        {
            return res
                .map_err(anyhow::Error::from)
                .and_then(|r| r.map_err(anyhow::Error::from));
        }
        Ok(())
    };
    let ((), admin_res) = tokio::join!(tunnel_fut, admin_fut);
    admin_res?;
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

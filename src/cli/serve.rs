//! Server lifecycle, background daemon spawning, Windows ACL/SID helpers, and shutdown.
use super::args::JsEngineArg;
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

#[cfg(windows)]
fn current_user_sid_string() -> Result<String> {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, HANDLE},
        Security::{
            GetSidLengthRequired, GetTokenInformation, IsValidSid, SID, TOKEN_QUERY, TOKEN_USER,
            TokenUser,
        },
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };
    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            // SAFETY: `self.0` is an owned process token handle obtained from `OpenProcessToken`
            // and is closed exactly once on drop.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: `GetCurrentProcess()` returns the current process pseudo-handle and `token` is a
    // valid writable out-pointer.
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    anyhow::ensure!(
        ok != 0,
        "OpenProcessToken failed: {}",
        std::io::Error::last_os_error()
    );
    let _guard = HandleGuard(token);

    let mut needed: u32 = 0;
    // SAFETY: Passing null buffer with length 0 queries the required byte length into `needed`.
    unsafe {
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
    }
    anyhow::ensure!(
        (needed as usize) >= std::mem::size_of::<TOKEN_USER>(),
        "GetTokenInformation size query failed"
    );
    let mut buf = vec![0u64; (needed as usize).div_ceil(std::mem::size_of::<u64>())];
    let buf_bytes = buf.len() * std::mem::size_of::<u64>();
    let buf_len_u32 = u32::try_from(buf_bytes).context("TokenUser buffer length overflow")?;
    // SAFETY: `buf` is uniquely owned, 8-byte aligned, and provides `buf_len_u32` writable bytes.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr().cast(),
            buf_len_u32,
            &mut needed,
        )
    };
    anyhow::ensure!(
        ok != 0,
        "GetTokenInformation failed: {}",
        std::io::Error::last_os_error()
    );
    let valid_len = usize::try_from(needed)
        .context("TokenUser returned length overflow")?
        .min(buf_bytes);
    anyhow::ensure!(
        valid_len >= std::mem::size_of::<TOKEN_USER>(),
        "GetTokenInformation returned truncated TOKEN_USER buffer"
    );
    // SAFETY: `buf` is 8-byte aligned and contains at least `size_of::<TOKEN_USER>()` initialized
    // bytes written by `GetTokenInformation`.
    let user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
    let sid_raw = user.User.Sid;
    anyhow::ensure!(!sid_raw.is_null(), "TokenUser SID was null");

    let buf_start = buf.as_ptr() as usize;
    let sid_addr = sid_raw as usize;
    anyhow::ensure!(
        sid_addr >= buf_start,
        "TokenUser SID pointer precedes token buffer"
    );
    let sid_offset = sid_addr - buf_start;
    anyhow::ensure!(
        sid_offset
            .checked_add(std::mem::size_of::<SID>())
            .is_some_and(|end| end <= valid_len),
        "TokenUser SID header exceeds token buffer bounds"
    );
    // SAFETY: `sid_raw` is non-null and at least `size_of::<SID>()` bytes starting at `sid_raw`
    // lie within the initialized `buf[..valid_len]` slice.
    anyhow::ensure!(
        unsafe { IsValidSid(sid_raw) } != 0,
        "TokenUser SID failed IsValidSid validation"
    );

    let sid_ptr = sid_raw.cast::<SID>();
    // SAFETY: Header bytes within `buf[..valid_len]` were verified above; `read_unaligned` avoids
    // any alignment assumption beyond byte-level validity.
    let revision = unsafe { std::ptr::addr_of!((*sid_ptr).Revision).read_unaligned() };
    let sub_count = unsafe { std::ptr::addr_of!((*sid_ptr).SubAuthorityCount).read_unaligned() };
    let b = unsafe { std::ptr::addr_of!((*sid_ptr).IdentifierAuthority.Value).read_unaligned() };

    let required_len = usize::try_from(
        // SAFETY: `GetSidLengthRequired` is a pure calculation on `u8` returning the SID byte size.
        unsafe { GetSidLengthRequired(sub_count) },
    )
    .context("GetSidLengthRequired overflow")?;
    let sub_bytes = usize::from(sub_count)
        .checked_mul(std::mem::size_of::<u32>())
        .context("SID sub-authority length overflow")?;
    let min_len = std::mem::size_of::<SID>()
        .saturating_sub(std::mem::size_of::<u32>())
        .checked_add(sub_bytes)
        .context("SID length overflow")?;
    let sid_len = required_len.max(min_len);
    anyhow::ensure!(
        sid_offset
            .checked_add(sid_len)
            .is_some_and(|end| end <= valid_len),
        "TokenUser SID sub-authorities exceed token buffer bounds"
    );

    let auth: u64 = ((b[0] as u64) << 40)
        | ((b[1] as u64) << 32)
        | ((b[2] as u64) << 24)
        | ((b[3] as u64) << 16)
        | ((b[4] as u64) << 8)
        | (b[5] as u64);
    let mut out = format!("S-{revision}-{auth}");
    // SAFETY: `sid_ptr` points to a validated `SID` header completely inside `buf[..valid_len]`,
    // and `sub_ptr` addresses the flexible `SubAuthority` array whose `sub_count` elements were
    // bounds-checked against `valid_len` above.
    let sub_ptr = unsafe { std::ptr::addr_of!((*sid_ptr).SubAuthority) }.cast::<u32>();
    for i in 0..usize::from(sub_count) {
        // SAFETY: `sid_offset + sid_len <= valid_len` guarantees all `sub_count` `u32` entries
        // starting at `sub_ptr` lie within `buf[..valid_len]`, and `read_unaligned` handles alignment.
        let sub = unsafe { sub_ptr.add(i).read_unaligned() };
        out.push('-');
        out.push_str(&sub.to_string());
    }
    Ok(out)
}

pub(crate) fn secure_directory(path: &Path) -> Result<()> {
    std::fs::create_dir_all(path)?;
    #[cfg(windows)]
    {
        let sid = current_user_sid_string()?;
        let status = windows_system32_cmd("icacls.exe")
            .arg(path)
            .args([
                "/inheritance:r",
                "/grant:r",
                &format!("*{sid}:(OI)(CI)F"),
                "*S-1-5-18:(OI)(CI)F",
            ])
            .stdout(std::process::Stdio::null())
            .status()?;
        anyhow::ensure!(status.success(), "Could not protect private directory");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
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
    // Forceful stop matches crash semantics: durable records survive, unfinished
    // tasks are interrupted on the next start and are never replayed.
    stop_daemon_process(pid)?;
    let _ = std::fs::remove_file(&pid_file);
    Ok(())
}

#[cfg(windows)]
fn stop_daemon_process(pid: u32) -> Result<()> {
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
        let out = windows_system32_cmd("taskkill.exe")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .output()?;
        anyhow::ensure!(out.status.success(), "Could not stop daemon PID {pid}");
        println!("Stopped Reach daemon PID {pid}");
    } else if row.starts_with('"') {
        anyhow::bail!("PID {pid} now belongs to another program; inspect daemon.pid");
    } else {
        println!("Daemon PID {pid} is not running");
    }
    Ok(())
}

#[cfg(not(windows))]
fn stop_daemon_process(pid: u32) -> Result<()> {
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
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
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
            "Daemon PID {pid} did not exit within 10s after SIGTERM"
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
    if let Err(err) = std::fs::write(&pid_file, my_pid.to_string()) {
        eprintln!("Warning: failed to write {}: {err}", pid_file.display());
    }
    let _pid_guard = PidFileGuard {
        path: pid_file,
        pid: my_pid,
    };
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
                wait_for_shutdown_signal().await;
                server_stop.cancel();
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
    if !subsystems_shut_down {
        tokio::task::spawn_blocking(move || terminals.shutdown()).await?;
    }
    for _ in 0..100 {
        if jobs.active_count() == 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    if let Some(tunnel) = tunnel {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), tunnel).await;
    }
    if let Some(admin) = admin_server
        && let Ok(res) = tokio::time::timeout(std::time::Duration::from_secs(5), admin).await
    {
        res??;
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

#[cfg(all(test, windows))]
mod tests {
    use super::current_user_sid_string;

    #[test]
    fn windows_current_user_sid_string_is_valid_sid() {
        let sid = current_user_sid_string().expect("current_user_sid_string must succeed");
        assert!(
            sid.starts_with("S-1-"),
            "unexpected Windows user SID format: {sid:?}"
        );
        let parts: Vec<&str> = sid.split('-').collect();
        assert!(
            parts.len() >= 4,
            "SID must include sub-authorities: {sid:?}"
        );
        for part in &parts[1..] {
            assert!(
                part.parse::<u64>().is_ok(),
                "non-numeric SID segment {part:?} in {sid:?}"
            );
        }
    }
}

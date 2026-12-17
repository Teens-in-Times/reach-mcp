use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use reach_mcp::{
    Config,
    auth::{Profile, Store},
    engine::Hand,
};
use std::{io::Write, path::PathBuf};
use tokio_util::sync::CancellationToken;
#[derive(Parser)]
#[command(version, about = "A standalone Rust remote hand for MCP clients")]
struct Args {
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Command>,
}
#[derive(Clone, Copy, ValueEnum)]
enum JsEngineArg {
    #[value(name = "quickjs", alias = "quick-js", alias = "quick_js")]
    QuickJs,
    #[value(name = "v8")]
    V8,
}
impl From<JsEngineArg> for reach_mcp::JsEngine {
    fn from(v: JsEngineArg) -> Self {
        match v {
            JsEngineArg::QuickJs => reach_mcp::JsEngine::QuickJs,
            JsEngineArg::V8 => reach_mcp::JsEngine::V8,
        }
    }
}
#[derive(Subcommand)]
enum Command {
    Serve {
        #[arg(long)]
        background: bool,
        /// Override Code Mode JavaScript engine (`quickjs` default, or `v8`).
        #[arg(long, value_enum)]
        js_engine: Option<JsEngineArg>,
    },
    Stop,
    Init {
        #[arg(long)]
        directory: PathBuf,
        #[arg(long)]
        cwd: PathBuf,
        #[arg(long, default_value = "127.0.0.1:42373")]
        listen: std::net::SocketAddr,
        #[arg(long, default_value = "127.0.0.1:42374")]
        admin_listen: std::net::SocketAddr,
        #[arg(long)]
        no_admin: bool,
    },
    Token {
        #[command(subcommand)]
        command: TokenCommand,
    },
    Check,
    #[command(visible_alias = "doctor")]
    Status,
    Ui {
        #[arg(long)]
        no_open: bool,
    },
    Catalog {
        #[arg(long, value_enum, default_value = "code")]
        profile: ProfileArg,
    },
}
#[derive(Clone, Copy, ValueEnum)]
enum ProfileArg {
    Code,
    #[value(name = "code_only", alias = "code-only")]
    CodeOnly,
    Native,
}
impl From<ProfileArg> for Profile {
    fn from(p: ProfileArg) -> Self {
        match p {
            ProfileArg::Code => Profile::Code,
            ProfileArg::CodeOnly => Profile::CodeOnly,
            ProfileArg::Native => Profile::Native,
        }
    }
}
#[derive(Subcommand)]
enum TokenCommand {
    Issue {
        #[arg(long)]
        principal: String,
        #[arg(long, default_value = "MCP client")]
        label: String,
        #[arg(long, value_delimiter = ',', default_value = "read,write,exec,tasks")]
        scopes: Vec<String>,
        #[arg(long, value_enum, default_value = "code")]
        profile: ProfileArg,
        #[arg(long, default_value_t = 720)]
        ttl_hours: u64,
        #[arg(long)]
        token_file: Option<PathBuf>,
        #[arg(long = "root")]
        roots: Vec<PathBuf>,
    },
    List,
    Revoke {
        id: String,
    },
    Roots {
        id: String,
        #[arg(long = "root", conflicts_with_all = ["add", "remove"])]
        roots: Vec<PathBuf>,
        #[arg(long = "add")]
        add: Vec<PathBuf>,
        #[arg(long = "remove")]
        remove: Vec<PathBuf>,
    },
}
use reach_mcp::policy::{dedupe_roots, root_key};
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
fn current_user_sid_string() -> Result<String> {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, HANDLE},
        Security::{GetTokenInformation, SID, TOKEN_QUERY, TOKEN_USER, TokenUser},
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };
    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
    let mut token: HANDLE = std::ptr::null_mut();
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    anyhow::ensure!(
        ok != 0,
        "OpenProcessToken failed: {}",
        std::io::Error::last_os_error()
    );
    let _guard = HandleGuard(token);

    let mut needed: u32 = 0;
    unsafe {
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
    }
    anyhow::ensure!(
        (needed as usize) >= std::mem::size_of::<TOKEN_USER>(),
        "GetTokenInformation size query failed"
    );
    let mut buf = vec![0u64; (needed as usize).div_ceil(std::mem::size_of::<u64>())];
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    };
    anyhow::ensure!(
        ok != 0,
        "GetTokenInformation failed: {}",
        std::io::Error::last_os_error()
    );
    let user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
    let sid_ptr = user.User.Sid.cast::<SID>();
    anyhow::ensure!(!sid_ptr.is_null(), "TokenUser SID was null");
    let sid = unsafe { &*sid_ptr };
    let b = sid.IdentifierAuthority.Value;
    let auth: u64 = ((b[0] as u64) << 40)
        | ((b[1] as u64) << 32)
        | ((b[2] as u64) << 24)
        | ((b[3] as u64) << 16)
        | ((b[4] as u64) << 8)
        | (b[5] as u64);
    let mut out = format!("S-{}-{auth}", sid.Revision);
    let sub_ptr = std::ptr::addr_of!(sid.SubAuthority).cast::<u32>();
    for i in 0..usize::from(sid.SubAuthorityCount) {
        let sub = unsafe { sub_ptr.add(i).read_unaligned() };
        out.push('-');
        out.push_str(&sub.to_string());
    }
    Ok(out)
}

fn secure_directory(path: &std::path::Path) -> Result<()> {
    std::fs::create_dir_all(path)?;
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let sid = current_user_sid_string()?;
        let status = std::process::Command::new(windows_system32_exe("icacls.exe"))
            .arg(path)
            .args([
                "/inheritance:r",
                "/grant:r",
                &format!("*{sid}:(OI)(CI)F"),
                "*S-1-5-18:(OI)(CI)F",
            ])
            .creation_flags(0x08000000)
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
fn secure_file(path: &std::path::Path) -> Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let sid = current_user_sid_string()?;
        let status = std::process::Command::new(windows_system32_exe("icacls.exe"))
            .arg(path)
            .args([
                "/inheritance:r",
                "/grant:r",
                &format!("*{sid}:F"),
                "*S-1-5-18:F",
            ])
            .creation_flags(0x08000000)
            .stdout(std::process::Stdio::null())
            .status()?;
        anyhow::ensure!(status.success(), "Could not protect token file");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}
fn main() -> Result<()> {
    // Intercept the hidden V8 worker BEFORE initializing Tokio or parsing config/CLI
    // flags so worker processes never read credentials, touch state, or open sockets.
    #[cfg(feature = "js-v8")]
    if std::env::args_os()
        .nth(1)
        .is_some_and(|a| a == reach_mcp::code_mode::WORKER_ARG)
    {
        return reach_mcp::code_mode::run_worker();
    }
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("Failed to start Tokio runtime")?
        .block_on(async_main())
}

async fn async_main() -> Result<()> {
    let args = Args::parse();
    let command = args.command.unwrap_or(Command::Serve {
        background: false,
        js_engine: None,
    });
    if let Command::Init {
        directory,
        cwd,
        listen,
        admin_listen,
        no_admin,
    } = command
    {
        anyhow::ensure!(
            directory.is_absolute() && !directory.exists(),
            "directory must be an absolute new private directory"
        );
        secure_directory(&directory)?;
        anyhow::ensure!(
            cwd.is_absolute() && cwd.is_dir(),
            "cwd must be an existing absolute directory"
        );
        let config_file = directory.join("config.json");
        anyhow::ensure!(!config_file.exists(), "Configuration already exists");
        let auth = directory.join("credentials.json");
        anyhow::ensure!(!auth.exists(), "Credential store already exists");
        Store::default().save(&auth)?;
        let c = Config {
            listen,
            auth_file: auth,
            default_cwd: cwd,
            state_dir: directory.join("state"),
            ssh: None,
            requests_per_minute: 240,
            admin: if no_admin {
                None
            } else {
                Some(reach_mcp::config::AdminConfig {
                    listen: admin_listen,
                    tickets_file: directory.join("login-tickets.json"),
                })
            },
            protected_paths: vec![directory],
            shell: Default::default(),
            exec_limits: Default::default(),
            durability: Default::default(),
            js_engine: Default::default(),
            default_max_output_tokens: None,
        };
        if let Some(admin) = &c.admin {
            reach_mcp::admin::prepare(&admin.tickets_file)?;
        }
        c.validate()?;
        std::fs::write(&config_file, serde_json::to_vec_pretty(&c)?)?;
        println!(
            "Initialized {}. Issue a credential before serving.",
            config_file.display()
        );
        return Ok(());
    }
    if let Command::Catalog { profile } = command {
        let p = reach_mcp::auth::Principal {
            credential_id: "catalog".into(),
            id: "catalog".into(),
            scopes: vec!["*".into()],
            roots: vec![],
            profile: profile.into(),
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&reach_mcp::catalog::exposed(&p))?
        );
        return Ok(());
    }
    let raw_config_path = args.config.context("--config is required")?;
    let config_path = std::fs::canonicalize(&raw_config_path)
        .with_context(|| format!("Cannot resolve config path {}", raw_config_path.display()))?;
    let mut config: Config = serde_json::from_slice(&std::fs::read(&config_path)?)?;
    config.protected_paths.push(config_path.clone());
    if let Command::Serve {
        js_engine: Some(eng),
        ..
    } = command
    {
        config.js_engine = eng.into();
    }
    let require_compiled_js = matches!(command, Command::Serve { .. } | Command::Check);
    config.validate_with_options(require_compiled_js)?;
    match command {
        Command::Token { command } => {
            let lock = std::fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(config.auth_file.with_extension("lock"))?;
            fs2::FileExt::try_lock_exclusive(&lock)
                .context("Another credential change is in progress")?;
            let mut store = Store::load(&config.auth_file)?;
            match command {
                TokenCommand::Issue {
                    principal,
                    label,
                    scopes,
                    profile,
                    ttl_hours,
                    token_file,
                    roots,
                } => {
                    let (id, token) = store.issue(
                        &principal,
                        &label,
                        scopes,
                        profile.into(),
                        Some(ttl_hours.checked_mul(3600).context("TTL overflow")?),
                    )?;
                    let roots = if roots.is_empty() {
                        vec![config.default_cwd.clone()]
                    } else {
                        roots
                    };
                    anyhow::ensure!(
                        roots.iter().all(|p| p.is_absolute() && p.is_dir()),
                        "Roots must be existing absolute directories"
                    );
                    store
                        .credentials
                        .get_mut(&id)
                        .expect("issued credential")
                        .roots = roots;
                    if let Some(file) = token_file {
                        anyhow::ensure!(file.is_absolute(), "Token file must be absolute");
                        let mut output = std::fs::OpenOptions::new()
                            .write(true)
                            .create_new(true)
                            .open(&file)?;
                        secure_file(&file)?;
                        output.write_all(token.as_bytes())?;
                        output.sync_all()?;
                        if let Err(e) = store.save(&config.auth_file) {
                            drop(output);
                            let _ = std::fs::remove_file(&file);
                            return Err(e);
                        }
                        println!(
                            "Issued {id} for {principal}; secret written once to {}",
                            file.display()
                        );
                    } else {
                        store.save(&config.auth_file)?;
                        println!("{token}");
                    }
                }
                TokenCommand::List => {
                    let rows:Vec<_>=store.credentials.iter().map(|(id,c)|serde_json::json!({"id":id,"principal":c.principal,"label":c.label,"scopes":c.scopes,"roots":c.roots,"profile":c.profile,"created_at":c.created_at,"expires_at":c.expires_at,"revoked":c.revoked})).collect();
                    println!("{}", serde_json::to_string_pretty(&rows)?);
                }
                TokenCommand::Revoke { id } => {
                    store
                        .credentials
                        .get_mut(&id)
                        .context("Credential not found")?
                        .revoked = true;
                    store.save(&config.auth_file)?;
                    println!("Revoked {id}; takes effect on the next request.");
                }
                TokenCommand::Roots {
                    id,
                    roots,
                    add,
                    remove,
                } => {
                    let cred = store
                        .credentials
                        .get_mut(&id)
                        .filter(|c| !c.revoked)
                        .context("Credential not found or already revoked")?;
                    if roots.is_empty() && add.is_empty() && remove.is_empty() {
                        let effective = if cred.roots.is_empty() {
                            vec![config.default_cwd.clone()]
                        } else {
                            cred.roots.clone()
                        };
                        println!("{}", serde_json::to_string_pretty(&effective)?);
                    } else {
                        let updated = if !roots.is_empty() {
                            anyhow::ensure!(
                                roots.iter().all(|p| p.is_absolute() && p.is_dir()),
                                "Roots must be existing absolute directories"
                            );
                            dedupe_roots(roots)
                        } else {
                            anyhow::ensure!(
                                add.iter().all(|p| p.is_absolute() && p.is_dir()),
                                "Added roots must be existing absolute directories"
                            );
                            let mut current = if cred.roots.is_empty() {
                                vec![config.default_cwd.clone()]
                            } else {
                                cred.roots.clone()
                            };
                            current.extend(add);
                            let remove_keys: std::collections::HashSet<String> =
                                remove.iter().map(|p| root_key(p)).collect();
                            let filtered: Vec<PathBuf> = dedupe_roots(current)
                                .into_iter()
                                .filter(|p| !remove_keys.contains(&root_key(p)))
                                .collect();
                            anyhow::ensure!(
                                !filtered.is_empty(),
                                "At least one workspace root must remain"
                            );
                            filtered
                        };
                        cred.roots = updated.clone();
                        store.save(&config.auth_file)?;
                        println!(
                            "Updated roots for {id}; takes effect on the next request:\n{}",
                            serde_json::to_string_pretty(&updated)?
                        );
                    }
                }
            }
            return Ok(());
        }
        Command::Check => {
            println!("Configuration and credential store are valid");
            return Ok(());
        }
        Command::Status => {
            print_status(&config)?;
            return Ok(());
        }
        Command::Ui { no_open } => {
            let admin = config
                .admin
                .as_ref()
                .context("Management listener is disabled")?;
            let url = reach_mcp::admin::login_url(admin)?;
            if no_open {
                println!("{url}");
            } else {
                open_browser(&url)?;
                println!(
                    "Opened Reach management. The login link expires after 3 minutes and one use."
                );
            }
            return Ok(());
        }
        Command::Stop => {
            let pid_file = config.state_dir.join("daemon.pid");
            let pid: u32 = std::fs::read_to_string(&pid_file)
                .ok()
                .and_then(|s| s.trim().parse().ok())
                .context("No background daemon recorded for this state directory")?;
            // Forceful stop matches crash semantics: durable records survive, unfinished
            // tasks are interrupted on the next start and are never replayed.
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                let listing = std::process::Command::new(windows_system32_exe("tasklist.exe"))
                    .args(["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"])
                    .creation_flags(0x08000000)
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
                    let out = std::process::Command::new(windows_system32_exe("taskkill.exe"))
                        .args(["/PID", &pid.to_string(), "/T", "/F"])
                        .creation_flags(0x08000000)
                        .output()?;
                    anyhow::ensure!(out.status.success(), "Could not stop daemon PID {pid}");
                    println!("Stopped Reach daemon PID {pid}");
                } else if row.starts_with('"') {
                    anyhow::bail!("PID {pid} now belongs to another program; inspect daemon.pid");
                } else {
                    println!("Daemon PID {pid} is not running");
                }
            }
            #[cfg(not(windows))]
            {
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
                    println!("Stopped Reach daemon PID {pid}");
                }
            }
            let _ = std::fs::remove_file(&pid_file);
            return Ok(());
        }
        Command::Serve {
            background: true,
            js_engine,
        } => {
            std::fs::create_dir_all(&config.state_dir)?;
            let probe = std::fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(config.state_dir.join("instance.lock"))?;
            fs2::FileExt::try_lock_exclusive(&probe).context(
                "Another reach owns this state directory; stop it first or inspect daemon.pid",
            )?;
            drop(probe);
            let mut child = std::process::Command::new(std::env::current_exe()?);
            child.arg("--config").arg(config_path.clone()).arg("serve");
            if let Some(eng) = js_engine {
                let eng: reach_mcp::JsEngine = eng.into();
                child.arg("--js-engine").arg(eng.as_str());
            }
            child
                .stdin(std::process::Stdio::null())
                .stdout(std::fs::File::create(
                    config.state_dir.join("server.stdout.log"),
                )?)
                .stderr(std::fs::File::create(
                    config.state_dir.join("server.stderr.log"),
                )?);
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                // DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP (no hidden conhost.exe).
                child.creation_flags(0x00000008 | 0x00000200);
            }
            let mut child = child.spawn()?;
            let pid = child.id();
            let pid_file = config.state_dir.join("daemon.pid");
            // Wait until the child acquires instance.lock, binds sockets, writes daemon.pid,
            // and accepts a connection (or exits with an error).
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            let mut ready = false;
            while std::time::Instant::now() < deadline {
                if let Some(status) = child.try_wait()? {
                    let err_tail =
                        std::fs::read_to_string(config.state_dir.join("server.stderr.log"))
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
                let pid_matches = std::fs::read_to_string(&pid_file)
                    .ok()
                    .and_then(|s| s.trim().parse::<u32>().ok())
                    == Some(pid);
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
            return Ok(());
        }
        Command::Serve {
            background: false, ..
        } => {}
        _ => {}
    }
    std::fs::create_dir_all(&config.state_dir)?;
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(config.state_dir.join("instance.lock"))?;
    fs2::FileExt::try_lock_exclusive(&lock).context("Another reach owns this state directory")?;
    let stop = CancellationToken::new();
    let hand = Hand::open(config.clone())?;
    let jobs = hand.jobs.clone();
    let terminals = hand.terminals.clone();
    let code_mode = hand.code_mode.clone();
    let shutdown_hand = hand.clone();
    let tunnel_status = hand.tunnel_status();
    let cleanup_jobs = jobs.clone();
    let cleanup_hand = hand.clone();
    let cleanup_stop = stop.clone();
    let maintenance = tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(30));
        loop {
            tokio::select! {_=cleanup_stop.cancelled()=>break,_=interval.tick()=>{
                cleanup_hand.evict_idle_shell_pool();
                cleanup_hand.code_mode.evict_idle();
                let jobs=cleanup_jobs.clone();
                if let Err(error)=tokio::task::spawn_blocking(move||jobs.cleanup()).await.unwrap_or_else(|e|Err(reach_mcp::error::Failure::new(reach_mcp::error::Code::Internal,e.to_string(),"Inspect cleanup worker."))){eprintln!("Background task cleanup failed: {error}");}
            }}
        }
    });
    struct PidFileGuard {
        path: PathBuf,
        pid: u32,
    }
    impl Drop for PidFileGuard {
        fn drop(&mut self) {
            if std::fs::read_to_string(&self.path)
                .ok()
                .and_then(|s| s.trim().parse::<u32>().ok())
                == Some(self.pid)
            {
                let _ = std::fs::remove_file(&self.path);
            }
        }
    }

    let listener = tokio::net::TcpListener::bind(config.listen).await?;
    let admin_server = if let Some(admin) = config.admin.clone() {
        let listener = tokio::net::TcpListener::bind(admin.listen).await?;
        let router = reach_mcp::admin::router(hand.clone(), admin);
        let shutdown = stop.clone();
        Some(tokio::spawn(async move {
            axum::serve(listener, router)
                .with_graceful_shutdown(shutdown.cancelled_owned())
                .await
        }))
    } else {
        None
    };
    let pid_file = config.state_dir.join("daemon.pid");
    let my_pid = std::process::id();
    let _ = std::fs::write(&pid_file, my_pid.to_string());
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
    let result = axum::serve(listener, reach_mcp::http::router(hand, stop.clone()))
        .with_graceful_shutdown(async move {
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
            server_stop.cancel();
        })
        .await;
    stop.cancel();
    code_mode.shutdown();
    shutdown_hand.shutdown_shell_pool();
    jobs.cancel_all();
    maintenance.await?;
    tokio::task::spawn_blocking(move || terminals.shutdown()).await?;
    for _ in 0..100 {
        if jobs.active_count() == 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    if let Some(tunnel) = tunnel {
        let _ = tunnel.await;
    }
    if let Some(admin) = admin_server {
        admin.await??;
    }
    result?;
    Ok(())
}

fn dir_size(path: &std::path::Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(path) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries.flatten() {
        let p = entry.path();
        if let Ok(m) = entry.metadata() {
            if m.is_file() {
                total += m.len();
            } else if m.is_dir() {
                total += dir_size(&p);
            }
        }
    }
    total
}

fn count_json(dir: &std::path::Path) -> usize {
    std::fs::read_dir(dir)
        .ok()
        .map(|rd| {
            rd.flatten()
                .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("json"))
                .count()
        })
        .unwrap_or(0)
}

fn print_status(config: &Config) -> Result<()> {
    let store = Store::load(&config.auth_file)?;
    let now = reach_mcp::auth::now();
    let active_keys = store
        .credentials
        .values()
        .filter(|c| !c.revoked && c.expires_at.is_none_or(|t| t > now))
        .count();
    let pid = std::fs::read_to_string(config.state_dir.join("daemon.pid"))
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok());
    let lock_held = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(config.state_dir.join("instance.lock"))
        .ok()
        .is_some_and(|f| fs2::FileExt::try_lock_exclusive(&f).is_err());
    let mcp_listening =
        std::net::TcpStream::connect_timeout(&config.listen, std::time::Duration::from_millis(150))
            .is_ok();
    let admin_listening = config.admin.as_ref().map(|a| {
        std::net::TcpStream::connect_timeout(&a.listen, std::time::Duration::from_millis(150))
            .is_ok()
    });
    let backend = reach_mcp::terminal::backend();
    let detected = reach_mcp::config::detected_shells();
    let task_count = count_json(&config.state_dir.join("tasks"));
    let term_count = count_json(&config.state_dir.join("terminals"));
    let state_bytes = dir_size(&config.state_dir);
    let report = serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "os": std::env::consts::OS,
        "daemon": {
            "pid": pid,
            "instance_lock_held": lock_held,
            "mcp_listen": config.listen.to_string(),
            "mcp_reachable": mcp_listening,
            "admin_listen": config.admin.as_ref().map(|a| a.listen.to_string()),
            "admin_reachable": admin_listening,
        },
        "shell": {
            "configured": config.shell.as_str(),
            "effective": config.shell.resolve().as_str(),
            "available": detected.names(),
        },
        "js_engine": config.js_engine.as_str(),
        "terminal_backend": backend,
        "exec_limits": {
            "max_processes": config.exec_limits.max_processes,
            "max_memory_mb": config.exec_limits.max_memory_mb,
            "restricted_token": config.exec_limits.restricted_token,
        },
        "credentials": {
            "total": store.credentials.len(),
            "active": active_keys,
        },
        "ledger": {
            "tasks": task_count,
            "tasks_limit": 10000,
            "tasks_warning": task_count >= 8000,
            "terminals": term_count,
            "terminals_limit": 10000,
            "terminals_warning": term_count >= 8000,
        },
        "state_dir_bytes": state_bytes,
        "ssh_configured": config.ssh.is_some(),
    });
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

fn open_browser(url: &str) -> Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        std::process::Command::new(windows_system32_exe("rundll32.exe"))
            .args(["url.dll,FileProtocolHandler", url])
            .creation_flags(0x08000000)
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

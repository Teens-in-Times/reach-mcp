//! Unified lifecycle subcommands: `init`, `up`, `down`, `restart`.
use super::{
    serve::{cmd_serve_background, cmd_serve_foreground, secure_directory, stop_core_if_running},
    upgrade::cleanup_current_exe_stale_artifacts,
};
use anyhow::{Context, Result, ensure};
use reach_core::{
    Config, ReachHome,
    auth::Store,
    ops::{
        config_store::save_config_atomic,
        connect_bridge::{connect_start, connect_status, connect_stop, locate_connect_bin},
    },
};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
};

pub(crate) struct InitOptions {
    pub(crate) cli_home: Option<PathBuf>,
    pub(crate) cli_config: Option<PathBuf>,
    pub(crate) cwd: Option<PathBuf>,
    pub(crate) listen: SocketAddr,
    pub(crate) admin_listen: SocketAddr,
    pub(crate) no_admin: bool,
    pub(crate) portable: bool,
    pub(crate) with_connect: bool,
}

fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write as _;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        ensure!(
            !meta.file_type().is_symlink(),
            "Refusing to overwrite symlink {}",
            path.display()
        );
    }
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o600))?;
    }
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path)
        .map_err(|e| anyhow::anyhow!("Failed to persist {}: {}", path.display(), e.error))?;
    Ok(())
}

fn starter_connect_json(listen: SocketAddr) -> serde_json::Value {
    serde_json::json!({
        "target": listen.to_string(),
        "endpoints": [
            {
                "name": "primary-ssh",
                "kind": "ssh",
                "host": "your-ssh-config-alias",
                "hostname": "YOUR_SERVER_IP",
                "host_key_alias": "YOUR_KNOWN_HOST_ENTRY",
                "remote_port": 18080
            }
        ]
    })
}

pub(crate) fn cmd_init(opts: InitOptions) -> Result<()> {
    let (home, config_file) =
        if opts.portable && opts.cli_home.is_none() && opts.cli_config.is_none() {
            let exe_dir = std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(Path::to_path_buf))
                .context("Cannot determine executable directory for --portable")?;
            let h = ReachHome::new(exe_dir);
            let c = h.config_file();
            (h, c)
        } else {
            super::args::resolve_home_and_config_path(
                opts.cli_home.as_deref(),
                opts.cli_config.as_deref(),
            )?
        };

    let cwd = match opts.cwd {
        Some(dir) => {
            if dir.is_absolute() {
                dir
            } else {
                std::env::current_dir()?.join(dir)
            }
        }
        None => std::env::current_dir().context("Cannot determine current directory for --cwd")?,
    };
    ensure!(
        cwd.is_absolute() && cwd.is_dir(),
        "cwd must be an existing absolute directory: {}",
        cwd.display()
    );

    ensure!(
        !config_file.exists(),
        "Configuration already exists at {}",
        config_file.display()
    );
    secure_directory(home.root())?;
    secure_directory(&home.state_dir())?;

    let auth_file = home.credentials_file();
    if !auth_file.exists() {
        Store::default().save(&auth_file)?;
    }

    let mut cfg = Config::for_home(&home, cwd);
    cfg.listen = opts.listen;
    cfg.admin_listen = if opts.no_admin {
        None
    } else {
        Some(opts.admin_listen)
    };
    if cfg.admin_listen.is_some() && !cfg.tickets_file.exists() {
        reach_core::admin::prepare(&cfg.tickets_file)?;
    }
    cfg.config_file = config_file.clone();
    cfg.validate()?;
    if config_file == home.config_file() {
        save_config_atomic(&home, &cfg)?;
    } else {
        let mut bytes = serde_json::to_vec_pretty(&cfg)?;
        bytes.push(b'\n');
        write_private_atomic(&config_file, &bytes)?;
    }

    if opts.portable {
        std::fs::write(home.portable_marker_file(), b"portable\n")?;
    }
    if opts.with_connect {
        let connect_file = home.connect_config_file();
        if !connect_file.exists() {
            let mut payload = serde_json::to_vec_pretty(&starter_connect_json(cfg.listen))?;
            payload.push(b'\n');
            write_private_atomic(&connect_file, &payload)?;
            println!("Created starter {}", connect_file.display());
        }
    }

    println!(
        "Initialized REACH_HOME at {}. Issue a credential with `reach token issue --principal <name>`.",
        home.root().display()
    );
    Ok(())
}

pub(crate) async fn cmd_up(
    home: &ReachHome,
    config: Config,
    config_path: &Path,
    foreground: bool,
    core_only: bool,
) -> Result<()> {
    cleanup_current_exe_stale_artifacts();
    let should_start_connect =
        !core_only && home.connect_config_file().is_file() && locate_connect_bin().is_some();

    if foreground {
        let mut started_connect = false;
        if should_start_connect {
            match connect_start(home) {
                Ok(msg) if !msg.is_empty() => {
                    started_connect = true;
                    println!("{msg}");
                }
                Ok(_) => {
                    started_connect = true;
                    println!("Started reach-connect in background.");
                }
                Err(e) => eprintln!("Warning: could not start reach-connect: {e}"),
            }
        }
        let res = cmd_serve_foreground(home, config).await;
        if started_connect {
            let _ = connect_stop(home);
        }
        return res;
    }

    cmd_serve_background(home, &config, config_path)?;
    if should_start_connect {
        match connect_start(home) {
            Ok(msg) if !msg.is_empty() => println!("{msg}"),
            Ok(_) => println!("Started reach-connect in background."),
            Err(e) => eprintln!("Warning: could not start reach-connect: {e}"),
        }
    }
    Ok(())
}

pub(crate) fn cmd_down(home: &ReachHome, core_only: bool) -> Result<()> {
    if !core_only {
        let cs = connect_status(home);
        if cs.running || home.connect_pid_file().is_file() {
            match connect_stop(home) {
                Ok(msg) if !msg.is_empty() => println!("{msg}"),
                Ok(_) => println!("Stopped reach-connect."),
                Err(e) => eprintln!("Warning: reach-connect stop: {e}"),
            }
        }
    }
    if !stop_core_if_running(home)? {
        println!("Reach core is not running.");
    }
    Ok(())
}

pub(crate) async fn cmd_restart(
    home: &ReachHome,
    config: Config,
    config_path: &Path,
    core_only: bool,
) -> Result<()> {
    let listen = config.listen;
    cmd_down(home, core_only)?;
    let release_deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while std::time::Instant::now() < release_deadline {
        if std::net::TcpStream::connect_timeout(&listen, std::time::Duration::from_millis(50))
            .is_err()
        {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    cmd_up(home, config, config_path, false, core_only).await?;
    let mut reachable = false;
    let probe_deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while std::time::Instant::now() < probe_deadline {
        if std::net::TcpStream::connect_timeout(&listen, std::time::Duration::from_millis(200))
            .is_ok()
        {
            reachable = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    if reachable {
        println!("Health probe OK: {listen} is accepting connections.");
    } else {
        eprintln!("Warning: {listen} did not respond immediately to health probe.");
    }
    Ok(())
}

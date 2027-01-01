//! Unified `REACH_HOME` discovery and standard derived directory layout (L0).
use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

/// Environment variable overriding `REACH_HOME`.
pub const ENV_REACH_HOME: &str = "REACH_HOME";
/// Marker file placed beside `reach` / `reach-connect` executable to trigger portable mode.
pub const PORTABLE_MARKER: &str = "reach.portable";

/// Resolved `REACH_HOME` directory and its canonical derived paths for `reach-connect`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReachHome {
    root: PathBuf,
}

impl ReachHome {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn connect_config_file(&self) -> PathBuf {
        self.root.join("connect.json")
    }

    pub fn connect_backup_file(&self) -> PathBuf {
        self.root.join("connect.json.bak")
    }

    pub fn state_dir(&self) -> PathBuf {
        self.root.join("state")
    }

    pub fn connect_lock_file(&self) -> PathBuf {
        self.state_dir().join("connect.lock")
    }

    pub fn connect_pid_file(&self) -> PathBuf {
        self.state_dir().join("connect.pid")
    }

    pub fn connect_shutdown_req_file(&self) -> PathBuf {
        self.state_dir().join("connect.shutdown.req")
    }

    pub fn connect_reload_req_file(&self) -> PathBuf {
        self.state_dir().join("connect.reload.req")
    }

    pub fn relay_reload_req_file(&self) -> PathBuf {
        self.state_dir().join("relay.reload.req")
    }

    pub fn relay_epochs_file(&self) -> PathBuf {
        self.state_dir().join("relay-epochs.json")
    }

    pub fn connect_log_file(&self) -> PathBuf {
        self.state_dir().join("connect.log")
    }

    pub fn connect_status_file(&self) -> PathBuf {
        self.state_dir().join("connect-status.json")
    }

    pub fn fleet_lease_key_file(&self) -> PathBuf {
        self.state_dir().join("fleet-lease.key")
    }

    /// Resolve `(ReachHome, connect_config_path)` using the 4-tier discovery precedence:
    /// 1. Explicit `--home` / `--config` CLI flags (`--config` derives `REACH_HOME` from its parent)
    /// 2. `REACH_HOME` environment variable
    /// 3. Portable auto-detection (`<exe_dir>/reach.portable` or `<exe_dir>/config.json`)
    /// 4. OS user config default (`%LOCALAPPDATA%\reach`, `~/Library/Application Support/reach`,
    ///    `$XDG_CONFIG_HOME/reach` or `~/.config/reach`)
    pub fn resolve(cli_home: Option<&Path>, cli_config: Option<&Path>) -> Result<(Self, PathBuf)> {
        let env_home = std::env::var_os(ENV_REACH_HOME)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf));
        let os_default = os_default_home();
        resolve_with_inputs(
            cli_home,
            cli_config,
            env_home.as_deref(),
            exe_dir.as_deref(),
            os_default.as_deref(),
        )
    }
}

fn absolutize(path: &Path) -> Result<PathBuf> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(std::env::current_dir()
            .context("cannot determine current working directory")?
            .join(path))
    }
}

pub(crate) fn os_default_home() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("LOCALAPPDATA")
            .filter(|v| !v.is_empty())
            .map(|base| PathBuf::from(base).join("reach"))
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME").filter(|v| !v.is_empty()).map(|h| {
            PathBuf::from(h)
                .join("Library")
                .join("Application Support")
                .join("reach")
        })
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
            let p = PathBuf::from(xdg);
            if p.is_absolute() {
                return Some(p.join("reach"));
            }
        }
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(|h| PathBuf::from(h).join(".config").join("reach"))
    }
}

pub(crate) fn resolve_with_inputs(
    cli_home: Option<&Path>,
    cli_config: Option<&Path>,
    env_home: Option<&Path>,
    exe_dir: Option<&Path>,
    os_default: Option<&Path>,
) -> Result<(ReachHome, PathBuf)> {
    // 1. Explicit CLI flags (--home and/or --config).
    if let Some(cfg) = cli_config {
        let abs_cfg = absolutize(cfg)?;
        let home_root = if let Some(h) = cli_home {
            absolutize(h)?
        } else {
            abs_cfg
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(Path::to_path_buf)
                .context("--config path has no parent directory")?
        };
        return Ok((ReachHome::new(home_root), abs_cfg));
    }
    if let Some(h) = cli_home {
        let home = ReachHome::new(absolutize(h)?);
        let cfg = home.connect_config_file();
        return Ok((home, cfg));
    }

    // 2. REACH_HOME environment variable.
    if let Some(env_h) = env_home
        && !env_h.as_os_str().is_empty()
    {
        let home = ReachHome::new(absolutize(env_h)?);
        let cfg = home.connect_config_file();
        return Ok((home, cfg));
    }

    // 3. Portable auto-detection beside the executable.
    if let Some(dir) = exe_dir
        && (dir.join(PORTABLE_MARKER).is_file() || dir.join("config.json").is_file())
    {
        let home = ReachHome::new(dir.to_path_buf());
        let cfg = home.connect_config_file();
        return Ok((home, cfg));
    }

    // 4. OS user config default.
    let default_root = os_default
        .map(Path::to_path_buf)
        .context("cannot determine default REACH_HOME; pass --home or set REACH_HOME")?;
    let home = ReachHome::new(default_root);
    let cfg = home.connect_config_file();
    Ok((home, cfg))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "reach-connect-home-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn precedence_four_tiers_and_derived_paths() {
        let root = temp_dir("prec");
        let cli_dir = root.join("cli");
        let env_dir = root.join("env");
        let exe_dir = root.join("exe");
        let os_dir = root.join("os");
        std::fs::create_dir_all(&exe_dir).unwrap();
        std::fs::write(exe_dir.join(PORTABLE_MARKER), b"").unwrap();

        // 1. CLI --home beats everything
        let (h, c) = resolve_with_inputs(
            Some(&cli_dir),
            None,
            Some(&env_dir),
            Some(&exe_dir),
            Some(&os_dir),
        )
        .unwrap();
        assert_eq!(h.root(), cli_dir);
        assert_eq!(c, cli_dir.join("connect.json"));

        // 1b. CLI --config derives home from parent
        let custom_cfg = root.join("custom").join("my-connect.json");
        let (h, c) = resolve_with_inputs(
            None,
            Some(&custom_cfg),
            Some(&env_dir),
            Some(&exe_dir),
            Some(&os_dir),
        )
        .unwrap();
        assert_eq!(h.root(), root.join("custom"));
        assert_eq!(c, custom_cfg);

        // 2. Env beats portable and OS default
        let (h, _) =
            resolve_with_inputs(None, None, Some(&env_dir), Some(&exe_dir), Some(&os_dir)).unwrap();
        assert_eq!(h.root(), env_dir);

        // 3. Portable marker beats OS default
        let (h, _) = resolve_with_inputs(None, None, None, Some(&exe_dir), Some(&os_dir)).unwrap();
        assert_eq!(h.root(), exe_dir);

        // 4. OS default when no marker
        let plain_exe = root.join("plain-exe");
        std::fs::create_dir_all(&plain_exe).unwrap();
        let (h, _) =
            resolve_with_inputs(None, None, None, Some(&plain_exe), Some(&os_dir)).unwrap();
        assert_eq!(h.root(), os_dir);

        // Standard derived paths
        assert_eq!(h.connect_config_file(), os_dir.join("connect.json"));
        assert_eq!(h.connect_backup_file(), os_dir.join("connect.json.bak"));
        assert_eq!(h.connect_lock_file(), os_dir.join("state/connect.lock"));
        assert_eq!(h.connect_pid_file(), os_dir.join("state/connect.pid"));
        assert_eq!(
            h.connect_shutdown_req_file(),
            os_dir.join("state/connect.shutdown.req")
        );
        assert_eq!(
            h.connect_reload_req_file(),
            os_dir.join("state/connect.reload.req")
        );
        assert_eq!(
            h.relay_reload_req_file(),
            os_dir.join("state/relay.reload.req")
        );
        assert_eq!(h.connect_log_file(), os_dir.join("state/connect.log"));
        assert_eq!(
            h.connect_status_file(),
            os_dir.join("state/connect-status.json")
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}

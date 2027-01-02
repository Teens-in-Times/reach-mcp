//! Unified `REACH_HOME` discovery and standard derived directory layout (L0).
use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

/// Environment variable overriding `REACH_HOME`.
pub const ENV_REACH_HOME: &str = "REACH_HOME";
/// Marker file placed beside `reach` executable to trigger portable mode.
pub const PORTABLE_MARKER: &str = "reach.portable";

/// Resolved `REACH_HOME` directory and its canonical derived paths.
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

    pub fn config_file(&self) -> PathBuf {
        self.root.join("config.json")
    }

    pub fn config_backup_file(&self) -> PathBuf {
        self.root.join("config.json.bak")
    }

    pub fn credentials_file(&self) -> PathBuf {
        self.root.join("credentials.json")
    }

    pub fn credentials_lock_file(&self) -> PathBuf {
        self.root.join("credentials.json.lock")
    }

    pub fn connect_config_file(&self) -> PathBuf {
        self.root.join("connect.json")
    }

    pub fn connect_backup_file(&self) -> PathBuf {
        self.root.join("connect.json.bak")
    }

    pub fn portable_marker_file(&self) -> PathBuf {
        self.root.join(PORTABLE_MARKER)
    }

    pub fn is_portable(&self) -> bool {
        self.portable_marker_file().is_file()
    }

    pub fn state_dir(&self) -> PathBuf {
        self.root.join("state")
    }

    pub fn core_lock_file(&self) -> PathBuf {
        self.state_dir().join("core.lock")
    }

    pub fn core_pid_file(&self) -> PathBuf {
        self.state_dir().join("core.pid")
    }

    pub fn core_shutdown_req_file(&self) -> PathBuf {
        self.state_dir().join("core.shutdown.req")
    }

    pub fn core_log_file(&self) -> PathBuf {
        self.state_dir().join("core.log")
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

    pub fn connect_log_file(&self) -> PathBuf {
        self.state_dir().join("connect.log")
    }

    pub fn connect_status_file(&self) -> PathBuf {
        self.state_dir().join("connect-status.json")
    }

    pub fn login_tickets_file(&self) -> PathBuf {
        self.state_dir().join("login-tickets.json")
    }

    pub fn audit_log_file(&self) -> PathBuf {
        self.state_dir().join("audit.jsonl")
    }

    pub fn telemetry_file(&self) -> PathBuf {
        self.state_dir().join("telemetry.json")
    }

    pub fn telemetry_db_file(&self) -> PathBuf {
        self.state_dir().join("telemetry.db")
    }

    pub fn tasks_dir(&self) -> PathBuf {
        self.state_dir().join("tasks")
    }

    pub fn terminals_dir(&self) -> PathBuf {
        self.state_dir().join("terminals")
    }

    pub fn upgrade_status_file(&self) -> PathBuf {
        self.state_dir().join("upgrade-status.json")
    }

    pub fn upgrade_lock_file(&self) -> PathBuf {
        self.state_dir().join("upgrade.lock")
    }

    pub fn upgrade_staging_dir(&self) -> PathBuf {
        self.state_dir().join("upgrade-staging")
    }

    /// Resolve `(ReachHome, config_path)` using the 4-tier discovery precedence:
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

    /// Resolve only the `ReachHome` directory (using `--home` if provided, else env/portable/OS default).
    pub fn resolve_dir(cli_home: Option<&Path>) -> Result<Self> {
        let (home, _) = Self::resolve(cli_home, None)?;
        Ok(home)
    }
}

fn absolutize(path: &Path) -> Result<PathBuf> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(std::env::current_dir()
            .context("Cannot determine current working directory")?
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
        let cfg = home.config_file();
        return Ok((home, cfg));
    }

    // 2. REACH_HOME environment variable.
    if let Some(env_h) = env_home
        && !env_h.as_os_str().is_empty()
    {
        let home = ReachHome::new(absolutize(env_h)?);
        let cfg = home.config_file();
        return Ok((home, cfg));
    }

    // 3. Portable auto-detection beside the executable.
    if let Some(dir) = exe_dir
        && (dir.join(PORTABLE_MARKER).is_file() || dir.join("config.json").is_file())
    {
        let home = ReachHome::new(dir.to_path_buf());
        let cfg = home.config_file();
        return Ok((home, cfg));
    }

    // 4. OS user config default.
    let default_root = os_default
        .map(Path::to_path_buf)
        .context("Cannot determine default REACH_HOME; pass --home or set REACH_HOME")?;
    let home = ReachHome::new(default_root);
    let cfg = home.config_file();
    Ok((home, cfg))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn precedence_cli_flag_beats_env_portable_and_default() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cli_dir = tmp.path().join("cli-home");
        let env_dir = tmp.path().join("env-home");
        let exe_dir = tmp.path().join("exe-dir");
        let os_dir = tmp.path().join("os-default");
        std::fs::create_dir_all(&exe_dir).expect("mkdir exe_dir");
        std::fs::write(exe_dir.join(PORTABLE_MARKER), b"").expect("write marker");

        let (home, cfg) = resolve_with_inputs(
            Some(&cli_dir),
            None,
            Some(&env_dir),
            Some(&exe_dir),
            Some(&os_dir),
        )
        .expect("resolve");
        assert_eq!(home.root(), cli_dir.as_path());
        assert_eq!(cfg, cli_dir.join("config.json"));
    }

    #[test]
    fn precedence_cli_config_derives_home_from_parent() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let custom_dir = tmp.path().join("custom");
        let custom_cfg = custom_dir.join("alt.json");
        let env_dir = tmp.path().join("env-home");

        let (home, cfg) = resolve_with_inputs(None, Some(&custom_cfg), Some(&env_dir), None, None)
            .expect("resolve");
        assert_eq!(home.root(), custom_dir.as_path());
        assert_eq!(cfg, custom_cfg);
    }

    #[test]
    fn precedence_env_beats_portable_and_default() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let env_dir = tmp.path().join("env-home");
        let exe_dir = tmp.path().join("exe-dir");
        let os_dir = tmp.path().join("os-default");
        std::fs::create_dir_all(&exe_dir).expect("mkdir exe_dir");
        std::fs::write(exe_dir.join(PORTABLE_MARKER), b"").expect("write marker");

        let (home, cfg) =
            resolve_with_inputs(None, None, Some(&env_dir), Some(&exe_dir), Some(&os_dir))
                .expect("resolve");
        assert_eq!(home.root(), env_dir.as_path());
        assert_eq!(cfg, env_dir.join("config.json"));
    }

    #[test]
    fn precedence_portable_marker_or_config_json_beats_os_default() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let exe_dir = tmp.path().join("exe-dir");
        let os_dir = tmp.path().join("os-default");
        std::fs::create_dir_all(&exe_dir).expect("mkdir exe_dir");

        // Neither marker nor config.json -> OS default.
        let (home, _) =
            resolve_with_inputs(None, None, None, Some(&exe_dir), Some(&os_dir)).expect("resolve");
        assert_eq!(home.root(), os_dir.as_path());

        // reach.portable marker -> exe_dir.
        std::fs::write(exe_dir.join(PORTABLE_MARKER), b"").expect("write marker");
        let (home, _) =
            resolve_with_inputs(None, None, None, Some(&exe_dir), Some(&os_dir)).expect("resolve");
        assert_eq!(home.root(), exe_dir.as_path());
        assert!(home.is_portable());

        // Remove marker, add config.json -> still exe_dir.
        std::fs::remove_file(exe_dir.join(PORTABLE_MARKER)).expect("rm marker");
        std::fs::write(exe_dir.join("config.json"), b"{}").expect("write cfg");
        let (home, _) =
            resolve_with_inputs(None, None, None, Some(&exe_dir), Some(&os_dir)).expect("resolve");
        assert_eq!(home.root(), exe_dir.as_path());
    }

    #[test]
    fn derived_paths_follow_v4_standard_layout() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = ReachHome::new(tmp.path().to_path_buf());
        let state = tmp.path().join("state");
        assert_eq!(home.config_file(), tmp.path().join("config.json"));
        assert_eq!(
            home.config_backup_file(),
            tmp.path().join("config.json.bak")
        );
        assert_eq!(home.credentials_file(), tmp.path().join("credentials.json"));
        assert_eq!(
            home.credentials_lock_file(),
            tmp.path().join("credentials.json.lock")
        );
        assert_eq!(home.connect_config_file(), tmp.path().join("connect.json"));
        assert_eq!(home.state_dir(), state);
        assert_eq!(home.core_lock_file(), state.join("core.lock"));
        assert_eq!(home.core_pid_file(), state.join("core.pid"));
        assert_eq!(
            home.core_shutdown_req_file(),
            state.join("core.shutdown.req")
        );
        assert_eq!(home.core_log_file(), state.join("core.log"));
        assert_eq!(home.connect_lock_file(), state.join("connect.lock"));
        assert_eq!(home.connect_pid_file(), state.join("connect.pid"));
        assert_eq!(
            home.connect_shutdown_req_file(),
            state.join("connect.shutdown.req")
        );
        assert_eq!(home.connect_log_file(), state.join("connect.log"));
        assert_eq!(
            home.connect_status_file(),
            state.join("connect-status.json")
        );
        assert_eq!(home.login_tickets_file(), state.join("login-tickets.json"));
        assert_eq!(home.audit_log_file(), state.join("audit.jsonl"));
        assert_eq!(home.tasks_dir(), state.join("tasks"));
        assert_eq!(home.terminals_dir(), state.join("terminals"));
        assert_eq!(
            home.upgrade_status_file(),
            state.join("upgrade-status.json")
        );
        assert_eq!(home.upgrade_lock_file(), state.join("upgrade.lock"));
        assert_eq!(home.upgrade_staging_dir(), state.join("upgrade-staging"));
    }
}

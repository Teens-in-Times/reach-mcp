//! Native Windows system tray entrypoint (`reach tray [--background]`).
pub(crate) mod state;
#[cfg(windows)]
mod win32;

use anyhow::Result;
use reach_core::ReachHome;
use std::path::PathBuf;

/// Signal any running Reach system tray for `home` to close cleanly (Windows only).
pub(crate) fn signal_tray_exit(home: &ReachHome) {
    #[cfg(windows)]
    {
        win32::signal_tray_exit_windows(home);
    }
    #[cfg(not(windows))]
    {
        let _ = home;
    }
}

pub(crate) fn cmd_tray(
    home: &ReachHome,
    config_override: Option<PathBuf>,
    background: bool,
) -> Result<()> {
    #[cfg(windows)]
    {
        if background {
            return spawn_tray_background(home, config_override.as_deref());
        }
        win32::run_tray_foreground(home, config_override)
    }
    #[cfg(not(windows))]
    {
        let _ = (home, config_override, background);
        anyhow::bail!(
            "Native system tray (`reach tray`) is only available on Windows. Use `reach ui` to open the management console or `reach status` to inspect services."
        );
    }
}

#[cfg(windows)]
fn spawn_tray_background(
    home: &ReachHome,
    config_override: Option<&std::path::Path>,
) -> Result<()> {
    use anyhow::Context;
    use reach_core::ops::logs::{DEFAULT_MAX_LOG_BYTES, open_rotating_log_append};
    use std::ffi::OsString;

    std::fs::create_dir_all(home.state_dir())?;
    let exe = std::env::current_exe().context("Cannot determine reach executable path")?;
    let mut args: Vec<OsString> = vec![
        OsString::from("--home"),
        home.root().as_os_str().to_os_string(),
    ];
    if let Some(cfg) = config_override {
        args.push(OsString::from("--config"));
        args.push(cfg.as_os_str().to_os_string());
    }
    args.push(OsString::from("tray"));

    let log_path = home.state_dir().join("tray.log");
    let stdout_log = open_rotating_log_append(&log_path, DEFAULT_MAX_LOG_BYTES)?;
    let stderr_log = stdout_log
        .try_clone()
        .context("Failed to clone tray.log handle")?;
    let child = reach_core::spawn_detached_with_stdio(&exe, &args, stdout_log, stderr_log)?;
    println!(
        "Started Reach system tray in background (PID {}, home: {}).",
        child.pid(),
        home.root().display()
    );
    Ok(())
}

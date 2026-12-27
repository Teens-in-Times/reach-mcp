//! Platform-specific OS service backends (Windows Task Scheduler, Linux systemd, macOS launchd).

use super::ServiceStatusInfo;
#[cfg(target_os = "macos")]
use super::{LAUNCHD_LABEL, templates::render_launchd_plist};
#[cfg(all(unix, not(target_os = "macos")))]
use super::{SYSTEMD_UNIT_NAME, templates::render_systemd_user_unit};
#[cfg(windows)]
use super::{WINDOWS_CORE_TASK, WINDOWS_TRAY_TASK, templates::render_windows_install_tasks};
use crate::cli::{lifecycle::cmd_down, tray::signal_tray_exit};
use anyhow::{Context, Result};
use reach_core::ReachHome;
#[cfg(unix)]
use std::path::PathBuf;

#[cfg(windows)]
fn current_windows_user_id() -> String {
    let domain = std::env::var("USERDOMAIN").unwrap_or_default();
    let user = std::env::var("USERNAME").unwrap_or_else(|_| "CurrentUser".to_owned());
    if domain.is_empty() {
        user
    } else {
        format!("{domain}\\{user}")
    }
}

#[cfg(windows)]
fn register_windows_task(task_name: &str, xml: &str) -> Result<()> {
    use std::io::Write;
    let mut tmp = tempfile::Builder::new()
        .prefix("reach-task-")
        .suffix(".xml")
        .tempfile()?;
    // Task Scheduler XML declares UTF-16; encode with UTF-16LE BOM.
    tmp.write_all(&[0xFF, 0xFE])?;
    for unit in xml.encode_utf16() {
        tmp.write_all(&unit.to_le_bytes())?;
    }
    tmp.flush()?;
    // Close the write handle before invoking `schtasks.exe` so Windows does not fail with ERROR_SHARING_VIOLATION.
    let tmp_path = tmp.into_temp_path();
    let out = crate::cli::serve::windows_system32_cmd("schtasks.exe")
        .args(["/Create", "/TN", task_name, "/XML"])
        .arg(&tmp_path)
        .arg("/F")
        .output()
        .context("Failed to execute schtasks.exe")?;
    anyhow::ensure!(
        out.status.success(),
        "schtasks /Create /TN {task_name} failed: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    );
    Ok(())
}

#[cfg(windows)]
fn windows_task_exists(task_name: &str) -> bool {
    crate::cli::serve::windows_system32_cmd("schtasks.exe")
        .args(["/Query", "/TN", task_name])
        .output()
        .is_ok_and(|o| o.status.success())
}

#[cfg(all(unix, not(target_os = "macos")))]
fn systemd_unit_path() -> Result<PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|h| PathBuf::from(h).join(".config"))
        })
        .context("Cannot determine ~/.config directory for systemd user unit")?;
    Ok(base.join("systemd").join("user").join(SYSTEMD_UNIT_NAME))
}

#[cfg(target_os = "macos")]
fn launchd_plist_path() -> Result<PathBuf> {
    let home = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .context("Cannot determine HOME directory for LaunchAgent plist")?;
    Ok(home
        .join("Library")
        .join("LaunchAgents")
        .join(format!("{LAUNCHD_LABEL}.plist")))
}

pub(crate) fn query_service_status(_home: &ReachHome) -> ServiceStatusInfo {
    #[cfg(windows)]
    {
        let core = windows_task_exists(WINDOWS_CORE_TASK);
        let tray = windows_task_exists(WINDOWS_TRAY_TASK);
        ServiceStatusInfo {
            manager: "windows-task-scheduler",
            installed: core,
            tray_installed: Some(tray),
            detail: Some(format!(
                "Core task ({WINDOWS_CORE_TASK}): {}, Tray task ({WINDOWS_TRAY_TASK}): {}",
                if core { "registered" } else { "not installed" },
                if tray { "registered" } else { "not installed" }
            )),
        }
    }
    #[cfg(target_os = "macos")]
    {
        let installed = launchd_plist_path().is_ok_and(|p| p.is_file());
        ServiceStatusInfo {
            manager: "launchd",
            installed,
            tray_installed: None,
            detail: Some(if installed {
                format!("LaunchAgent {LAUNCHD_LABEL} installed")
            } else {
                "not installed".to_owned()
            }),
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let installed = systemd_unit_path().is_ok_and(|p| p.is_file());
        ServiceStatusInfo {
            manager: "systemd-user",
            installed,
            tray_installed: None,
            detail: Some(if installed {
                format!("systemd --user unit {SYSTEMD_UNIT_NAME} installed")
            } else {
                "not installed".to_owned()
            }),
        }
    }
}

pub(super) fn install_service(home: &ReachHome, no_tray: bool) -> Result<()> {
    let exe = std::env::current_exe().context("Cannot determine reach executable path")?;
    let exe_str = exe.to_string_lossy().into_owned();
    let home_str = home.root().to_string_lossy().into_owned();

    #[cfg(windows)]
    {
        let user_id = current_windows_user_id();
        let tasks = render_windows_install_tasks(&user_id, &exe_str, &home_str, no_tray);
        for (name, xml) in &tasks {
            register_windows_task(name, xml)?;
        }
        if !no_tray {
            println!(
                "Installed Windows Task Scheduler tasks '{WINDOWS_CORE_TASK}' and '{WINDOWS_TRAY_TASK}' for {user_id}."
            );
        } else {
            println!("Installed Windows Task Scheduler task '{WINDOWS_CORE_TASK}' for {user_id}.");
        }
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        let _ = no_tray;
        let plist_path = launchd_plist_path()?;
        if let Some(parent) = plist_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&plist_path, render_launchd_plist(&exe_str, &home_str))?;
        let status = std::process::Command::new("launchctl")
            .args(["load", "-w"])
            .arg(&plist_path)
            .status()
            .context("Failed to execute launchctl load")?;
        anyhow::ensure!(
            status.success(),
            "launchctl load -w {} failed ({status})",
            plist_path.display()
        );
        println!("Installed LaunchAgent at {}", plist_path.display());
        Ok(())
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = no_tray;
        let unit_path = systemd_unit_path()?;
        if let Some(parent) = unit_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&unit_path, render_systemd_user_unit(&exe_str, &home_str))?;
        let reload = std::process::Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .status()
            .context("Failed to execute systemctl --user daemon-reload")?;
        anyhow::ensure!(
            reload.success(),
            "systemctl --user daemon-reload failed ({reload})"
        );
        let enable = std::process::Command::new("systemctl")
            .args(["--user", "enable", SYSTEMD_UNIT_NAME])
            .status()
            .context("Failed to execute systemctl --user enable")?;
        anyhow::ensure!(
            enable.success(),
            "systemctl --user enable {SYSTEMD_UNIT_NAME} failed ({enable})"
        );
        println!("Installed systemd user unit at {}", unit_path.display());
        Ok(())
    }
}

fn format_cmd_output_detail(out: &std::process::Output) -> String {
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
    if !stderr.is_empty() {
        return stderr;
    }
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn warn_best_effort_cmd(label: &str, res: std::io::Result<std::process::Output>) -> bool {
    match res {
        Ok(out) if out.status.success() => true,
        Ok(out) => {
            let detail = format_cmd_output_detail(&out);
            if detail.is_empty() {
                eprintln!("Warning: {label} exited with {}; continuing.", out.status);
            } else {
                eprintln!(
                    "Warning: {label} exited with {} ({detail}); continuing.",
                    out.status
                );
            }
            false
        }
        Err(err) => {
            eprintln!("Warning: failed to execute {label} ({err}); continuing.");
            false
        }
    }
}

pub(super) fn uninstall_service(home: &ReachHome) -> Result<()> {
    let _ = cmd_down(home, false);
    signal_tray_exit(home);
    #[cfg(windows)]
    {
        let mut removed = false;
        for task in [WINDOWS_CORE_TASK, WINDOWS_TRAY_TASK] {
            if windows_task_exists(task) {
                let out = crate::cli::serve::windows_system32_cmd("schtasks.exe")
                    .args(["/Delete", "/TN", task, "/F"])
                    .output()
                    .with_context(|| {
                        format!("Failed to execute schtasks.exe /Delete for {task}")
                    })?;
                if !out.status.success() && windows_task_exists(task) {
                    let detail = format_cmd_output_detail(&out);
                    anyhow::bail!(
                        "schtasks /Delete /TN {task} /F failed ({}){}",
                        out.status,
                        if detail.is_empty() {
                            String::new()
                        } else {
                            format!(": {detail}")
                        }
                    );
                }
                removed = true;
            }
        }
        if removed {
            println!("Removed Windows Task Scheduler tasks for Reach.");
        } else {
            println!("Windows Task Scheduler tasks for Reach are not installed.");
        }
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        let plist_path = launchd_plist_path()?;
        if plist_path.is_file() {
            let label = format!("launchctl unload -w {}", plist_path.display());
            warn_best_effort_cmd(
                &label,
                std::process::Command::new("launchctl")
                    .args(["unload", "-w"])
                    .arg(&plist_path)
                    .output(),
            );
            match std::fs::remove_file(&plist_path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
            println!("Removed LaunchAgent {LAUNCHD_LABEL}.");
        } else {
            println!("LaunchAgent {LAUNCHD_LABEL} is not installed.");
        }
        Ok(())
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let unit_path = systemd_unit_path()?;
        if unit_path.is_file() {
            let disabled = warn_best_effort_cmd(
                &format!("systemctl --user disable --now {SYSTEMD_UNIT_NAME}"),
                std::process::Command::new("systemctl")
                    .args(["--user", "disable", "--now", SYSTEMD_UNIT_NAME])
                    .output(),
            );
            if !disabled && let Some(parent) = unit_path.parent() {
                let wants_link = parent.join("default.target.wants").join(SYSTEMD_UNIT_NAME);
                let _ = std::fs::remove_file(wants_link);
            }
            match std::fs::remove_file(&unit_path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
            warn_best_effort_cmd(
                "systemctl --user daemon-reload",
                std::process::Command::new("systemctl")
                    .args(["--user", "daemon-reload"])
                    .output(),
            );
            println!("Removed systemd user unit {SYSTEMD_UNIT_NAME}.");
        } else {
            println!("systemd user unit {SYSTEMD_UNIT_NAME} is not installed.");
        }
        Ok(())
    }
}

pub(super) fn start_service() -> Result<()> {
    #[cfg(windows)]
    {
        let out = crate::cli::serve::windows_system32_cmd("schtasks.exe")
            .args(["/Run", "/TN", WINDOWS_CORE_TASK])
            .output()?;
        anyhow::ensure!(
            out.status.success(),
            "schtasks /Run failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
        println!("Started Windows scheduled task '{WINDOWS_CORE_TASK}'.");
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        let status = std::process::Command::new("launchctl")
            .args(["start", LAUNCHD_LABEL])
            .status()
            .context("Failed to execute launchctl start")?;
        anyhow::ensure!(status.success(), "launchctl start failed ({status})");
        println!("Started LaunchAgent {LAUNCHD_LABEL}.");
        Ok(())
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let status = std::process::Command::new("systemctl")
            .args(["--user", "start", SYSTEMD_UNIT_NAME])
            .status()
            .context("Failed to execute systemctl --user start")?;
        anyhow::ensure!(status.success(), "systemctl --user start failed ({status})");
        println!("Started systemd user unit {SYSTEMD_UNIT_NAME}.");
        Ok(())
    }
}

pub(super) fn stop_service(home: &ReachHome) -> Result<()> {
    // Always attempt graceful `reach down` first before falling back to OS service stop.
    let _ = cmd_down(home, false);
    signal_tray_exit(home);
    #[cfg(windows)]
    {
        if windows_task_exists(WINDOWS_CORE_TASK) {
            // `cmd_down` usually stops Core before `schtasks /End` runs; non-zero exit when the
            // scheduled task is already idle must not fail an otherwise successful stop.
            warn_best_effort_cmd(
                &format!("schtasks /End /TN {WINDOWS_CORE_TASK}"),
                crate::cli::serve::windows_system32_cmd("schtasks.exe")
                    .args(["/End", "/TN", WINDOWS_CORE_TASK])
                    .output(),
            );
            println!("Stopped Reach service.");
        } else {
            println!("Windows scheduled task '{WINDOWS_CORE_TASK}' is not installed.");
        }
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        if launchd_plist_path().is_ok_and(|p| p.is_file()) {
            warn_best_effort_cmd(
                &format!("launchctl stop {LAUNCHD_LABEL}"),
                std::process::Command::new("launchctl")
                    .args(["stop", LAUNCHD_LABEL])
                    .output(),
            );
            println!("Stopped Reach LaunchAgent.");
        } else {
            println!("LaunchAgent {LAUNCHD_LABEL} is not installed.");
        }
        Ok(())
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if systemd_unit_path().is_ok_and(|p| p.is_file()) {
            warn_best_effort_cmd(
                &format!("systemctl --user stop {SYSTEMD_UNIT_NAME}"),
                std::process::Command::new("systemctl")
                    .args(["--user", "stop", SYSTEMD_UNIT_NAME])
                    .output(),
            );
            println!("Stopped Reach systemd user service.");
        } else {
            println!("systemd user unit {SYSTEMD_UNIT_NAME} is not installed.");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warn_best_effort_cmd_handles_nonzero_and_missing_executable_idempotently() {
        let missing = std::process::Command::new("reach-nonexistent-service-bin-9f8e7d").output();
        assert!(!warn_best_effort_cmd("missing-cmd", missing));

        #[cfg(windows)]
        let nonzero = crate::cli::serve::windows_system32_cmd("cmd.exe")
            .args(["/C", "exit 1"])
            .output();
        #[cfg(not(windows))]
        let nonzero = std::process::Command::new("sh")
            .args(["-c", "exit 1"])
            .output();
        assert!(!warn_best_effort_cmd("nonzero-cmd", nonzero));

        #[cfg(windows)]
        let ok = crate::cli::serve::windows_system32_cmd("cmd.exe")
            .args(["/C", "exit 0"])
            .output();
        #[cfg(not(windows))]
        let ok = std::process::Command::new("sh")
            .args(["-c", "exit 0"])
            .output();
        assert!(warn_best_effort_cmd("ok-cmd", ok));
    }
}

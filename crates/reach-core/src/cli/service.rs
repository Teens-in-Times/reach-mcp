//! User-level OS service registration (`reach service {install,uninstall,status,start,stop}`).
//!
//! - Windows: Task Scheduler XML via `schtasks.exe` with explicit current `<UserId>` (no UAC).
//! - Linux: `~/.config/systemd/user/reach.service` via `systemctl --user`.
//! - macOS: `~/Library/LaunchAgents/io.reach.core.plist` via `launchctl`.
use super::{args::ServiceCommand, lifecycle::cmd_down};
use anyhow::{Context, Result};
use reach_core::ReachHome;
use serde::{Deserialize, Serialize};
use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;

#[allow(dead_code)]
pub(crate) const WINDOWS_CORE_TASK: &str = "ReachCore";
#[allow(dead_code)]
pub(crate) const WINDOWS_TRAY_TASK: &str = "ReachTray";
#[allow(dead_code)]
pub(crate) const SYSTEMD_UNIT_NAME: &str = "reach.service";
#[allow(dead_code)]
pub(crate) const LAUNCHD_LABEL: &str = "io.reach.core";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct ServiceStatusInfo {
    pub(crate) manager: &'static str,
    pub(crate) installed: bool,
    pub(crate) tray_installed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) detail: Option<String>,
}

#[cfg_attr(not(any(windows, target_os = "macos")), allow(dead_code))]
pub(crate) fn escape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

/// Quote a single Windows CommandLineToArgvW argument, doubling backslashes before quotes
/// and trailing backslashes before the closing quote (e.g. `C:\Reach\` -> `"C:\Reach\\"`).
#[cfg_attr(not(windows), allow(dead_code))]
fn quote_windows_arg(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in s.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Escape an argument for a systemd `ExecStart=` / `ExecStop=` quoted string.
#[cfg_attr(any(windows, target_os = "macos"), allow(dead_code))]
fn escape_systemd_arg(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\r' | '\n' | '\0' => {}
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '%' => out.push_str("%%"),
            '$' => out.push_str("$$"),
            c => out.push(c),
        }
    }
    out
}

/// Generate Windows Task Scheduler XML for `reach --home <HOME> up` (user-level, no UAC).
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn render_windows_core_task_xml(
    user_id: &str,
    exe_path: &str,
    home_dir: &str,
) -> String {
    let user = escape_xml(user_id);
    let exe = escape_xml(exe_path);
    let args = escape_xml(&format!("--home {} up", quote_windows_arg(home_dir)));
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Reach MCP Management &amp; Execution Core</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{user}</UserId>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{user}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>true</Hidden>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>3</Count>
    </RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{exe}</Command>
      <Arguments>{args}</Arguments>
    </Exec>
  </Actions>
</Task>
"#
    )
}

/// Generate Windows Task Scheduler XML for the tray logon hook (`reach --home <HOME> tray`).
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn render_windows_tray_task_xml(
    user_id: &str,
    exe_path: &str,
    home_dir: &str,
) -> String {
    let user = escape_xml(user_id);
    let exe = escape_xml(exe_path);
    let args = escape_xml(&format!("--home {} tray", quote_windows_arg(home_dir)));
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Reach MCP System Tray Companion</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{user}</UserId>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{user}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{exe}</Command>
      <Arguments>{args}</Arguments>
    </Exec>
  </Actions>
</Task>
"#
    )
}

/// Build the list of `(task_name, xml)` definitions registered by `reach service install` on Windows.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn render_windows_install_tasks(
    user_id: &str,
    exe_path: &str,
    home_dir: &str,
    no_tray: bool,
) -> Vec<(&'static str, String)> {
    let mut tasks = vec![(
        WINDOWS_CORE_TASK,
        render_windows_core_task_xml(user_id, exe_path, home_dir),
    )];
    if !no_tray {
        tasks.push((
            WINDOWS_TRAY_TASK,
            render_windows_tray_task_xml(user_id, exe_path, home_dir),
        ));
    }
    tasks
}

/// Generate a Linux `systemd --user` service unit for `reach`.
#[cfg_attr(any(windows, target_os = "macos"), allow(dead_code))]
pub(crate) fn render_systemd_user_unit(exe_path: &str, home_dir: &str) -> String {
    let exe = escape_systemd_arg(exe_path);
    let home = escape_systemd_arg(home_dir);
    format!(
        "[Unit]\n\
         Description=Reach MCP Core Service\n\
         After=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart=\"{exe}\" --home \"{home}\" up --foreground\n\
         ExecStop=\"{exe}\" --home \"{home}\" down\n\
         Restart=on-failure\n\
         RestartSec=5\n\
         \n\
         [Install]\n\
         WantedBy=default.target\n"
    )
}

/// Generate a macOS `launchd` LaunchAgent plist for `reach`.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn render_launchd_plist(exe_path: &str, home_dir: &str) -> String {
    let exe = escape_xml(exe_path);
    let home = escape_xml(home_dir);
    let log = escape_xml(
        &Path::new(home_dir)
            .join("state")
            .join("core.log")
            .to_string_lossy(),
    );
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{LAUNCHD_LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{exe}</string>
    <string>--home</string>
    <string>{home}</string>
    <string>up</string>
    <string>--foreground</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>{log}</string>
  <key>StandardErrorPath</key>
  <string>{log}</string>
</dict>
</plist>
"#
    )
}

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
    let out = super::serve::windows_system32_cmd("schtasks.exe")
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
    super::serve::windows_system32_cmd("schtasks.exe")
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

pub(crate) fn cmd_service(home: &ReachHome, command: ServiceCommand) -> Result<()> {
    match command {
        ServiceCommand::Status => {
            let status = query_service_status(home);
            println!("{}", serde_json::to_string_pretty(&status)?);
            Ok(())
        }
        ServiceCommand::Install { no_tray } => install_service(home, no_tray),
        ServiceCommand::Uninstall => uninstall_service(home),
        ServiceCommand::Start => start_service(),
        ServiceCommand::Stop => stop_service(home),
    }
}

fn install_service(home: &ReachHome, no_tray: bool) -> Result<()> {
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
        let _ = std::process::Command::new("launchctl")
            .args(["load", "-w"])
            .arg(&plist_path)
            .status();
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
        let _ = std::process::Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .status();
        let _ = std::process::Command::new("systemctl")
            .args(["--user", "enable", SYSTEMD_UNIT_NAME])
            .status();
        println!("Installed systemd user unit at {}", unit_path.display());
        Ok(())
    }
}

fn uninstall_service(home: &ReachHome) -> Result<()> {
    let _ = cmd_down(home, false);
    super::tray::signal_tray_exit(home);
    #[cfg(windows)]
    {
        for task in [WINDOWS_CORE_TASK, WINDOWS_TRAY_TASK] {
            if windows_task_exists(task) {
                let _ = super::serve::windows_system32_cmd("schtasks.exe")
                    .args(["/Delete", "/TN", task, "/F"])
                    .status();
            }
        }
        println!("Removed Windows Task Scheduler tasks for Reach.");
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        let plist_path = launchd_plist_path()?;
        if plist_path.is_file() {
            let _ = std::process::Command::new("launchctl")
                .args(["unload", "-w"])
                .arg(&plist_path)
                .status();
            let _ = std::fs::remove_file(&plist_path);
        }
        println!("Removed LaunchAgent {LAUNCHD_LABEL}.");
        Ok(())
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let unit_path = systemd_unit_path()?;
        let _ = std::process::Command::new("systemctl")
            .args(["--user", "disable", "--now", SYSTEMD_UNIT_NAME])
            .status();
        if unit_path.is_file() {
            let _ = std::fs::remove_file(&unit_path);
        }
        let _ = std::process::Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .status();
        println!("Removed systemd user unit {SYSTEMD_UNIT_NAME}.");
        Ok(())
    }
}

fn start_service() -> Result<()> {
    #[cfg(windows)]
    {
        let out = super::serve::windows_system32_cmd("schtasks.exe")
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
            .status()?;
        anyhow::ensure!(status.success(), "launchctl start failed");
        println!("Started LaunchAgent {LAUNCHD_LABEL}.");
        Ok(())
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let status = std::process::Command::new("systemctl")
            .args(["--user", "start", SYSTEMD_UNIT_NAME])
            .status()?;
        anyhow::ensure!(status.success(), "systemctl --user start failed");
        println!("Started systemd user unit {SYSTEMD_UNIT_NAME}.");
        Ok(())
    }
}

fn stop_service(home: &ReachHome) -> Result<()> {
    // Always attempt graceful `reach down` first before falling back to OS service stop.
    let _ = cmd_down(home, false);
    super::tray::signal_tray_exit(home);
    #[cfg(windows)]
    {
        if windows_task_exists(WINDOWS_CORE_TASK) {
            let _ = super::serve::windows_system32_cmd("schtasks.exe")
                .args(["/End", "/TN", WINDOWS_CORE_TASK])
                .status();
        }
        println!("Stopped Reach service.");
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("launchctl")
            .args(["stop", LAUNCHD_LABEL])
            .status();
        println!("Stopped Reach LaunchAgent.");
        Ok(())
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = std::process::Command::new("systemctl")
            .args(["--user", "stop", SYSTEMD_UNIT_NAME])
            .status();
        println!("Stopped Reach systemd user service.");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_windows_core_and_tray_task_xml_with_escaping() {
        let core_xml = render_windows_core_task_xml(
            r"WORKSTATION\alice",
            r"C:\Program Files\Reach & Co\reach.exe",
            r"C:\Users\alice\AppData\Local\reach",
        );
        assert!(core_xml.contains("<UserId>WORKSTATION\\alice</UserId>"));
        assert!(core_xml.contains("<RunLevel>LeastPrivilege</RunLevel>"));
        assert!(core_xml.contains("<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>"));
        assert!(core_xml.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"));
        assert!(core_xml.contains("Reach &amp; Co\\reach.exe"));
        assert!(core_xml.contains("--home &quot;C:\\Users\\alice\\AppData\\Local\\reach&quot; up"));

        let tray_xml =
            render_windows_tray_task_xml(r"WORKSTATION\alice", r"C:\Reach\reach.exe", r"C:\Reach");
        assert!(tray_xml.contains("--home &quot;C:\\Reach&quot; tray"));
    }

    #[test]
    fn renders_systemd_user_unit_and_launchd_plist() {
        let unit = render_systemd_user_unit("/usr/local/bin/reach", "/home/alice/.config/reach");
        assert!(unit.contains("ExecStart=\"/usr/local/bin/reach\" --home \"/home/alice/.config/reach\" up --foreground"));
        assert!(unit.contains(
            "ExecStop=\"/usr/local/bin/reach\" --home \"/home/alice/.config/reach\" down"
        ));
        assert!(unit.contains("WantedBy=default.target"));

        let plist = render_launchd_plist(
            "/usr/local/bin/reach",
            "/Users/alice/Library/Application Support/reach",
        );
        assert!(plist.contains("<string>io.reach.core</string>"));
        assert!(plist.contains("<string>/usr/local/bin/reach</string>"));
        assert!(plist.contains("<string>--home</string>"));
        assert!(plist.contains("<string>--foreground</string>"));
        assert!(plist.contains("<key>RunAtLoad</key>"));
    }

    #[test]
    fn windows_install_tasks_honors_no_tray_flag() {
        let with_tray =
            render_windows_install_tasks(r"PC\alice", r"C:\Reach\reach.exe", r"C:\Reach", false);
        assert_eq!(with_tray.len(), 2);
        assert_eq!(with_tray[0].0, WINDOWS_CORE_TASK);
        assert_eq!(with_tray[1].0, WINDOWS_TRAY_TASK);
        assert!(with_tray[1].1.contains(r"--home &quot;C:\Reach&quot; tray"));

        let without_tray =
            render_windows_install_tasks(r"PC\alice", r"C:\Reach\reach.exe", r"C:\Reach", true);
        assert_eq!(without_tray.len(), 1);
        assert_eq!(without_tray[0].0, WINDOWS_CORE_TASK);
    }

    #[test]
    fn windows_task_xml_escapes_trailing_backslash_and_quotes() {
        let xml = render_windows_core_task_xml(
            "DOMAIN\\Alice",
            r#"C:\Program Files\Reach\reach.exe"#,
            r#"C:\Users\Alice\Reach\"#,
        );
        assert!(xml.contains(r#"&quot;C:\Users\Alice\Reach\\&quot;"#));
        let tray_xml = render_windows_tray_task_xml(
            "DOMAIN\\Alice",
            r#"C:\Program Files\Reach\reach.exe"#,
            r#"C:\Users\Alice\Reach\"#,
        );
        assert!(tray_xml.contains(r#"&quot;C:\Users\Alice\Reach\\&quot;"#));
    }

    #[test]
    fn systemd_user_unit_escapes_specifiers_dollars_and_quotes() {
        let unit = render_systemd_user_unit(
            "/opt/reach bin/reach",
            r#"/home/alice/my "reach" %h $HOME\dir"#,
        );
        assert!(unit.contains(r#"ExecStart="/opt/reach bin/reach" --home "/home/alice/my \"reach\" %%h $$HOME\\dir" up --foreground"#));
    }
}

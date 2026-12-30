//! OS service manifest/XML renderers and argument escaping helpers.

use super::{LAUNCHD_LABEL, WINDOWS_CORE_TASK, WINDOWS_TRAY_TASK};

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

/// Generate Windows Task Scheduler XML for the tray logon hook (`reach --home <HOME> tray --background`).
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn render_windows_tray_task_xml(
    user_id: &str,
    exe_path: &str,
    home_dir: &str,
) -> String {
    let user = escape_xml(user_id);
    let exe = escape_xml(exe_path);
    let args = escape_xml(&format!(
        "--home {} tray --background",
        quote_windows_arg(home_dir)
    ));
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
    <Hidden>true</Hidden>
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
        &std::path::Path::new(home_dir)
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

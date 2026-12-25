//! Thin zero-coupling subprocess bridge to sibling `reach-connect[.exe]`.
use crate::config::ReachHome;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    process::Command,
};

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn connect_bin_name() -> &'static str {
    if cfg!(windows) {
        "reach-connect.exe"
    } else {
        "reach-connect"
    }
}

fn new_hidden_cmd(bin: &Path) -> Command {
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut cmd = Command::new(bin);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

/// Locate sibling `reach-connect[.exe]` next to the running `reach` binary, or fall back to `PATH`.
pub fn locate_connect_bin() -> Option<PathBuf> {
    let name = connect_bin_name();
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join(name);
        if sibling.is_file() {
            return Some(sibling);
        }
    }
    let path_env = std::env::var_os("PATH")?;
    std::env::split_paths(&path_env)
        .filter(|d| !d.as_os_str().is_empty())
        .map(|d| d.join(name))
        .find(|p| p.is_file())
}

fn require_connect_bin() -> Result<PathBuf> {
    locate_connect_bin().with_context(|| {
        format!(
            "Could not find '{}' beside the reach executable or on PATH",
            connect_bin_name()
        )
    })
}

fn run_connect_args(bin: &Path, args: &[std::ffi::OsString]) -> Result<String> {
    let output = new_hidden_cmd(bin)
        .args(args)
        .output()
        .with_context(|| format!("Failed to invoke {}", bin.display()))?;
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    if !output.status.success() {
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        bail!(
            "{} exited with {}{}",
            connect_bin_name(),
            output.status,
            if detail.is_empty() {
                String::new()
            } else {
                format!(": {detail}")
            }
        );
    }
    Ok(stdout)
}

/// Query `reach-connect --version` and extract the semver token.
pub fn connect_version() -> Option<String> {
    let bin = locate_connect_bin()?;
    let out = new_hidden_cmd(&bin).arg("--version").output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text.lines().next()?.trim();
    line.split_whitespace()
        .last()
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Start `reach-connect --home <home> serve --background`.
pub fn connect_start(home: &ReachHome) -> Result<String> {
    let bin = require_connect_bin()?;
    let args = vec![
        "--home".into(),
        home.root().as_os_str().to_os_string(),
        "serve".into(),
        "--background".into(),
    ];
    run_connect_args(&bin, &args)
}

/// Stop `reach-connect --home <home> stop`.
pub fn connect_stop(home: &ReachHome) -> Result<String> {
    let bin = require_connect_bin()?;
    let args = vec![
        "--home".into(),
        home.root().as_os_str().to_os_string(),
        "stop".into(),
    ];
    run_connect_args(&bin, &args)
}

/// Validate a `connect.json` file using `reach-connect check --config <path>`.
pub fn connect_check_file(path: &Path) -> Result<String> {
    let bin = require_connect_bin()?;
    let args = vec![
        "check".into(),
        "--config".into(),
        path.as_os_str().to_os_string(),
    ];
    run_connect_args(&bin, &args)
}

/// Invoke `reach-connect keygen <args...>` (paths are passed explicitly by caller).
pub fn connect_keygen(_home: &ReachHome, extra_args: &[String]) -> Result<String> {
    let bin = require_connect_bin()?;
    let mut args: Vec<std::ffi::OsString> = vec!["keygen".into()];
    args.extend(extra_args.iter().map(std::ffi::OsString::from));
    run_connect_args(&bin, &args)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConnectBridgeStatus {
    pub bin_found: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bin_path: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub configured: bool,
    pub running: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<serde_json::Value>,
}

/// Query structured `reach-connect` status for `home`.
pub fn connect_status(home: &ReachHome) -> ConnectBridgeStatus {
    let bin_path = locate_connect_bin();
    let bin_found = bin_path.is_some();
    let version = connect_version();
    let configured = home.connect_config_file().is_file();

    if configured && let Some(bin) = &bin_path {
        let args: Vec<std::ffi::OsString> = vec![
            "--home".into(),
            home.root().as_os_str().to_os_string(),
            "status".into(),
        ];
        if let Ok(raw) = run_connect_args(bin, &args)
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
        {
            let running = val
                .get("running")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let pid = val
                .get("pid")
                .and_then(|v| v.as_u64())
                .and_then(|n| u32::try_from(n).ok());
            return ConnectBridgeStatus {
                bin_found,
                bin_path,
                version,
                configured,
                running,
                pid,
                status: Some(val),
            };
        }
    }

    // Fallback: inspect snapshot file directly when binary is unavailable or unconfigured.
    let status = (|| {
        use std::io::Read as _;
        const MAX_STATUS_BYTES: u64 = 64 * 1024;
        let path = home.connect_status_file();
        let meta = std::fs::symlink_metadata(&path).ok()?;
        if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_STATUS_BYTES {
            return None;
        }
        let file = std::fs::File::open(&path).ok()?;
        let mut buf = Vec::new();
        file.take(MAX_STATUS_BYTES + 1).read_to_end(&mut buf).ok()?;
        if (buf.len() as u64) > MAX_STATUS_BYTES {
            return None;
        }
        serde_json::from_slice::<serde_json::Value>(&buf).ok()
    })();
    let pid = std::fs::read_to_string(home.connect_pid_file())
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok());
    ConnectBridgeStatus {
        bin_found,
        bin_path,
        version,
        configured,
        running: false,
        pid,
        status,
    }
}

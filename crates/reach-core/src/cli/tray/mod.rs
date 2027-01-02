//! Cross-platform tray subcommand facade and health/status snapshot probing.

#[cfg(windows)]
mod win32;

use crate::cli::serve::is_core_lock_held;
use anyhow::Result;
use reach_core::{Config, ReachHome};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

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

pub(crate) const IDM_OPEN_CONSOLE: u32 = 1001;
pub(crate) const IDM_STATUS_SUMMARY: u32 = 1002;
pub(crate) const IDM_RESTART: u32 = 1003;
pub(crate) const IDM_STOP: u32 = 1004;
pub(crate) const IDM_OPEN_HOME: u32 = 1005;
pub(crate) const IDM_EXIT: u32 = 1006;

const MAX_CONNECT_STATUS_BYTES: u64 = 64 * 1024;
const CONNECT_STALE_SECS: u64 = 60;
const MAX_TOOLTIP_UTF16_LEN: usize = 127;
const MAX_BALLOON_UTF16_LEN: usize = 255;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TraySnapshot {
    pub(crate) version: String,
    pub(crate) core_running: bool,
    pub(crate) core_health_ok: bool,
    pub(crate) admin_listen: Option<SocketAddr>,
    pub(crate) connect_configured: bool,
    pub(crate) connect_connected: usize,
    pub(crate) connect_total: usize,
    pub(crate) connect_stale: bool,
}

impl Default for TraySnapshot {
    fn default() -> Self {
        Self {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            core_running: false,
            core_health_ok: false,
            admin_listen: None,
            connect_configured: false,
            connect_connected: 0,
            connect_total: 0,
            connect_stale: false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct MenuState {
    pub(crate) busy: bool,
    pub(crate) open_console_enabled: bool,
    pub(crate) restart_enabled: bool,
    pub(crate) stop_enabled: bool,
}

impl MenuState {
    pub(crate) fn from_snapshot(snap: &TraySnapshot, busy: bool) -> Self {
        Self {
            busy,
            open_console_enabled: !busy && snap.admin_listen.is_some(),
            restart_enabled: !busy,
            stop_enabled: !busy && (snap.core_running || snap.core_health_ok),
        }
    }
}

#[derive(Deserialize)]
struct RawConnectEndpoint {
    state: String,
}

#[derive(Deserialize)]
struct RawConnectSnapshot {
    version: u32,
    updated_at_unix: u64,
    #[serde(default)]
    endpoints: Vec<RawConnectEndpoint>,
}

/// Stable 16-hex-character hash of a `REACH_HOME` directory path for mutex & window naming.
pub(crate) fn home_hash_hex(home_root: &Path) -> String {
    let raw = home_root.to_string_lossy();
    let trimmed = raw.trim_end_matches(['/', '\\']);
    let normalized = if cfg!(windows) {
        trimmed.to_lowercase()
    } else {
        trimmed.to_owned()
    };
    let digest = Sha256::digest(normalized.as_bytes());
    hex::encode(&digest[..8])
}

/// Deterministic Windows named mutex identifier for single-instance tray per `REACH_HOME`.
pub(crate) fn tray_mutex_name(home_root: &Path) -> String {
    format!("Local\\ReachTray_{}", home_hash_hex(home_root))
}

/// Deterministic hidden window title used to locate & cleanly signal an active tray instance.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn tray_window_title(home_root: &Path) -> String {
    format!("ReachTray_{}", home_hash_hex(home_root))
}

fn is_healthy_status_line(line: &str) -> bool {
    // Admin `/health` returns `200 OK`, while unauthenticated MCP `/health` returns `401 Unauthorized`
    // once the HTTP server & auth middleware are live and serving requests.
    line.starts_with("HTTP/1.") && (line.contains(" 200") || line.contains(" 401"))
}

/// Probe Core `/health` via a lightweight loopback HTTP/1.1 GET (no extra HTTP client crate).
pub(crate) fn probe_core_health(addr: SocketAddr, timeout: Duration) -> bool {
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, timeout) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let req = format!("GET /health HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    if stream.write_all(req.as_bytes()).is_err() {
        return false;
    }
    let mut buf = [0u8; 64];
    let Ok(n) = stream.read(&mut buf) else {
        return false;
    };
    let head = String::from_utf8_lossy(&buf[..n]);
    head.lines().next().is_some_and(is_healthy_status_line)
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn read_connect_counts(path: &Path) -> Option<(usize, usize, bool)> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_CONNECT_STATUS_BYTES {
        return None;
    }
    let file = fs::File::open(path).ok()?;
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(MAX_CONNECT_STATUS_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if (bytes.len() as u64) > MAX_CONNECT_STATUS_BYTES {
        return None;
    }
    let parsed: RawConnectSnapshot = serde_json::from_slice(&bytes).ok()?;
    if parsed.version != 1 {
        return None;
    }
    let total = parsed.endpoints.len();
    let connected = parsed
        .endpoints
        .iter()
        .filter(|ep| ep.state.eq_ignore_ascii_case("connected"))
        .count();
    let stale = now_unix_secs().saturating_sub(parsed.updated_at_unix) > CONNECT_STALE_SECS;
    Some((connected, total, stale))
}

/// Probe current Core & Connect status for tray display.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn probe_tray_snapshot(home: &ReachHome, config: Option<&Config>) -> TraySnapshot {
    let lock_held = is_core_lock_held(home);
    let core_health_ok =
        config.is_some_and(|cfg| probe_core_health(cfg.listen, Duration::from_millis(300)));
    let core_running = lock_held || core_health_ok;
    let connect_configured = home.connect_config_file().is_file();
    let connect_status_path = config
        .map(Config::connect_status_file)
        .unwrap_or_else(|| home.connect_status_file());
    let (connect_connected, connect_total, connect_stale) =
        read_connect_counts(&connect_status_path).unwrap_or((0, 0, false));

    TraySnapshot {
        version: env!("CARGO_PKG_VERSION").to_owned(),
        core_running,
        core_health_ok,
        admin_listen: config.and_then(|c| c.admin_listen),
        connect_configured,
        connect_connected,
        connect_total,
        connect_stale,
    }
}

/// Truncate a string so its UTF-16 encoding fits within `max_units` code units (excluding NUL).
pub(crate) fn truncate_utf16(input: &str, max_units: usize) -> String {
    let mut out = String::new();
    let mut units = 0usize;
    for ch in input.chars() {
        let len = ch.len_utf16();
        if units + len > max_units {
            break;
        }
        out.push(ch);
        units += len;
    }
    out
}

/// Format compact tray tooltip (<= 127 UTF-16 code units for `NOTIFYICONDATAW.szTip`).
pub(crate) fn format_tooltip(snap: &TraySnapshot) -> String {
    let raw = if !snap.core_running && !snap.core_health_ok {
        format!("Reach v{} · Stopped", snap.version)
    } else {
        let core_part = if snap.core_health_ok {
            "Core OK"
        } else {
            "Core Starting"
        };
        if snap.connect_configured || snap.connect_total > 0 {
            if snap.connect_stale {
                format!("Reach v{} · {core_part} · Connect stale", snap.version)
            } else {
                format!(
                    "Reach v{} · {core_part} · Connect {}/{}",
                    snap.version, snap.connect_connected, snap.connect_total
                )
            }
        } else {
            format!("Reach v{} · {core_part}", snap.version)
        }
    };
    truncate_utf16(&raw, MAX_TOOLTIP_UTF16_LEN)
}

/// Format multi-detail status summary for balloon notifications (<= 255 UTF-16 code units).
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn format_status_summary(snap: &TraySnapshot) -> String {
    let core_line = if snap.core_health_ok {
        "Core: 运行中 (/health OK)".to_owned()
    } else if snap.core_running {
        "Core: 启动中".to_owned()
    } else {
        "Core: 已停止".to_owned()
    };
    let admin_line = match snap.admin_listen {
        Some(addr) => format!("管理台: http://{addr}"),
        None => "管理台: 已禁用".to_owned(),
    };
    let connect_line = if !snap.connect_configured && snap.connect_total == 0 {
        "Connect: 未配置".to_owned()
    } else if snap.connect_stale {
        format!(
            "Connect: 状态过期 ({}/{})",
            snap.connect_connected, snap.connect_total
        )
    } else {
        format!(
            "Connect: {}/{} 已连接",
            snap.connect_connected, snap.connect_total
        )
    };
    let raw = format!(
        "v{}\n{core_line}\n{admin_line}\n{connect_line}",
        snap.version
    );
    truncate_utf16(&raw, MAX_BALLOON_UTF16_LEN)
}

#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn copy_utf16_fixed<const N: usize>(dst: &mut [u16; N], text: &str) {
    dst.fill(0);
    let max_units = N.saturating_sub(1);
    let mut idx = 0usize;
    let mut buf = [0u16; 2];
    for ch in text.chars() {
        let encoded = ch.encode_utf16(&mut buf);
        if idx + encoded.len() > max_units {
            break;
        }
        dst[idx..idx + encoded.len()].copy_from_slice(encoded);
        idx += encoded.len();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tooltip_formatting_covers_stopped_ok_connect_stale_and_truncation() {
        let stopped = TraySnapshot {
            version: "4.0.0".into(),
            ..Default::default()
        };
        assert_eq!(format_tooltip(&stopped), "Reach v4.0.0 · Stopped");

        let core_only = TraySnapshot {
            version: "4.0.0".into(),
            core_running: true,
            core_health_ok: true,
            ..Default::default()
        };
        assert_eq!(format_tooltip(&core_only), "Reach v4.0.0 · Core OK");

        let with_connect = TraySnapshot {
            version: "4.0.0".into(),
            core_running: true,
            core_health_ok: true,
            connect_configured: true,
            connect_connected: 1,
            connect_total: 1,
            connect_stale: false,
            ..Default::default()
        };
        assert_eq!(
            format_tooltip(&with_connect),
            "Reach v4.0.0 · Core OK · Connect 1/1"
        );

        let stale = TraySnapshot {
            connect_stale: true,
            ..with_connect
        };
        assert_eq!(
            format_tooltip(&stale),
            "Reach v4.0.0 · Core OK · Connect stale"
        );

        let huge_ver = TraySnapshot {
            version: "x".repeat(200),
            core_running: true,
            core_health_ok: true,
            ..Default::default()
        };
        assert!(format_tooltip(&huge_ver).encode_utf16().count() <= MAX_TOOLTIP_UTF16_LEN);
    }

    #[test]
    fn menu_state_transitions_respect_busy_and_running_flags() {
        let stopped = TraySnapshot {
            admin_listen: Some("127.0.0.1:42374".parse().expect("addr")),
            ..Default::default()
        };
        let idle_stopped = MenuState::from_snapshot(&stopped, false);
        assert!(idle_stopped.open_console_enabled);
        assert!(idle_stopped.restart_enabled);
        assert!(!idle_stopped.stop_enabled);

        let running = TraySnapshot {
            core_running: true,
            core_health_ok: true,
            admin_listen: Some("127.0.0.1:42374".parse().expect("addr")),
            ..Default::default()
        };
        let idle_running = MenuState::from_snapshot(&running, false);
        assert!(idle_running.open_console_enabled);
        assert!(idle_running.restart_enabled);
        assert!(idle_running.stop_enabled);

        let busy_running = MenuState::from_snapshot(&running, true);
        assert!(busy_running.busy);
        assert!(!busy_running.open_console_enabled);
        assert!(!busy_running.restart_enabled);
        assert!(!busy_running.stop_enabled);

        let no_admin = TraySnapshot {
            admin_listen: None,
            ..running
        };
        let idle_no_admin = MenuState::from_snapshot(&no_admin, false);
        assert!(!idle_no_admin.open_console_enabled);
    }

    #[test]
    fn single_instance_mutex_naming_is_deterministic_and_scoped() {
        let a = tray_mutex_name(Path::new("/tmp/reach-a"));
        let a_slash = tray_mutex_name(Path::new("/tmp/reach-a/"));
        let b = tray_mutex_name(Path::new("/tmp/reach-b"));
        assert!(a.starts_with("Local\\ReachTray_"));
        assert_eq!(a.len(), "Local\\ReachTray_".len() + 16);
        assert_eq!(a, a_slash);
        assert_ne!(a, b);
    }

    #[test]
    fn copy_utf16_fixed_never_splits_surrogate_pair() {
        // Buffer of 4 u16 units -> max 3 payload units + NUL.
        // 'a' (1) + 'b' (1) + U+1F680 rocket (2) would need 4 payload units -> rocket must be omitted.
        let mut dst = [0u16; 4];
        copy_utf16_fixed(&mut dst, "ab\u{1F680}z");
        assert_eq!(dst, [b'a' as u16, b'b' as u16, 0, 0]);
        assert!(String::from_utf16(&dst[..2]).is_ok());

        // Buffer of 5 u16 units -> max 4 payload units + NUL -> rocket fits intact.
        let mut dst5 = [0u16; 5];
        copy_utf16_fixed(&mut dst5, "ab\u{1F680}z");
        assert_eq!(dst5[4], 0);
        assert_eq!(String::from_utf16(&dst5[..4]).unwrap(), "ab\u{1F680}");
    }

    #[test]
    fn health_status_line_accepts_200_and_401_and_rejects_errors() {
        assert!(is_healthy_status_line("HTTP/1.1 200 OK"));
        assert!(is_healthy_status_line("HTTP/1.1 401 Unauthorized"));
        assert!(!is_healthy_status_line(
            "HTTP/1.1 500 Internal Server Error"
        ));
        assert!(!is_healthy_status_line("HTTP/1.1 404 Not Found"));
        assert!(!is_healthy_status_line("SSH-2.0-OpenSSH"));
    }
}

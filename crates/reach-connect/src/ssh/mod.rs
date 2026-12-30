//! Supervised OpenSSH `-R` reverse-tunnel backend with optional `<self> __dial` ProxyCommand.

#[cfg(not(windows))]
mod proc_unix;
#[cfg(windows)]
mod proc_windows;
#[cfg(windows)]
pub(crate) use proc_windows::resolve_windows_ssh_exe;

use crate::{
    config::SshEndpointConfig,
    log_util,
    sanitize::record_tunnel_stderr_line,
    status::{ConnectStatus, TUNNEL_STABLE_SECS, jittered_backoff, next_backoff_secs},
};
use anyhow::{Context, Result, ensure};
use std::{net::SocketAddr, path::Path, time::Duration};
use tokio::io::{AsyncBufRead, AsyncBufReadExt as _, AsyncRead, BufReader};
use tokio_util::sync::CancellationToken;

/// Environment variable used to pass the proxy URI to `<self> __dial` without exposing
/// proxy credentials in OpenSSH `ProxyCommand` command-line arguments.
pub const PROXY_ENV_VAR: &str = "REACH_CONNECT_PROXY";

/// Alive-mark threshold before reporting `"connected"`. Must exceed `dialer::DIAL_TIMEOUT` (15s)
/// so a stalled outbound dial cannot falsely flash `"connected"`.
pub(super) const SSH_ALIVE_MARK_SECS: u64 = 16;

/// Hard per-line cap for draining `ssh` stderr to prevent OOM on newline-less floods.
pub(super) const MAX_STDERR_LINE_BYTES: usize = 4 * 1024;

pub(super) async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
    out: &mut Vec<u8>,
) -> std::io::Result<usize> {
    out.clear();
    let mut total = 0usize;
    loop {
        let chunk = reader.fill_buf().await?;
        if chunk.is_empty() {
            return Ok(total);
        }
        let (consume, found_nl, payload) = match chunk.iter().position(|&b| b == b'\n') {
            Some(pos) => (pos + 1, true, &chunk[..pos]),
            None => (chunk.len(), false, chunk),
        };
        let remaining = max_bytes.saturating_sub(out.len());
        let to_copy = payload.len().min(remaining);
        if to_copy > 0 {
            out.extend_from_slice(&payload[..to_copy]);
        }
        total = total.saturating_add(consume);
        reader.consume(consume);
        if found_nl {
            if out.last() == Some(&b'\r') {
                out.pop();
            }
            return Ok(total);
        }
    }
}

/// Detect OpenSSH `-v` stderr readiness lines proving remote `-R` forwarding succeeded.
/// Anchored to OpenSSH's own line prefixes to prevent pre-auth server `Banner` spoofing.
pub(crate) fn is_ssh_ready_marker(line: &str) -> bool {
    let lower = line.trim().to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("debug1:") {
        let msg = rest.trim_start();
        msg.starts_with("remote forward success for:")
            || msg == "all remote forwarding requests processed"
    } else {
        lower.starts_with("allocated port ") && lower.contains(" for remote forward to ")
    }
}

pub(super) async fn drain_ssh_stderr<R: AsyncRead + Unpin>(
    stderr: R,
    mut ready_tx: Option<tokio::sync::oneshot::Sender<()>>,
) -> (Option<String>, bool) {
    let mut reader = BufReader::new(stderr);
    let mut buf = Vec::with_capacity(256);
    let mut last = None;
    let mut saw_forward_busy = false;
    while let Ok(n) = read_bounded_line(&mut reader, MAX_STDERR_LINE_BYTES, &mut buf).await {
        if n == 0 {
            break;
        }
        let line = String::from_utf8_lossy(&buf);
        if is_ssh_ready_marker(&line)
            && let Some(tx) = ready_tx.take()
        {
            let _ = tx.send(());
        }
        // Skip normal OpenSSH verbose `debug1:` chatter so genuine error lines stay intact.
        let trimmed = line.trim();
        if !trimmed.starts_with("debug1:") {
            record_tunnel_stderr_line(&line, &mut last, &mut saw_forward_busy);
        }
    }
    (last, saw_forward_busy)
}

fn next_sleep_and_backoff(
    current_backoff_secs: u64,
    elapsed: Duration,
    forward_busy: bool,
    fast_retries: &mut u32,
    max_fast_retries: u32,
) -> (u64, u64) {
    if elapsed >= Duration::from_secs(TUNNEL_STABLE_SECS) {
        *fast_retries = 0;
        // Sleep 1s now AND keep the next failure backoff at 1s so the first failure
        // after a stable reset sleeps 1s instead of immediately doubling to 2s.
        (1, 1)
    } else if forward_busy && *fast_retries < max_fast_retries {
        *fast_retries += 1;
        let sleep_secs = current_backoff_secs.min(2);
        (sleep_secs, next_backoff_secs(sleep_secs))
    } else {
        (
            current_backoff_secs,
            next_backoff_secs(current_backoff_secs),
        )
    }
}

/// Build a safely quoted OpenSSH `ProxyCommand` invoking `<self_exe> __dial -- %h %p`.
/// Rejects control characters and unsafe quoting chars; escapes `%` on Unix and rejects `%`
/// on Windows (where `cmd.exe` expands `%VAR%` even inside double quotes).
pub fn build_proxy_command(self_exe: &Path) -> Result<String> {
    build_proxy_command_for_platform(self_exe, cfg!(windows))
}

fn build_proxy_command_for_platform(self_exe: &Path, is_windows: bool) -> Result<String> {
    let raw = self_exe
        .to_str()
        .context("reach-connect executable path must be valid UTF-8 for ProxyCommand")?;
    ensure!(
        !raw.is_empty() && !raw.chars().any(char::is_control),
        "reach-connect executable path must be non-empty without control characters"
    );
    if is_windows {
        let cleaned = raw.strip_prefix(r"\\?\").unwrap_or(raw);
        ensure!(
            !cleaned.is_empty() && !cleaned.contains(['"', '%']) && !cleaned.ends_with('\\'),
            "reach-connect Windows executable path contains unsafe quote, '%', or trailing backslash"
        );
        Ok(format!("\"{cleaned}\" __dial -- %h %p"))
    } else {
        // OpenSSH expands `%` tokens inside ProxyCommand; escape every `%` as `%%`.
        let pct_escaped = raw.replace('%', "%%");
        let single_quoted = pct_escaped.replace('\'', "'\\''");
        Ok(format!("'{single_quoted}' __dial -- %h %p"))
    }
}

pub fn ssh_tunnel_args(
    config: &SshEndpointConfig,
    target: SocketAddr,
    proxy_command: Option<&str>,
) -> Vec<String> {
    let local_target = match target {
        SocketAddr::V4(v4) => format!("{}:{}", v4.ip(), v4.port()),
        SocketAddr::V6(v6) => format!("[{}]:{}", v6.ip(), v6.port()),
    };
    let alive_interval = config.server_alive_interval.unwrap_or(10);
    let alive_count = config.server_alive_count_max.unwrap_or(4);
    let mut args = vec![
        "-N".into(),
        "-T".into(),
        "-v".into(),
        "-o".into(),
        "BatchMode=yes".into(),
        "-o".into(),
        "ClearAllForwardings=no".into(),
        "-o".into(),
        "ExitOnForwardFailure=yes".into(),
        "-o".into(),
        "TCPKeepAlive=yes".into(),
        "-o".into(),
        format!("ServerAliveInterval={alive_interval}"),
        "-o".into(),
        format!("ServerAliveCountMax={alive_count}"),
        "-o".into(),
        "ConnectTimeout=8".into(),
        "-o".into(),
        "Compression=no".into(),
        "-o".into(),
        format!("HostName={}", config.hostname),
        "-o".into(),
        format!("HostKeyAlias={}", config.host_key_alias),
    ];
    if let Some(port) = config.port {
        args.push("-p".into());
        args.push(port.to_string());
    }
    if let Some(user) = &config.user {
        args.push("-l".into());
        args.push(user.clone());
    }
    if let Some(id_file) = &config.identity_file {
        args.push("-i".into());
        args.push(id_file.display().to_string());
    }
    if let Some(cmd) = proxy_command {
        args.push("-o".into());
        args.push(format!("ProxyCommand={cmd}"));
    }
    let raw_bind = config.remote_bind_addr.as_deref().unwrap_or("127.0.0.1");
    let formatted_bind = if raw_bind.contains(':') && !raw_bind.starts_with('[') {
        format!("[{raw_bind}]")
    } else {
        raw_bind.to_owned()
    };
    args.extend([
        "-R".into(),
        format!("{formatted_bind}:{}:{local_target}", config.remote_port),
        "--".into(),
        config.host.clone(),
    ]);
    args
}

async fn run_tunnel_attempt(
    ssh_args: &[String],
    proxy_env: Option<&str>,
    stop: &CancellationToken,
    status: &ConnectStatus,
) -> Result<Option<(String, bool)>, String> {
    #[cfg(windows)]
    {
        proc_windows::run_attempt(ssh_args, proxy_env, stop, status).await
    }
    #[cfg(not(windows))]
    {
        proc_unix::run_attempt(ssh_args, proxy_env, stop, status).await
    }
}

/// Supervise an SSH `-R` tunnel until `stop` is cancelled.
pub async fn run_ssh_tunnel(
    config: SshEndpointConfig,
    default_target: SocketAddr,
    stop: CancellationToken,
    status: ConnectStatus,
) {
    const MAX_FAST_FORWARD_RETRIES: u32 = 3;
    let target = config.effective_target(default_target);
    let proxy_command = match config.proxy.as_deref() {
        Some(_) => match std::env::current_exe()
            .and_then(|p| build_proxy_command(&p).map_err(std::io::Error::other))
        {
            Ok(cmd) => Some(cmd),
            Err(err) => {
                let msg = format!("cannot prepare ProxyCommand: {err}");
                log_util::log_error(&format!("ssh/{}", config.name), &msg);
                status.set("stopped", Some(msg), false);
                return;
            }
        },
        None => None,
    };
    let ssh_args = ssh_tunnel_args(&config, target, proxy_command.as_deref());
    let mut backoff_secs = 1u64;
    let mut fast_retries = 0u32;

    while !stop.is_cancelled() {
        status.set("connecting", None, true);
        let started = std::time::Instant::now();
        let outcome = run_tunnel_attempt(&ssh_args, config.proxy.as_deref(), &stop, &status).await;
        let elapsed = started.elapsed();
        let (sleep_secs, next_backoff) = match outcome {
            Ok(Some((msg, forward_busy))) => {
                log_util::log_warn(
                    &format!("ssh/{}", config.name),
                    &format!("SSH transport exited: {msg}"),
                );
                status.set("reconnecting", Some(msg), false);
                next_sleep_and_backoff(
                    backoff_secs,
                    elapsed,
                    forward_busy,
                    &mut fast_retries,
                    MAX_FAST_FORWARD_RETRIES,
                )
            }
            Ok(None) => (backoff_secs, next_backoff_secs(backoff_secs)),
            Err(msg) => {
                log_util::log_warn(&format!("ssh/{}", config.name), &msg);
                status.set("reconnecting", Some(msg), false);
                (backoff_secs, next_backoff_secs(backoff_secs))
            }
        };
        if stop.is_cancelled() {
            break;
        }
        tokio::select! {
            _ = stop.cancelled() => {}
            _ = tokio::time::sleep(jittered_backoff(sleep_secs)) => {}
        }
        backoff_secs = next_backoff;
    }
    status.set("stopped", None, false);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_tunnel_args_prevents_option_injection_and_keeps_reverse_forward() {
        let cfg = SshEndpointConfig {
            name: "primary".into(),
            host: "-oProxyCommand=evil".into(),
            hostname: "example.com".into(),
            host_key_alias: "reach-alias".into(),
            remote_port: 9000,
            target: None,
            proxy: None,
            port: None,
            user: None,
            identity_file: None,
            remote_bind_addr: None,
            server_alive_interval: None,
            server_alive_count_max: None,
        };
        let target: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let args = ssh_tunnel_args(&cfg, target, None);
        assert!(
            !args
                .windows(2)
                .any(|w| w == ["-o", "ClearAllForwardings=yes"]),
            "ClearAllForwardings=yes wipes OpenSSH CLI -R forwardings"
        );
        assert!(
            args.windows(2)
                .any(|w| w == ["-o", "ClearAllForwardings=no"]),
            "expected ClearAllForwardings=no: {args:?}"
        );
        assert!(
            args.windows(2)
                .any(|w| w == ["-R", "127.0.0.1:9000:127.0.0.1:8080"]),
            "missing -R reverse forwarding arg: {args:?}"
        );
        assert!(
            args.windows(2)
                .any(|w| w == ["-o", "ServerAliveInterval=10"]),
            "expected ServerAliveInterval=10: {args:?}"
        );
        assert!(
            args.windows(2)
                .any(|w| w == ["-o", "ServerAliveCountMax=4"]),
            "expected ServerAliveCountMax=4: {args:?}"
        );
        let dash_pos = args
            .iter()
            .position(|a| a == "--")
            .expect("missing -- separator");
        assert_eq!(
            args.get(dash_pos + 1).map(String::as_str),
            Some("-oProxyCommand=evil")
        );
    }

    #[test]
    fn ssh_tunnel_args_injects_proxy_command_without_credentials() {
        let cfg = SshEndpointConfig {
            name: "primary".into(),
            host: "vps".into(),
            hostname: "203.0.113.10".into(),
            host_key_alias: "vps".into(),
            remote_port: 18080,
            target: None,
            proxy: Some("socks5://user:topsecret@127.0.0.1:7890".into()),
            port: None,
            user: None,
            identity_file: None,
            remote_bind_addr: None,
            server_alive_interval: None,
            server_alive_count_max: None,
        };
        let pcmd = build_proxy_command(Path::new("/opt/reach/reach-connect")).unwrap();
        let args = ssh_tunnel_args(&cfg, "127.0.0.1:42373".parse().unwrap(), Some(&pcmd));
        let joined = args.join(" ");
        assert!(
            joined.contains("ProxyCommand="),
            "missing ProxyCommand: {joined}"
        );
        assert!(
            joined.contains("__dial -- %h %p"),
            "missing __dial invocation: {joined}"
        );
        assert!(
            !joined.contains("topsecret"),
            "proxy password leaked into args: {joined}"
        );
    }

    #[test]
    fn build_proxy_command_escapes_percent_and_rejects_control_chars() {
        assert!(build_proxy_command_for_platform(Path::new("/tmp/bad\nbin"), false).is_err());
        assert!(build_proxy_command_for_platform(Path::new(""), false).is_err());
        let unix_cmd =
            build_proxy_command_for_platform(Path::new("/tmp/100%/O'Brien/reach-connect"), false)
                .unwrap();
        assert!(
            unix_cmd.contains("100%%"),
            "percent must be escaped for OpenSSH on Unix: {unix_cmd}"
        );
        assert!(
            unix_cmd.contains("O'\\''Brien"),
            "single quote must be escaped on Unix: {unix_cmd}"
        );

        let win_cmd = build_proxy_command_for_platform(
            Path::new(r"\\?\C:\Users\O'Brien\Program Files\reach-connect.exe"),
            true,
        )
        .unwrap();
        assert_eq!(
            win_cmd,
            r#""C:\Users\O'Brien\Program Files\reach-connect.exe" __dial -- %h %p"#
        );
        assert!(
            build_proxy_command_for_platform(Path::new(r"C:\%TEMP%\reach-connect.exe"), true)
                .is_err()
        );
        assert!(
            build_proxy_command_for_platform(Path::new(r#"C:\bad"path\reach-connect.exe"#), true)
                .is_err()
        );
        assert!(build_proxy_command_for_platform(Path::new(r"C:\trailing\"), true).is_err());
    }

    #[tokio::test]
    async fn bounded_stderr_reader_caps_oversized_lines_and_continues() {
        let mut payload = vec![b'A'; MAX_STDERR_LINE_BYTES + 2048];
        payload.push(b'\n');
        payload.extend_from_slice(b"second-line\r\n");
        let mut reader = BufReader::new(std::io::Cursor::new(payload));
        let mut buf = Vec::new();

        let n1 = read_bounded_line(&mut reader, MAX_STDERR_LINE_BYTES, &mut buf)
            .await
            .unwrap();
        assert_eq!(n1, MAX_STDERR_LINE_BYTES + 2048 + 1);
        assert_eq!(buf.len(), MAX_STDERR_LINE_BYTES);
        assert!(buf.iter().all(|&b| b == b'A'));

        let n2 = read_bounded_line(&mut reader, MAX_STDERR_LINE_BYTES, &mut buf)
            .await
            .unwrap();
        assert_eq!(n2, b"second-line\r\n".len());
        assert_eq!(buf, b"second-line");

        let n3 = read_bounded_line(&mut reader, MAX_STDERR_LINE_BYTES, &mut buf)
            .await
            .unwrap();
        assert_eq!(n3, 0);
    }

    #[test]
    fn backoff_reset_after_stable_window_keeps_first_retry_at_one_second() {
        let mut fast_retries = 2;
        // Stable tunnel drops -> sleeps 1s and leaves next backoff at 1s.
        let (sleep1, next1) = next_sleep_and_backoff(
            32,
            Duration::from_secs(TUNNEL_STABLE_SECS),
            false,
            &mut fast_retries,
            3,
        );
        assert_eq!(sleep1, 1);
        assert_eq!(next1, 1);
        assert_eq!(fast_retries, 0);

        // First failure after the stable reset MUST still sleep 1s (not 2s), then double to 2s.
        let (sleep2, next2) =
            next_sleep_and_backoff(next1, Duration::from_secs(1), false, &mut fast_retries, 3);
        assert_eq!(sleep2, 1);
        assert_eq!(next2, 2);
    }

    #[tokio::test]
    async fn ssh_verbose_stderr_triggers_ready_and_ignores_debug1_noise() {
        let stderr_bytes = b"debug1: Connecting to vps...
debug1: remote forward success for: listen 127.0.0.1:18080, connect 127.0.0.1:42373
debug1: All remote forwarding requests processed
Connection to vps closed by remote host.
debug1: Exit status 255
";
        let (tx, rx) = tokio::sync::oneshot::channel();
        let (last_err, forward_busy) =
            drain_ssh_stderr(std::io::Cursor::new(&stderr_bytes[..]), Some(tx)).await;
        assert!(
            rx.await.is_ok(),
            "ready signal must fire on remote forward success"
        );
        assert!(!forward_busy);
        assert_eq!(
            last_err.as_deref(),
            Some("Connection to vps closed by remote host.")
        );
    }

    #[tokio::test]
    async fn ssh_stderr_eof_without_ready_marker_does_not_re_poll_completed_oneshot() {
        let stderr_bytes = b"Permission denied (publickey).\n";
        let (tx, mut ready_rx) = tokio::sync::oneshot::channel();
        let (last_err, _) =
            drain_ssh_stderr(std::io::Cursor::new(&stderr_bytes[..]), Some(tx)).await;
        assert_eq!(last_err.as_deref(), Some("Permission denied (publickey)."));

        let mut ready_open = true;
        let mut marked_connected = false;
        for step in 0..2 {
            tokio::select! {
                res = &mut ready_rx, if ready_open && !marked_connected => {
                    ready_open = false;
                    if res.is_ok() {
                        marked_connected = true;
                    }
                }
                _ = tokio::time::sleep(Duration::from_millis(1)), if step == 1 => {
                    break;
                }
            }
        }
        assert!(!ready_open);
        assert!(!marked_connected);
    }

    #[test]
    fn ssh_optional_knobs_emit_safe_cli_flags() {
        let cfg = SshEndpointConfig {
            name: "custom".into(),
            host: "vps".into(),
            hostname: "203.0.113.10".into(),
            host_key_alias: "vps".into(),
            remote_port: 18080,
            target: None,
            proxy: None,
            port: Some(2222),
            user: Some("deploy".into()),
            identity_file: Some(std::path::PathBuf::from("/keys/id_ed25519")),
            remote_bind_addr: Some("::1".into()),
            server_alive_interval: Some(15),
            server_alive_count_max: Some(3),
        };
        let args = ssh_tunnel_args(&cfg, "127.0.0.1:42373".parse().unwrap(), None);
        assert!(args.iter().any(|a| a == "-v"));
        assert!(args.windows(2).any(|w| w == ["-p", "2222"]));
        assert!(args.windows(2).any(|w| w == ["-l", "deploy"]));
        assert!(args.windows(2).any(|w| w == ["-i", "/keys/id_ed25519"]));
        assert!(
            args.windows(2)
                .any(|w| w == ["-o", "ServerAliveInterval=15"])
        );
        assert!(
            args.windows(2)
                .any(|w| w == ["-o", "ServerAliveCountMax=3"])
        );
        assert!(
            args.windows(2)
                .any(|w| w == ["-R", "[::1]:18080:127.0.0.1:42373"])
        );
    }

    #[test]
    fn ssh_alive_mark_exceeds_dial_timeout() {
        assert!(
            Duration::from_secs(SSH_ALIVE_MARK_SECS) > crate::dialer::DIAL_TIMEOUT,
            "SSH_ALIVE_MARK_SECS ({SSH_ALIVE_MARK_SECS}s) must exceed DIAL_TIMEOUT ({:?})",
            crate::dialer::DIAL_TIMEOUT
        );
    }
}

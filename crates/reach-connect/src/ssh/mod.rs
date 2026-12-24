//! Supervised OpenSSH `-R` reverse-tunnel backend with optional `<self> __dial` ProxyCommand.

#[cfg(not(windows))]
mod proc_unix;
#[cfg(windows)]
mod proc_windows;

use crate::{
    config::SshEndpointConfig,
    sanitize::sanitize_tunnel_error,
    status::{ConnectStatus, TUNNEL_STABLE_SECS, jittered_backoff, next_backoff_secs},
};
use anyhow::{Context, Result, ensure};
use std::{net::SocketAddr, path::Path, time::Duration};
use tokio_util::sync::CancellationToken;

/// Environment variable used to pass the proxy URI to `<self> __dial` without exposing
/// proxy credentials in OpenSSH `ProxyCommand` command-line arguments.
pub const PROXY_ENV_VAR: &str = "REACH_CONNECT_PROXY";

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
    let mut args = vec![
        "-N".into(),
        "-T".into(),
        "-o".into(),
        "BatchMode=yes".into(),
        "-o".into(),
        "ClearAllForwardings=no".into(),
        "-o".into(),
        "ExitOnForwardFailure=yes".into(),
        "-o".into(),
        "TCPKeepAlive=yes".into(),
        "-o".into(),
        "ServerAliveInterval=10".into(),
        "-o".into(),
        "ServerAliveCountMax=4".into(),
        "-o".into(),
        "ConnectTimeout=8".into(),
        "-o".into(),
        "Compression=no".into(),
        "-o".into(),
        format!("HostName={}", config.hostname),
        "-o".into(),
        format!("HostKeyAlias={}", config.host_key_alias),
    ];
    if let Some(cmd) = proxy_command {
        args.push("-o".into());
        args.push(format!("ProxyCommand={cmd}"));
    }
    args.extend([
        "-R".into(),
        format!("127.0.0.1:{}:{local_target}", config.remote_port),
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
                eprintln!("[{}] SSH {}", config.name, sanitize_tunnel_error(&msg));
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
        match outcome {
            Ok(Some((msg, forward_busy))) => {
                eprintln!(
                    "[{}] SSH transport exited: {}",
                    config.name,
                    sanitize_tunnel_error(&msg)
                );
                status.set("reconnecting", Some(msg), false);
                if started.elapsed() >= Duration::from_secs(TUNNEL_STABLE_SECS) {
                    backoff_secs = 1;
                    fast_retries = 0;
                } else if forward_busy && fast_retries < MAX_FAST_FORWARD_RETRIES {
                    fast_retries += 1;
                    backoff_secs = backoff_secs.min(2);
                }
            }
            Ok(None) => {}
            Err(msg) => {
                eprintln!("[{}] SSH {}", config.name, sanitize_tunnel_error(&msg));
                status.set("reconnecting", Some(msg), false);
            }
        }
        if stop.is_cancelled() {
            break;
        }
        tokio::select! {
            _ = stop.cancelled() => {}
            _ = tokio::time::sleep(jittered_backoff(backoff_secs)) => {}
        }
        backoff_secs = next_backoff_secs(backoff_secs);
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
}

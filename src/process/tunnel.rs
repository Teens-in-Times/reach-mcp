#[cfg(not(windows))]
use super::tree;
use crate::SshConfig;
#[cfg(windows)]
use std::collections::BTreeMap;
#[cfg(not(windows))]
use std::process::Stdio;
use std::{sync::Arc, time::Duration};
#[cfg(not(windows))]
use tokio::process::Command;
use tokio_util::sync::CancellationToken;

#[derive(Clone, Debug, serde::Serialize)]
pub struct TunnelSnapshot {
    pub state: &'static str,
    pub attempts: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error_kind: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub updated_ms: u64,
}
#[derive(Clone)]
pub struct TunnelStatus(Arc<std::sync::Mutex<TunnelSnapshot>>);
impl TunnelStatus {
    pub fn new(enabled: bool) -> Self {
        Self(Arc::new(std::sync::Mutex::new(TunnelSnapshot {
            state: if enabled { "starting" } else { "disabled" },
            attempts: 0,
            last_error_kind: None,
            last_error: None,
            updated_ms: crate::jobs::now(),
        })))
    }
    pub fn snapshot(&self) -> TunnelSnapshot {
        crate::util::lock_or_recover(&self.0).clone()
    }
    fn set(&self, state: &'static str, last_error: Option<String>, bump_attempt: bool) {
        let mut s = crate::util::lock_or_recover(&self.0);
        s.state = state;
        if bump_attempt {
            s.attempts += 1;
        }
        if let Some(raw) = last_error {
            s.last_error_kind = Some(classify_tunnel_error(&raw));
            s.last_error = Some(sanitize_tunnel_error(&raw));
        } else if state == "connected" {
            s.last_error_kind = None;
            s.last_error = None;
        }
        s.updated_ms = crate::jobs::now();
    }
}

fn classify_tunnel_error(msg: &str) -> &'static str {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("remote port forwarding failed") || lower.contains("address already in use") {
        "forward_port_busy"
    } else if lower.contains("remote host identification has changed")
        || lower.contains("host key verification failed")
    {
        "host_key_mismatch"
    } else if lower.contains("permission denied")
        || lower.contains("authentication failed")
        || lower.contains("too many authentication failures")
    {
        "auth_failed"
    } else if lower.contains("connection refused") {
        "connection_refused"
    } else if lower.contains("timed out") || lower.contains("timeout") {
        "connection_timed_out"
    } else {
        "other"
    }
}

fn is_windows_drive_path(token: &str) -> bool {
    let b = token.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/')
}

fn is_unc_path(token: &str) -> bool {
    if let Some(rest) = token.strip_prefix("\\\\") {
        let mut parts = rest.split('\\');
        return parts.next().is_some_and(|s| !s.is_empty())
            && parts.next().is_some_and(|s| !s.is_empty());
    }
    if let Some(rest) = token.strip_prefix("//") {
        let mut parts = rest.split('/');
        return parts.next().is_some_and(|s| !s.is_empty())
            && parts.next().is_some_and(|s| !s.is_empty());
    }
    false
}

fn is_unix_abs_path(token: &str) -> bool {
    token.len() > 1 && token.starts_with('/') && !token.starts_with("//")
}

fn is_path_like(token: &str) -> bool {
    is_windows_drive_path(token)
        || is_unc_path(token)
        || is_unix_abs_path(token)
        || token.starts_with("~/")
        || token.starts_with("~\\")
}

fn split_uri_scheme(token: &str) -> Option<(&str, &str)> {
    let (scheme, rest) = token.split_once("://")?;
    let first = scheme.as_bytes().first()?;
    if first.is_ascii_alphabetic()
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        Some((scheme, rest))
    } else {
        None
    }
}

fn is_user_at_host(token: &str) -> bool {
    let Some((userinfo, host_and_path)) = token.rsplit_once('@') else {
        return false;
    };
    let host = host_and_path.split(['/', '?', '#']).next().unwrap_or("");
    let user_ok = match userinfo.split_once(':') {
        Some((user, pass)) => {
            !user.is_empty()
                && !pass.is_empty()
                && user
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '%'))
                && pass.chars().all(|c| !c.is_whitespace() && !c.is_control())
        }
        None => {
            !userinfo.is_empty()
                && userinfo
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '%'))
        }
    };
    user_ok
        && !host.is_empty()
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':' | '[' | ']'))
}

fn redact_quoted_paths(msg: &str) -> String {
    let mut out = String::with_capacity(msg.len());
    let mut chars = msg.char_indices().peekable();
    while let Some((start, ch)) = chars.next() {
        if ch == '"' || ch == '\'' {
            let quote = ch;
            let mut end_idx = None;
            for (idx, c) in chars.by_ref() {
                if c == quote {
                    end_idx = Some(idx);
                    break;
                }
            }
            if let Some(end) = end_idx {
                let inner = &msg[start + 1..end];
                if is_path_like(inner) {
                    out.push(quote);
                    out.push_str("<path>");
                    out.push(quote);
                } else {
                    out.push_str(&msg[start..=end]);
                }
            } else {
                out.push_str(&msg[start..]);
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn redact_query_creds(rest: &str) -> Option<String> {
    let (base, q) = rest.split_once('?')?;
    let ql = q.to_ascii_lowercase();
    ["token=", "key=", "secret=", "pass", "auth=", "sig="]
        .iter()
        .any(|p| ql.contains(p))
        .then(|| format!("{base}?<redacted>"))
}

fn redact_cred_token(core: &str) -> Option<String> {
    if let Some((scheme, rest)) = split_uri_scheme(core) {
        if scheme.eq_ignore_ascii_case("file") {
            return Some(format!("{scheme}://<path>"));
        }
        if is_user_at_host(rest) {
            return Some(format!("{scheme}://<redacted>"));
        }
        return redact_query_creds(rest).map(|r| format!("{scheme}://{r}"));
    }
    if is_user_at_host(core) {
        return Some("<redacted>".to_owned());
    }
    None
}

fn sanitize_token_core(core: &str) -> std::borrow::Cow<'_, str> {
    if is_path_like(core) {
        return std::borrow::Cow::Borrowed("<path>");
    }
    if let Some(redacted) = redact_cred_token(core) {
        return std::borrow::Cow::Owned(redacted);
    }
    if let Some((lhs, rhs)) = core.split_once('=') {
        if is_path_like(rhs) {
            return std::borrow::Cow::Owned(format!("{lhs}=<path>"));
        }
        if let Some(redacted) = redact_cred_token(rhs) {
            return std::borrow::Cow::Owned(format!("{lhs}={redacted}"));
        }
    }
    if core.starts_with('-')
        && core.len() > 2
        && core.as_bytes()[1].is_ascii_alphabetic()
        && is_path_like(&core[2..])
    {
        return std::borrow::Cow::Owned(format!("{}<path>", &core[..2]));
    }
    std::borrow::Cow::Borrowed(core)
}

fn sanitize_tunnel_error(msg: &str) -> String {
    let pre = redact_quoted_paths(msg);
    let mut out = String::with_capacity(pre.len().min(240));
    let mut prev_was_path = false;
    for (i, word) in pre.split_whitespace().enumerate() {
        let prefix_len = word
            .find(|c: char| !matches!(c, '(' | '[' | '{' | '"' | '\''))
            .unwrap_or(word.len());
        let suffix_start = word
            .rfind(|c: char| !matches!(c, ')' | ']' | '}' | '"' | '\'' | ',' | ';' | ':'))
            .map_or(prefix_len, |idx| {
                idx + word[idx..].chars().next().map_or(0, char::len_utf8)
            });
        let (prefix, rest) = word.split_at(prefix_len);
        let core_end = suffix_start.saturating_sub(prefix_len).min(rest.len());
        let (core, suffix) = rest.split_at(core_end);
        // Preserve trailing `]` when part of IPv6 `user@[::1]`.
        let (core, suffix) = if core.contains("@[") && suffix.starts_with(']') {
            (&rest[..core_end + 1], &rest[core_end + 1..])
        } else {
            (core, suffix)
        };
        let core_no_dot = core.trim_end_matches('.');
        let trail_dots = &core[core_no_dot.len()..];
        // Collapse unquoted space-containing path continuations like `C:\Program Files\...`.
        if prev_was_path
            && prefix.is_empty()
            && !is_path_like(core_no_dot)
            && !core_no_dot.contains('=')
            && (core_no_dot.contains('/') || core_no_dot.contains('\\'))
        {
            out.push_str(trail_dots);
            out.push_str(suffix);
            prev_was_path = suffix.is_empty();
            continue;
        }
        if i > 0 {
            out.push(' ');
        }
        let replacement = sanitize_token_core(core_no_dot);
        prev_was_path = replacement.ends_with("<path>") && suffix.is_empty();
        out.push_str(prefix);
        out.push_str(&replacement);
        out.push_str(trail_dots);
        out.push_str(suffix);
    }
    out.chars().take(240).collect()
}

pub(super) fn ssh_tunnel_args(config: &SshConfig, local_port: u16) -> Vec<String> {
    vec![
        "-N".into(),
        "-T".into(),
        "-o".into(),
        "BatchMode=yes".into(),
        // Do NOT set ClearAllForwardings=yes: per ssh_config(5), OpenSSH clears `-L`/`-R`/`-D`
        // forwardings from the command line too, silently disabling our own `-R` tunnel.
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
        "-R".into(),
        format!("127.0.0.1:{}:127.0.0.1:{local_port}", config.remote_port),
        "--".into(),
        config.host.clone(),
    ]
}

fn record_tunnel_stderr_line(line: &str, last: &mut Option<String>, saw_forward_busy: &mut bool) {
    let trimmed = line.trim();
    if !trimmed.is_empty() {
        if trimmed
            .to_ascii_lowercase()
            .contains("remote port forwarding failed")
        {
            *saw_forward_busy = true;
        }
        *last = Some(trimmed.chars().take(240).collect::<String>());
    }
}

#[cfg(windows)]
async fn run_tunnel_attempt(
    ssh_args: &[String],
    stop: &CancellationToken,
    status: &TunnelStatus,
) -> std::result::Result<Option<(String, bool)>, String> {
    let args_clone = ssh_args.to_vec();
    let proc = tokio::task::spawn_blocking(move || {
        let refs: Vec<&str> = args_clone.iter().map(String::as_str).collect();
        let cwd = std::env::temp_dir();
        let empty_env = BTreeMap::new();
        crate::windows_pty::PipedProcess::spawn_null_stdout(
            "ssh.exe",
            crate::windows_pty::CommandLine::Args(&refs),
            &cwd,
            &empty_env,
            false,
            &crate::config::ExecLimits::default(),
        )
    })
    .await
    .map_err(|e| format!("could not start ssh: {e}"))?
    .map_err(|e| format!("could not start ssh: {e}"))?;

    let job = proc.job.clone();
    drop(proc.stdout);
    let stderr_file = proc.stderr;
    let stderr_task = tokio::task::spawn_blocking(move || {
        use std::io::BufRead;
        let reader = std::io::BufReader::new(stderr_file);
        let mut last = None;
        let mut saw_forward_busy = false;
        for line in reader.lines().map_while(std::result::Result::ok) {
            record_tunnel_stderr_line(&line, &mut last, &mut saw_forward_busy);
        }
        (last, saw_forward_busy)
    });
    let process = proc.process;
    let mut waiter =
        tokio::task::spawn_blocking(move || crate::windows_pty::wait_process(&process));
    // Heuristic liveness mark: wait beyond ConnectTimeout (8s) before reporting "connected".
    // ConnectTimeout only bounds TCP establishment (not SSH auth or `-R` bind over a stalled
    // handshake), so surviving past 9s with ExitOnForwardFailure=yes is a best-effort signal.
    let alive_mark = tokio::time::sleep(Duration::from_secs(9));
    tokio::pin!(alive_mark);
    let mut marked_connected = false;
    let exited = loop {
        tokio::select! {
            result = &mut waiter => break Some(result),
            _ = &mut alive_mark, if !marked_connected => {
                marked_connected = true;
                status.set("connected", None, false);
            }
            _ = stop.cancelled() => {
                let _ = job.terminate();
                let _ = tokio::time::timeout(Duration::from_secs(2), &mut waiter).await;
                break None;
            }
        }
    };
    let _ = job.terminate();
    let (last_err, forward_busy) =
        match tokio::time::timeout(Duration::from_secs(2), stderr_task).await {
            Ok(Ok(res)) => res,
            _ => (None, false),
        };
    Ok(exited.map(|res| {
        let msg = last_err.unwrap_or_else(|| format!("exit: {res:?}"));
        (msg, forward_busy)
    }))
}

#[cfg(not(windows))]
async fn run_tunnel_attempt(
    ssh_args: &[String],
    stop: &CancellationToken,
    status: &TunnelStatus,
) -> std::result::Result<Option<(String, bool)>, String> {
    use tokio::io::{AsyncBufReadExt, BufReader};
    let mut command = Command::new("ssh");
    command
        .args(ssh_args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    command.process_group(0);
    let mut child = command
        .spawn()
        .map_err(|error| format!("could not start ssh: {error}"))?;
    let mut owner = match tree::attach(&child) {
        Ok(owner) => owner,
        Err(error) => {
            let _ = child.kill().await;
            return Err(format!("process ownership failed: {error}"));
        }
    };
    let stderr_task = child.stderr.take().map(|err| {
        tokio::spawn(async move {
            let mut reader = BufReader::new(err).lines();
            let mut last = None;
            let mut saw_forward_busy = false;
            while let Ok(Some(line)) = reader.next_line().await {
                record_tunnel_stderr_line(&line, &mut last, &mut saw_forward_busy);
            }
            (last, saw_forward_busy)
        })
    });
    // Heuristic liveness mark: wait beyond ConnectTimeout (8s) before reporting "connected".
    // ConnectTimeout only bounds TCP establishment (not SSH auth or `-R` bind over a stalled
    // handshake), so surviving past 9s with ExitOnForwardFailure=yes is a best-effort signal.
    let alive_mark = tokio::time::sleep(Duration::from_secs(9));
    tokio::pin!(alive_mark);
    let mut marked_connected = false;
    let leader_pid = owner.pgid();
    let wait_leader = async {
        if let Some(pid) = leader_pid {
            super::tree::wait_leader_exited(pid).await
        } else {
            Err(std::io::Error::other("missing process group id"))
        }
    };
    tokio::pin!(wait_leader);
    let exited = loop {
        tokio::select! {
            wait_res = &mut wait_leader => {
                match wait_res {
                    Ok(()) => owner.terminate(),
                    Err(e) => {
                        eprintln!("reach-mcp: wait_leader_exited failed for tunnel: {e}; falling back to child.wait()");
                    }
                }
                let result = child.wait().await;
                owner.disarm();
                break Some(result);
            }
            _ = &mut alive_mark, if !marked_connected => {
                marked_connected = true;
                status.set("connected", None, false);
            }
            _ = stop.cancelled() => {
                owner.terminate();
                let _ = child.kill().await;
                let _ = child.wait().await;
                owner.disarm();
                break None;
            }
        }
    };
    drop(owner);
    let (last_err, forward_busy) = if let Some(handle) = stderr_task {
        match tokio::time::timeout(Duration::from_secs(2), handle).await {
            Ok(Ok(res)) => res,
            _ => (None, false),
        }
    } else {
        (None, false)
    };
    Ok(exited.map(|res| {
        let msg = last_err.unwrap_or_else(|| format!("exit: {res:?}"));
        (msg, forward_busy)
    }))
}

const TUNNEL_BACKOFF_MAX_SECS: u64 = 60;
const TUNNEL_STABLE_SECS: u64 = 60;
const TUNNEL_JITTER_MAX_PCT: u64 = 25;

fn next_backoff_secs(current_secs: u64) -> u64 {
    current_secs.saturating_mul(2).min(TUNNEL_BACKOFF_MAX_SECS)
}

/// Apply +0..=25% jitter using an explicit random byte sample (0..=255) so jitter bounds are testable.
fn apply_jitter_with_sample(base_secs: u64, sample: u8) -> Duration {
    let base_ms = base_secs.saturating_mul(1000);
    let max_jitter_ms = base_ms.saturating_mul(TUNNEL_JITTER_MAX_PCT) / 100;
    let jitter_ms = max_jitter_ms.saturating_mul(u64::from(sample)) / 255;
    Duration::from_millis(base_ms.saturating_add(jitter_ms))
}

fn jittered_backoff(base_secs: u64) -> Duration {
    let mut buf = [0u8; 1];
    let sample = if getrandom::fill(&mut buf).is_ok() {
        buf[0]
    } else {
        0
    };
    apply_jitter_with_sample(base_secs, sample)
}

pub async fn tunnel(
    config: SshConfig,
    local_port: u16,
    stop: CancellationToken,
    status: TunnelStatus,
) {
    const MAX_FAST_FORWARD_RETRIES: u32 = 3;
    let ssh_args = ssh_tunnel_args(&config, local_port);
    let mut backoff_secs = 1u64;
    let mut fast_retries = 0u32;
    while !stop.is_cancelled() {
        status.set("connecting", None, true);
        let started = std::time::Instant::now();
        let outcome = run_tunnel_attempt(&ssh_args, &stop, &status).await;
        match outcome {
            Ok(Some((msg, forward_busy))) => {
                eprintln!("SSH transport exited: {}", sanitize_tunnel_error(&msg));
                status.set("reconnecting", Some(msg), false);
                if started.elapsed() >= Duration::from_secs(TUNNEL_STABLE_SECS) {
                    backoff_secs = 1;
                    fast_retries = 0;
                } else if forward_busy && fast_retries < MAX_FAST_FORWARD_RETRIES {
                    // Stale remote sshd usually releases the forwarded port within 1-3s;
                    // cap fast retries before falling back to exponential backoff.
                    fast_retries += 1;
                    backoff_secs = backoff_secs.min(2);
                }
            }
            Ok(None) => {}
            Err(msg) => {
                eprintln!("SSH {}", sanitize_tunnel_error(&msg));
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
    fn backoff_doubles_and_caps_at_60s() {
        assert_eq!(next_backoff_secs(1), 2);
        assert_eq!(next_backoff_secs(2), 4);
        assert_eq!(next_backoff_secs(16), 32);
        assert_eq!(next_backoff_secs(32), 60);
        assert_eq!(next_backoff_secs(60), 60);
    }

    #[test]
    fn backoff_no_overflow_on_large_values() {
        assert_eq!(next_backoff_secs(u64::MAX), TUNNEL_BACKOFF_MAX_SECS);
    }

    #[test]
    fn jitter_bounds_within_0_to_25_percent() {
        assert_eq!(apply_jitter_with_sample(60, 0), Duration::from_secs(60));
        assert_eq!(apply_jitter_with_sample(60, 255), Duration::from_secs(75));
        let mid = apply_jitter_with_sample(40, 128);
        assert!(mid >= Duration::from_secs(40) && mid <= Duration::from_secs(50));
    }

    #[test]
    fn jitter_no_overflow_on_u64_max() {
        let dur = apply_jitter_with_sample(u64::MAX, 255);
        assert!(dur >= Duration::from_millis(u64::MAX));
    }

    #[test]
    fn tunnel_stable_window_exceeds_keepalive() {
        const { assert!(TUNNEL_STABLE_SECS > 40) };
        assert_eq!(TUNNEL_STABLE_SECS, 60);
    }

    #[test]
    fn classifies_tunnel_error_kinds() {
        assert_eq!(
            classify_tunnel_error("Error: remote port forwarding failed for listen port 8080"),
            "forward_port_busy"
        );
        assert_eq!(
            classify_tunnel_error("Permission denied (publickey)."),
            "auth_failed"
        );
        assert_eq!(
            classify_tunnel_error("Host key verification failed."),
            "host_key_mismatch"
        );
        assert_eq!(
            classify_tunnel_error("ssh: connect to host example.com port 22: Connection refused"),
            "connection_refused"
        );
        assert_eq!(
            classify_tunnel_error("Connection timed out"),
            "connection_timed_out"
        );
        assert_eq!(classify_tunnel_error("unexpected EOF"), "other");
    }

    #[test]
    fn sanitizes_paths_and_user_at_host() {
        let raw = "Identity file /home/alice/.ssh/id_ed25519 rejected for alice@prod.example.com and C:\\Users\\alice\\key";
        let sanitized = sanitize_tunnel_error(raw);
        assert!(!sanitized.contains("/home/alice"));
        assert!(!sanitized.contains("alice@prod.example.com"));
        assert!(!sanitized.contains("C:\\Users\\alice"));
        assert!(sanitized.contains("<path>"));
        assert!(sanitized.contains("<redacted>"));

        let status = TunnelStatus::new(true);
        status.set("reconnecting", Some(raw.to_string()), true);
        let snap = status.snapshot();
        assert_eq!(snap.last_error_kind, Some("other"));
        assert_eq!(snap.last_error.as_deref(), Some(sanitized.as_str()));

        status.set("connected", None, false);
        let snap = status.snapshot();
        assert_eq!(snap.last_error_kind, None);
        assert_eq!(snap.last_error, None);
    }

    #[test]
    fn sanitizes_unc_glued_quoted_and_ipv6() {
        let san = sanitize_tunnel_error(
            r#"IdentityFile=/home/alice/.ssh/id_rsa \\filesrv\share\key "C:\Program Files\OpenSSH\id_ed25519" alice@[::1]"#,
        );
        assert!(!san.contains("/home/alice"), "got: {san}");
        assert!(!san.contains("filesrv"), "got: {san}");
        assert!(!san.contains("Program Files"), "got: {san}");
        assert!(!san.contains("alice@[::1]"), "got: {san}");
        assert!(san.contains("IdentityFile=<path>"), "got: {san}");
        assert!(san.contains("<redacted>"), "got: {san}");
    }

    #[test]
    fn sanitizes_uri_and_password_credentials() {
        let san = sanitize_tunnel_error(
            "proxy failed: ssh://alice@prod.example.com alice:s3cr3t@prod.example.com http://alice:p@ss@proxy.corp:8080/api",
        );
        assert!(!san.contains("alice"), "got: {san}");
        assert!(!san.contains("s3cr3t"), "got: {san}");
        assert!(!san.contains("p@ss"), "got: {san}");
        assert!(!san.contains("prod.example.com"), "got: {san}");
        assert!(!san.contains("proxy.corp"), "got: {san}");
        assert!(san.contains("ssh://<redacted>"), "got: {san}");
        assert!(san.contains("http://<redacted>"), "got: {san}");

        let san2 = sanitize_tunnel_error(
            r#"bad key file:///home/alice/.ssh/id_rsa ~/.ssh/id_ed25519 ~\.ssh\config Config=~/.ssh/config"#,
        );
        assert!(!san2.contains("alice"), "got: {san2}");
        assert!(!san2.contains("id_ed25519"), "got: {san2}");
        assert!(!san2.contains("config"), "got: {san2}");
        assert!(san2.contains("file://<path>"), "got: {san2}");
        assert!(san2.contains("Config=<path>"), "got: {san2}");

        let san3 = sanitize_tunnel_error(
            "failed https://alice:s3cr3t@prod.example.com?token=abc alice:s3cr3t@proxy.corp:8080#frag",
        );
        assert!(!san3.contains("alice"), "got: {san3}");
        assert!(!san3.contains("s3cr3t"), "got: {san3}");
        assert!(!san3.contains("prod.example.com"), "got: {san3}");
        assert!(!san3.contains("proxy.corp"), "got: {san3}");
        assert!(san3.contains("https://<redacted>"), "got: {san3}");
        let san4 = sanitize_tunnel_error("alice%40corp@bastion.local https://host/a?token=secret1");
        assert!(
            !san4.contains("alice%40") && !san4.contains("secret1"),
            "got: {san4}"
        );
        assert!(san4.contains("https://host/a?<redacted>"), "got: {san4}");
    }
}

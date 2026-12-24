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

#[test]
fn sanitizes_contraction_apostrophe_before_quoted_path() {
    let raw = "Couldn't load key '/Users/alice/My Secret Keys/id_rsa' for login";
    let san = sanitize_tunnel_error(raw);
    assert!(!san.contains("alice"), "got: {san}");
    assert!(!san.contains("Secret"), "got: {san}");
    assert!(san.contains("Couldn't load key '<path>'"), "got: {san}");
}

#[test]
fn record_tunnel_stderr_line_sanitizes_before_240_char_truncation() {
    let prefix = "x".repeat(220);
    let raw = format!(r#"{prefix} "/Users/alice/My Private Vault/id_ed25519""#);
    let mut last = None;
    let mut saw_busy = false;
    record_tunnel_stderr_line(&raw, &mut last, &mut saw_busy);
    let recorded = last.expect("recorded error");
    assert!(!recorded.contains("alice"), "got: {recorded}");
    assert!(!recorded.contains("Private"), "got: {recorded}");
    assert!(!recorded.contains("Vault"), "got: {recorded}");
}

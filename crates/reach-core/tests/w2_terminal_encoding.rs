// Adapted in part from QwinkleTee/fastsh (MIT License)
//! Wave 2 · W2-D comprehensive integration & adversarial regression suite:
//! - `P1-4` Terminal flow-control hardening:
//!   - `wait_for`: `port:<N>` dual-stack (`127.0.0.1` + `[::1]`) delayed bind, timeout,
//!     cancellation, invalid port rejection (`port:0`, `port:99999`, `port:abc`), and
//!     anti-false-positive guard when child exits early (`EADDRINUSE`) against an external port;
//!   - `wait_for`: `@exit` full process exit + pipe drain (including early stdout/stderr close)
//!     and timeout behavior;
//!   - `wait_for`: `/pattern/ims` 2 KiB / 16 KiB CRLF-safe multiline overlap window, `start_cursor`
//!     exclusion of pre-send prompt output, overlapping boundary match (`aba` across `ab`+`a`),
//!     ANSI escape stripping offset alignment, mid-line `^` guard, `/bin/sh` literal preservation,
//!     and invalid regex fail-closed errors;
//!   - `100ms LINE_GRACE` non-PTY stdout/stderr line-completeness alignment, alternating burst
//!     integrity, zero-starvation single-line prompt flushing, and split 3-byte UTF-8 holdback;
//!   - `stdin_desynced` circuit breaker on stalled pipe writes (exact confirmed byte count,
//!     write handle kept open with **zero spurious EOF**, subsequent `proc_send` fail-closed,
//!     `proc_read` and `proc_send({ close: true })` still functional, and exited-session guard).
//! - `P1-6` Non-UTF-8 lossless encoding engine (`Read`, `Edit`, `Write`, `Rename`, `Grep`):
//!   - UTF-8 (plain & BOM), UTF-16LE/BE (BOM, 2-byte empty BOM, NUL-free CJK `漢字`, BOM-less),
//!     Windows-1252 (`0x80..=0x9F`), IBM866 (`REACH_FALLBACK_ENCODING`), and Windows CJK
//!     (`CP936` GBK / `CP932` Shift-JIS on `#[cfg(windows)]`) 100% byte-identical roundtrip;
//!   - Fail-closed rejection (zero disk mutation) on corrupted mixed UTF-8, truncated UTF-8 tails,
//!     undefined CP1252 bytes, odd/unpaired-surrogate/NUL UTF-16, binary NUL files, and
//!     unmappable replacement characters;
//!   - `!can_read` write-only error scrubbing (zero secret file content / line count / SHA-256 leak);
//!   - `Grep` fallback decoding on non-UTF-8 files, binary skipping, and non-fatal `lossy decode`
//!     warning annotation.

use reach_core::{
    Config,
    auth::{PathMode, Principal},
    engine::Hand,
    error::Code,
    terminal::{Delivery, State, Terminals},
    types::{OutputEncoding, ProcOpenArgs, ProcReadArgs},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    net::{Ipv4Addr, Ipv6Addr, TcpListener},
    path::Path,
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    format!("{:x}", h.finalize())
}

fn make_principal(dir: &Path, id: &str, scopes: &[&str]) -> Principal {
    Principal {
        credential_id: format!("cred-{id}"),
        id: id.to_owned(),
        scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
        path_mode: PathMode::default(),
        roots: vec![dir.to_path_buf()],
        denied_paths: Vec::new(),
        default_cwd: Some(dir.to_path_buf()),
        request_default_cwd: None,
        prompt_mode: None,
        request_prompt_mode: None,
        tool_surface: None,
        request_tool_surface: None,
        max_output_tokens: None,
        request_max_output_tokens: None,
        client_default_max_output_tokens: None,
    }
}

fn open_test_hand(dir: &Path) -> Hand {
    let mut cfg: Config =
        serde_json::from_value(json!({"listen": "127.0.0.1:0", "default_cwd": dir}))
            .expect("config");
    cfg.auth_file = dir.join(".reach-state/auth.json");
    cfg.state_dir = dir.join(".reach-state");
    cfg.default_cwd = dir.to_path_buf();
    Hand::open(cfg).expect("open Hand")
}

async fn call_tool(hand: &Hand, p: &Principal, name: &str, args: Value) -> Result<Value, Value> {
    match hand.execute_for(p, name, args).await {
        Ok(reply) => {
            let val = serde_json::to_value(&reply).expect("serialize reply");
            if reply.execution_failed() {
                Err(val)
            } else {
                Ok(val)
            }
        }
        Err(failure) => Err(serde_json::to_value(&failure).expect("serialize failure")),
    }
}

fn python_bin() -> &'static str {
    if cfg!(windows) { "python" } else { "python3" }
}

// ============================================================================
// 1. P1-4: `wait_for` (`port:<N>`, `@exit`, `/regex/ims`, literal compat)
// ============================================================================

#[tokio::test]
async fn w2d_wait_for_port_ipv4_ipv6_timeout_cancel_invalid_and_eaddrinuse_guard() {
    let d = tempfile::tempdir().unwrap();
    let mgr = Terminals::open(d.path()).unwrap();

    // 1a. Reject invalid port specs before any process side effect.
    let sleeper: ProcOpenArgs = serde_json::from_value(json!({
        "argv": [python_bin(), "-c", "import time; time.sleep(5)"],
        "pty": false
    }))
    .unwrap();
    let rec_sleep = mgr.create("alice", d.path(), sleeper).unwrap();
    let sleep_id = rec_sleep.proc_id();

    for bad in [
        "port:0",
        "port:65536",
        "port:99999",
        "port:abc",
        "port:-1",
        "port:",
    ] {
        let err = mgr
            .read(
                "alice",
                ProcReadArgs {
                    id: sleep_id.clone(),
                    wait_for: Some(bad.to_owned()),
                    wait_ms: reach_core::types::Number::new(500),
                    ..Default::default()
                },
            )
            .await
            .expect_err(&format!("expected InvalidArguments for {bad}"));
        assert_eq!(err.code, Code::InvalidArguments, "for {bad}: {err:?}");

        let send_err = mgr
            .send(
                "alice",
                serde_json::from_value(json!({
                    "id": sleep_id,
                    "text": "ignored\n",
                    "wait_for": bad,
                    "wait_ms": 500
                }))
                .unwrap(),
            )
            .await
            .expect_err(&format!("send should fail upfront for {bad}"));
        assert_eq!(send_err.code, Code::InvalidArguments);
    }

    // 1b. Timeout and CancellationToken responsiveness when port never opens.
    let unused_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let unused_port = unused_listener.local_addr().unwrap().port();
    drop(unused_listener);

    let t_timeout = Instant::now();
    let timed_out = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: sleep_id.clone(),
                wait_for: Some(format!("port:{unused_port}")),
                wait_ms: reach_core::types::Number::new(160),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(t_timeout.elapsed() >= Duration::from_millis(120));
    assert!(timed_out.state.active());

    let ct = CancellationToken::new();
    let ct_trigger = ct.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(70)).await;
        ct_trigger.cancel();
    });
    let t_cancel = Instant::now();
    let _ = mgr
        .read_cancellable(
            "alice",
            ProcReadArgs {
                id: sleep_id.clone(),
                wait_for: Some(format!("port:{unused_port}")),
                wait_ms: reach_core::types::Number::new(5_000),
                ..Default::default()
            },
            Some(&ct),
        )
        .await
        .unwrap();
    assert!(
        t_cancel.elapsed() < Duration::from_millis(600),
        "cancellation took {:?}",
        t_cancel.elapsed()
    );
    let _ = mgr
        .send(
            "alice",
            serde_json::from_value(json!({ "id": sleep_id, "close": true })).unwrap(),
        )
        .await
        .unwrap();

    // 1c. Delayed IPv4 bind matches promptly once child binds 127.0.0.1:port.
    let probe_v4 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port_v4 = probe_v4.local_addr().unwrap().port();
    drop(probe_v4);

    let py_v4 = format!(
        "import socket, time\ntime.sleep(0.24)\ns = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\ns.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\ns.bind(('127.0.0.1', {port_v4}))\ns.listen(4)\nprint('BOUND_V4', flush=True)\ntime.sleep(2)\n"
    );
    let rec_v4 = mgr
        .create(
            "alice",
            d.path(),
            serde_json::from_value(json!({
                "argv": [python_bin(), "-c", py_v4],
                "pty": false
            }))
            .unwrap(),
        )
        .unwrap();
    let id_v4 = rec_v4.proc_id();
    let t_v4 = Instant::now();
    let rr_v4 = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: id_v4.clone(),
                wait_for: Some(format!("port:{port_v4}")),
                wait_ms: reach_core::types::Number::new(4_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(
        t_v4.elapsed() >= Duration::from_millis(80)
            && t_v4.elapsed() < Duration::from_millis(1_800),
        "IPv4 port:<N> must wait for delayed bind (>=80ms) and return promptly, took {:?}",
        t_v4.elapsed()
    );
    assert!(rr_v4.state.active());
    let _ = mgr
        .send(
            "alice",
            serde_json::from_value(json!({ "id": id_v4, "close": true })).unwrap(),
        )
        .await
        .unwrap();

    // 1d. Delayed IPv6 `[::1]:port` bind (when IPv6 loopback is available on host).
    if let Ok(probe_v6) = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)) {
        let port_v6 = probe_v6.local_addr().unwrap().port();
        drop(probe_v6);
        let py_v6 = format!(
            "import socket, time\ntime.sleep(0.20)\ns = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)\ns.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\ns.bind(('::1', {port_v6}))\ns.listen(4)\ntime.sleep(2)\n"
        );
        let rec_v6 = mgr
            .create(
                "alice",
                d.path(),
                serde_json::from_value(json!({
                    "argv": [python_bin(), "-c", py_v6],
                    "pty": false
                }))
                .unwrap(),
            )
            .unwrap();
        let id_v6 = rec_v6.proc_id();
        let t_v6 = Instant::now();
        let rr_v6 = mgr
            .read(
                "alice",
                ProcReadArgs {
                    id: id_v6.clone(),
                    wait_for: Some(format!("port:{port_v6}")),
                    wait_ms: reach_core::types::Number::new(4_000),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert!(
            t_v6.elapsed() >= Duration::from_millis(80)
                && t_v6.elapsed() < Duration::from_millis(1_800),
            "IPv6 port:<N> must wait for delayed bind (>=80ms) and return promptly, took {:?}",
            t_v6.elapsed()
        );
        assert!(rr_v6.state.active());
        let _ = mgr
            .send(
                "alice",
                serde_json::from_value(json!({ "id": id_v6, "close": true })).unwrap(),
            )
            .await
            .unwrap();

        // IPv6 `[::1]` EADDRINUSE anti-false-positive guard
        let ext_v6 = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
        let ext_port_v6 = ext_v6.local_addr().unwrap().port();
        let py_crash_v6 = format!(
            "import socket, sys\ns = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)\ntry:\n    s.bind(('::1', {ext_port_v6}))\nexcept OSError:\n    sys.stderr.write('EADDRINUSE_V6\\n')\n    sys.exit(99)\n"
        );
        let rec_cv6 = mgr
            .create(
                "alice",
                d.path(),
                serde_json::from_value(json!({
                    "argv": [python_bin(), "-c", py_crash_v6],
                    "pty": false
                }))
                .unwrap(),
            )
            .unwrap();
        let rr_cv6 = mgr
            .read(
                "alice",
                ProcReadArgs {
                    id: rec_cv6.proc_id(),
                    wait_for: Some(format!("port:{ext_port_v6}")),
                    wait_ms: reach_core::types::Number::new(4_000),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(rr_cv6.state, State::Exited);
        assert_eq!(rr_cv6.exit_code, Some(99));
        drop(ext_v6);
    }

    // 1e. Anti-false-positive guard: external listener ALREADY occupies `ext_port`, child crashes
    // with `EADDRINUSE` -> must abort wait on process exit without waiting full 4s or claiming active.
    let ext_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let ext_port = ext_listener.local_addr().unwrap().port();
    let py_crash = format!(
        "import socket, sys\ns = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\ntry:\n    s.bind(('127.0.0.1', {ext_port}))\nexcept OSError:\n    sys.stderr.write('EADDRINUSE\\n')\n    sys.exit(98)\n"
    );
    let rec_crash = mgr
        .create(
            "alice",
            d.path(),
            serde_json::from_value(json!({
                "argv": [python_bin(), "-c", py_crash],
                "pty": false
            }))
            .unwrap(),
        )
        .unwrap();
    let id_crash = rec_crash.proc_id();
    let t_crash = Instant::now();
    let rr_crash = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: id_crash,
                wait_for: Some(format!("port:{ext_port}")),
                wait_ms: reach_core::types::Number::new(4_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(
        t_crash.elapsed() < Duration::from_millis(1_500),
        "crashed process must not block for full 4s: {:?}",
        t_crash.elapsed()
    );
    assert_eq!(rr_crash.state, State::Exited);
    assert_eq!(rr_crash.exit_code, Some(98));
    drop(ext_listener);
}

#[tokio::test]
async fn w2d_wait_for_at_exit_handles_normal_exit_early_pipe_close_and_timeout() {
    let d = tempfile::tempdir().unwrap();
    let mgr = Terminals::open(d.path()).unwrap();

    // Normal exit + output drain + early stdio close (> 150ms after stdio EOF!)
    let py_early_close = "import os, sys, time\nos.write(1, b'FINAL_OUT\\n')\nos.close(1)\nos.close(2)\ntime.sleep(0.28)\nsys.exit(17)\n";
    let rec = mgr
        .create(
            "alice",
            d.path(),
            serde_json::from_value(json!({
                "argv": [python_bin(), "-c", py_early_close],
                "pty": false
            }))
            .unwrap(),
        )
        .unwrap();
    let pid = rec.proc_id();
    let rr = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: pid,
                wait_for: Some("@exit".into()),
                wait_ms: reach_core::types::Number::new(4_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(rr.state, State::Exited);
    assert_eq!(rr.exit_code, Some(17));
    assert_eq!(
        rr.stream.as_ref().and_then(|s| s.text.as_deref()),
        Some("FINAL_OUT\n")
    );

    // Timeout when process stays alive past `wait_ms`
    let rec_long = mgr
        .create(
            "alice",
            d.path(),
            serde_json::from_value(json!({
                "argv": [python_bin(), "-c", "import sys, time; sys.stdout.write('alive\\n'); sys.stdout.flush(); time.sleep(5)"],
                "pty": false
            }))
            .unwrap(),
        )
        .unwrap();
    let long_id = rec_long.proc_id();
    let t0 = Instant::now();
    let rr_timeout = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: long_id.clone(),
                wait_for: Some("@exit".into()),
                wait_ms: reach_core::types::Number::new(180),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(t0.elapsed() >= Duration::from_millis(140));
    assert!(rr_timeout.state.active());
    let _ = mgr
        .send(
            "alice",
            serde_json::from_value(json!({ "id": long_id, "close": true })).unwrap(),
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn w2d_wait_for_regex_multiline_window_pre_send_cursor_ansi_and_invalid_syntax() {
    let d = tempfile::tempdir().unwrap();
    let mgr = Terminals::open(d.path()).unwrap();

    // Interactive REPL emitting ANSI-colored prompts, CRLF multiline blocks > 8 KiB, and
    // overlapping boundary tokens.
    let repl_py = r#"
import sys, time

out = sys.stdout.buffer
out.write(b"\x1b[32mREPL>\x1b[0m ")
out.flush()

for raw in sys.stdin:
    cmd = raw.strip()
    if cmd == "slow_cmd":
        time.sleep(0.22)
        out.write(b"VALUE=42\r\n\x1b[1;32mREPL>\x1b[0m ")
        out.flush()
    elif cmd == "multiline_10k":
        out.write(b"BEGIN_BLOCK\r\n")
        out.flush()
        time.sleep(0.05)
        out.write(b"x" * 10240 + b"\r\nEND_BLOCK\r\n")
        out.flush()
    elif cmd == "prep_overlap":
        out.write(b"PREFIX_ab")
        out.flush()
    elif cmd == "finish_overlap":
        time.sleep(0.20)
        out.write(b"a_DONE\n")
        out.flush()
    elif cmd == "midline_anchor":
        out.write(b"z" * 3000 + b"ANCHOR_HIT")
        out.flush()
        time.sleep(0.18)
        out.write(b"\r\nANCHOR_HIT\r\n")
        out.flush()
    elif cmd == "path_literal":
        out.write(b"shell=/bin/sh ready\n")
        out.flush()
"#;
    let rec = mgr
        .create(
            "alice",
            d.path(),
            serde_json::from_value(json!({
                "argv": [python_bin(), "-u", "-c", repl_py],
                "pty": false
            }))
            .unwrap(),
        )
        .unwrap();
    let pid = rec.proc_id();

    // Wait for initial ANSI prompt via case-insensitive `/repl>\s$/i`.
    let init = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: pid.clone(),
                wait_for: Some(r"/repl>\s$/i".into()),
                wait_ms: reach_core::types::Number::new(3_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(
        init.stream
            .as_ref()
            .and_then(|s| s.text.as_deref())
            .unwrap_or("")
            .contains("REPL>")
    );

    // Invalid regexes fail closed with InvalidArguments without sending stdin!
    for bad_re in ["/[unclosed/", "/(bad/", "//"] {
        let err = mgr
            .send(
                "alice",
                serde_json::from_value(json!({
                    "id": pid,
                    "text": "should_not_be_sent\n",
                    "wait_for": bad_re,
                    "wait_ms": 500
                }))
                .unwrap(),
            )
            .await
            .expect_err(&format!("invalid regex {bad_re} must fail"));
        assert_eq!(err.code, Code::InvalidArguments);
    }

    // `proc_send` with `/REPL>\s$/` MUST exclude the pre-send `REPL> ` prompt and wait ~220ms
    // for the new post-command `REPL> `!
    let t_send = Instant::now();
    let sr = mgr
        .send(
            "alice",
            serde_json::from_value(json!({
                "id": pid,
                "text": "slow_cmd\n",
                "wait_for": r"/REPL>\s$/",
                "wait_ms": 3000
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        t_send.elapsed() >= Duration::from_millis(160),
        "must not false-match pre-send prompt! elapsed={:?}",
        t_send.elapsed()
    );
    let sr_text = sr
        .stream
        .as_ref()
        .and_then(|s| s.text.as_deref())
        .unwrap_or("");
    assert!(sr_text.contains("VALUE=42"), "got {sr_text:?}");

    // 16 KiB multiline overlap window across > 10 KiB CRLF payload
    let ml = mgr
        .send(
            "alice",
            serde_json::from_value(json!({
                "id": pid,
                "text": "multiline_10k\n",
                "wait_for": r"/^BEGIN_BLOCK\r?\nx{10240}\r?\nEND_BLOCK$/s",
                "wait_ms": 4000
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    let ml_text = ml
        .stream
        .as_ref()
        .and_then(|s| s.text.as_deref())
        .unwrap_or("");
    assert!(ml_text.contains("END_BLOCK"), "got len={}", ml_text.len());

    // Overlapping boundary match: old buffer ends with `ab`, new write emits `a_DONE`, regex `/aba/`
    let _ = mgr
        .send(
            "alice",
            serde_json::from_value(json!({
                "id": pid,
                "text": "prep_overlap\n",
                "wait_for": "PREFIX_ab",
                "wait_ms": 2000
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    let t_ov = Instant::now();
    let ov = mgr
        .send(
            "alice",
            serde_json::from_value(json!({
                "id": pid,
                "text": "finish_overlap\n",
                "wait_for": "/aba/",
                "wait_ms": 2000
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    assert!(t_ov.elapsed() >= Duration::from_millis(80));
    assert!(
        ov.stream
            .as_ref()
            .and_then(|s| s.text.as_deref())
            .unwrap_or("")
            .contains("a_DONE")
    );

    // Mid-line `^` guard: 3000 `'z'` bytes + `"ANCHOR_HIT"` mid-line must NOT match `/^ANCHOR_HIT/`;
    // waits ~180ms for real `\r\nANCHOR_HIT\r\n`!
    let t_anchor = Instant::now();
    let anc = mgr
        .send(
            "alice",
            serde_json::from_value(json!({
                "id": pid,
                "text": "midline_anchor\n",
                "wait_for": "/^ANCHOR_HIT$/",
                "wait_ms": 3000
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        t_anchor.elapsed() >= Duration::from_millis(130),
        "mid-line window cut must not false-trigger `^`: elapsed={:?}",
        t_anchor.elapsed()
    );
    assert!(
        anc.stream
            .as_ref()
            .and_then(|s| s.text.as_deref())
            .unwrap_or("")
            .ends_with("ANCHOR_HIT\r\n")
    );

    // Backward-compatible Unix path literal `"/bin/sh"` (suffix `"sh"` is not `[ims]*`)
    let path_lit = mgr
        .send(
            "alice",
            serde_json::from_value(json!({
                "id": pid,
                "text": "path_literal\n",
                "wait_for": "/bin/sh",
                "wait_ms": 2000
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        path_lit
            .stream
            .as_ref()
            .and_then(|s| s.text.as_deref())
            .unwrap_or("")
            .contains("/bin/sh")
    );

    let _ = mgr
        .send(
            "alice",
            serde_json::from_value(json!({ "id": pid, "close": true })).unwrap(),
        )
        .await
        .unwrap();
}

// ============================================================================
// 2. P1-4: `100ms LINE_GRACE`, Prompt Non-Starvation & Split 3-Byte UTF-8
// ============================================================================

#[tokio::test]
async fn w2d_line_grace_prevents_midline_tearing_releases_prompts_and_defers_split_utf8() {
    let d = tempfile::tempdir().unwrap();
    let mgr = Terminals::open(d.path()).unwrap();

    // 2a. stdout writes `"hello "` -> 25ms later stderr writes `"WARN\n"` -> 25ms later stdout writes `"world\n"`
    let py_split_line = r#"
import os, time
os.write(1, b"hello ")
time.sleep(0.025)
os.write(2, b"WARN\n")
time.sleep(0.025)
os.write(1, b"world\n")
"#;
    let rec1 = mgr
        .create(
            "alice",
            d.path(),
            serde_json::from_value(json!({
                "argv": [python_bin(), "-u", "-c", py_split_line],
                "pty": false
            }))
            .unwrap(),
        )
        .unwrap();
    let rr1 = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: rec1.proc_id(),
                cursor: Some(0),
                wait_for: Some("@exit".into()),
                wait_ms: reach_core::types::Number::new(3_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        rr1.stream.as_ref().and_then(|s| s.text.as_deref()),
        Some("hello world\nWARN\n"),
        "100ms LINE_GRACE must prevent stderr from tearing stdout mid-line"
    );

    // 2b. Single-line prompt `"> "` without newline + stderr notice after 15ms when stdout never
    // emits `\n`: both must be visible promptly after ~100ms LINE_GRACE with zero deadlock!
    let py_prompt = r#"
import os, time
os.write(1, b">>> ")
time.sleep(0.015)
os.write(2, b"BG_NOTICE\n")
time.sleep(3)
"#;
    let rec2 = mgr
        .create(
            "alice",
            d.path(),
            serde_json::from_value(json!({
                "argv": [python_bin(), "-u", "-c", py_prompt],
                "pty": false
            }))
            .unwrap(),
        )
        .unwrap();
    let id2 = rec2.proc_id();
    let t_prompt = Instant::now();
    let rr2 = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: id2.clone(),
                cursor: Some(0),
                wait_for: Some("BG_NOTICE".into()),
                wait_ms: reach_core::types::Number::new(2_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(
        t_prompt.elapsed() < Duration::from_millis(800),
        "held stderr after unterminated prompt must flush after 100ms LINE_GRACE, took {:?}",
        t_prompt.elapsed()
    );
    assert_eq!(
        rr2.stream.as_ref().and_then(|s| s.text.as_deref()),
        Some(">>> BG_NOTICE\n")
    );
    let _ = mgr
        .send(
            "alice",
            serde_json::from_value(json!({ "id": id2, "close": true })).unwrap(),
        )
        .await
        .unwrap();

    // 2c. Alternating multi-line stdout/stderr bursts preserve line boundaries and lose zero lines.
    let py_burst = r#"
import os, time
for i in range(12):
    os.write(1, f"OUT_{i:02d}_partA_".encode())
    os.write(2, f"ERR_{i:02d}\n".encode())
    time.sleep(0.004)
    os.write(1, f"partB\n".encode())
"#;
    let rec_burst = mgr
        .create(
            "alice",
            d.path(),
            serde_json::from_value(json!({
                "argv": [python_bin(), "-u", "-c", py_burst],
                "pty": false
            }))
            .unwrap(),
        )
        .unwrap();
    let rr_burst = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: rec_burst.proc_id(),
                cursor: Some(0),
                limit: reach_core::types::Number::new(65_536),
                wait_for: Some("@exit".into()),
                wait_ms: reach_core::types::Number::new(4_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let burst_text = rr_burst
        .stream
        .as_ref()
        .and_then(|s| s.text.as_deref())
        .unwrap_or("");
    for i in 0..12 {
        let expected_out = format!("OUT_{i:02}_partA_partB");
        let expected_err = format!("ERR_{i:02}");
        assert!(
            burst_text.lines().any(|l| l == expected_out),
            "missing intact stdout line `{expected_out}` in:\n{burst_text}"
        );
        assert!(
            burst_text.lines().any(|l| l == expected_err),
            "missing intact stderr line `{expected_err}` in:\n{burst_text}"
        );
    }

    // 2d. 3-byte UTF-8 CJK scalar (`"中"` = `E4 B8 AD`) split across chunks with an intervening
    // timed-out `proc_read` while process is alive -> ZERO `U+FFFD` replacement characters!
    let py_utf8_split = r#"
import os, time
os.write(1, b"CJK:\xe4")
time.sleep(0.28)
os.write(1, b"\xb8\xad!\n")
time.sleep(0.1)
"#;
    let rec3 = mgr
        .create(
            "alice",
            d.path(),
            serde_json::from_value(json!({
                "argv": [python_bin(), "-u", "-c", py_utf8_split],
                "pty": false
            }))
            .unwrap(),
        )
        .unwrap();
    let id3 = rec3.proc_id();
    let first_half = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: id3.clone(),
                cursor: Some(0),
                wait_for: Some("!".into()),
                wait_ms: reach_core::types::Number::new(120),
                encoding: OutputEncoding::Text,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let t_part1 = first_half
        .stream
        .as_ref()
        .and_then(|s| s.text.as_deref())
        .unwrap_or("");
    assert!(
        !t_part1.contains('\u{FFFD}'),
        "split UTF-8 lead byte must be held back while live, got {t_part1:?}"
    );
    let next_cur = first_half.stream.as_ref().unwrap().next_cursor;
    let second_half = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: id3,
                cursor: Some(next_cur),
                wait_for: Some("@exit".into()),
                wait_ms: reach_core::types::Number::new(3_000),
                encoding: OutputEncoding::Text,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let combined = format!(
        "{}{}",
        t_part1,
        second_half
            .stream
            .as_ref()
            .and_then(|s| s.text.as_deref())
            .unwrap_or("")
    );
    assert_eq!(combined, "CJK:中!\n");
}

// ============================================================================
// 3. P1-4: `stdin_desynced` Circuit Breaker (Zero Spurious EOF) & Exited Guard
// ============================================================================

#[tokio::test]
async fn w2d_stdin_desynced_trips_on_stalled_pipe_keeps_handle_open_without_eof_and_blocks_resends()
{
    let d = tempfile::tempdir().unwrap();
    let mgr = Terminals::open(d.path()).unwrap();

    // Child sleeps 750ms without reading stdin (allowing our sequential 8 KiB sends up to 256 KiB
    // to saturate the OS pipe buffer and trip the 140ms stall timeout), then wakes up and drains
    // stdin in chunks to prove that NO EOF was sent when the write timed out!
    let py_staller = r#"
import os, sys, time
sys.stdout.write("READY_STALL\n")
sys.stdout.flush()
time.sleep(0.75)
# Drain whatever entered the pipe buffer, then check if the pipe is STILL OPEN (no EOF!)
# vs closed (spurious EOF!). Use Win32 PeekNamedPipe on Windows and select.select on POSIX.
drained = 0
if os.name == "nt":
    import ctypes, msvcrt
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    h = ctypes.c_void_p(msvcrt.get_osfhandle(0))
    avail = ctypes.c_ulong(0)
    while True:
        ok = kernel32.PeekNamedPipe(h, None, 0, None, ctypes.byref(avail), None)
        if not ok:
            err = ctypes.get_last_error()
            sys.stdout.write(f"GOT_UNEXPECTED_EOF={drained}_ERR={err}\n")
            sys.stdout.flush()
            break
        if avail.value == 0:
            sys.stdout.write(f"NO_EOF_DRAINED={drained}\n")
            sys.stdout.flush()
            break
        chunk = os.read(0, min(avail.value, 65536))
        if len(chunk) == 0:
            sys.stdout.write(f"GOT_UNEXPECTED_EOF={drained}\n")
            sys.stdout.flush()
            break
        drained += len(chunk)
else:
    import select
    while True:
        r, _, _ = select.select([0], [], [], 0.02)
        if not r:
            sys.stdout.write(f"NO_EOF_DRAINED={drained}\n")
            sys.stdout.flush()
            break
        chunk = os.read(0, 65536)
        if len(chunk) == 0:
            sys.stdout.write(f"GOT_UNEXPECTED_EOF={drained}\n")
            sys.stdout.flush()
            break
        drained += len(chunk)
time.sleep(2)
"#;
    let rec = mgr
        .create(
            "alice",
            d.path(),
            serde_json::from_value(json!({
                "argv": [python_bin(), "-u", "-c", py_staller],
                "pty": false
            }))
            .unwrap(),
        )
        .unwrap();
    let pid = rec.proc_id();
    let _ = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: pid.clone(),
                wait_for: Some("READY_STALL".into()),
                wait_ms: reach_core::types::Number::new(3_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    assert_eq!(mgr.session_stdin_desynced("alice", &pid).unwrap(), None);
    mgr.set_session_stdin_stall_ms("alice", &pid, 140).unwrap();

    // Send 8 KiB chunks (matching `proc_send`'s 8 KiB per-call cap) until the OS pipe buffer
    // fills and a chunk stalls, WITH `eof: true` on each attempt once full to prove that failing
    // on a stalled write NEVER closes the pipe handle to emit a spurious EOF!
    let chunk_8k = "A".repeat(8 * 1024);
    let mut pre_filled_bytes = 0usize;
    let mut stalled_opt = None;
    for attempt in 0..32 {
        let send_eof = attempt >= 8;
        let receipt = mgr
            .send(
                "alice",
                serde_json::from_value(json!({
                    "id": pid,
                    "text": chunk_8k,
                    "eof": send_eof
                }))
                .unwrap(),
            )
            .await
            .unwrap();
        if matches!(receipt.delivery, Some(Delivery::Written)) {
            assert!(!send_eof || receipt.eof_sent);
            pre_filled_bytes += chunk_8k.len();
            continue;
        }
        stalled_opt = Some(receipt);
        break;
    }
    let stalled_receipt = stalled_opt.expect("pipe buffer should saturate within 256 KiB");
    assert!(matches!(stalled_receipt.delivery, Some(Delivery::Unknown)));
    assert!(!stalled_receipt.eof_sent, "must NEVER send EOF on stall");
    let stall_err = stalled_receipt
        .error
        .as_ref()
        .expect("stalled send must attach error");
    assert!(
        stall_err.message.contains("stdin_desynced")
            && stall_err.message.contains("bytes confirmed written"),
        "unexpected stall error: {stall_err:?}"
    );

    let (confirmed_in_stalled_call, total) = mgr
        .session_stdin_desynced("alice", &pid)
        .unwrap()
        .expect("session must be marked stdin_desynced");
    assert_eq!(total, 8 * 1024);
    assert!(confirmed_in_stalled_call < total);
    let confirmed = pre_filled_bytes + confirmed_in_stalled_call;

    // Subsequent `proc_send` inputs must immediately fail closed with `Code::InvalidState`!
    let follow_err = mgr
        .send(
            "alice",
            serde_json::from_value(json!({
                "id": pid,
                "text": "rm -rf /\n"
            }))
            .unwrap(),
        )
        .await
        .expect_err("subsequent send on stdin_desynced session must fail closed");
    assert_eq!(follow_err.code, Code::InvalidState);
    assert!(follow_err.message.contains("stdin_desynced"));

    // Concurrent `proc_read` while `stdin_desynced` is active must remain fast and non-blocking!
    let t_conc_read = Instant::now();
    let conc_rr = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: pid.clone(),
                wait_ms: reach_core::types::Number::new(60),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(t_conc_read.elapsed() < Duration::from_millis(800));
    assert!(conc_rr.state.active());

    // Child wakes up and confirms pipe handle remained OPEN (zero EOF sent) and received exact
    // `confirmed` bytes!
    let check_rr = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: pid.clone(),
                wait_for: Some("/(NO_EOF_DRAINED|GOT_UNEXPECTED_EOF)=\\d+/".into()),
                wait_ms: reach_core::types::Number::new(3_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let check_out = check_rr
        .stream
        .as_ref()
        .and_then(|s| s.text.as_deref())
        .unwrap_or("");
    assert!(
        check_out.contains(&format!("NO_EOF_DRAINED={confirmed}")),
        "child must observe open pipe (no EOF) and exact confirmed bytes {confirmed}, got: {check_out:?}"
    );

    // `proc_send({ close: true })` still cleanly terminates a `stdin_desynced` session.
    let closed = mgr
        .send(
            "alice",
            serde_json::from_value(json!({ "id": pid, "close": true })).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(closed.state, Some(State::Closed));

    // Sending input to an already-exited terminal must fail cleanly with `Code::InvalidState`.
    let exited_err = mgr
        .send(
            "alice",
            serde_json::from_value(json!({ "id": pid, "text": "late\n" })).unwrap(),
        )
        .await
        .expect_err("sending to exited terminal must fail");
    assert_eq!(exited_err.code, Code::InvalidState);
}

// ============================================================================
// 4. P1-6: Non-UTF-8 Lossless Encoding Roundtrip, Fail-Closed Edit, Grep & Scrubbing
// ============================================================================

#[tokio::test]
async fn w2d_encoding_lossless_roundtrip_family_utf8_utf16_cp1252_and_rename() {
    let _env_guard = ScopedFallbackEnvGuard::set("windows-1252");
    let d = tempfile::tempdir().unwrap();
    let hand = open_test_hand(d.path());
    let rw = make_principal(d.path(), "dev", &["*"]);

    // 4a. UTF-8 with BOM (`EF BB BF`) preserves BOM on Read + Edit
    let utf8_bom_path = d.path().join("utf8_bom.txt");
    fs::write(&utf8_bom_path, b"\xEF\xBB\xBFalpha = 1\r\nbeta = 2\r\n").unwrap();
    let _ = call_tool(&hand, &rw, "Read", json!({ "path": "utf8_bom.txt" }))
        .await
        .unwrap();
    let r_utf8_bom = call_tool(
        &hand,
        &rw,
        "Read",
        json!({ "path": "utf8_bom.txt", "metadata_only": true }),
    )
    .await
    .unwrap();
    assert_eq!(r_utf8_bom["encoding"], "utf8_bom");
    call_tool(
        &hand,
        &rw,
        "Edit",
        json!({
            "path": "utf8_bom.txt",
            "old_string": "beta = 2",
            "new_string": "beta = 20"
        }),
    )
    .await
    .unwrap();
    assert_eq!(
        fs::read(&utf8_bom_path).unwrap(),
        b"\xEF\xBB\xBFalpha = 1\r\nbeta = 20\r\n"
    );

    // 4b. UTF-16LE BOM (`FF FE`), UTF-16BE BOM (`FE FF`), 2-byte empty BOM, NUL-free CJK (`漢字`),
    // and BOM-less UTF-16LE
    let empty_le = d.path().join("empty_utf16le.txt");
    fs::write(&empty_le, b"\xFF\xFE").unwrap();
    let r_empty_le = call_tool(
        &hand,
        &rw,
        "Read",
        json!({ "path": "empty_utf16le.txt", "metadata_only": true }),
    )
    .await
    .unwrap();
    assert_eq!(r_empty_le["encoding"], "utf16_le_bom");
    assert_eq!(r_empty_le["total_lines"], 1);

    // CJK `漢字\n値=10\n` in UTF-16LE with BOM (note `漢字` = `22 6F 57 5B`, zero NUL bytes!)
    let cjk_le_path = d.path().join("kanji_utf16le.txt");
    let mut cjk_le_bytes = vec![0xFF, 0xFE];
    for u in "漢字\r\n値=10\r\n".encode_utf16() {
        cjk_le_bytes.extend_from_slice(&u.to_le_bytes());
    }
    fs::write(&cjk_le_path, &cjk_le_bytes).unwrap();
    let r_cjk_meta = call_tool(
        &hand,
        &rw,
        "Read",
        json!({ "path": "kanji_utf16le.txt", "metadata_only": true }),
    )
    .await
    .unwrap();
    assert_eq!(r_cjk_meta["encoding"], "utf16_le_bom");
    let r_cjk_le = call_tool(
        &hand,
        &rw,
        "Read",
        json!({ "path": "kanji_utf16le.txt", "raw": true }),
    )
    .await
    .unwrap();
    assert!(sha256_hex(&cjk_le_bytes).starts_with(r_cjk_le["sha256"].as_str().unwrap()));
    assert_eq!(r_cjk_le["text"], "漢字\n値=10");

    // Multi-range read on UTF-16LE BOM (W2-C + W2-D integration)
    let r_cjk_multi = call_tool(
        &hand,
        &rw,
        "Read",
        json!({ "path": "kanji_utf16le.txt:1,2" }),
    )
    .await
    .unwrap();
    assert_eq!(r_cjk_multi["encoding"], "utf16_le_bom");
    assert!(r_cjk_multi["text"].as_str().unwrap().contains("1: 漢字"));
    assert!(r_cjk_multi["text"].as_str().unwrap().contains("2: 値=10"));

    // Edit omitting `expected_sha256` (verifies Read auto-seeded raw-byte OCC SHA-256!)
    call_tool(
        &hand,
        &rw,
        "Edit",
        json!({
            "path": "kanji_utf16le.txt",
            "old_string": "値=10",
            "new_string": "値=99"
        }),
    )
    .await
    .unwrap();
    let mut expected_cjk_le = vec![0xFF, 0xFE];
    for u in "漢字\r\n値=99\r\n".encode_utf16() {
        expected_cjk_le.extend_from_slice(&u.to_le_bytes());
    }
    assert_eq!(fs::read(&cjk_le_path).unwrap(), expected_cjk_le);

    // UTF-16BE with BOM (`FE FF`)
    let be_path = d.path().join("config_utf16be.ini");
    let mut be_bytes = vec![0xFE, 0xFF];
    for u in "[section]\nmode = legacy\n".encode_utf16() {
        be_bytes.extend_from_slice(&u.to_be_bytes());
    }
    fs::write(&be_path, &be_bytes).unwrap();
    let r_be_meta = call_tool(
        &hand,
        &rw,
        "Read",
        json!({ "path": "config_utf16be.ini", "metadata_only": true }),
    )
    .await
    .unwrap();
    assert_eq!(r_be_meta["encoding"], "utf16_be_bom");
    let _ = call_tool(&hand, &rw, "Read", json!({ "path": "config_utf16be.ini" }))
        .await
        .unwrap();
    call_tool(
        &hand,
        &rw,
        "Edit",
        json!({
            "path": "config_utf16be.ini",
            "old_string": "mode = legacy",
            "new_string": "mode = modern"
        }),
    )
    .await
    .unwrap();
    let mut expected_be = vec![0xFE, 0xFF];
    for u in "[section]\nmode = modern\n".encode_utf16() {
        expected_be.extend_from_slice(&u.to_be_bytes());
    }
    assert_eq!(fs::read(&be_path).unwrap(), expected_be);

    // BOM-less UTF-16LE
    let bomless_path = d.path().join("bomless_utf16le.txt");
    let bomless_bytes: Vec<u8> = "key_one = 100\r\nkey_two = 200\r\n"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    fs::write(&bomless_path, &bomless_bytes).unwrap();
    let r_bomless_meta = call_tool(
        &hand,
        &rw,
        "Read",
        json!({ "path": "bomless_utf16le.txt", "metadata_only": true }),
    )
    .await
    .unwrap();
    assert_eq!(r_bomless_meta["encoding"], "utf16_le");
    let _ = call_tool(&hand, &rw, "Read", json!({ "path": "bomless_utf16le.txt" }))
        .await
        .unwrap();
    call_tool(
        &hand,
        &rw,
        "Edit",
        json!({
            "path": "bomless_utf16le.txt",
            "old_string": "key_two = 200",
            "new_string": "key_two = 250"
        }),
    )
    .await
    .unwrap();
    let expected_bomless: Vec<u8> = "key_one = 100\r\nkey_two = 250\r\n"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    assert_eq!(fs::read(&bomless_path).unwrap(), expected_bomless);

    // 4c. Windows-1252 (`CP1252`) Read + Edit + Rename lossless roundtrip
    let cp1252_path = d.path().join("notes_cp1252.txt");
    let cp1252_orig = b"Quote: \x93caf\xe9\x94 \x97 \x8050\r\n";
    fs::write(&cp1252_path, cp1252_orig).unwrap();
    let r_cp_meta = call_tool(
        &hand,
        &rw,
        "Read",
        json!({ "path": "notes_cp1252.txt", "metadata_only": true }),
    )
    .await
    .unwrap();
    assert_eq!(r_cp_meta["encoding"], "windows1252");
    let r_cp = call_tool(&hand, &rw, "Read", json!({ "path": "notes_cp1252.txt" }))
        .await
        .unwrap();
    assert!(r_cp["text"].as_str().unwrap().contains("“café” — €50"));
    call_tool(
        &hand,
        &rw,
        "Edit",
        json!({
            "path": "notes_cp1252.txt",
            "old_string": "€50",
            "new_string": "€75"
        }),
    )
    .await
    .unwrap();
    let expected_cp1252 = b"Quote: \x93caf\xe9\x94 \x97 \x8075\r\n";
    assert_eq!(fs::read(&cp1252_path).unwrap(), expected_cp1252);

    call_tool(
        &hand,
        &rw,
        "Rename",
        json!({
            "from": "notes_cp1252.txt",
            "to": "notes_cp1252_renamed.txt"
        }),
    )
    .await
    .unwrap();
    assert!(!cp1252_path.exists());
    assert_eq!(
        fs::read(d.path().join("notes_cp1252_renamed.txt")).unwrap(),
        expected_cp1252
    );
}

static ENV_FALLBACK_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct ScopedFallbackEnvGuard {
    _lock: std::sync::MutexGuard<'static, ()>,
    prev: Option<String>,
}

impl ScopedFallbackEnvGuard {
    fn set(val: &str) -> Self {
        let lock = ENV_FALLBACK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let prev = std::env::var("REACH_FALLBACK_ENCODING").ok();
        // SAFETY: serialized across all tests in this binary via `ENV_FALLBACK_LOCK`.
        unsafe {
            std::env::set_var("REACH_FALLBACK_ENCODING", val);
        }
        Self { _lock: lock, prev }
    }

    fn update(&self, val: &str) {
        // SAFETY: serialized via `_lock`.
        unsafe {
            std::env::set_var("REACH_FALLBACK_ENCODING", val);
        }
    }
}

impl Drop for ScopedFallbackEnvGuard {
    fn drop(&mut self) {
        // SAFETY: serialized via `_lock`.
        unsafe {
            match &self.prev {
                Some(v) => std::env::set_var("REACH_FALLBACK_ENCODING", v),
                None => std::env::remove_var("REACH_FALLBACK_ENCODING"),
            }
        }
    }
}

#[cfg(windows)]
#[tokio::test]
async fn w2d_windows_native_gbk_cp936_and_shift_jis_cp932_lossless_roundtrip() {
    let d = tempfile::tempdir().unwrap();
    let hand = open_test_hand(d.path());
    let rw = make_principal(d.path(), "dev", &["*"]);

    // Explicit `REACH_FALLBACK_ENCODING=gbk` (CP936): "中文测试 = 1\r\n状态 = 旧\r\n"
    // GBK bytes: 中(D6 D0) 文(CE C4) 测(B2 E2) 试(CA D4) ` = 1\r\n` 状(D7 B4) 态(CC AC) ` = ` 旧(BE C9) `\r\n`
    let gbk_orig: &[u8] =
        b"\xd6\xd0\xce\xc4\xb2\xe2\xca\xd4 = 1\r\n\xd7\xb4\xcc\xac = \xbe\xc9\r\n";
    let gbk_path = d.path().join("legacy_gbk.txt");
    fs::write(&gbk_path, gbk_orig).unwrap();

    let env_guard = ScopedFallbackEnvGuard::set("gbk");
    let r_gbk_meta = call_tool(
        &hand,
        &rw,
        "Read",
        json!({ "path": "legacy_gbk.txt", "metadata_only": true }),
    )
    .await
    .unwrap();
    assert_eq!(r_gbk_meta["encoding"], "gbk");
    let r_gbk = call_tool(&hand, &rw, "Read", json!({ "path": "legacy_gbk.txt" }))
        .await
        .unwrap();
    assert!(r_gbk["text"].as_str().unwrap().contains("中文测试 = 1"));
    call_tool(
        &hand,
        &rw,
        "Edit",
        json!({
            "path": "legacy_gbk.txt",
            "old_string": "状态 = 旧",
            "new_string": "状态 = 新"
        }),
    )
    .await
    .unwrap();
    // 新 in GBK = D0 C2
    let gbk_expected: &[u8] =
        b"\xd6\xd0\xce\xc4\xb2\xe2\xca\xd4 = 1\r\n\xd7\xb4\xcc\xac = \xd0\xc2\r\n";
    assert_eq!(fs::read(&gbk_path).unwrap(), gbk_expected);

    // GBK fail-closed on unmappable emoji (`🚀`) and truncated trailing lead byte (`0xD6`)
    assert!(
        call_tool(
            &hand,
            &rw,
            "Edit",
            json!({
                "path": "legacy_gbk.txt",
                "old_string": "状态 = 新",
                "new_string": "状态 = 🚀"
            }),
        )
        .await
        .is_err()
    );
    assert_eq!(fs::read(&gbk_path).unwrap(), gbk_expected);
    let trunc_gbk = d.path().join("trunc_gbk.txt");
    fs::write(&trunc_gbk, b"\xd6\xd0\xd6").unwrap();
    assert!(
        call_tool(
            &hand,
            &rw,
            "Edit",
            json!({
                "path": "trunc_gbk.txt",
                "old_string": "中",
                "new_string": "文",
                "expected_sha256": sha256_hex(b"\xd6\xd0\xd6")
            }),
        )
        .await
        .is_err()
    );

    // Verify Grep through WorkspaceCache finds Chinese text inside the real GBK (CP936) file
    let gbk_grep = call_tool(&hand, &rw, "Grep", json!({ "pattern": "状态 = 新" }))
        .await
        .unwrap();
    let gbk_matches = gbk_grep["matches"].as_array().expect("gbk grep matches");
    assert!(
        gbk_matches
            .iter()
            .any(|m| m["path"].as_str() == Some("legacy_gbk.txt")),
        "WorkspaceCache + Grep must match real GBK file: {gbk_grep}"
    );

    // Shift-JIS (CP932): "日本語 = 1\r\n" -> 日(93 FA) 本(96 7B) 語(8C EA)
    env_guard.update("shift_jis");
    let sjis_orig: &[u8] = b"\x93\xfa\x96\x7b\x8c\xea = 1\r\n";
    let sjis_path = d.path().join("legacy_sjis.txt");
    fs::write(&sjis_path, sjis_orig).unwrap();
    let r_sjis_meta = call_tool(
        &hand,
        &rw,
        "Read",
        json!({ "path": "legacy_sjis.txt", "metadata_only": true }),
    )
    .await
    .unwrap();
    assert_eq!(r_sjis_meta["encoding"], "shift_jis");
    let _ = call_tool(&hand, &rw, "Read", json!({ "path": "legacy_sjis.txt" }))
        .await
        .unwrap();
    call_tool(
        &hand,
        &rw,
        "Edit",
        json!({
            "path": "legacy_sjis.txt",
            "old_string": "日本語 = 1",
            "new_string": "日本語 = 2"
        }),
    )
    .await
    .unwrap();
    assert_eq!(
        fs::read(&sjis_path).unwrap(),
        b"\x93\xfa\x96\x7b\x8c\xea = 2\r\n"
    );
    drop(env_guard);
}

#[tokio::test]
async fn w2d_encoding_negative_cases_fail_closed_and_write_only_scrubs_secrets() {
    let _env_guard = ScopedFallbackEnvGuard::set("windows-1252");
    let d = tempfile::tempdir().unwrap();
    let hand = open_test_hand(d.path());
    let rw = make_principal(d.path(), "dev", &["*"]);
    let write_only = make_principal(d.path(), "blind-writer", &["write"]);

    let secret_marker = "ULTRA_SECRET_VAULT_KEY_88412";
    let cases: &[(&str, Vec<u8>)] = &[
        // 1. Binary with NUL byte
        (
            "binary_nul.bin",
            format!("{secret_marker}\0trailing\n").into_bytes(),
        ),
        // 2. ELF header
        (
            "elf_header.bin",
            [
                b"\x7fELF\x02\x01\x01\x00".as_slice(),
                secret_marker.as_bytes(),
            ]
            .concat(),
        ),
        // 3. Odd-length UTF-16LE BOM
        ("odd_utf16.txt", vec![0xFF, 0xFE, b'A', 0x00, b'B']),
        // 4. Unpaired high surrogate UTF-16LE BOM
        ("surrogate_utf16.txt", vec![0xFF, 0xFE, 0x00, 0xD8]),
        // 5. Truncated multi-byte UTF-8 tail (`🍎` = F0 9F 8D 8E truncated to F0 9F 8D:
        //    invalid in UTF-8, explicit/auto CP1252, GBK/GB18030, Shift-JIS, EUC-KR, and Big5!)
        (
            "truncated_utf8.txt",
            [secret_marker.as_bytes(), b" \xf0\x9f\x8d"].concat(),
        ),
        // 6. Mixed valid UTF-8 + undefined CP1252 byte `0x81`
        (
            "mixed_corrupt.txt",
            [secret_marker.as_bytes(), " 中文 ".as_bytes(), b"\x81\n"].concat(),
        ),
    ];

    for (name, raw) in cases {
        let p = d.path().join(name);
        fs::write(&p, raw).unwrap();
        let sha = sha256_hex(raw);

        // Both `rw` and `write_only` (`!can_read`) must fail closed with `unsupported_encoding`
        // AND `write_only` error must NEVER leak `secret_marker`, SHA-256, or line counts!
        for principal in [&rw, &write_only] {
            let err_val = call_tool(
                &hand,
                principal,
                "Edit",
                json!({
                    "path": name,
                    "old_string": "A",
                    "new_string": "B",
                    "expected_sha256": sha
                }),
            )
            .await
            .expect_err(&format!("{name} must fail closed"));
            let dumped = serde_json::to_string(&err_val).unwrap();
            assert!(
                dumped.contains("unsupported_encoding"),
                "expected unsupported_encoding for {name}, got {dumped}"
            );
            assert!(
                !dumped.contains(secret_marker) && !dumped.contains(&sha[..12]),
                "error leaked secret or hash for {name}: {dumped}"
            );
        }
        assert_eq!(
            &fs::read(&p).unwrap(),
            raw,
            "disk bytes for {name} must remain 100% untouched"
        );
    }

    // Unmappable character (`🚀`) in a valid Windows-1252 file under `!can_read` write-only mode:
    // must fail closed without modifying disk AND without leaking file contents!
    let cp_secret_path = d.path().join("secret_cp1252.txt");
    let cp_secret_bytes = [secret_marker.as_bytes(), b" \x93caf\xe9\x94\r\n"].concat();
    fs::write(&cp_secret_path, &cp_secret_bytes).unwrap();
    let cp_sha = sha256_hex(&cp_secret_bytes);

    let wo_unmappable = call_tool(
        &hand,
        &write_only,
        "Edit",
        json!({
            "path": "secret_cp1252.txt",
            "old_string": "café",
            "new_string": "café 🚀",
            "expected_sha256": cp_sha
        }),
    )
    .await
    .expect_err("unmappable char must fail closed");
    let wo_str = serde_json::to_string(&wo_unmappable).unwrap();
    assert!(wo_str.contains("unsupported_encoding"), "{wo_str}");
    assert!(
        !wo_str.contains(secret_marker) && !wo_str.contains("café"),
        "write-only error must not leak target content: {wo_str}"
    );
    assert_eq!(fs::read(&cp_secret_path).unwrap(), cp_secret_bytes);

    // Also test write-only `Conflict` (non-matching `old_string`) on a valid UTF-16LE file:
    // `scrub_write_only_error` must scrub `Closest context` so `secret_marker` never leaks!
    let utf16_secret_path = d.path().join("secret_utf16.txt");
    let mut utf16_secret_bytes = vec![0xFF, 0xFE];
    for u in format!("{secret_marker}\nvisible_line = 1\n").encode_utf16() {
        utf16_secret_bytes.extend_from_slice(&u.to_le_bytes());
    }
    fs::write(&utf16_secret_path, &utf16_secret_bytes).unwrap();
    let utf16_sha = sha256_hex(&utf16_secret_bytes);

    let wo_conflict = call_tool(
        &hand,
        &write_only,
        "Edit",
        json!({
            "path": "secret_utf16.txt",
            "old_string": "ULTRA_SECRET_VAULT_KEY_WRONG",
            "new_string": "patched",
            "expected_sha256": utf16_sha
        }),
    )
    .await
    .expect_err("mismatch must fail");
    let wo_conflict_str = serde_json::to_string(&wo_conflict).unwrap();
    assert!(
        !wo_conflict_str.contains(secret_marker) && !wo_conflict_str.contains("visible_line"),
        "write-only conflict on UTF-16 must never leak recovery snippet: {wo_conflict_str}"
    );
}

#[tokio::test]
async fn w2d_grep_searches_non_utf8_files_skips_binary_and_flags_lossy_decode() {
    let _env_guard = ScopedFallbackEnvGuard::set("windows-1252");
    let d = tempfile::tempdir().unwrap();
    let hand = open_test_hand(d.path());
    let rw = make_principal(d.path(), "dev", &["*"]);

    // 1. UTF-16LE with BOM
    let mut utf16_bytes = vec![0xFF, 0xFE];
    for u in "header\nTARGET_NEEDLE_ALPHA = 123\nfooter\n".encode_utf16() {
        utf16_bytes.extend_from_slice(&u.to_le_bytes());
    }
    fs::write(d.path().join("a_utf16.txt"), &utf16_bytes).unwrap();

    // 2. Windows-1252 clean lossless file
    fs::write(
        d.path().join("b_cp1252.txt"),
        b"note: \x93TARGET_NEEDLE_ALPHA\x94 \x8099\n",
    )
    .unwrap();

    // 3. Lossy non-UTF-8 text file (contains undefined CP1252 byte `0x81` alongside text, zero NULs)
    fs::write(
        d.path().join("c_lossy.txt"),
        b"prefix \x81 TARGET_NEEDLE_ALPHA suffix\n",
    )
    .unwrap();

    // 4. True binary file with NUL bytes containing the ASCII needle -> MUST be skipped!
    fs::write(
        d.path().join("d_binary.bin"),
        b"\x7fELF\x00\x01TARGET_NEEDLE_ALPHA\x00\n",
    )
    .unwrap();

    let res = call_tool(
        &hand,
        &rw,
        "Grep",
        json!({
            "pattern": "TARGET_NEEDLE_ALPHA"
        }),
    )
    .await
    .unwrap();

    let matches = res["matches"].as_array().expect("matches array");
    let paths: Vec<&str> = matches.iter().filter_map(|m| m["path"].as_str()).collect();
    assert_eq!(
        paths,
        vec!["a_utf16.txt", "b_cp1252.txt", "c_lossy.txt"],
        "binary file must be skipped while UTF-16, CP1252, and lossy text match: {res}"
    );
    assert!(
        res["skipped"].as_u64().unwrap_or(0) >= 1,
        "binary file should increment skipped count: {res}"
    );

    // Lossless UTF-16 and CP1252 matches must NOT carry a lossy warning, whereas `c_lossy.txt` MUST!
    let utf16_m = &matches[0];
    assert_eq!(utf16_m["line"], 2);
    assert!(utf16_m["enclosing_symbol"].is_null(), "{utf16_m}");

    let cp1252_m = &matches[1];
    assert!(
        cp1252_m["text"]
            .as_str()
            .unwrap()
            .contains("“TARGET_NEEDLE_ALPHA” €99"),
        "{cp1252_m}"
    );
    assert!(cp1252_m["enclosing_symbol"].is_null(), "{cp1252_m}");

    let lossy_m = &matches[2];
    assert_eq!(
        lossy_m["enclosing_symbol"].as_str(),
        Some("lossy decode"),
        "lossy fallback decode must attach non-fatal warning marker: {lossy_m}"
    );
}

#[tokio::test]
async fn w2d_pty_proc_send_wait_for_regex_ignores_pre_existing_screen_prompt_and_edge_cases() {
    let d = tempfile::tempdir().unwrap();
    let mgr = Terminals::open(d.path()).unwrap();

    // 1. PTY mode (`pty: true`): child prints `REPL> ` BEFORE reading input, then sleeps 180ms
    // after receiving `ping` before printing `PONG_PTY\nREPL> `.
    // `proc_send(..., wait_for="/REPL>\\s*$/")` MUST NOT false-match the pre-send PTY screen!
    let py_pty_repl = r#"
import sys, time
sys.stdout.write("BOOT_BANNER\nREPL> ")
sys.stdout.flush()
line = sys.stdin.readline()
time.sleep(0.18)
sys.stdout.write("PONG_PTY:" + line.strip() + "\nREPL> ")
sys.stdout.flush()
time.sleep(1.0)
"#;
    let rec_pty = mgr
        .create(
            "alice",
            d.path(),
            serde_json::from_value(json!({
                "argv": [python_bin(), "-u", "-c", py_pty_repl],
                "pty": true
            }))
            .unwrap(),
        )
        .unwrap();
    let pty_id = rec_pty.proc_id();
    let boot_rr = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: pty_id.clone(),
                wait_for: Some("/REPL>\\s*$/".into()),
                wait_ms: reach_core::types::Number::new(4_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let boot_screen = boot_rr
        .screen
        .as_ref()
        .map(|sc| sc.lines.join("\n"))
        .unwrap_or_default();
    assert!(
        boot_screen.contains("REPL>"),
        "pre-send PTY screen must already display REPL>: {boot_screen:?}"
    );

    let t_send = Instant::now();
    let send_res = mgr
        .send(
            "alice",
            serde_json::from_value(json!({
                "id": pty_id,
                "text": "ping_cmd\n",
                "wait_for": "/REPL>\\s*$/",
                "wait_ms": 4_000
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        t_send.elapsed() >= Duration::from_millis(120),
        "PTY proc_send wait_for must NOT match pre-send screen prompt immediately: {:?}",
        t_send.elapsed()
    );
    let post_text = format!(
        "{}\n{}",
        send_res
            .screen
            .as_ref()
            .map(|sc| sc.lines.join("\n"))
            .unwrap_or_default(),
        send_res
            .stream
            .as_ref()
            .and_then(|st| st.text.as_deref())
            .unwrap_or("")
    );
    assert!(
        post_text.contains("PONG_PTY:ping_cmd"),
        "PTY proc_send must wait until new PONG_PTY + new REPL> prompt arrive: {post_text:?}"
    );
    let _ = mgr
        .send(
            "alice",
            serde_json::from_value(json!({ "id": pty_id, "close": true })).unwrap(),
        )
        .await
        .unwrap();

    // 2. `@exit` on an ALREADY-EXITED process must return immediately (< 400ms) with full output.
    let rec_done = mgr
        .create(
            "alice",
            d.path(),
            serde_json::from_value(json!({
                "argv": [python_bin(), "-c", "import sys; sys.stdout.write('DONE_FAST\\n'); sys.exit(23)"],
                "pty": false
            }))
            .unwrap(),
        )
        .unwrap();
    let done_id = rec_done.proc_id();
    // Wait until exited first
    for _ in 0..40 {
        let poll = mgr
            .read(
                "alice",
                ProcReadArgs {
                    id: done_id.clone(),
                    cursor: Some(0),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        if poll.state == State::Exited {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let t_already = Instant::now();
    let rr_already = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: done_id,
                cursor: Some(0),
                wait_for: Some("@exit".into()),
                wait_ms: reach_core::types::Number::new(4_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(t_already.elapsed() < Duration::from_millis(400));
    assert_eq!(rr_already.state, State::Exited);
    assert_eq!(rr_already.exit_code, Some(23));
    assert!(
        rr_already
            .stream
            .as_ref()
            .and_then(|s| s.text.as_deref())
            .unwrap_or("")
            .contains("DONE_FAST")
    );

    // 3. `/m` + CRLF `^`/`$`, escaped slashes `/\/api\/v1\/ok/i`, literal Unix path `/tmp/foo/i`,
    //    and `> 16 KiB` multiline window non-match boundary.
    let py_edges = r#"
import sys, time
sys.stdout.write("noise\r\nROUTE /API/V1/OK\r\nANCHOR_LINE\r\n")
sys.stdout.flush()
time.sleep(0.20)
sys.stdout.write("tmp/foo should_not_match_literal_path\n")
sys.stdout.flush()
time.sleep(0.20)
sys.stdout.write("mounted /tmp/foo/i ready\n")
sys.stdout.flush()
sys.stdout.write("BEGIN_BIG\n" + ("x" * 18500) + "\nEND_BIG\n")
sys.stdout.flush()
"#;
    let rec_edges = mgr
        .create(
            "alice",
            d.path(),
            serde_json::from_value(json!({
                "argv": [python_bin(), "-u", "-c", py_edges],
                "pty": false
            }))
            .unwrap(),
        )
        .unwrap();
    let edges_id = rec_edges.proc_id();
    let rr_esc = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: edges_id.clone(),
                cursor: Some(0),
                wait_for: Some(r"/^ROUTE \/api\/v1\/ok$/im".into()),
                wait_ms: reach_core::types::Number::new(3_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(
        rr_esc
            .stream
            .as_ref()
            .and_then(|s| s.text.as_deref())
            .unwrap_or("")
            .contains("ANCHOR_LINE")
    );

    // Literal path `/tmp/foo/i` must wait for actual `/tmp/foo/i`, NOT match `tmp/foo`!
    let rr_lit_path = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: edges_id.clone(),
                cursor: Some(0),
                wait_for: Some("/tmp/foo/i".into()),
                wait_ms: reach_core::types::Number::new(3_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(
        rr_lit_path
            .stream
            .as_ref()
            .and_then(|s| s.text.as_deref())
            .unwrap_or("")
            .contains("/tmp/foo/i ready")
    );

    // > 16 KiB span between BEGIN_BIG and END_BIG exceeds the 16 KiB multiline window without panicking.
    let rr_over_win = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: edges_id,
                cursor: Some(0),
                wait_for: Some("/BEGIN_BIG[\\s\\S]+END_BIG/".into()),
                wait_ms: reach_core::types::Number::new(200),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(rr_over_win.stream.is_some());
}

#[tokio::test]
async fn w2d_line_grace_64k_spill_exit_utf8_flush_and_direct_manage_close_on_desynced() {
    let d = tempfile::tempdir().unwrap();
    let mgr = Terminals::open(d.path()).unwrap();

    // 1. > 64 KiB stderr burst while stdout holds an open line + incomplete trailing UTF-8 at exit.
    let py_spill = r#"
import os, sys, time
os.write(1, b"OPEN_STDOUT:")
os.write(2, b"E" * 70000 + b"\n")
os.write(1, b"TAIL_UTF8:\xe4\xb8")
sys.exit(0)
"#;
    let rec = mgr
        .create(
            "alice",
            d.path(),
            serde_json::from_value(json!({
                "argv": [python_bin(), "-u", "-c", py_spill],
                "pty": false
            }))
            .unwrap(),
        )
        .unwrap();
    let pid = rec.proc_id();
    let rr = mgr
        .read(
            "alice",
            serde_json::from_value(json!({
                "id": pid,
                "wait_for": "@exit",
                "wait_ms": 4_000,
                "limit": 12_000
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rr.state, State::Exited);
    let mut txt = String::new();
    let mut cur = 0u64;
    loop {
        let page = mgr
            .read(
                "alice",
                serde_json::from_value(json!({
                    "id": pid,
                    "cursor": cur,
                    "limit": 12_000
                }))
                .unwrap(),
            )
            .await
            .unwrap();
        let st = page.stream.expect("stream page");
        if let Some(chunk) = st.text.as_deref() {
            txt.push_str(chunk);
        }
        if st.next_cursor >= st.end_cursor {
            break;
        }
        cur = st.next_cursor;
    }
    assert!(txt.contains("OPEN_STDOUT:"));
    assert_eq!(
        txt.matches('E').count(),
        70_001, // 1 in "OPEN_STDOUT:" + 70_000 in stderr burst
        "zero bytes lost across 64 KiB spill"
    );
    assert!(
        txt.contains("TAIL_UTF8:\u{FFFD}"),
        "incomplete UTF-8 at process exit must flush cleanly without hanging: tail={:?}",
        &txt[txt.len().saturating_sub(32)..]
    );

    // 2. Direct `Terminals::close` (`proc_manage` kill/close) on an active `stdin_desynced` session
    //    must terminate cleanly in < 1s without hanging on the input worker!
    let rec_desync = mgr
        .create(
            "alice",
            d.path(),
            serde_json::from_value(json!({
                "argv": [python_bin(), "-u", "-c", "import sys, time; sys.stdout.write('RDY\\n'); sys.stdout.flush(); time.sleep(30)"],
                "pty": false
            }))
            .unwrap(),
        )
        .unwrap();
    let did = rec_desync.proc_id();
    let _ = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: did.clone(),
                wait_for: Some("RDY".into()),
                wait_ms: reach_core::types::Number::new(3_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    mgr.set_session_stdin_stall_ms("alice", &did, 80).unwrap();
    let chunk = "Z".repeat(8 * 1024);
    for _ in 0..32 {
        let r = mgr
            .send(
                "alice",
                serde_json::from_value(json!({ "id": did, "text": chunk })).unwrap(),
            )
            .await
            .unwrap();
        if matches!(r.delivery, Some(Delivery::Unknown)) {
            break;
        }
    }
    assert!(mgr.session_stdin_desynced("alice", &did).unwrap().is_some());

    let t_close = Instant::now();
    let target_uuid = mgr.resolve_owned("alice", &did).unwrap();
    let closed_rec = mgr.close("alice", target_uuid).unwrap();
    assert!(
        t_close.elapsed() < Duration::from_secs(1),
        "mgr.close() on stdin_desynced session must finish in < 1s, took {:?}",
        t_close.elapsed()
    );
    assert_eq!(closed_rec.state, State::Closed);
}

#[tokio::test]
async fn w2d_large_non_utf8_streaming_read_since_sha_staged_draft_and_grep_symbols() {
    let env_guard = ScopedFallbackEnvGuard::set("windows-1252");
    let d = tempfile::tempdir().unwrap();
    let hand = open_test_hand(d.path());
    let rw = make_principal(d.path(), "dev", &["*"]);
    let write_only = make_principal(d.path(), "blind-writer", &["write"]);

    // ------------------------------------------------------------------------
    // 1. > 1 MiB (`large_stream.rs`) UTF-16LE BOM & CP1252 streaming Read + slices + OCC Edit
    // ------------------------------------------------------------------------
    let mut big_utf16 = vec![0xFF, 0xFE];
    let total_utf16_lines = 18_000usize;
    for i in 1..=total_utf16_lines {
        let line = format!("UTF16_LINE_{i:05} = café_{i:05}_padding_0123456789\r\n");
        for u in line.encode_utf16() {
            big_utf16.extend_from_slice(&u.to_le_bytes());
        }
    }
    assert!(
        big_utf16.len() > 1_200_000,
        "must exceed 1 MiB to exercise large_stream.rs: {}",
        big_utf16.len()
    );
    let big_utf16_path = d.path().join("huge_utf16le.txt");
    fs::write(&big_utf16_path, &big_utf16).unwrap();
    let big_utf16_sha = sha256_hex(&big_utf16);

    let r_meta = call_tool(
        &hand,
        &rw,
        "Read",
        json!({ "path": "huge_utf16le.txt", "metadata_only": true }),
    )
    .await
    .unwrap();
    assert_eq!(r_meta["encoding"], "utf16_le_bom");
    assert_eq!(r_meta["total_lines"], total_utf16_lines);
    assert!(big_utf16_sha.starts_with(r_meta["sha256"].as_str().unwrap()));

    let r_slice = call_tool(
        &hand,
        &rw,
        "Read",
        json!({ "path": "huge_utf16le.txt", "start_line": 1000, "end_line": 1002 }),
    )
    .await
    .unwrap();
    let slice_txt = r_slice["text"].as_str().unwrap();
    assert!(slice_txt.contains("UTF16_LINE_01000 = café_01000"));
    assert!(slice_txt.contains("UTF16_LINE_01002 = café_01002"));
    assert!(!slice_txt.contains('\u{FFFD}'));
    assert!(big_utf16_sha.starts_with(r_slice["sha256"].as_str().unwrap()));

    let r_tail = call_tool(
        &hand,
        &rw,
        "Read",
        json!({ "path": "huge_utf16le.txt", "tail": 3 }),
    )
    .await
    .unwrap();
    assert!(
        r_tail["text"]
            .as_str()
            .unwrap()
            .contains(&format!("UTF16_LINE_{total_utf16_lines:05}"))
    );

    // Implicit OCC seeded by > 1 MiB streaming Read must allow direct Edit preserving UTF-16LE BOM!
    call_tool(
        &hand,
        &rw,
        "Edit",
        json!({
            "path": "huge_utf16le.txt",
            "old_string": "UTF16_LINE_01001 = café_01001_padding_0123456789",
            "new_string": "UTF16_LINE_01001 = PATCHED_LARGE_UTF16"
        }),
    )
    .await
    .unwrap();
    let edited_big_utf16 = fs::read(&big_utf16_path).unwrap();
    assert!(edited_big_utf16.starts_with(b"\xFF\xFE"));
    assert_ne!(edited_big_utf16, big_utf16);

    // > 1 MiB CP1252 streaming Read
    let mut big_cp1252 = Vec::with_capacity(1_200_000);
    for i in 1..=26_000usize {
        big_cp1252.extend_from_slice(format!("CP1252_{i:05} = ",).as_bytes());
        big_cp1252.extend_from_slice(b"\x93caf\xe9 \x80100\x94 padding_abcdef012345\n");
    }
    assert!(big_cp1252.len() > 1_150_000);
    let big_cp_path = d.path().join("huge_cp1252.txt");
    fs::write(&big_cp_path, &big_cp1252).unwrap();
    let big_cp_sha = sha256_hex(&big_cp1252);
    let r_cp_tail = call_tool(
        &hand,
        &rw,
        "Read",
        json!({ "path": "huge_cp1252.txt", "tail": 2 }),
    )
    .await
    .unwrap();
    assert_eq!(r_cp_tail["encoding"], "windows1252");
    assert!(r_cp_tail["text"].as_str().unwrap().contains("“café €100”"));
    assert!(big_cp_sha.starts_with(r_cp_tail["sha256"].as_str().unwrap()));

    // ------------------------------------------------------------------------
    // 2. `since_sha256` & `auto_diff` on non-UTF-8 files + BOM-less UTF-16BE roundtrip
    // ------------------------------------------------------------------------
    let mut bomless_be = Vec::new();
    for u in "alpha = 1\nbeta = 2\ngamma = 3\n".encode_utf16() {
        bomless_be.extend_from_slice(&u.to_be_bytes());
    }
    let be_path = d.path().join("bomless_utf16be.txt");
    fs::write(&be_path, &bomless_be).unwrap();
    let r_be1 = call_tool(&hand, &rw, "Read", json!({ "path": "bomless_utf16be.txt" }))
        .await
        .unwrap();
    assert_eq!(r_be1["encoding"], "utf16_be");
    let be_sha1 = r_be1["sha256"].as_str().unwrap().to_owned();

    // `since_sha256` matching current hash -> `unchanged: true`
    let r_be_unch = call_tool(
        &hand,
        &rw,
        "Read",
        json!({ "path": "bomless_utf16be.txt", "since_sha256": be_sha1 }),
    )
    .await
    .unwrap();
    assert_eq!(r_be_unch["unchanged"], true);

    call_tool(
        &hand,
        &rw,
        "Edit",
        json!({
            "path": "bomless_utf16be.txt",
            "old_string": "beta = 2",
            "new_string": "beta = 200"
        }),
    )
    .await
    .unwrap();
    let mut expected_be = Vec::new();
    for u in "alpha = 1\nbeta = 200\ngamma = 3\n".encode_utf16() {
        expected_be.extend_from_slice(&u.to_be_bytes());
    }
    assert_eq!(fs::read(&be_path).unwrap(), expected_be);

    // After edit, `Read(since_sha256 = old_sha)` must NOT falsely report unchanged and must return clean text!
    let r_be_after = call_tool(
        &hand,
        &rw,
        "Read",
        json!({ "path": "bomless_utf16be.txt", "since_sha256": be_sha1 }),
    )
    .await
    .unwrap();
    assert!(r_be_after["unchanged"].is_null());
    assert!(r_be_after["text"].as_str().unwrap().contains("beta = 200"));
    assert_ne!(r_be_after["sha256"].as_str().unwrap(), be_sha1);

    // ------------------------------------------------------------------------
    // 3. Multi-hunk Staged Draft (`draft_id` + `patch`) & Same-File Batch Atomic Rollback on non-UTF-8
    // ------------------------------------------------------------------------
    let mut draft_utf16 = vec![0xFF, 0xFE];
    for u in "k1 = old1\r\nk2 = old2\r\nk3 = old3\r\n".encode_utf16() {
        draft_utf16.extend_from_slice(&u.to_le_bytes());
    }
    let draft_path = d.path().join("staged_utf16.ini");
    fs::write(&draft_path, &draft_utf16).unwrap();
    let _ = call_tool(&hand, &rw, "Read", json!({ "path": "staged_utf16.ini" }))
        .await
        .unwrap();

    // Hunk 0 matches, Hunk 1 fails -> must stage a 5-minute draft (`draft_id`)!
    let partial_err = call_tool(
        &hand,
        &rw,
        "Edit",
        json!({
            "path": "staged_utf16.ini",
            "edits": [
                { "old_string": "k1 = old1", "new_string": "k1 = new1" },
                { "old_string": "k2 = NONEXISTENT", "new_string": "k2 = new2" }
            ]
        }),
    )
    .await
    .expect_err("partial multi-hunk edit must fail and stage draft");
    assert_eq!(
        fs::read(&draft_path).unwrap(),
        draft_utf16,
        "staging a draft must not modify disk bytes yet"
    );
    let err_msg = partial_err["error"]["message"].as_str().unwrap_or("");
    let draft_marker = "draft_id=\"";
    let start_idx = err_msg
        .find(draft_marker)
        .unwrap_or_else(|| panic!("expected draft_id in staged error: {partial_err}"))
        + draft_marker.len();
    let end_idx = err_msg[start_idx..].find('"').unwrap() + start_idx;
    let draft_id = &err_msg[start_idx..end_idx];

    // Resume staged draft with corrected hunk 1 -> must commit exact UTF-16LE BOM + CRLF bytes!
    call_tool(
        &hand,
        &rw,
        "Edit",
        json!({
            "draft_id": draft_id,
            "patch": {
                "1": { "old_string": "k2 = old2", "new_string": "k2 = new2" }
            }
        }),
    )
    .await
    .unwrap();
    let mut expected_draft_utf16 = vec![0xFF, 0xFE];
    for u in "k1 = new1\r\nk2 = new2\r\nk3 = old3\r\n".encode_utf16() {
        expected_draft_utf16.extend_from_slice(&u.to_le_bytes());
    }
    assert_eq!(fs::read(&draft_path).unwrap(), expected_draft_utf16);

    // Same-file multi-step `files: [...]` on CP1252 where step 1 is valid and step 2 has unmappable `🚀`:
    // entire batch must roll back atomically (0 bytes modified on disk)!
    let cp_batch_orig = b"title = \x93Alpha\x94\nprice = \x8010\n";
    let cp_batch_path = d.path().join("batch_cp1252.txt");
    fs::write(&cp_batch_path, cp_batch_orig).unwrap();
    let _ = call_tool(&hand, &rw, "Read", json!({ "path": "batch_cp1252.txt" }))
        .await
        .unwrap();
    assert!(
        call_tool(
            &hand,
            &rw,
            "Edit",
            json!({
                "files": [
                    { "path": "batch_cp1252.txt", "old_string": "€10", "new_string": "€25" },
                    { "path": "batch_cp1252.txt", "old_string": "Alpha", "new_string": "Alpha 🚀" }
                ]
            }),
        )
        .await
        .is_err()
    );
    assert_eq!(
        fs::read(&cp_batch_path).unwrap(),
        cp_batch_orig,
        "failed step 2 must atomically prevent step 1 from touching disk"
    );

    // Write-only (`!can_read`) normal CP1252 `old_string` mismatch (`Conflict`) scrubbing check
    let secret_cp_msg = "TOP_SECRET_CP1252_TOKEN_991";
    let wo_cp_bytes = [secret_cp_msg.as_bytes(), b"\nitem = \x8055\n"].concat();
    let wo_cp_path = d.path().join("wo_cp1252.txt");
    fs::write(&wo_cp_path, &wo_cp_bytes).unwrap();
    let wo_cp_sha = sha256_hex(&wo_cp_bytes);
    let wo_cp_err = call_tool(
        &hand,
        &write_only,
        "Edit",
        json!({
            "path": "wo_cp1252.txt",
            "old_string": "item = €999",
            "new_string": "item = €0",
            "expected_sha256": wo_cp_sha
        }),
    )
    .await
    .expect_err("mismatch must fail");
    let wo_cp_dump = serde_json::to_string(&wo_cp_err).unwrap();
    assert!(
        !wo_cp_dump.contains(secret_cp_msg)
            && !wo_cp_dump.contains("€55")
            && !wo_cp_dump.contains(&wo_cp_sha[..8]),
        "write-only CP1252 conflict leaked content or hash: {wo_cp_dump}"
    );

    // ------------------------------------------------------------------------
    // 4. `REACH_FALLBACK_ENCODING` env override (`ibm866` roundtrip & `utf-8` strict disable)
    // ------------------------------------------------------------------------
    {
        // "Привет = 1\n" in IBM866: П(8F) р(E0) и(A8) в(A2) е(A5) т(E2)
        let ibm_orig = b"\x8f\xe0\xa8\xa2\xa5\xe2 = 1\n";
        let ibm_path = d.path().join("cyrillic_866.txt");
        fs::write(&ibm_path, ibm_orig).unwrap();

        env_guard.update("ibm866");
        let r_ibm = call_tool(&hand, &rw, "Read", json!({ "path": "cyrillic_866.txt" }))
            .await
            .unwrap();
        assert_eq!(r_ibm["encoding"], "ibm866");
        assert!(r_ibm["text"].as_str().unwrap().contains("Привет = 1"));
        call_tool(
            &hand,
            &rw,
            "Edit",
            json!({
                "path": "cyrillic_866.txt",
                "old_string": "Привет = 1",
                "new_string": "Привет = 2"
            }),
        )
        .await
        .unwrap();
        assert_eq!(
            fs::read(&ibm_path).unwrap(),
            b"\x8f\xe0\xa8\xa2\xa5\xe2 = 2\n"
        );

        // Setting `REACH_FALLBACK_ENCODING=utf-8` disables codepage fallback strictly on both Read and Edit!
        env_guard.update("utf-8");
        let disabled_read =
            call_tool(&hand, &rw, "Read", json!({ "path": "batch_cp1252.txt" })).await;
        match disabled_read {
            Err(e) => assert!(
                serde_json::to_string(&e)
                    .unwrap()
                    .contains("unsupported_encoding")
            ),
            Ok(v) => {
                assert!(
                    v.get("text").is_none() || v["text"].is_null(),
                    "REACH_FALLBACK_ENCODING=utf-8 must not decode CP1252 as text: {v}"
                );
                let dumped = serde_json::to_string(&v).unwrap();
                assert!(
                    dumped.contains("unsupported_encoding") || v["kind"] == "binary",
                    "expected unsupported_encoding failure in Read result: {v}"
                );
            }
        }
        assert!(
            call_tool(
                &hand,
                &rw,
                "Edit",
                json!({
                    "path": "batch_cp1252.txt",
                    "old_string": "Alpha",
                    "new_string": "Beta",
                    "expected_sha256": sha256_hex(cp_batch_orig)
                }),
            )
            .await
            .is_err(),
            "REACH_FALLBACK_ENCODING=utf-8 must reject non-UTF-8 CP1252 edits"
        );
        env_guard.update("windows-1252");
    }

    // ------------------------------------------------------------------------
    // 5. Grep nested subdirectory non-UTF-8, `files_only: true`, and AST symbols (+ lossy suffix)
    // ------------------------------------------------------------------------
    let sub_dir = d.path().join("nested_grep").join("sub");
    fs::create_dir_all(&sub_dir).unwrap();
    // Clean CP1252 Rust file in subdirectory
    fs::write(
        sub_dir.join("clean_cp1252.rs"),
        b"pub fn compute_euro_price() -> &'static str {\n    // \x93GREP_SYM_TARGET\x94 \x8042\n    \"ok\"\n}\n",
    )
    .unwrap();
    // Lossy non-UTF-8 Rust file in subdirectory (undefined CP1252 byte `0x81`)
    fs::write(
        sub_dir.join("lossy_cp1252.rs"),
        b"pub fn broken_legacy_fn() {\n    // \x81 GREP_SYM_TARGET\n}\n",
    )
    .unwrap();
    // Plain UTF-8 file in same directory (must NEVER get polluted by lossy warning)
    fs::write(
        sub_dir.join("plain_utf8.rs"),
        b"pub fn utf8_fn() {\n    // GREP_SYM_TARGET\n}\n",
    )
    .unwrap();

    let grep_files = call_tool(
        &hand,
        &rw,
        "Grep",
        json!({
            "path": "nested_grep",
            "pattern": "GREP_SYM_TARGET",
            "files_only": true
        }),
    )
    .await
    .unwrap();
    let file_list: Vec<&str> = grep_files["matches"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|m| m["path"].as_str())
        .collect();
    assert_eq!(
        file_list,
        vec![
            "nested_grep/sub/clean_cp1252.rs",
            "nested_grep/sub/lossy_cp1252.rs",
            "nested_grep/sub/plain_utf8.rs"
        ]
    );

    let grep_syms = call_tool(
        &hand,
        &rw,
        "Grep",
        json!({
            "path": "nested_grep",
            "pattern": "GREP_SYM_TARGET",
            "include_symbols": true
        }),
    )
    .await
    .unwrap();
    let sym_matches = grep_syms["matches"].as_array().unwrap();
    assert_eq!(sym_matches.len(), 3);
    let lossy_sym = sym_matches[1]["enclosing_symbol"].as_str().unwrap_or("");
    assert!(
        lossy_sym.contains("lossy decode"),
        "lossy file must carry lossy decode marker: {lossy_sym}"
    );
    #[cfg(feature = "ast")]
    {
        let clean_sym = sym_matches[0]["enclosing_symbol"].as_str().unwrap_or("");
        assert!(
            clean_sym.contains("compute_euro_price") && !clean_sym.contains("lossy decode"),
            "clean CP1252 Rust file must attach real AST symbol without lossy marker: {clean_sym}"
        );
        assert!(
            lossy_sym.contains("broken_legacy_fn") && lossy_sym.contains("[lossy decode]"),
            "lossy Rust file must preserve AST symbol AND append [lossy decode]: {lossy_sym}"
        );
        let utf8_sym = sym_matches[2]["enclosing_symbol"].as_str().unwrap_or("");
        assert!(
            utf8_sym.contains("utf8_fn") && !utf8_sym.contains("lossy decode"),
            "UTF-8 file must not be polluted by sibling lossy warning: {utf8_sym}"
        );
    }
}

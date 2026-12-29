// Adapted in part from QwinkleTee/fastsh (MIT License)
//! Wave 2 · W2-D comprehensive integration & adversarial regression suite:
//! - `P1-4` Terminal flow-control hardening (`wait_for`: `port:<N>`, `@exit`, `/pattern/ims`,
//!   `100ms LINE_GRACE`, split UTF-8 holdback, and `stdin_desynced` circuit breaker).
//! - `P1-6` Non-UTF-8 lossless encoding engine (`Read`, `Edit`, `Write`, `Rename`, `Grep`)
//!   and `!can_read` write-only secret scrubbing.

mod common;

use common::{
    HandFixture, LoopbackGate, PrincipalSpec, PythonProcBuilder, ScopedEnvGuard,
    TestWorkspaceBuilder, encode_utf16be, encode_utf16le, poll_until_async, python_bin,
    release_proc_gate, sha256_hex,
};
use reach_core::{
    auth::Principal,
    engine::Hand,
    error::Code,
    terminal::{Delivery, State, Terminals},
    types::{OutputEncoding, ProcReadArgs},
};
use serde_json::{Value, json};
#[track_caller]
fn poll_once_pending<'a, 'b, F: std::future::Future>(
    fut: &'a mut std::pin::Pin<&'b mut F>,
) -> impl std::future::Future<Output = ()> + 'a
where
    'b: 'a,
{
    let caller = std::panic::Location::caller();
    std::future::poll_fn(move |cx| {
        assert!(
            fut.as_mut().poll(cx).is_pending(),
            "expected future to remain Pending before gate release at {caller}"
        );
        std::task::Poll::Ready(())
    })
}

use std::{
    fs,
    net::{Ipv4Addr, Ipv6Addr, TcpListener},
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;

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

// ============================================================================
// 1. P1-4: `wait_for` (`port:<N>`, `@exit`, `/regex/ims`, literal compat)
// ============================================================================

#[tokio::test]
async fn w2d_wait_for_port_ipv4_ipv6_timeout_cancel_invalid_and_eaddrinuse_guard() {
    let d = tempfile::tempdir().unwrap();
    let mgr = Terminals::open(d.path()).unwrap();

    // 1a. Reject invalid port specs before any process side effect (parked on stdin EOF, zero sleep).
    // Reserve a bound-but-NON-listening loopback TCP socket in the child so no concurrent test/process
    // can claim the ephemeral port during 1b (`connect()` still gets ECONNREFUSED until closed).
    let park_proc = PythonProcBuilder::new()
        .raw_py(concat!(
            "s4 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n",
            "s4.bind(('127.0.0.1', 0))\n",
            "port = s4.getsockname()[1]\n",
            "s6 = None\n",
            "try:\n",
            "    s6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)\n",
            "    s6.bind(('::1', port))\n",
            "except OSError:\n",
            "    pass\n",
            "sys.stdout.buffer.write(f'RESERVED_PORT:{port}:END\\n'.encode('ascii'))\n",
            "sys.stdout.buffer.flush()\n",
        ))
        .park_until_stdin_eof()
        .into_proc_open_args(false);
    let rec_sleep = mgr.create("alice", d.path(), park_proc).unwrap();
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

    // 1b. Timeout and CancellationToken responsiveness when port never opens (non-listening reserved socket).
    let reserved_out = common::wait_proc_ready(&mgr, "alice", &sleep_id, ":END", 4_000).await;
    let unused_port: u16 = reserved_out
        .stream
        .as_ref()
        .and_then(|st| st.text.as_deref())
        .unwrap_or("")
        .lines()
        .find_map(|l| {
            l.trim()
                .strip_prefix("RESERVED_PORT:")
                .and_then(|s| s.strip_suffix(":END"))
        })
        .expect("RESERVED_PORT line")
        .parse()
        .expect("parse reserved port");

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
    let t_cancel = Instant::now();
    let cancel_fut = mgr.read_cancellable(
        "alice",
        ProcReadArgs {
            id: sleep_id.clone(),
            wait_for: Some(format!("port:{unused_port}")),
            wait_ms: reach_core::types::Number::new(5_000),
            ..Default::default()
        },
        Some(&ct),
    );
    tokio::pin!(cancel_fut);
    poll_once_pending(&mut cancel_fut).await;
    ct.cancel();
    let _ = cancel_fut.await.unwrap();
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

    // 1c. Delayed IPv4 listen matches promptly once child transitions bound socket -> listen(4)
    // (eliminates drop+rebind TOCTOU: child owns the bound ephemeral port before stdin fence!).
    let args_v4 = PythonProcBuilder::new()
        .raw_py(concat!(
            "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n",
            "s.bind(('127.0.0.1', 0))\n",
            "port_v4 = s.getsockname()[1]\n",
            "s6_guard = None\n",
            "try:\n",
            "    s6_guard = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)\n",
            "    s6_guard.bind(('::1', port_v4))\n",
            "except OSError:\n",
            "    pass\n",
            "sys.stdout.buffer.write(f'READY_V4:{port_v4}:END\\n'.encode('ascii'))\n",
            "sys.stdout.buffer.flush()\n",
        ))
        .wait_stdin_fence()
        .raw_py("s.listen(4)\n")
        .emit_ready("BOUND_V4")
        .park_until_stdin_eof()
        .into_proc_open_args(false);
    let rec_v4 = mgr.create("alice", d.path(), args_v4).unwrap();
    let id_v4 = rec_v4.proc_id();
    let ready_v4 = common::wait_proc_ready(&mgr, "alice", &id_v4, ":END", 4_000).await;
    let port_v4: u16 = ready_v4
        .stream
        .as_ref()
        .and_then(|st| st.text.as_deref())
        .unwrap_or("")
        .lines()
        .find_map(|l| {
            l.trim()
                .strip_prefix("READY_V4:")
                .and_then(|s| s.strip_suffix(":END"))
        })
        .expect("READY_V4:<port> line")
        .parse()
        .expect("parse port_v4");
    let v4_fut = mgr.read(
        "alice",
        ProcReadArgs {
            id: id_v4.clone(),
            wait_for: Some(format!("port:{port_v4}")),
            wait_ms: reach_core::types::Number::new(4_000),
            ..Default::default()
        },
    );
    tokio::pin!(v4_fut);
    // Deterministically prove `port:<N>` blocks while unbound before releasing the bind gate.
    poll_once_pending(&mut v4_fut).await;
    let t_v4 = Instant::now();
    release_proc_gate(&mgr, "alice", &id_v4, "BIND_V4").await;
    let rr_v4 = v4_fut.await.unwrap();
    assert!(
        t_v4.elapsed() < Duration::from_millis(1_800),
        "IPv4 port:<N> must return promptly after bind, took {:?}",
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

    // 1d. Delayed IPv6 `[::1]:port` listen (when IPv6 loopback is available on host; zero TOCTOU).
    if TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).is_ok() {
        let args_v6 = PythonProcBuilder::new()
            .raw_py(concat!(
                "s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)\n",
                "s.bind(('::1', 0))\n",
                "port_v6 = s.getsockname()[1]\n",
                "s4_guard = None\n",
                "try:\n",
                "    s4_guard = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n",
                "    s4_guard.bind(('127.0.0.1', port_v6))\n",
                "except OSError:\n",
                "    pass\n",
                "sys.stdout.buffer.write(f'READY_V6:{port_v6}:END\\n'.encode('ascii'))\n",
                "sys.stdout.buffer.flush()\n",
            ))
            .wait_stdin_fence()
            .raw_py("s.listen(4)\n")
            .park_until_stdin_eof()
            .into_proc_open_args(false);
        let rec_v6 = mgr.create("alice", d.path(), args_v6).unwrap();
        let id_v6 = rec_v6.proc_id();
        let ready_v6 = common::wait_proc_ready(&mgr, "alice", &id_v6, ":END", 4_000).await;
        let port_v6: u16 = ready_v6
            .stream
            .as_ref()
            .and_then(|st| st.text.as_deref())
            .unwrap_or("")
            .lines()
            .find_map(|l| {
                l.trim()
                    .strip_prefix("READY_V6:")
                    .and_then(|s| s.strip_suffix(":END"))
            })
            .expect("READY_V6:<port> line")
            .parse()
            .expect("parse port_v6");
        let v6_fut = mgr.read(
            "alice",
            ProcReadArgs {
                id: id_v6.clone(),
                wait_for: Some(format!("port:{port_v6}")),
                wait_ms: reach_core::types::Number::new(4_000),
                ..Default::default()
            },
        );
        tokio::pin!(v6_fut);
        poll_once_pending(&mut v6_fut).await;
        let t_v6 = Instant::now();
        release_proc_gate(&mgr, "alice", &id_v6, "BIND_V6").await;
        let rr_v6 = v6_fut.await.unwrap();
        assert!(
            t_v6.elapsed() < Duration::from_millis(1_800),
            "IPv6 port:<N> must return promptly after bind, took {:?}",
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
        let crash_v6 = PythonProcBuilder::new()
            .raw_py(&format!(
                "s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)\n\
                 try:\n\
                 \x20   s.bind(('::1', {ext_port_v6}))\n\
                 except OSError:\n\
                 \x20   os.write(2, b'EADDRINUSE_V6\\n')\n\
                 \x20   sys.exit(99)\n"
            ))
            .into_proc_open_args(false);
        let rec_cv6 = mgr.create("alice", d.path(), crash_v6).unwrap();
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
    let crash_v4 = PythonProcBuilder::new()
        .raw_py(&format!(
            "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n\
             try:\n\
             \x20   s.bind(('127.0.0.1', {ext_port}))\n\
             except OSError:\n\
             \x20   os.write(2, b'EADDRINUSE\\n')\n\
             \x20   sys.exit(98)\n"
        ))
        .into_proc_open_args(false);
    let rec_crash = mgr.create("alice", d.path(), crash_v4).unwrap();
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

    // Normal exit + output drain + early stdio close (> 150ms after stdio EOF!):
    // Child closes stdout/stderr immediately, parks on stdin until we confirm `@exit` stays
    // active past the 150ms post-EOF grace window, then exits 17 on gate release.
    let early_close = PythonProcBuilder::new()
        .write_stdout_bytes(b"FINAL_OUT\n")
        .raw_py("os.close(1)\nos.close(2)")
        .wait_stdin_fence()
        .exit(17)
        .into_proc_open_args(false);
    let rec = mgr.create("alice", d.path(), early_close).unwrap();
    let pid = rec.proc_id();
    common::poll_until_bool(
        Duration::from_secs(3),
        || {
            mgr.list("alice")
                .iter()
                .any(|r| r.terminal_id == rec.terminal_id && r.output_closed && r.state.active())
        },
        "expected stdout/stderr EOF while child remains active on stdin fence",
    );
    let still_alive = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: pid.clone(),
                cursor: Some(0),
                wait_for: Some("@exit".into()),
                wait_ms: reach_core::types::Number::new(180),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(
        still_alive.state.active(),
        "@exit must keep waiting past 150ms post-EOF grace while process is alive"
    );
    let exit_fut = mgr.read(
        "alice",
        ProcReadArgs {
            id: pid.clone(),
            cursor: Some(0),
            wait_for: Some("@exit".into()),
            wait_ms: reach_core::types::Number::new(4_000),
            ..Default::default()
        },
    );
    tokio::pin!(exit_fut);
    poll_once_pending(&mut exit_fut).await;
    release_proc_gate(&mgr, "alice", &pid, "EXIT_NOW").await;
    let rr = exit_fut.await.unwrap();
    assert_eq!(rr.state, State::Exited);
    assert_eq!(rr.exit_code, Some(17));
    assert_eq!(
        rr.stream.as_ref().and_then(|s| s.text.as_deref()),
        Some("FINAL_OUT\n")
    );

    // Timeout when process stays alive past `wait_ms` (zero `sleep(5)`: parks on stdin EOF).
    let long_args = PythonProcBuilder::new()
        .emit_ready("alive")
        .park_until_stdin_eof()
        .into_proc_open_args(false);
    let rec_long = mgr.create("alice", d.path(), long_args).unwrap();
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

    // Binary-safe cross-platform interactive REPL emitting ANSI prompts, CRLF multiline blocks > 8 KiB,
    // and overlapping boundary tokens.
    let repl_args = PythonProcBuilder::new()
        .raw_py(
            r#"
os.write(1, b"\x1b[32mREPL>\x1b[0m ")
while True:
    raw = sys.stdin.buffer.readline()
    if not raw:
        break
    cmd = raw.decode("utf-8", "replace").strip()
    if cmd == "slow_cmd":
        os.write(1, b"SLOW_ACK\r\n")
        _ = sys.stdin.buffer.readline()
        os.write(1, b"VALUE=42\r\n\x1b[1;32mREPL>\x1b[0m ")
    elif cmd == "multiline_10k":
        os.write(1, b"BEGIN_BLOCK\r\n")
        os.write(1, b"x" * 10240 + b"\r\nEND_BLOCK\r\n")
    elif cmd == "prep_overlap":
        os.write(1, b"PREFIX_ab")
    elif cmd == "finish_overlap":
        _ = sys.stdin.buffer.readline()
        os.write(1, b"a_DONE\n")
    elif cmd == "midline_anchor":
        os.write(1, b"z" * 3000 + b"ANCHOR_HIT")
        _ = sys.stdin.buffer.readline()
        os.write(1, b"\r\nANCHOR_HIT\r\n")
    elif cmd == "path_literal":
        os.write(1, b"shell=/bin/sh ready\n")
"#,
        )
        .into_proc_open_args(false);
    let rec = mgr.create("alice", d.path(), repl_args).unwrap();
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

    // `proc_send` with `/REPL>\s$/` MUST exclude the pre-send `REPL> ` prompt and wait for post-cmd `REPL> `!
    let slow_args: reach_core::types::ProcSendArgs = serde_json::from_value(json!({
        "id": pid,
        "text": "slow_cmd\n",
        "wait_for": r"/REPL>\s$/",
        "wait_ms": 3000
    }))
    .unwrap();
    let mgr_slow = mgr.clone();
    let slow_task = tokio::spawn(async move { mgr_slow.send("alice", slow_args).await.unwrap() });
    poll_until_async(
        Duration::from_secs(3),
        || {
            let mgr = &mgr;
            let pid = pid.clone();
            async move {
                let snap = mgr
                    .read(
                        "alice",
                        ProcReadArgs {
                            id: pid,
                            cursor: Some(0),
                            ..Default::default()
                        },
                    )
                    .await
                    .unwrap();
                snap.stream
                    .as_ref()
                    .and_then(|s| s.text.as_deref())
                    .filter(|txt| txt.contains("SLOW_ACK"))
                    .map(|_| ())
            }
        },
        || "expected child to acknowledge slow_cmd while proc_send remains waiting".to_owned(),
    )
    .await;
    assert!(
        !slow_task.is_finished(),
        "proc_send wait_for must NOT false-match pre-send REPL> prompt before gate release"
    );
    release_proc_gate(&mgr, "alice", &pid, "RELEASE_SLOW").await;
    let sr = slow_task.await.unwrap();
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
    let ov_args: reach_core::types::ProcSendArgs = serde_json::from_value(json!({
        "id": pid,
        "text": "finish_overlap\n",
        "wait_for": "/aba/",
        "wait_ms": 3000
    }))
    .unwrap();
    let mgr_ov = mgr.clone();
    let ov_task = tokio::spawn(async move { mgr_ov.send("alice", ov_args).await.unwrap() });
    tokio::task::yield_now().await;
    assert!(
        !ov_task.is_finished(),
        "overlapping /aba/ must remain waiting until trailing `a_DONE` arrives"
    );
    release_proc_gate(&mgr, "alice", &pid, "RELEASE_OVERLAP").await;
    let ov = ov_task.await.unwrap();
    assert!(
        ov.stream
            .as_ref()
            .and_then(|s| s.text.as_deref())
            .unwrap_or("")
            .contains("a_DONE")
    );

    // Mid-line `^` guard: 3000 `'z'` bytes + `"ANCHOR_HIT"` mid-line must NOT match `/^ANCHOR_HIT$/`
    let pre_anchor_cursor = ov.stream.as_ref().map(|s| s.next_cursor).unwrap_or(0);
    let anc_args: reach_core::types::ProcSendArgs = serde_json::from_value(json!({
        "id": pid,
        "text": "midline_anchor\n",
        "wait_for": "/^ANCHOR_HIT$/",
        "wait_ms": 3000
    }))
    .unwrap();
    let mgr_anc = mgr.clone();
    let anc_task = tokio::spawn(async move { mgr_anc.send("alice", anc_args).await.unwrap() });
    poll_until_async(
        Duration::from_secs(3),
        || {
            let mgr = &mgr;
            let pid = pid.clone();
            async move {
                let snap = mgr
                    .read(
                        "alice",
                        ProcReadArgs {
                            id: pid,
                            cursor: Some(pre_anchor_cursor),
                            limit: reach_core::types::Number::new(12_000),
                            ..Default::default()
                        },
                    )
                    .await
                    .unwrap();
                snap.stream
                    .as_ref()
                    .and_then(|s| s.text.as_deref())
                    .filter(|txt| txt.contains("ANCHOR_HIT"))
                    .map(|_| ())
            }
        },
        || "expected mid-line ANCHOR_HIT to flush before releasing newline-anchored hit".to_owned(),
    )
    .await;
    assert!(
        !anc_task.is_finished(),
        "mid-line window cut must NOT false-trigger `^` before newline-anchored ANCHOR_HIT arrives"
    );
    release_proc_gate(&mgr, "alice", &pid, "RELEASE_ANCHOR").await;
    let anc = anc_task.await.unwrap();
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

    // 2a. stdout writes `"hello "` -> 20ms later stderr writes `"WARN\n"` -> 20ms later stdout writes `"world\n"`
    let split_line_args = PythonProcBuilder::new()
        .write_stdout_bytes(b"hello ")
        .sleep_ms(20)
        .write_stderr_bytes(b"WARN\n")
        .sleep_ms(20)
        .write_stdout_bytes(b"world\n")
        .into_proc_open_args(false);
    let rec1 = mgr.create("alice", d.path(), split_line_args).unwrap();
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

    // 2b. Single-line prompt `">>> "` without newline + stderr notice after 15ms when stdout never
    // emits `\n`: both flush promptly after ~100ms LINE_GRACE while process parks on stdin EOF!
    let prompt_args = PythonProcBuilder::new()
        .write_stdout_bytes(b">>> ")
        .sleep_ms(15)
        .write_stderr_bytes(b"BG_NOTICE\n")
        .park_until_stdin_eof()
        .into_proc_open_args(false);
    let rec2 = mgr.create("alice", d.path(), prompt_args).unwrap();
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
    let burst_args = PythonProcBuilder::new()
        .raw_py(
            "for i in range(12):\n\
             \x20   os.write(1, f'OUT_{i:02d}_partA_'.encode())\n\
             \x20   os.write(2, f'ERR_{i:02d}\\n'.encode())\n\
             \x20   time.sleep(0.004)\n\
             \x20   os.write(1, b'partB\\n')\n",
        )
        .into_proc_open_args(false);
    let rec_burst = mgr.create("alice", d.path(), burst_args).unwrap();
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
    // timed-out `proc_read` while process is deterministically parked on `stdin.readline()` -> ZERO `U+FFFD`!
    let utf8_split_args = PythonProcBuilder::new()
        .write_stdout_bytes(b"CJK:\xe4")
        .wait_stdin_fence()
        .write_stdout_bytes(b"\xb8\xad!\n")
        .into_proc_open_args(false);
    let rec3 = mgr.create("alice", d.path(), utf8_split_args).unwrap();
    let id3 = rec3.proc_id();
    // Wait until ASCII prefix `"CJK:"` has entered the session buffer while `\xe4` sits at tail.
    let _ = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: id3.clone(),
                cursor: Some(0),
                wait_for: Some("CJK:".into()),
                wait_ms: reach_core::types::Number::new(3_000),
                encoding: OutputEncoding::Text,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let first_half = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: id3.clone(),
                cursor: Some(0),
                wait_for: Some("!".into()),
                wait_ms: reach_core::types::Number::new(40),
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
    assert_eq!(t_part1, "CJK:");
    assert!(
        !t_part1.contains('\u{FFFD}'),
        "split UTF-8 lead byte must be held back while live, got {t_part1:?}"
    );
    let next_cur = first_half.stream.as_ref().unwrap().next_cursor;
    // Deterministically release child to emit continuation bytes `\xb8\xad!\n` and exit!
    let _ = release_proc_gate(&mgr, "alice", &id3, "GO").await;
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

    // Out-of-band `LoopbackGate` replaces arbitrary `time.sleep(0.75)` + `time.sleep(2)`:
    // child parks with 0% CPU without reading `stdin` until parent deterministically releases `stall_gate`,
    // then drains `stdin` via `PeekNamedPipe` / `select` to prove ZERO spurious EOF occurred!
    let mut stall_gate = LoopbackGate::bind();
    let exit_gate = LoopbackGate::bind();
    let staller_args = PythonProcBuilder::new()
        .wait_loopback_gate(stall_gate.port(), Some("READY_STALL"))
        .drain_and_check_pipe_open()
        .wait_loopback_gate(exit_gate.port(), None)
        .into_proc_open_args(false);
    let rec = mgr.create("alice", d.path(), staller_args).unwrap();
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
    stall_gate.accept_and_hold();

    assert_eq!(mgr.session_stdin_desynced("alice", &pid).unwrap(), None);
    mgr.set_session_stdin_stall_ms("alice", &pid, 100).unwrap();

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
                wait_ms: reach_core::types::Number::new(40),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(t_conc_read.elapsed() < Duration::from_millis(800));
    assert!(conc_rr.state.active());

    // Deterministically release child from `stall_gate` so it drains pipe and verifies zero EOF!
    stall_gate.release();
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
    let _env_guard = ScopedEnvGuard::set("REACH_FALLBACK_ENCODING", "windows-1252");
    let fx = HandFixture::with_workspace(
        TestWorkspaceBuilder::new()
            .file_utf8_bom("utf8_bom.txt", "alpha = 1\r\nbeta = 2\r\n")
            .file_bytes("empty_utf16le.txt", b"\xFF\xFE".to_vec())
            .file_utf16le_bom("kanji_utf16le.txt", "漢字\r\n値=10\r\n")
            .file_utf16be_bom("config_utf16be.ini", "[section]\nmode = legacy\n")
            .file_utf16le_bomless("bomless_utf16le.txt", "key_one = 100\r\nkey_two = 200\r\n")
            .file_cp1252("notes_cp1252.txt", "Quote: “café” — €50\r\n")
            .build(),
    );
    let rw = fx.alice();

    // 4a. UTF-8 with BOM (`EF BB BF`) preserves BOM on Read + Edit
    let _ = fx
        .exec_ok(&rw, "Read", json!({ "path": "utf8_bom.txt" }))
        .await;
    let r_utf8_bom = fx
        .exec_ok(
            &rw,
            "Read",
            json!({ "path": "utf8_bom.txt", "metadata_only": true }),
        )
        .await;
    assert_eq!(r_utf8_bom["encoding"], "utf8_bom");
    fx.exec_ok(
        &rw,
        "Edit",
        json!({
            "path": "utf8_bom.txt",
            "old_string": "beta = 2",
            "new_string": "beta = 20"
        }),
    )
    .await;
    assert_eq!(
        fx.workspace.read_bytes("utf8_bom.txt"),
        b"\xEF\xBB\xBFalpha = 1\r\nbeta = 20\r\n"
    );

    // 4b. UTF-16LE BOM (`FF FE`), UTF-16BE BOM (`FE FF`), 2-byte empty BOM, NUL-free CJK (`漢字`),
    // and BOM-less UTF-16LE
    let r_empty_le = fx
        .exec_ok(
            &rw,
            "Read",
            json!({ "path": "empty_utf16le.txt", "metadata_only": true }),
        )
        .await;
    assert_eq!(r_empty_le["encoding"], "utf16_le_bom");
    assert_eq!(r_empty_le["total_lines"], 1);

    let cjk_le_bytes = fx.workspace.read_bytes("kanji_utf16le.txt");
    let r_cjk_meta = fx
        .exec_ok(
            &rw,
            "Read",
            json!({ "path": "kanji_utf16le.txt", "metadata_only": true }),
        )
        .await;
    assert_eq!(r_cjk_meta["encoding"], "utf16_le_bom");
    let r_cjk_le = fx
        .exec_ok(
            &rw,
            "Read",
            json!({ "path": "kanji_utf16le.txt", "raw": true }),
        )
        .await;
    assert!(sha256_hex(&cjk_le_bytes).starts_with(r_cjk_le["sha256"].as_str().unwrap()));
    assert_eq!(r_cjk_le["text"], "漢字\n値=10");

    // Multi-range read on UTF-16LE BOM (W2-C + W2-D integration)
    let r_cjk_multi = fx
        .exec_ok(&rw, "Read", json!({ "path": "kanji_utf16le.txt:1,2" }))
        .await;
    assert_eq!(r_cjk_multi["encoding"], "utf16_le_bom");
    assert!(r_cjk_multi["text"].as_str().unwrap().contains("1: 漢字"));
    assert!(r_cjk_multi["text"].as_str().unwrap().contains("2: 値=10"));

    // Edit omitting `expected_sha256` (verifies Read auto-seeded raw-byte OCC SHA-256!)
    fx.exec_ok(
        &rw,
        "Edit",
        json!({
            "path": "kanji_utf16le.txt",
            "old_string": "値=10",
            "new_string": "値=99"
        }),
    )
    .await;
    let mut expected_cjk_le = vec![0xFF, 0xFE];
    expected_cjk_le.extend_from_slice(&encode_utf16le("漢字\r\n値=99\r\n"));
    assert_eq!(
        fx.workspace.read_bytes("kanji_utf16le.txt"),
        expected_cjk_le
    );

    // UTF-16BE with BOM (`FE FF`)
    let r_be_meta = fx
        .exec_ok(
            &rw,
            "Read",
            json!({ "path": "config_utf16be.ini", "metadata_only": true }),
        )
        .await;
    assert_eq!(r_be_meta["encoding"], "utf16_be_bom");
    let _ = fx
        .exec_ok(&rw, "Read", json!({ "path": "config_utf16be.ini" }))
        .await;
    fx.exec_ok(
        &rw,
        "Edit",
        json!({
            "path": "config_utf16be.ini",
            "old_string": "mode = legacy",
            "new_string": "mode = modern"
        }),
    )
    .await;
    let mut expected_be = vec![0xFE, 0xFF];
    expected_be.extend_from_slice(&encode_utf16be("[section]\nmode = modern\n"));
    assert_eq!(fx.workspace.read_bytes("config_utf16be.ini"), expected_be);

    // BOM-less UTF-16LE
    let r_bomless_meta = fx
        .exec_ok(
            &rw,
            "Read",
            json!({ "path": "bomless_utf16le.txt", "metadata_only": true }),
        )
        .await;
    assert_eq!(r_bomless_meta["encoding"], "utf16_le");
    let _ = fx
        .exec_ok(&rw, "Read", json!({ "path": "bomless_utf16le.txt" }))
        .await;
    fx.exec_ok(
        &rw,
        "Edit",
        json!({
            "path": "bomless_utf16le.txt",
            "old_string": "key_two = 200",
            "new_string": "key_two = 250"
        }),
    )
    .await;
    assert_eq!(
        fx.workspace.read_bytes("bomless_utf16le.txt"),
        encode_utf16le("key_one = 100\r\nkey_two = 250\r\n")
    );

    // 4c. Windows-1252 (`CP1252`) Read + Edit + Rename lossless roundtrip
    let r_cp_meta = fx
        .exec_ok(
            &rw,
            "Read",
            json!({ "path": "notes_cp1252.txt", "metadata_only": true }),
        )
        .await;
    assert_eq!(r_cp_meta["encoding"], "windows1252");
    let r_cp = fx
        .exec_ok(&rw, "Read", json!({ "path": "notes_cp1252.txt" }))
        .await;
    assert!(r_cp["text"].as_str().unwrap().contains("“café” — €50"));
    fx.exec_ok(
        &rw,
        "Edit",
        json!({
            "path": "notes_cp1252.txt",
            "old_string": "€50",
            "new_string": "€75"
        }),
    )
    .await;
    let expected_cp1252 = b"Quote: \x93caf\xe9\x94 \x97 \x8075\r\n";
    assert_eq!(fx.workspace.read_bytes("notes_cp1252.txt"), expected_cp1252);

    fx.exec_ok(
        &rw,
        "Rename",
        json!({
            "from": "notes_cp1252.txt",
            "to": "notes_cp1252_renamed.txt"
        }),
    )
    .await;
    assert!(!fx.workspace.join("notes_cp1252.txt").exists());
    assert_eq!(
        fx.workspace.read_bytes("notes_cp1252_renamed.txt"),
        expected_cp1252
    );
}

#[cfg(windows)]
#[tokio::test]
async fn w2d_windows_native_gbk_cp936_and_shift_jis_cp932_lossless_roundtrip() {
    let fx = HandFixture::with_workspace(
        TestWorkspaceBuilder::new()
            .file_gbk("legacy_gbk.txt", "中文测试 = 1\r\n状态 = 旧\r\n")
            .file_bytes("trunc_gbk.txt", b"\xd6\xd0\xd6".to_vec())
            .file_bytes(
                "legacy_sjis.txt",
                b"\x93\xfa\x96\x7b\x8c\xea = 1\r\n".to_vec(),
            )
            .build(),
    );
    let rw = fx.alice();

    let mut env_guard = ScopedEnvGuard::set("REACH_FALLBACK_ENCODING", "gbk");
    let r_gbk_meta = fx
        .exec_ok(
            &rw,
            "Read",
            json!({ "path": "legacy_gbk.txt", "metadata_only": true }),
        )
        .await;
    assert_eq!(r_gbk_meta["encoding"], "gbk");
    let r_gbk = fx
        .exec_ok(&rw, "Read", json!({ "path": "legacy_gbk.txt" }))
        .await;
    assert!(r_gbk["text"].as_str().unwrap().contains("中文测试 = 1"));
    fx.exec_ok(
        &rw,
        "Edit",
        json!({
            "path": "legacy_gbk.txt",
            "old_string": "状态 = 旧",
            "new_string": "状态 = 新"
        }),
    )
    .await;
    let gbk_expected: &[u8] =
        b"\xd6\xd0\xce\xc4\xb2\xe2\xca\xd4 = 1\r\n\xd7\xb4\xcc\xac = \xd0\xc2\r\n";
    assert_eq!(fx.workspace.read_bytes("legacy_gbk.txt"), gbk_expected);

    // GBK fail-closed on unmappable emoji (`🚀`) and truncated trailing lead byte (`0xD6`)
    assert!(
        call_tool(
            &fx.hand,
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
    assert_eq!(fx.workspace.read_bytes("legacy_gbk.txt"), gbk_expected);
    assert!(
        call_tool(
            &fx.hand,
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
    let gbk_grep = fx
        .exec_ok(&rw, "Grep", json!({ "pattern": "状态 = 新" }))
        .await;
    let gbk_matches = gbk_grep["matches"].as_array().expect("gbk grep matches");
    assert!(
        gbk_matches
            .iter()
            .any(|m| m["path"].as_str() == Some("legacy_gbk.txt")),
        "WorkspaceCache + Grep must match real GBK file: {gbk_grep}"
    );

    // Shift-JIS (CP932): "日本語 = 1\r\n" -> 日(93 FA) 本(96 7B) 語(8C EA)
    env_guard.update("REACH_FALLBACK_ENCODING", "shift_jis");
    let r_sjis_meta = fx
        .exec_ok(
            &rw,
            "Read",
            json!({ "path": "legacy_sjis.txt", "metadata_only": true }),
        )
        .await;
    assert_eq!(r_sjis_meta["encoding"], "shift_jis");
    let _ = fx
        .exec_ok(&rw, "Read", json!({ "path": "legacy_sjis.txt" }))
        .await;
    fx.exec_ok(
        &rw,
        "Edit",
        json!({
            "path": "legacy_sjis.txt",
            "old_string": "日本語 = 1",
            "new_string": "日本語 = 2"
        }),
    )
    .await;
    assert_eq!(
        fx.workspace.read_bytes("legacy_sjis.txt"),
        b"\x93\xfa\x96\x7b\x8c\xea = 2\r\n"
    );
    drop(env_guard);
}

#[tokio::test]
async fn w2d_encoding_negative_cases_fail_closed_and_write_only_scrubs_secrets() {
    let _env_guard = ScopedEnvGuard::set("REACH_FALLBACK_ENCODING", "windows-1252");
    let fx = HandFixture::new();
    let rw = fx.alice();
    let write_only = fx.principal(PrincipalSpec::custom("blind-writer", &["write"]));

    let secret_marker = "ULTRA_SECRET_VAULT_KEY_88412";
    let cases: &[(&str, Vec<u8>)] = &[
        (
            "binary_nul.bin",
            format!("{secret_marker}\0trailing\n").into_bytes(),
        ),
        (
            "elf_header.bin",
            [
                b"\x7fELF\x02\x01\x01\x00".as_slice(),
                secret_marker.as_bytes(),
            ]
            .concat(),
        ),
        ("odd_utf16.txt", vec![0xFF, 0xFE, b'A', 0x00, b'B']),
        ("surrogate_utf16.txt", vec![0xFF, 0xFE, 0x00, 0xD8]),
        (
            "truncated_utf8.txt",
            [secret_marker.as_bytes(), b" \xf0\x9f\x8d"].concat(),
        ),
        (
            "mixed_corrupt.txt",
            [secret_marker.as_bytes(), " 中文 ".as_bytes(), b"\x81\n"].concat(),
        ),
    ];

    for (name, raw) in cases {
        let p = fx.workspace.write_bytes(name, raw);
        let sha = sha256_hex(raw);

        for principal in [&rw, &write_only] {
            let err_val = call_tool(
                &fx.hand,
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

    // Unmappable character (`🚀`) in a valid Windows-1252 file under `!can_read` write-only mode
    let cp_secret_bytes = [secret_marker.as_bytes(), b" \x93caf\xe9\x94\r\n"].concat();
    let cp_secret_path = fx
        .workspace
        .write_bytes("secret_cp1252.txt", &cp_secret_bytes);
    let cp_sha = sha256_hex(&cp_secret_bytes);

    let wo_unmappable = fx
        .exec_err(
            &write_only,
            "Edit",
            json!({
                "path": "secret_cp1252.txt",
                "old_string": "café",
                "new_string": "café 🚀",
                "expected_sha256": cp_sha
            }),
        )
        .await;
    assert_eq!(wo_unmappable.code, "unsupported_encoding");
    wo_unmappable.assert_write_only_scrubbed(&[secret_marker, "café"], &[&cp_sha]);
    assert_eq!(fs::read(&cp_secret_path).unwrap(), cp_secret_bytes);

    // Write-only `Conflict` (non-matching `old_string`) on a valid UTF-16LE file
    let mut utf16_secret_bytes = vec![0xFF, 0xFE];
    utf16_secret_bytes.extend_from_slice(&encode_utf16le(&format!(
        "{secret_marker}\nvisible_line = 1\n"
    )));
    fx.workspace
        .write_bytes("secret_utf16.txt", &utf16_secret_bytes);
    let utf16_sha = sha256_hex(&utf16_secret_bytes);

    let wo_conflict = fx
        .exec_err(
            &write_only,
            "Edit",
            json!({
                "path": "secret_utf16.txt",
                "old_string": "ULTRA_SECRET_VAULT_KEY_WRONG",
                "new_string": "patched",
                "expected_sha256": utf16_sha
            }),
        )
        .await;
    wo_conflict.assert_write_only_scrubbed(&[secret_marker, "visible_line"], &[&utf16_sha]);
}

#[tokio::test]
async fn w2d_grep_searches_non_utf8_files_skips_binary_and_flags_lossy_decode() {
    let _env_guard = ScopedEnvGuard::set("REACH_FALLBACK_ENCODING", "windows-1252");
    let fx = HandFixture::with_workspace(
        TestWorkspaceBuilder::new()
            .file_utf16le_bom("a_utf16.txt", "header\nTARGET_NEEDLE_ALPHA = 123\nfooter\n")
            .file_cp1252("b_cp1252.txt", "note: “TARGET_NEEDLE_ALPHA” €99\n")
            .file_bytes(
                "c_lossy.txt",
                b"prefix \x81 TARGET_NEEDLE_ALPHA suffix\n".to_vec(),
            )
            .file_bytes(
                "d_binary.bin",
                b"\x7fELF\x00\x01TARGET_NEEDLE_ALPHA\x00\n".to_vec(),
            )
            .build(),
    );
    let rw = fx.alice();

    let res = fx
        .exec_ok(
            &rw,
            "Grep",
            json!({
                "pattern": "TARGET_NEEDLE_ALPHA"
            }),
        )
        .await;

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

    // 1. PTY mode (`pty: true`): parks on `sys.stdin.readline()` after emitting post-command prompt
    // instead of sleeping 1.0s!
    let py_pty_repl = r#"
import sys
sys.stdout.write("BOOT_BANNER\nREPL> ")
sys.stdout.flush()
line = sys.stdin.readline()
sys.stdout.write("PTY_WORKING:" + line.strip() + "\n")
sys.stdout.flush()
_ = sys.stdin.readline()
sys.stdout.write("PONG_PTY:" + line.strip() + "\nREPL> ")
sys.stdout.flush()
_ = sys.stdin.readline()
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

    let pty_send_args: reach_core::types::ProcSendArgs = serde_json::from_value(json!({
        "id": pty_id,
        "text": "ping_cmd\n",
        "wait_for": "/REPL>\\s*$/",
        "wait_ms": 4_000
    }))
    .unwrap();
    let mgr_pty = mgr.clone();
    let pty_send_task =
        tokio::spawn(async move { mgr_pty.send("alice", pty_send_args).await.unwrap() });
    poll_until_async(
        Duration::from_secs(3),
        || {
            let mgr = &mgr;
            let pty_id = pty_id.clone();
            async move {
                let snap = mgr
                    .read(
                        "alice",
                        ProcReadArgs {
                            id: pty_id,
                            ..Default::default()
                        },
                    )
                    .await
                    .unwrap();
                snap.screen
                    .as_ref()
                    .map(|sc| sc.lines.join("\n"))
                    .filter(|txt| txt.contains("PTY_WORKING:ping_cmd"))
                    .map(|_| ())
            }
        },
        || "expected PTY_WORKING:ping_cmd on screen before releasing post-cmd REPL>".to_owned(),
    )
    .await;
    assert!(
        !pty_send_task.is_finished(),
        "PTY proc_send wait_for must NOT match pre-send screen prompt before post-cmd REPL>"
    );
    release_proc_gate(&mgr, "alice", &pty_id, "RELEASE_PTY_REPL").await;
    let send_res = pty_send_task.await.unwrap();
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
    let done_args = PythonProcBuilder::new()
        .write_stdout_bytes(b"DONE_FAST\n")
        .exit(23)
        .into_proc_open_args(false);
    let rec_done = mgr.create("alice", d.path(), done_args).unwrap();
    let done_id = rec_done.proc_id();
    poll_until_async(
        Duration::from_secs(3),
        || {
            let mgr = &mgr;
            let id = done_id.clone();
            async move {
                let poll = mgr
                    .read(
                        "alice",
                        ProcReadArgs {
                            id,
                            cursor: Some(0),
                            ..Default::default()
                        },
                    )
                    .await
                    .unwrap();
                (poll.state == State::Exited).then_some(())
            }
        },
        || format!("proc {done_id} did not exit within 3s"),
    )
    .await;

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
    //    and `> 16 KiB` multiline window non-match boundary — gated via `stdin.readline()` fences (zero `sleep(0.20)`!).
    let edges_args = PythonProcBuilder::new()
        .write_stdout_bytes(b"noise\r\nROUTE /API/V1/OK\r\nANCHOR_LINE\r\n")
        .wait_stdin_fence()
        .write_stdout_bytes(b"tmp/foo should_not_match_literal_path\nTRAP_EMITTED\n")
        .wait_stdin_fence()
        .write_stdout_bytes(b"mounted /tmp/foo/i ready\n")
        .raw_py("os.write(1, b'BEGIN_BIG\\n' + (b'x' * 18500) + b'\\nEND_BIG\\n')")
        .into_proc_open_args(false);
    let rec_edges = mgr.create("alice", d.path(), edges_args).unwrap();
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

    // Release stage 1 (`tmp/foo should_not_match_literal_path`) and verify `/tmp/foo/i` does NOT false-match!
    let _ = release_proc_gate(&mgr, "alice", &edges_id, "STAGE1").await;
    let _ = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: edges_id.clone(),
                cursor: Some(0),
                wait_for: Some("TRAP_EMITTED".into()),
                wait_ms: reach_core::types::Number::new(3_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let rr_no_false = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: edges_id.clone(),
                cursor: Some(0),
                wait_for: Some("/tmp/foo/i".into()),
                wait_ms: reach_core::types::Number::new(35),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(
        !rr_no_false
            .stream
            .as_ref()
            .and_then(|s| s.text.as_deref())
            .unwrap_or("")
            .contains("/tmp/foo/i ready"),
        "literal `/tmp/foo/i` must not treat `/.../i` as regex matching `tmp/foo`"
    );

    // Release stage 2 (`mounted /tmp/foo/i ready` + `BEGIN_BIG...END_BIG`).
    let _ = release_proc_gate(&mgr, "alice", &edges_id, "STAGE2").await;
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
                wait_ms: reach_core::types::Number::new(80),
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
    let spill_args = PythonProcBuilder::new()
        .write_stdout_bytes(b"OPEN_STDOUT:")
        .raw_py("os.write(2, b'E' * 70000 + b'\\n')")
        .write_stdout_bytes(b"TAIL_UTF8:\xe4\xb8")
        .exit(0)
        .into_proc_open_args(false);
    let rec = mgr.create("alice", d.path(), spill_args).unwrap();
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
    //    must terminate cleanly in < 1s without hanging on the input worker (zero `sleep(30)` via `LoopbackGate`)!
    let mut hold_gate = LoopbackGate::bind();
    let desync_args = PythonProcBuilder::new()
        .wait_loopback_gate(hold_gate.port(), Some("RDY"))
        .into_proc_open_args(false);
    let rec_desync = mgr.create("alice", d.path(), desync_args).unwrap();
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
    hold_gate.accept_and_hold();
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
    let mut env_guard = ScopedEnvGuard::set("REACH_FALLBACK_ENCODING", "windows-1252");
    let fx = HandFixture::with_workspace(
        TestWorkspaceBuilder::new()
            .file_utf16be_bomless("bomless_utf16be.txt", "alpha = 1\nbeta = 2\ngamma = 3\n")
            .file_utf16le_bom("staged_utf16.ini", "k1 = old1\r\nk2 = old2\r\nk3 = old3\r\n")
            .file_cp1252("batch_cp1252.txt", "title = “Alpha”\nprice = €10\n")
            .file_cp1252(
                "nested_grep/sub/clean_cp1252.rs",
                "pub fn compute_euro_price() -> &'static str {\n    // “GREP_SYM_TARGET” €42\n    \"ok\"\n}\n",
            )
            .file_bytes(
                "nested_grep/sub/lossy_cp1252.rs",
                b"pub fn broken_legacy_fn() {\n    // \x81 GREP_SYM_TARGET\n}\n".to_vec(),
            )
            .file_utf8(
                "nested_grep/sub/plain_utf8.rs",
                "pub fn utf8_fn() {\n    // GREP_SYM_TARGET\n}\n",
            )
            .build(),
    );
    let rw = fx.alice();
    let write_only = fx.principal(PrincipalSpec::custom("blind-writer", &["write"]));

    // 1. > 1 MiB (`large_stream.rs`) UTF-16LE BOM & CP1252 streaming Read + slices + OCC Edit
    let mut big_utf16 = vec![0xFF, 0xFE];
    let total_utf16_lines = 18_000usize;
    for i in 1..=total_utf16_lines {
        let line = format!("UTF16_LINE_{i:05} = café_{i:05}_padding_0123456789\r\n");
        big_utf16.extend_from_slice(&encode_utf16le(&line));
    }
    assert!(
        big_utf16.len() > 1_200_000,
        "must exceed 1 MiB to exercise large_stream.rs: {}",
        big_utf16.len()
    );
    let big_utf16_path = fx.workspace.write_bytes("huge_utf16le.txt", &big_utf16);
    let big_utf16_sha = sha256_hex(&big_utf16);

    let r_meta = fx
        .exec_ok(
            &rw,
            "Read",
            json!({ "path": "huge_utf16le.txt", "metadata_only": true }),
        )
        .await;
    assert_eq!(r_meta["encoding"], "utf16_le_bom");
    assert_eq!(r_meta["total_lines"], total_utf16_lines);
    assert!(big_utf16_sha.starts_with(r_meta["sha256"].as_str().unwrap()));

    let r_slice = fx
        .exec_ok(
            &rw,
            "Read",
            json!({ "path": "huge_utf16le.txt", "start_line": 1000, "end_line": 1002 }),
        )
        .await;
    let slice_txt = r_slice["text"].as_str().unwrap();
    assert!(slice_txt.contains("UTF16_LINE_01000 = café_01000"));
    assert!(slice_txt.contains("UTF16_LINE_01002 = café_01002"));
    assert!(!slice_txt.contains('\u{FFFD}'));
    assert!(big_utf16_sha.starts_with(r_slice["sha256"].as_str().unwrap()));

    let r_tail = fx
        .exec_ok(
            &rw,
            "Read",
            json!({ "path": "huge_utf16le.txt", "tail": 3 }),
        )
        .await;
    assert!(
        r_tail["text"]
            .as_str()
            .unwrap()
            .contains(&format!("UTF16_LINE_{total_utf16_lines:05}"))
    );

    fx.exec_ok(
        &rw,
        "Edit",
        json!({
            "path": "huge_utf16le.txt",
            "old_string": "UTF16_LINE_01001 = café_01001_padding_0123456789",
            "new_string": "UTF16_LINE_01001 = PATCHED_LARGE_UTF16"
        }),
    )
    .await;
    let edited_big_utf16 = fs::read(&big_utf16_path).unwrap();
    assert!(edited_big_utf16.starts_with(b"\xFF\xFE"));
    assert_ne!(edited_big_utf16, big_utf16);

    // > 1 MiB CP1252 streaming Read
    let mut big_cp1252 = Vec::with_capacity(1_200_000);
    for i in 1..=26_000usize {
        big_cp1252.extend_from_slice(format!("CP1252_{i:05} = ").as_bytes());
        big_cp1252.extend_from_slice(b"\x93caf\xe9 \x80100\x94 padding_abcdef012345\n");
    }
    assert!(big_cp1252.len() > 1_150_000);
    fx.workspace.write_bytes("huge_cp1252.txt", &big_cp1252);
    let big_cp_sha = sha256_hex(&big_cp1252);
    let r_cp_tail = fx
        .exec_ok(&rw, "Read", json!({ "path": "huge_cp1252.txt", "tail": 2 }))
        .await;
    assert_eq!(r_cp_tail["encoding"], "windows1252");
    assert!(r_cp_tail["text"].as_str().unwrap().contains("“café €100”"));
    assert!(big_cp_sha.starts_with(r_cp_tail["sha256"].as_str().unwrap()));

    // 2. `since_sha256` & `auto_diff` on non-UTF-8 files + BOM-less UTF-16BE roundtrip
    let r_be1 = fx
        .exec_ok(&rw, "Read", json!({ "path": "bomless_utf16be.txt" }))
        .await;
    assert_eq!(r_be1["encoding"], "utf16_be");
    let be_sha1 = r_be1["sha256"].as_str().unwrap().to_owned();

    let r_be_unch = fx
        .exec_ok(
            &rw,
            "Read",
            json!({ "path": "bomless_utf16be.txt", "since_sha256": be_sha1 }),
        )
        .await;
    assert_eq!(r_be_unch["unchanged"], true);

    fx.exec_ok(
        &rw,
        "Edit",
        json!({
            "path": "bomless_utf16be.txt",
            "old_string": "beta = 2",
            "new_string": "beta = 200"
        }),
    )
    .await;
    assert_eq!(
        fx.workspace.read_bytes("bomless_utf16be.txt"),
        encode_utf16be("alpha = 1\nbeta = 200\ngamma = 3\n")
    );

    let r_be_after = fx
        .exec_ok(
            &rw,
            "Read",
            json!({ "path": "bomless_utf16be.txt", "since_sha256": be_sha1 }),
        )
        .await;
    assert!(r_be_after["unchanged"].is_null());
    assert!(r_be_after["text"].as_str().unwrap().contains("beta = 200"));
    assert_ne!(r_be_after["sha256"].as_str().unwrap(), be_sha1);

    // 3. Multi-hunk Staged Draft (`draft_id` + `patch`) & Same-File Batch Atomic Rollback on non-UTF-8
    let draft_utf16 = fx.workspace.read_bytes("staged_utf16.ini");
    let _ = fx
        .exec_ok(&rw, "Read", json!({ "path": "staged_utf16.ini" }))
        .await;

    let partial_err = fx
        .exec_err(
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
        .await;
    assert_eq!(
        fx.workspace.read_bytes("staged_utf16.ini"),
        draft_utf16,
        "staging a draft must not modify disk bytes yet"
    );
    let draft_marker = "draft_id=\"";
    let start_idx = partial_err
        .message
        .find(draft_marker)
        .unwrap_or_else(|| panic!("expected draft_id in staged error: {:?}", partial_err))
        + draft_marker.len();
    let end_idx = partial_err.message[start_idx..].find('"').unwrap() + start_idx;
    let draft_id = &partial_err.message[start_idx..end_idx];

    fx.exec_ok(
        &rw,
        "Edit",
        json!({
            "draft_id": draft_id,
            "patch": {
                "1": { "old_string": "k2 = old2", "new_string": "k2 = new2" }
            }
        }),
    )
    .await;
    let mut expected_draft_utf16 = vec![0xFF, 0xFE];
    expected_draft_utf16
        .extend_from_slice(&encode_utf16le("k1 = new1\r\nk2 = new2\r\nk3 = old3\r\n"));
    assert_eq!(
        fx.workspace.read_bytes("staged_utf16.ini"),
        expected_draft_utf16
    );

    let cp_batch_orig = fx.workspace.read_bytes("batch_cp1252.txt");
    let _ = fx
        .exec_ok(&rw, "Read", json!({ "path": "batch_cp1252.txt" }))
        .await;
    let _ = fx
        .exec_err(
            &rw,
            "Edit",
            json!({
                "files": [
                    { "path": "batch_cp1252.txt", "old_string": "€10", "new_string": "€25" },
                    { "path": "batch_cp1252.txt", "old_string": "Alpha", "new_string": "Alpha 🚀" }
                ]
            }),
        )
        .await;
    assert_eq!(
        fx.workspace.read_bytes("batch_cp1252.txt"),
        cp_batch_orig,
        "failed step 2 must atomically prevent step 1 from touching disk"
    );

    let secret_cp_msg = "TOP_SECRET_CP1252_TOKEN_991";
    let wo_cp_bytes = [secret_cp_msg.as_bytes(), b"\nitem = \x8055\n"].concat();
    fx.workspace.write_bytes("wo_cp1252.txt", &wo_cp_bytes);
    let wo_cp_sha = sha256_hex(&wo_cp_bytes);
    let wo_cp_err = fx
        .exec_err(
            &write_only,
            "Edit",
            json!({
                "path": "wo_cp1252.txt",
                "old_string": "item = €999",
                "new_string": "item = €0",
                "expected_sha256": wo_cp_sha
            }),
        )
        .await;
    wo_cp_err.assert_write_only_scrubbed(&[secret_cp_msg, "€55"], &[&wo_cp_sha]);

    // 4. `REACH_FALLBACK_ENCODING` env override (`ibm866` roundtrip & `utf-8` strict disable)
    {
        let ibm_orig = b"\x8f\xe0\xa8\xa2\xa5\xe2 = 1\n";
        fx.workspace.write_bytes("cyrillic_866.txt", ibm_orig);

        env_guard.update("REACH_FALLBACK_ENCODING", "ibm866");
        let r_ibm = fx
            .exec_ok(&rw, "Read", json!({ "path": "cyrillic_866.txt" }))
            .await;
        assert_eq!(r_ibm["encoding"], "ibm866");
        assert!(r_ibm["text"].as_str().unwrap().contains("Привет = 1"));
        fx.exec_ok(
            &rw,
            "Edit",
            json!({
                "path": "cyrillic_866.txt",
                "old_string": "Привет = 1",
                "new_string": "Привет = 2"
            }),
        )
        .await;
        assert_eq!(
            fx.workspace.read_bytes("cyrillic_866.txt"),
            b"\x8f\xe0\xa8\xa2\xa5\xe2 = 2\n"
        );

        env_guard.update("REACH_FALLBACK_ENCODING", "utf-8");
        let disabled_read =
            call_tool(&fx.hand, &rw, "Read", json!({ "path": "batch_cp1252.txt" })).await;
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
                &fx.hand,
                &rw,
                "Edit",
                json!({
                    "path": "batch_cp1252.txt",
                    "old_string": "Alpha",
                    "new_string": "Beta",
                    "expected_sha256": sha256_hex(&cp_batch_orig)
                }),
            )
            .await
            .is_err(),
            "REACH_FALLBACK_ENCODING=utf-8 must reject non-UTF-8 CP1252 edits"
        );
        env_guard.update("REACH_FALLBACK_ENCODING", "windows-1252");
    }

    // 5. Grep nested subdirectory non-UTF-8, `files_only: true`, and AST symbols (+ lossy suffix)
    let grep_files = fx
        .exec_ok(
            &rw,
            "Grep",
            json!({
                "path": "nested_grep",
                "pattern": "GREP_SYM_TARGET",
                "files_only": true
            }),
        )
        .await;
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

    let grep_syms = fx
        .exec_ok(
            &rw,
            "Grep",
            json!({
                "path": "nested_grep",
                "pattern": "GREP_SYM_TARGET",
                "include_symbols": true
            }),
        )
        .await;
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

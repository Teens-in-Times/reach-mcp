//! Performance benchmark & high-concurrency lock/UTF-8 stress suite for `LOCK-01` + `PERF-02`:
//! - `Output::copy_raw_range` zero-Base64 regex window extraction;
//! - Lock-free ANSI stripping, UTF-8 offset mapping, stream decoding, and regex evaluation outside
//!   `Session::output`, plus decoupled `s.output` / `s.record` locking;
//! - Skipping intermediate `vt100` full-screen SHA-256 + scrollback snapshots while `wait_for`
//!   polling is still in flight;
//! - Skipping `screen_version()` on non-PTY `proc_send`.

use crate::common;

use common::{LoopbackGate, PythonProcBuilder};
use reach_core::{
    terminal::{Limits, ProcReadArgs, ProcSendArgs, Terminals, View},
    types::{Number, OutputEncoding},
};
use serde_json::json;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

#[tokio::test]
async fn perf_streaming_regex_wait_for_and_non_pty_send_comparison() {
    let d = tempfile::tempdir().expect("tempdir");
    let limits = Limits {
        output_bytes: 64 * 1024,
        ..Limits::default()
    };
    let mgr = Terminals::with_limits(d.path(), limits).expect("open terminals");

    // 1. Live non-PTY `proc_send` + `/ACK_\d+_END/` regex roundtrip benchmark (100 rounds).
    let echo_proc = PythonProcBuilder::new()
        .raw_py(concat!(
            "os.write(1, b'WARMUP_READY\\n')\n",
            "while True:\n",
            "    line = sys.stdin.buffer.readline()\n",
            "    if not line:\n",
            "        break\n",
            "    os.write(1, line)\n",
        ))
        .into_proc_open_args(false);
    let rec = mgr.create("alice", d.path(), echo_proc).expect("create");
    let id = rec.proc_id();

    let warm = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: id.clone(),
                wait_ms: Number::new(10_000),
                wait_for: Some("/WARMUP_READY/".into()),
                ..Default::default()
            },
        )
        .await
        .expect("warmup read");
    assert!(
        warm.stream
            .as_ref()
            .and_then(|s| s.text.as_deref())
            .is_some_and(|t| t.contains("WARMUP_READY"))
    );

    let prefix = "\x1b[36m[worker-01]\x1b[0m status=processing step=12345 payload=abcdefghijklmnopqrstuvwxyz\n";
    let t_send = Instant::now();
    for i in 0..100 {
        let send_args: ProcSendArgs = serde_json::from_value(json!({
            "id": id,
            "text": format!("{prefix}ACK_{i}_END\n"),
            "wait_ms": 5000,
            "wait_for": format!("/ACK_{i}_END/")
        }))
        .expect("send args");
        let receipt = mgr.send("alice", send_args).await.expect("send");
        assert!(receipt.error.is_none());
        assert!(
            receipt
                .stream
                .as_ref()
                .and_then(|st| st.text.as_deref())
                .is_some_and(|t| t.contains(&format!("ACK_{i}_END")))
        );
    }
    let send_100_dur = t_send.elapsed();

    let close_echo: ProcSendArgs = serde_json::from_value(json!({
        "id": id,
        "close": true
    }))
    .expect("close args");
    let _ = mgr.send("alice", close_echo).await;

    // 2. Live 500-chunk (> 64 KiB) incremental ANSI + UTF-8 stream burst against active multiline regex poller.
    let mut gate = LoopbackGate::bind();
    let burst_proc = PythonProcBuilder::new()
        .wait_loopback_gate(gate.port(), Some("GATE_ARMED"))
        .raw_py(concat!(
            "for idx in range(600):\n",
            "    msg = f'\\x1b[38;5;39m[CHUNK-{idx:04d}]\\x1b[0m pipeline=compile status=running target=x86_64-pc-windows-msvc progress={idx:04d} 中文日志🚀\\n'.encode('utf-8')\n",
            "    os.write(1, msg)\n",
            "os.write(1, b'[CHUNK-0600] FINAL_BURST_SENTINEL_2026\\n')\n",
        ))
        .park_until_stdin_eof()
        .into_proc_open_args(false);
    let burst_rec = mgr
        .create("alice", d.path(), burst_proc)
        .expect("create burst");
    let burst_id = burst_rec.proc_id();
    gate.accept_and_hold();

    let armed = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: burst_id.clone(),
                wait_ms: Number::new(5_000),
                wait_for: Some("GATE_ARMED".into()),
                ..Default::default()
            },
        )
        .await
        .expect("armed read");
    let burst_start_cursor = armed.stream.expect("stream").next_cursor;

    let mgr_arc = Arc::new(mgr);
    let mgr_waiter = Arc::clone(&mgr_arc);
    let burst_id_waiter = burst_id.clone();
    let waiter = tokio::spawn(async move {
        let t0 = Instant::now();
        let res = mgr_waiter
            .read(
                "alice",
                ProcReadArgs {
                    id: burst_id_waiter,
                    cursor: Some(burst_start_cursor),
                    wait_ms: Number::new(15_000),
                    wait_for: Some(r"/^\[CHUNK-0600\] FINAL_BURST_SENTINEL_\d+$/m".into()),
                    ..Default::default()
                },
            )
            .await
            .expect("burst wait_for");
        (t0.elapsed(), res)
    });

    tokio::task::yield_now().await;
    gate.release();

    let (burst_dur, burst_res) = waiter.await.expect("join burst waiter");
    assert!(burst_res.end_cursor > burst_start_cursor + 64 * 1024);

    // 3. 64 KiB wrapped ANSI + UTF-8 ring buffer x 500 full-window regex evaluations via
    // `Terminals::read(cursor: 0, limit: 1, wait_ms: 0, wait_for: "/.../")`, exercising
    // `Output::copy_raw_range` + lock-free `eval_regex_window` end-to-end.
    let t_scan_64k = Instant::now();
    for _ in 0..500 {
        let r = mgr_arc
            .read(
                "alice",
                ProcReadArgs {
                    id: burst_id.clone(),
                    cursor: Some(0),
                    limit: Number::new(1),
                    wait_ms: Number::new(0),
                    wait_for: Some(r"/__NEVER_MATCH_SENTINEL_\d+__/".into()),
                    ..Default::default()
                },
            )
            .await
            .expect("64k full-window regex scan");
        assert!(r.end_cursor > 64 * 1024);
    }
    let scan_64k_500_dur = t_scan_64k.elapsed();

    println!(
        "PERF_TERMINAL_LOCK_COMPARISON: \
         full_64k_regex_500_via_read={scan_64k_500_dur:?} (v0.4.8_b64_baseline=667.13ms) | \
         non_pty_send_regex_100={send_100_dur:?} (v0.4.8_baseline=42.54ms) | \
         live_500_chunks_multiline_regex={burst_dur:?}"
    );

    let close_burst: ProcSendArgs = serde_json::from_value(json!({
        "id": burst_id,
        "close": true
    }))
    .expect("close burst");
    let _ = mgr_arc.send("alice", close_burst).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stress_concurrent_writer_regex_wait_for_and_proc_read_zero_deadlock_zero_fffd() {
    let d = tempfile::tempdir().expect("tempdir");
    let limits = Limits {
        output_bytes: 512 * 1024,
        ..Limits::default()
    };
    let mgr = Arc::new(Terminals::with_limits(d.path(), limits).expect("open terminals"));

    // Producer builds 1,200 ANSI + multi-byte UTF-8 lines (~135 KiB) with 20 milestone markers,
    // then writes them in prime 23-byte slices so OS `ReadFile`/`read` calls continually split
    // 3-byte CJK scalars ("中文测试"), 4-byte emojis ("🚀⚡"), and ANSI CSI escape sequences.
    let mut gate = LoopbackGate::bind();
    let stress_proc = PythonProcBuilder::new()
        .wait_loopback_gate(gate.port(), Some("STRESS_GATE_READY"))
        .raw_py(concat!(
            "chunks = []\n",
            "for i in range(1200):\n",
            "    extra = ''\n",
            "    if (i + 1) % 60 == 0:\n",
            "        m = (i + 1) // 60 - 1\n",
            "        extra = f' MILESTONE_{m:02d}_🚀'\n",
            "    line = f'\\x1b[38;5;45m[STRESS-{i:04d}]\\x1b[0m payload=中文测试_東京_⚡{extra}\\n'\n",
            "    chunks.append(line.encode('utf-8'))\n",
            "chunks.append('FINAL_STRESS_COMPLETE_⚡\\n'.encode('utf-8'))\n",
            "blob = b''.join(chunks)\n",
            "pos = 0\n",
            "step = 23\n",
            "while pos < len(blob):\n",
            "    os.write(1, blob[pos:pos + step])\n",
            "    pos += step\n",
        ))
        .into_proc_open_args(false);

    let rec = mgr
        .create("alice", d.path(), stress_proc)
        .expect("create stress proc");
    let proc_id = rec.proc_id();
    gate.accept_and_hold();

    let ready = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: proc_id.clone(),
                wait_ms: Number::new(10_000),
                wait_for: Some("STRESS_GATE_READY".into()),
                ..Default::default()
            },
        )
        .await
        .expect("ready gate");
    let base_cursor = ready.stream.expect("ready stream").next_cursor;

    // Worker A: Sequential regex poller advancing `min_cursor` strictly past each of the 20
    // milestones (`~6.7 KiB` per 60-line interval) and asserting exact milestone text & zero gaps.
    let mgr_a = Arc::clone(&mgr);
    let id_a = proc_id.clone();
    let worker_a = tokio::spawn(async move {
        let mut cur = base_cursor;
        for m in 0..20 {
            let expected_marker = format!("MILESTONE_{m:02}_🚀");
            let pat = format!("/{expected_marker}/");
            let r = mgr_a
                .read(
                    "alice",
                    ProcReadArgs {
                        id: id_a.clone(),
                        cursor: Some(cur),
                        limit: Number::new(32_768),
                        wait_ms: Number::new(20_000),
                        wait_for: Some(pat.clone()),
                        ..Default::default()
                    },
                )
                .await
                .unwrap_or_else(|e| panic!("milestone {m} failed: {e:?}"));
            let st = r.stream.as_ref().expect("milestone stream");
            assert!(
                st.gap.is_none(),
                "unexpected ring truncation gap on milestone {m}"
            );
            let text = st.text.as_deref().unwrap_or("");
            assert!(!text.contains('\u{FFFD}'), "U+FFFD in milestone {m} window");
            let pos = text.find(&expected_marker).unwrap_or_else(|| {
                panic!(
                    "expected {expected_marker} in returned stream page (cur={cur}, next={}, len={})",
                    st.next_cursor,
                    text.len()
                )
            });
            let advance_bytes = (pos + expected_marker.len()) as u64;
            let next_cur = cur + advance_bytes;
            assert!(
                next_cur > cur && next_cur <= r.end_cursor,
                "invalid monotonic cursor step: cur={cur} next_cur={next_cur} end={}",
                r.end_cursor
            );
            cur = next_cur;
        }
    });

    // Worker B: Concurrent multiline + case-insensitive regex waiters.
    let mgr_b = Arc::clone(&mgr);
    let id_b = proc_id.clone();
    let worker_b = tokio::spawn(async move {
        let mid = mgr_b
            .read(
                "alice",
                ProcReadArgs {
                    id: id_b.clone(),
                    cursor: Some(base_cursor),
                    wait_ms: Number::new(20_000),
                    wait_for: Some(r"/^\[STRESS-0719\].*MILESTONE_11_🚀$/m".into()),
                    ..Default::default()
                },
            )
            .await
            .expect("mid multiline regex");
        assert!(mid.end_cursor > base_cursor);

        let fin = mgr_b
            .read(
                "alice",
                ProcReadArgs {
                    id: id_b,
                    cursor: Some(base_cursor),
                    wait_ms: Number::new(20_000),
                    wait_for: Some("/final_stress_complete_⚡/i".into()),
                    ..Default::default()
                },
            )
            .await
            .expect("final case-insensitive regex");
        assert!(fin.end_cursor >= mid.end_cursor);
    });

    // Worker C: Continuous cursor-following `proc_read` stream assembler verifying ZERO `U+FFFD`
    // and 100% lossless line integrity across split 23-byte multi-byte UTF-8 chunks.
    let mgr_c = Arc::clone(&mgr);
    let id_c = proc_id.clone();
    let worker_c = tokio::spawn(async move {
        let mut cursor = base_cursor;
        let mut assembled = String::with_capacity(160 * 1024);
        loop {
            let r = mgr_c
                .read(
                    "alice",
                    ProcReadArgs {
                        id: id_c.clone(),
                        cursor: Some(cursor),
                        limit: Number::new(2048),
                        wait_ms: Number::new(100),
                        ..Default::default()
                    },
                )
                .await
                .expect("stream follow read");
            let st = r.stream.expect("stream present");
            assert!(
                st.gap.is_none(),
                "512 KiB ring must not drop 135 KiB stream"
            );
            if let Some(chunk) = st.text {
                assert!(
                    !chunk.contains('\u{FFFD}'),
                    "detected illegal U+FFFD in incremental chunk at cursor {cursor}: {chunk:?}"
                );
                assembled.push_str(&chunk);
            }
            let prev = cursor;
            cursor = st.next_cursor;
            if !r.state.active() && !st.has_more && cursor >= r.end_cursor {
                break;
            }
            if cursor == prev && !st.has_more {
                tokio::task::yield_now().await;
            }
        }
        assert!(
            !assembled.contains('\u{FFFD}'),
            "assembled UTF-8 stream must contain zero U+FFFD"
        );
        for idx in 0..1200 {
            let tag = format!("[STRESS-{idx:04}]");
            assert!(
                assembled.contains(&tag),
                "missing line {tag} in assembled output (len={})",
                assembled.len()
            );
        }
        assert!(assembled.contains("FINAL_STRESS_COMPLETE_⚡"));
    });

    // Worker D: Concurrent Base64 `proc_read` + stateful `wait_proc_cancellable` hammer.
    let mgr_d = Arc::clone(&mgr);
    let id_d = proc_id.clone();
    let worker_d = tokio::spawn(async move {
        let mut b64_cursor = base_cursor;
        for step in 0..60u32 {
            let r = mgr_d
                .read(
                    "alice",
                    ProcReadArgs {
                        id: id_d.clone(),
                        cursor: Some(b64_cursor),
                        limit: Number::new(1024),
                        encoding: OutputEncoding::Base64,
                        wait_ms: Number::new(20),
                        ..Default::default()
                    },
                )
                .await
                .expect("base64 concurrent read");
            let st = r.stream.expect("base64 stream");
            assert!(st.data_base64.is_some());
            b64_cursor = st.next_cursor;
            if step % 5 == 0 {
                let _ = mgr_d
                    .wait_proc_cancellable("alice", &id_d, Some(0), Some(2048), None)
                    .await
                    .expect("concurrent stateful wait");
            }
            if !r.state.active() && !st.has_more {
                break;
            }
            tokio::task::yield_now().await;
        }
    });

    tokio::task::yield_now().await;
    gate.release();

    tokio::time::timeout(Duration::from_secs(25), async {
        let (a, b, c, d) = tokio::join!(worker_a, worker_b, worker_c, worker_d);
        a.expect("worker_a panicked");
        b.expect("worker_b panicked");
        c.expect("worker_c panicked");
        d.expect("worker_d panicked");
    })
    .await
    .expect("concurrent terminal stress test timed out (potential deadlock)");
}

#[tokio::test]
async fn conpty_pty_proc_send_regex_wait_for_preserves_first_screen_suppression_and_snapshot() {
    if !reach_core::terminal::backend().available {
        return;
    }
    let d = tempfile::tempdir().expect("tempdir");
    let mgr = Terminals::open(d.path()).expect("open terminals");

    let pty_proc = PythonProcBuilder::new()
        .raw_py(concat!(
            "sys.stdout.write('PROMPT_READY_0\\r\\n')\n",
            "sys.stdout.flush()\n",
            "cmd = sys.stdin.readline()\n",
            "for k in range(40):\n",
            "    sys.stdout.write(f'\\x1b[32mpty-progress-{k:02d}\\x1b[0m\\r\\n')\n",
            "    sys.stdout.flush()\n",
            "sys.stdout.write('PROMPT_READY_1\\r\\n')\n",
            "sys.stdout.flush()\n",
            "while sys.stdin.readline():\n",
            "    pass\n",
        ))
        .into_proc_open_args(true);

    let rec = mgr
        .create("alice", d.path(), pty_proc)
        .expect("create pty session");
    let id = rec.proc_id();

    let init = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: id.clone(),
                view: Some(View::Screen),
                wait_ms: Number::new(10_000),
                wait_for: Some("PROMPT_READY_0".into()),
                ..Default::default()
            },
        )
        .await
        .expect("initial pty prompt");
    assert!(
        init.screen
            .as_ref()
            .is_some_and(|sc| sc.lines.iter().any(|l| l.contains("PROMPT_READY_0")))
    );

    // `proc_send` with regex `/PROMPT_READY_\d+/` MUST NOT false-match the already-on-screen
    // `PROMPT_READY_0`, must skip intermediate `vt100` snapshots across the 40 progress lines,
    // and must return a fresh `Screen` snapshot containing `PROMPT_READY_1`.
    let send_args: ProcSendArgs = serde_json::from_value(json!({
        "id": id,
        "text": "go\n",
        "wait_ms": 10_000,
        "wait_for": r"/PROMPT_READY_\d+/"
    }))
    .expect("pty send args");
    let sent = mgr.send("alice", send_args).await.expect("pty proc_send");
    assert!(
        sent.error.is_none(),
        "unexpected send error: {:?}",
        sent.error
    );
    let sc = sent.screen.expect("expected PTY screen snapshot on match");
    assert!(
        sc.lines.iter().any(|l| l.contains("PROMPT_READY_1")),
        "expected PROMPT_READY_1 on PTY screen, got lines={:?}",
        sc.lines
    );

    let close_args: ProcSendArgs = serde_json::from_value(json!({
        "id": id,
        "close": true
    }))
    .expect("close pty");
    let _ = mgr.send("alice", close_args).await;
}

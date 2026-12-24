use super::*;
use std::time::Duration;

#[test]
fn live_tail_returns_only_incremental_delta_and_idle_sentinel() {
    let lt = LiveTail::new();
    lt.push(b"line1\n");
    let s1 = lt.read_delta(1024);
    assert_eq!(s1.delta.as_deref(), Some("line1\n"));
    assert!(s1.idle_warning.is_none());

    // Second call with no new bytes returns None delta (no repeat!).
    let s2 = lt.read_delta(1024);
    assert!(s2.delta.is_none());
    assert!(s2.idle_warning.is_none());

    // Backdate > 10s -> idle sentinel emitted.
    lt.backdate_last_output_for_test(Duration::from_secs(12));
    let s3 = lt.read_delta(1024);
    assert!(s3.delta.is_none());
    let warn = s3.idle_warning.expect("expected idle warning");
    assert!(warn.contains("no new output for"));
    assert!(warn.contains("proc_open(pty:true)"));

    // New output clears idle warning and returns only new delta.
    lt.push(b"line2\n");
    let s4 = lt.read_delta(1024);
    assert_eq!(s4.delta.as_deref(), Some("line2\n"));
    assert!(s4.idle_warning.is_none());
}

#[test]
fn live_tail_isolates_stdout_and_stderr_multibyte_utf8() {
    let lt = LiveTail::new();
    // Split 3-byte UTF-8 '中' (E4 B8 AD) across stdout pushes while stderr interleaves.
    lt.push_stream(&[0xE4, 0xB8], false);
    lt.push_stream(b"ERR\n", true);
    let s1 = lt.read_delta(1024);
    assert_eq!(s1.delta.as_deref(), Some("ERR\n"));

    lt.push_stream(&[0xAD], false);
    let s2 = lt.read_delta(1024);
    assert_eq!(s2.delta.as_deref(), Some("中"));
}

#[test]
fn live_tail_pages_sequentially_without_skipping_unread_bytes() {
    let lt = LiveTail::new();
    let mut payload = Vec::with_capacity(2000);
    payload.extend(std::iter::repeat_n(b'a', 512));
    payload.extend(std::iter::repeat_n(b'b', 512));
    payload.extend(std::iter::repeat_n(b'c', 512));
    payload.extend(std::iter::repeat_n(b'd', 464));
    lt.push(&payload);

    let p1 = lt.read_delta(512);
    let p2 = lt.read_delta(512);
    let p3 = lt.read_delta(512);
    let p4 = lt.read_delta(512);
    let p5 = lt.read_delta(512);

    assert_eq!(p1.delta.as_deref(), Some("a".repeat(512).as_str()));
    assert_eq!(p2.delta.as_deref(), Some("b".repeat(512).as_str()));
    assert_eq!(p3.delta.as_deref(), Some("c".repeat(512).as_str()));
    assert_eq!(p4.delta.as_deref(), Some("d".repeat(464).as_str()));
    assert!(p5.delta.is_none());

    // Single-byte read cap must still make progress on a complete UTF-8 char.
    let lt_utf8 = LiveTail::new();
    lt_utf8.push("中x".as_bytes());
    let u1 = lt_utf8.read_delta(1);
    let u2 = lt_utf8.read_delta(1);
    assert_eq!(u1.delta.as_deref(), Some("中"));
    assert_eq!(u2.delta.as_deref(), Some("x"));
}

#[test]
fn stream_buf_preserves_head_and_tail_past_capture_limit() {
    let mut sb = StreamBuf::new();
    sb.push(b"HEAD_MARKER\n");
    let filler = vec![b'x'; 64 * 1024];
    for _ in 0..20 {
        sb.push(&filler);
    }
    sb.push(b"\nTAIL_CRASH_ERROR: boom\n");
    let total = sb.total;
    let out = String::from_utf8(sb.into_bytes()).expect("valid utf8");
    assert!(total > MAX_CAPTURE_BYTES as u64);
    assert!(out.len() < MAX_CAPTURE_BYTES);
    assert!(out.starts_with("HEAD_MARKER\n"));
    assert!(out.contains("bytes omitted from capture"));
    assert!(out.ends_with("\nTAIL_CRASH_ERROR: boom\n"));
}

#[test]
fn stream_buf_into_bytes_skips_utf8_cont_across_wrapped_slices() {
    let mut tail = VecDeque::with_capacity(8);
    let cap = tail.capacity();
    for _ in 0..cap {
        tail.push_back(b'x');
    }
    for _ in 0..(cap - 1) {
        tail.pop_front();
    }
    // Force `s1` and `s2` to both be non-empty with 3 leading UTF-8 continuation bytes
    // straddling the ring-buffer wrap boundary.
    tail.pop_front();
    tail.push_front(0x80);
    tail.push_back(0xB8);
    tail.push_back(0xAD);
    tail.extend(b"OK!");
    let (s1, s2) = tail.as_slices();
    assert!(
        !s1.is_empty() && !s2.is_empty(),
        "expected wrapped VecDeque"
    );

    let sb = StreamBuf {
        buf: b"HEAD".to_vec(),
        tail,
        overflowed: true,
        total: 100,
        err: None,
    };
    let out = String::from_utf8(sb.into_bytes()).expect("valid utf8");
    assert!(out.starts_with("HEAD"));
    assert!(out.contains("93 bytes omitted from capture"));
    assert!(out.ends_with("OK!"));
}

#[cfg(unix)]
#[tokio::test]
async fn unix_sh_background_grandchild_returns_fast_without_drain_hang() {
    use super::super::PwshPool;
    use crate::config::ExecLimits;
    use std::sync::Arc;
    use tokio_util::sync::CancellationToken;

    let start = std::time::Instant::now();
    let req = ShRequest {
        cwd: std::env::temp_dir(),
        command: Some("sleep 60 & echo done".to_string()),
        argv: None,
        env: BTreeMap::new(),
        stdin: None,
        shell: None,
        timeout_s: 10,
    };
    let cancel = CancellationToken::new();
    let pool = Arc::new(PwshPool::new(ShellKind::Bash, ExecLimits::default()));
    let outcome = run_sh(
        req,
        ShellKind::Bash,
        ExecLimits::default(),
        pool,
        cancel,
        None,
    )
    .await
    .expect("run_sh should succeed");
    assert_eq!(outcome.exit_code, Some(0));
    assert!(
        String::from_utf8_lossy(&outcome.stdout_raw).contains("done"),
        "stdout={:?}",
        String::from_utf8_lossy(&outcome.stdout_raw)
    );
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "took {:?}, expected fast PGID cleanup",
        start.elapsed()
    );
}

#[test]
fn live_tail_splits_stdout_and_stderr_fairly() {
    let tail = LiveTail::new();
    let big_out = "a".repeat(200);
    let big_err = "e".repeat(200);
    tail.push_stream(big_out.as_bytes(), false);
    tail.push_stream(big_err.as_bytes(), true);
    let snap = tail.read_delta(100);
    let delta = snap.delta.expect("expected combined delta");
    assert!(delta.contains('a'), "expected stdout bytes in {delta:?}");
    assert!(delta.contains('e'), "expected stderr bytes in {delta:?}");
}

#[cfg(unix)]
#[tokio::test]
async fn unix_run_sh_drop_cancels_drain_guard() {
    use std::sync::Arc;
    use tokio_util::sync::CancellationToken;
    let dir = tempfile::tempdir().expect("tempdir");
    let cancel = CancellationToken::new();
    let req = crate::process::sh::ShRequest {
        command: Some("sleep 30".into()),
        argv: None,
        cwd: dir.path().to_path_buf(),
        env: std::collections::BTreeMap::new(),
        stdin: None,
        timeout_s: 30,
        shell: None,
    };
    let limits = crate::types::ExecLimits::default();
    let fut = crate::process::sh::run_sh(
        req,
        crate::types::ShellKind::Auto,
        limits.clone(),
        Arc::new(crate::process::pwsh_pool::PwshPool::new(
            crate::types::ShellKind::Auto,
            limits,
        )),
        cancel,
        None,
    );
    let timed = tokio::time::timeout(std::time::Duration::from_millis(120), fut).await;
    assert!(
        timed.is_err(),
        "expected outer timeout to drop run_sh future"
    );
}

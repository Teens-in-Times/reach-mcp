//! Bounded polling with exponential short backoff, diagnostic timeout snapshots, and
//! deterministic subprocess readiness handshakes (`READY\n` + `stdin.readline()` fence).

use reach_core::{
    terminal::{ReadReceipt, SendReceipt, Terminals},
    types::{Number, ProcReadArgs, ProcSendArgs},
};
use serde_json::json;
use std::{
    future::Future,
    panic::Location,
    thread,
    time::{Duration, Instant},
};

/// Standard line marker emitted by test child processes once initialized.
pub const DEFAULT_READY_LINE: &str = "READY\n";

/// Synchronously poll `step` with short capped exponential backoff (`1ms -> 15ms`) until it
/// returns `Some(T)`, panicking with the caller's location and `diag()` snapshot on timeout.
#[track_caller]
pub fn poll_until<T, F, D>(timeout: Duration, mut step: F, mut diag: D) -> T
where
    F: FnMut() -> Option<T>,
    D: FnMut() -> String,
{
    let caller = Location::caller();
    let started = Instant::now();
    let mut backoff_ms = 1u64;
    loop {
        if let Some(val) = step() {
            return val;
        }
        let elapsed = started.elapsed();
        if elapsed >= timeout {
            let snapshot = diag();
            panic!(
                "poll_until timed out after {elapsed:?} (limit {timeout:?}) at {caller}: {snapshot}"
            );
        }
        let remaining = timeout.saturating_sub(elapsed);
        thread::sleep(Duration::from_millis(backoff_ms).min(remaining));
        backoff_ms = (backoff_ms * 2).min(15);
    }
}

/// Convenience boolean wrapper around [`poll_until`].
#[track_caller]
pub fn poll_until_bool<F>(timeout: Duration, mut cond: F, msg: &str)
where
    F: FnMut() -> bool,
{
    poll_until(timeout, || cond().then_some(()), || msg.to_owned());
}

/// Asynchronously poll `step` with short capped exponential backoff (`2ms -> 15ms`) until it
/// returns `Some(T)`, panicking with the caller's location and `diag()` snapshot on timeout.
#[track_caller]
pub fn poll_until_async<T, F, Fut, D>(
    timeout: Duration,
    mut step: F,
    mut diag: D,
) -> impl Future<Output = T>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Option<T>>,
    D: FnMut() -> String,
{
    let caller = Location::caller();
    async move {
        let started = Instant::now();
        let mut backoff_ms = 2u64;
        loop {
            if let Some(val) = step().await {
                return val;
            }
            let elapsed = started.elapsed();
            if elapsed >= timeout {
                let snapshot = diag();
                panic!(
                    "poll_until_async timed out after {elapsed:?} (limit {timeout:?}) at {caller}: {snapshot}"
                );
            }
            let remaining = timeout.saturating_sub(elapsed);
            tokio::time::sleep(Duration::from_millis(backoff_ms).min(remaining)).await;
            backoff_ms = (backoff_ms * 2).min(15);
        }
    }
}

/// Deterministically block until `proc_id` emits `ready_marker` using `Terminals::read(wait_for)`.
#[track_caller]
pub fn wait_proc_ready<'a>(
    mgr: &'a Terminals,
    owner: &'a str,
    proc_id: &'a str,
    ready_marker: &'a str,
    timeout_ms: u64,
) -> impl Future<Output = ReadReceipt> + 'a {
    let caller = Location::caller();
    async move {
        let rr = mgr
            .read(
                owner,
                ProcReadArgs {
                    id: proc_id.to_owned(),
                    wait_for: Some(ready_marker.to_owned()),
                    wait_ms: Number::new(timeout_ms),
                    ..Default::default()
                },
            )
            .await
            .unwrap_or_else(|e| {
                panic!("wait_proc_ready({proc_id}, {ready_marker:?}) failed at {caller}: {e:?}")
            });
        let combined = format!(
            "{}\n{}",
            rr.screen
                .as_ref()
                .map(|sc| sc.lines.join("\n"))
                .unwrap_or_default(),
            rr.stream
                .as_ref()
                .and_then(|st| st.text.as_deref())
                .unwrap_or_default()
        );
        assert!(
            combined.contains(ready_marker.trim_end_matches(['\r', '\n'])),
            "wait_proc_ready({proc_id}) timed out after {timeout_ms}ms waiting for {ready_marker:?} at {caller}; state={:?}, output={combined:?}",
            rr.state
        );
        rr
    }
}

/// Release a child process blocked on a `stdin.readline()` barrier by sending `token + "\n"`.
#[track_caller]
pub fn release_proc_gate<'a>(
    mgr: &'a Terminals,
    owner: &'a str,
    proc_id: &'a str,
    token: &'a str,
) -> impl Future<Output = SendReceipt> + 'a {
    let caller = Location::caller();
    async move {
        let args: ProcSendArgs = serde_json::from_value(json!({
            "id": proc_id,
            "text": format!("{token}\n"),
        }))
        .expect("valid ProcSendArgs");
        mgr.send(owner, args).await.unwrap_or_else(|e| {
            panic!("release_proc_gate({proc_id}, {token:?}) failed at {caller}: {e:?}")
        })
    }
}

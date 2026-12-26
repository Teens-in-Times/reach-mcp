use super::progress::progress_keepalive_loop;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn progress_keepalive_stops_on_disconnect_and_notify_error() {
    // 1. Cancelling client token (`ct`) stops keepalive promptly even after ticks start.
    let stop = CancellationToken::new();
    let ct = CancellationToken::new();
    let ticks = Arc::new(AtomicUsize::new(0));
    let ticks_bg = ticks.clone();
    let first_tick = Arc::new(tokio::sync::Notify::new());
    let first_tick_bg = first_tick.clone();
    let handle = tokio::spawn(progress_keepalive_loop(
        stop,
        ct.clone(),
        Duration::from_millis(10),
        Duration::from_millis(20),
        move |_| {
            let ticks_inner = ticks_bg.clone();
            let notify = first_tick_bg.clone();
            async move {
                if ticks_inner.fetch_add(1, Ordering::AcqRel) == 0 {
                    notify.notify_one();
                }
                true
            }
        },
    ));
    tokio::time::timeout(Duration::from_secs(2), first_tick.notified())
        .await
        .unwrap();
    ct.cancel();
    tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .unwrap()
        .unwrap();
    let after_cancel = ticks.load(Ordering::Acquire);
    assert!(after_cancel >= 1);

    // 2. When `notify_progress` returns Err (false), keepalive exits immediately.
    let stop2 = CancellationToken::new();
    let ct2 = CancellationToken::new();
    let ticks2 = Arc::new(AtomicUsize::new(0));
    let ticks2_bg = ticks2.clone();
    let handle2 = tokio::spawn(progress_keepalive_loop(
        stop2,
        ct2,
        Duration::from_millis(5),
        Duration::from_millis(20),
        move |_| {
            let t = ticks2_bg.clone();
            async move {
                t.fetch_add(1, Ordering::AcqRel);
                false
            }
        },
    ));
    tokio::time::timeout(Duration::from_secs(2), handle2)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ticks2.load(Ordering::Acquire), 1);

    // 3. Server-side `stop.cancel()` exits promptly before the first tick fires.
    let stop3 = CancellationToken::new();
    let ct3 = CancellationToken::new();
    let ticks3 = Arc::new(AtomicUsize::new(0));
    let ticks3_bg = ticks3.clone();
    let handle3 = tokio::spawn(progress_keepalive_loop(
        stop3.clone(),
        ct3,
        Duration::from_secs(30),
        Duration::from_secs(30),
        move |_| {
            let t = ticks3_bg.clone();
            async move {
                t.fetch_add(1, Ordering::AcqRel);
                true
            }
        },
    ));
    stop3.cancel();
    tokio::time::timeout(Duration::from_secs(2), handle3)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ticks3.load(Ordering::Acquire), 0);
}

#[test]
fn config_example_json_deserializes_strictly() {
    let raw = include_str!("../../../../config.example.json");
    let cfg: crate::config::Config = serde_json::from_str(raw).unwrap();
    assert_eq!(cfg.advanced.durability, crate::types::Durability::Balanced);
    assert_eq!(cfg.advanced.default_max_output_tokens, 10_000);
    assert_eq!(cfg.host_label.as_deref(), Some("workstation"));
}

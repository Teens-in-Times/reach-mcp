//! Lightweight MCP `notifications/progress` heartbeat for long-running `Exec` / `Wait` calls.
//!
//! Emits periodic progress updates ONLY when the client supplies a `progressToken` AND the call
//! runs longer than 2 seconds, keeping fast calls on zero-overhead JSON responses.
use crate::audit::Telemetry;
use rmcp::{
    model::ProgressNotificationParam,
    service::{RequestContext, RoleServer},
};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

pub(super) async fn progress_keepalive_loop<F, Fut>(
    stop: CancellationToken,
    ct: CancellationToken,
    initial_delay: Duration,
    period: Duration,
    mut on_tick: F,
) where
    F: FnMut(u64) -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let started_at = Instant::now();
    tokio::select! {
        _ = stop.cancelled() => return,
        _ = ct.cancelled() => return,
        _ = tokio::time::sleep(initial_delay) => {}
    }
    let mut interval = tokio::time::interval(period);
    loop {
        tokio::select! {
            _ = stop.cancelled() => break,
            _ = ct.cancelled() => break,
            _ = interval.tick() => {
                if !on_tick(started_at.elapsed().as_secs()).await {
                    break;
                }
            }
        }
    }
}

/// Emit SSE progress heartbeats ONLY when the client supplied a `progressToken` AND the
/// operation runs > 2s, reporting safe elapsed/status info (zero sensitive path/command leaks).
pub(super) fn spawn_progress_keepalive(
    ctx: &RequestContext<RoleServer>,
    op_label: String,
    telemetry: Arc<Telemetry>,
    status_hint: Option<Arc<dyn Fn() -> Option<String> + Send + Sync>>,
) -> (CancellationToken, Option<tokio::task::JoinHandle<()>>) {
    let stop = CancellationToken::new();
    let handle = ctx.meta.get_progress_token().map(|token| {
        let stop_inner = stop.clone();
        let ct_inner = ctx.ct.clone();
        let peer_inner = ctx.peer.clone();
        tokio::spawn(async move {
            progress_keepalive_loop(
                stop_inner,
                ct_inner,
                Duration::from_secs(2),
                Duration::from_secs(3),
                |elapsed| {
                    let extra = status_hint.as_ref().and_then(|f| f());
                    let msg = match extra {
                        Some(s) if !s.is_empty() => format!("{op_label} running ({elapsed}s, {s})"),
                        _ => format!("{op_label} running ({elapsed}s)"),
                    };
                    let param = ProgressNotificationParam::new(token.clone(), elapsed as f64)
                        .with_message(msg);
                    let peer = peer_inner.clone();
                    let tel = Arc::clone(&telemetry);
                    async move {
                        if peer.notify_progress(param).await.is_ok() {
                            tel.record_progress_notification();
                            true
                        } else {
                            false
                        }
                    }
                },
            )
            .await;
        })
    });
    (stop, handle)
}

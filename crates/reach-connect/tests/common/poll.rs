//! Deterministic async polling helper for `reach-connect` integration tests.
use std::time::Duration;

pub async fn poll_until<F>(timeout: Duration, interval: Duration, msg: &str, mut pred: F)
where
    F: FnMut() -> bool,
{
    let deadline = tokio::time::Instant::now() + timeout;
    while !pred() {
        assert!(tokio::time::Instant::now() < deadline, "{msg}");
        tokio::time::sleep(interval).await;
    }
}

//! Optional loopback-only HTTP/1.1 read-only admin server (`/health` and `/metrics`) for `reach-relay`.
//!
//! Enforces loopback bind, loopback `Host` header, absence of browser `Origin` headers (DNS-rebinding
//! defense), multi-segment header reading with bounded size/timeouts, and bounded write timeouts.

use anyhow::{Context, Result, ensure};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    task::{JoinHandle, JoinSet},
};
use tokio_util::sync::CancellationToken;

use crate::{
    log_util,
    relay::{
        gateway::is_loopback_host_header,
        server::{metrics::RelayMetrics, reload::ReloadableRegistry},
    },
};

const MAX_ADMIN_CONNS: usize = 16;
const ADMIN_READ_TIMEOUT: Duration = Duration::from_secs(5);
const ADMIN_WRITE_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_ADMIN_REQ_BYTES: usize = 8 * 1024;

pub async fn spawn_admin_server(
    addr: SocketAddr,
    metrics: Arc<RelayMetrics>,
    registry: Arc<ReloadableRegistry>,
    stop: CancellationToken,
) -> Result<(SocketAddr, JoinHandle<()>)> {
    ensure!(
        addr.ip().is_loopback(),
        "admin_listen ({addr}) must be a loopback address (127.0.0.1 or ::1)"
    );
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("failed to bind relay admin listener on {addr}"))?;
    let bound_addr = listener.local_addr().unwrap_or(addr);
    log_util::log_info(
        "reach-relay",
        &format!("admin HTTP server listening on http://{bound_addr} (/health, /metrics)"),
    );
    let handle = tokio::spawn(async move {
        let sem = Arc::new(Semaphore::new(MAX_ADMIN_CONNS));
        let mut tasks = JoinSet::new();
        loop {
            while tasks.try_join_next().is_some() {}
            let (tcp, _) = tokio::select! {
                biased;
                _ = stop.cancelled() => break,
                Some(_) = tasks.join_next(), if !tasks.is_empty() => continue,
                res = listener.accept() => match res {
                    Ok(pair) => pair,
                    Err(_) => {
                        tokio::select! {
                            _ = stop.cancelled() => break,
                            _ = tokio::time::sleep(Duration::from_millis(50)) => continue,
                        }
                    }
                }
            };
            let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                drop(tcp);
                continue;
            };
            let m = Arc::clone(&metrics);
            let r = Arc::clone(&registry);
            tasks.spawn(async move {
                let _permit = permit;
                let _ = handle_admin_conn(tcp, m, r).await;
            });
        }
        drop(listener);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::timeout_at(deadline, tasks.join_next())
            .await
            .ok()
            .flatten()
            .is_some()
        {}
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    });
    Ok((bound_addr, handle))
}

async fn read_admin_head(tcp: &mut TcpStream) -> Option<String> {
    let mut buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 1024];
    let deadline = tokio::time::Instant::now() + ADMIN_READ_TIMEOUT;
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            return std::str::from_utf8(&buf[..pos]).ok().map(str::to_owned);
        }
        if buf.len() >= MAX_ADMIN_REQ_BYTES {
            return None;
        }
        let n = tokio::time::timeout_at(deadline, tcp.read(&mut tmp))
            .await
            .ok()?
            .ok()?;
        if n == 0 {
            return None;
        }
        let take = n.min(MAX_ADMIN_REQ_BYTES.saturating_sub(buf.len()));
        buf.extend_from_slice(&tmp[..take]);
    }
}

async fn handle_admin_conn(
    mut tcp: TcpStream,
    metrics: Arc<RelayMetrics>,
    registry: Arc<ReloadableRegistry>,
) -> Result<()> {
    let Some(req_str) = read_admin_head(&mut tcp).await else {
        return Ok(());
    };
    let mut lines = req_str.split("\r\n");
    let first_line = lines.next().unwrap_or("");
    let mut parts = first_line.split(' ');
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("");
    let mut syntax_ok = parts.next().is_none()
        && !method.is_empty()
        && path.starts_with('/')
        && matches!(version, "HTTP/1.1" | "HTTP/1.0");

    let mut host_count = 0usize;
    let mut host_valid = false;
    let mut has_origin = false;
    for line in lines {
        if line.is_empty() {
            syntax_ok = false;
            break;
        }
        let Some((name, val)) = line.split_once(':') else {
            syntax_ok = false;
            break;
        };
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            syntax_ok = false;
            break;
        }
        let lower = name.to_ascii_lowercase();
        if lower == "host" {
            host_count += 1;
            host_valid = is_loopback_host_header(val);
        } else if lower == "origin" {
            has_origin = true;
        }
    }

    let mut head_only = false;
    let (status, body) = if !syntax_ok {
        (
            "400 Bad Request",
            r#"{"error":"malformed HTTP request"}"#.to_owned(),
        )
    } else if has_origin || (host_count > 0 && !host_valid) {
        (
            "403 Forbidden",
            r#"{"error":"forbidden host or origin"}"#.to_owned(),
        )
    } else if (version == "HTTP/1.1" && host_count != 1) || host_count > 1 {
        (
            "400 Bad Request",
            r#"{"error":"invalid Host header"}"#.to_owned(),
        )
    } else {
        match (method, path) {
            ("GET" | "HEAD", "/health") | ("GET" | "HEAD", "/health/") => {
                head_only = method == "HEAD";
                let reg_count = registry.snapshot().len();
                let body = serde_json::json!({
                    "ok": true,
                    "uptime_secs": metrics.uptime_secs(),
                    "registered_nodes": reg_count,
                    "active_nodes": metrics.active_node_count(),
                })
                .to_string();
                ("200 OK", body)
            }
            ("GET", "/metrics") | ("GET", "/metrics/") => {
                let reg_count = registry.snapshot().len();
                let snap = metrics.snapshot(reg_count);
                let body =
                    serde_json::to_string(&snap).unwrap_or_else(|_| r#"{"ok":false}"#.to_owned());
                ("200 OK", body)
            }
            _ => ("404 Not Found", r#"{"error":"not found"}"#.to_owned()),
        }
    };

    let resp = if head_only {
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
    } else {
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    };
    let _ = tokio::time::timeout(ADMIN_WRITE_TIMEOUT, tcp.write_all(resp.as_bytes())).await;
    let _ = tokio::time::timeout(ADMIN_WRITE_TIMEOUT, tcp.shutdown()).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relay::server::auth::NodeRegistry;

    #[tokio::test]
    async fn admin_server_serves_health_and_metrics_and_blocks_rebinding_and_non_loopback() {
        let metrics = Arc::new(RelayMetrics::new());
        let reg = Arc::new(ReloadableRegistry::from_static(
            NodeRegistry::from_entries(vec![]).unwrap(),
        ));
        let stop = CancellationToken::new();

        assert!(
            spawn_admin_server(
                SocketAddr::from(([0, 0, 0, 0], 0)),
                Arc::clone(&metrics),
                Arc::clone(&reg),
                stop.clone(),
            )
            .await
            .is_err()
        );

        let (addr, handle) = spawn_admin_server(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            Arc::clone(&metrics),
            Arc::clone(&reg),
            stop.clone(),
        )
        .await
        .unwrap();

        let mut c1 = TcpStream::connect(addr).await.unwrap();
        c1.write_all(b"GET /health HTTP/1.1\r\n").await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        c1.write_all(b"Host: 127.0.0.1\r\n\r\n").await.unwrap();
        let mut r1 = String::new();
        c1.read_to_string(&mut r1).await.unwrap();
        assert!(r1.starts_with("HTTP/1.1 200 OK"), "{r1}");
        assert!(r1.contains(r#""ok":true"#), "{r1}");

        let mut c_bad = TcpStream::connect(addr).await.unwrap();
        c_bad
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: evil.attacker\r\n\r\n")
            .await
            .unwrap();
        let mut r_bad = String::new();
        c_bad.read_to_string(&mut r_bad).await.unwrap();
        assert!(r_bad.starts_with("HTTP/1.1 403 Forbidden"), "{r_bad}");

        let mut c2 = TcpStream::connect(addr).await.unwrap();
        c2.write_all(b"GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .unwrap();
        let mut r2 = String::new();
        c2.read_to_string(&mut r2).await.unwrap();
        assert!(r2.starts_with("HTTP/1.1 200 OK"), "{r2}");
        assert!(r2.contains(r#""active_nodes":0"#), "{r2}");

        stop.cancel();
        let _ = handle.await;
    }
}

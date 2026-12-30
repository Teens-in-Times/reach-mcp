//! Shared low-level TCP/signal networking primitives (T0 pure leaf).
//!
//! Centralizes dual-stack listener binding, TCP socket tuning (`TCP_NODELAY` + keepalive),
//! RFC 8305 Happy Eyeballs dual-stack dialing, and cross-platform shutdown signal handling.

use anyhow::{Context, Result, anyhow};
use socket2::{Domain, Protocol, SockAddr, SockRef, Socket, TcpKeepalive, Type};
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream},
    task::JoinSet,
};

const TCP_LISTEN_BACKLOG: i32 = 1024;
const TCP_KEEPALIVE_TIME: Duration = Duration::from_secs(30);
const TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
/// RFC 8305 Connection Attempt Delay (250 ms) between staggered address-family races.
pub const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(250);

/// Apply `TCP_NODELAY = true` and OS TCP keepalive probes (`30s` idle, `10s` interval).
pub fn configure_tcp_stream(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let keepalive = TcpKeepalive::new()
        .with_time(TCP_KEEPALIVE_TIME)
        .with_interval(TCP_KEEPALIVE_INTERVAL);
    let _ = SockRef::from(stream).set_tcp_keepalive(&keepalive);
}

/// Bind a `tokio::net::TcpListener` via `socket2::Socket` with unified `IPV6_V6ONLY` semantics
/// across Windows and Unix, `nonblocking`, and safe address reuse (omitted on Windows to prevent
/// port hijacking).
pub fn bind_dual_stack_listener(listen: SocketAddr, ipv6_only: bool) -> Result<TcpListener> {
    let domain = Domain::for_address(listen);
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))
        .context("failed to create TCP listener socket")?;

    if listen.is_ipv6() {
        socket
            .set_only_v6(ipv6_only)
            .with_context(|| format!("failed to set IPV6_V6ONLY={ipv6_only} on {listen}"))?;
    }

    socket
        .set_nonblocking(true)
        .context("failed to set nonblocking on TCP listener socket")?;

    #[cfg(not(windows))]
    socket
        .set_reuse_address(true)
        .context("failed to set SO_REUSEADDR on TCP listener socket")?;

    socket
        .bind(&SockAddr::from(listen))
        .with_context(|| format!("failed to bind TCP listener on {listen}"))?;
    socket
        .listen(TCP_LISTEN_BACKLOG)
        .with_context(|| format!("failed to listen on {listen}"))?;

    let std_listener: std::net::TcpListener = socket.into();
    TcpListener::from_std(std_listener)
        .context("failed to convert std TcpListener into tokio TcpListener")
}

/// Wait for OS termination signal (`SIGINT` or `SIGTERM` on Unix, `Ctrl+C` on Windows).
pub async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut sigterm) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = sigterm.recv() => {}
            }
        } else {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Interleave IPv6 and IPv4 `SocketAddr`s per RFC 8305 §4, preserving the first family preference
/// while ensuring alternating address families so a blackholed IPv6 route never stalls IPv4.
pub fn interleave_happy_eyeballs(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    if addrs.len() <= 1 {
        return addrs;
    }
    let first_is_v6 = addrs[0].is_ipv6();
    let mut primary = Vec::new();
    let mut secondary = Vec::new();
    for addr in addrs {
        if addr.is_ipv6() == first_is_v6 {
            if !primary.contains(&addr) {
                primary.push(addr);
            }
        } else if !secondary.contains(&addr) {
            secondary.push(addr);
        }
    }
    let mut out = Vec::with_capacity(primary.len() + secondary.len());
    let mut p = primary.into_iter();
    let mut s = secondary.into_iter();
    loop {
        let a = p.next();
        let b = s.next();
        if a.is_none() && b.is_none() {
            break;
        }
        if let Some(addr) = a {
            out.push(addr);
        }
        if let Some(addr) = b {
            out.push(addr);
        }
    }
    out
}

/// Connect to a resolved list of `SocketAddr`s using RFC 8305 Happy Eyeballs staggered racing.
pub async fn happy_eyeballs_connect_addrs(
    addrs: Vec<SocketAddr>,
    total_timeout: Duration,
    stagger: Duration,
) -> Result<TcpStream> {
    let ordered = interleave_happy_eyeballs(addrs);
    if ordered.is_empty() {
        return Err(anyhow!("no resolved socket addresses to connect"));
    }
    if ordered.len() == 1 {
        let addr = ordered[0];
        let stream = tokio::time::timeout(total_timeout, TcpStream::connect(addr))
            .await
            .with_context(|| format!("TCP connect timed out for {addr}"))?
            .with_context(|| format!("TCP connect failed for {addr}"))?;
        configure_tcp_stream(&stream);
        return Ok(stream);
    }

    let fut = async move {
        let mut inflight: JoinSet<std::io::Result<TcpStream>> = JoinSet::new();
        let mut next_idx = 0usize;
        let mut last_err: Option<std::io::Error> = None;

        let first = ordered[next_idx];
        next_idx += 1;
        inflight.spawn(async move { TcpStream::connect(first).await });

        loop {
            if next_idx < ordered.len() {
                let timer = tokio::time::sleep(stagger);
                tokio::pin!(timer);
                tokio::select! {
                    biased;
                    res = inflight.join_next(), if !inflight.is_empty() => {
                        match res {
                            Some(Ok(Ok(stream))) => {
                                inflight.abort_all();
                                configure_tcp_stream(&stream);
                                return Ok(stream);
                            }
                            Some(Ok(Err(e))) => {
                                last_err = Some(e);
                                let addr = ordered[next_idx];
                                next_idx += 1;
                                inflight.spawn(async move { TcpStream::connect(addr).await });
                            }
                            Some(Err(_)) | None => {}
                        }
                    }
                    _ = &mut timer => {
                        let addr = ordered[next_idx];
                        next_idx += 1;
                        inflight.spawn(async move { TcpStream::connect(addr).await });
                    }
                }
            } else {
                match inflight.join_next().await {
                    Some(Ok(Ok(stream))) => {
                        inflight.abort_all();
                        configure_tcp_stream(&stream);
                        return Ok(stream);
                    }
                    Some(Ok(Err(e))) => {
                        last_err = Some(e);
                    }
                    Some(Err(_)) => {}
                    None => {
                        return Err(last_err.map(anyhow::Error::from).unwrap_or_else(|| {
                            anyhow!("all Happy Eyeballs connect attempts failed")
                        }));
                    }
                }
            }
        }
    };

    tokio::time::timeout(total_timeout, fut)
        .await
        .context("TCP connect timed out")?
}

/// Resolve `host:port` (bypassing DNS for IP literals) and connect with RFC 8305 Happy Eyeballs.
pub async fn happy_eyeballs_connect(
    host: &str,
    port: u16,
    total_timeout: Duration,
) -> Result<TcpStream> {
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        let addr = SocketAddr::new(ip, port);
        let stream = tokio::time::timeout(total_timeout, TcpStream::connect(addr))
            .await
            .with_context(|| format!("direct dial timed out for {addr}"))?
            .with_context(|| format!("direct dial failed for {addr}"))?;
        configure_tcp_stream(&stream);
        return Ok(stream);
    }

    let deadline = tokio::time::Instant::now() + total_timeout;
    let resolved: Vec<SocketAddr> =
        tokio::time::timeout_at(deadline, tokio::net::lookup_host((bare, port)))
            .await
            .with_context(|| format!("DNS lookup timed out for {bare}:{port}"))?
            .with_context(|| format!("DNS lookup failed for {bare}:{port}"))?
            .collect();

    let now = tokio::time::Instant::now();
    anyhow::ensure!(
        now < deadline,
        "DNS lookup exhausted connect timeout for {bare}:{port}"
    );
    let remaining = deadline.saturating_duration_since(now);
    happy_eyeballs_connect_addrs(resolved, remaining, HAPPY_EYEBALLS_DELAY)
        .await
        .with_context(|| format!("direct dial failed for {bare}:{port}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn interleave_alternates_v6_and_v4_and_deduplicates() {
        let v6_1 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 443);
        let v6_2 = SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2)),
            443,
        );
        let v4_1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
        let v4_2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 443);
        let ordered = interleave_happy_eyeballs(vec![v6_1, v6_2, v6_1, v4_1, v4_2]);
        assert_eq!(ordered, vec![v6_1, v4_1, v6_2, v4_2]);
    }

    #[tokio::test]
    async fn happy_eyeballs_falls_back_fast_to_reachable_addr() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good_addr = listener.local_addr().unwrap();
        let temp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bad_addr = temp.local_addr().unwrap();
        drop(temp);

        let accept = tokio::spawn(async move { listener.accept().await });
        let stream = happy_eyeballs_connect_addrs(
            vec![bad_addr, good_addr],
            Duration::from_secs(5),
            Duration::from_millis(50),
        )
        .await
        .expect("happy eyeballs must succeed on fallback address");
        assert_eq!(stream.peer_addr().unwrap(), good_addr);
        let _ = accept.await;
    }
}

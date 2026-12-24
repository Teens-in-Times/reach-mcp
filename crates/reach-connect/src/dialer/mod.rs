//! Outbound TCP dialers: direct, SOCKS5 (RFC 1928/1929), and HTTP CONNECT (mihomo-compatible).

mod http_connect;
mod proxy;
mod socks5;

#[cfg(test)]
mod tests;

pub use http_connect::HttpConnectDialer;
pub use proxy::{ProxyAuth, ProxyConfig, ProxyScheme};
pub use socks5::Socks5Dialer;

use anyhow::{Context, Result, ensure};
use std::{future::Future, net::Ipv6Addr, time::Duration};
use tokio::net::TcpStream;

pub(crate) const DIAL_TIMEOUT: Duration = Duration::from_secs(15);

/// Validate a target `(host, port)` pair before handing it to any dialer.
pub(crate) fn validate_target(host: &str, port: u16) -> Result<()> {
    ensure!(port > 0, "target port must be positive");
    ensure!(!host.is_empty(), "target host must be non-empty");
    ensure!(
        host.len() <= 255,
        "target host exceeds 255-byte limit (got {} bytes)",
        host.len()
    );
    ensure!(
        !host.chars().any(|c| c.is_whitespace()
            || c.is_control()
            || matches!(c, '@' | '/' | '\\' | '?' | '#')),
        "target host contains forbidden characters"
    );
    if host.contains([':', '[', ']']) {
        let bare = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        ensure!(
            !bare.contains(['[', ']']) && bare.parse::<Ipv6Addr>().is_ok(),
            "target host with ':', '[', or ']' must be a valid IPv6 literal"
        );
    }
    Ok(())
}

/// Format `host:port`, bracketing bare IPv6 literals.
pub(crate) fn format_host_port(host: &str, port: u16) -> String {
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if bare.contains(':') {
        format!("[{bare}]:{port}")
    } else {
        format!("{bare}:{port}")
    }
}

/// Common trait for establishing an outbound TCP connection to `(host, port)`.
pub trait OutboundDialer: Send + Sync {
    fn dial(&self, host: &str, port: u16) -> impl Future<Output = Result<TcpStream>> + Send;
}

/// Direct TCP dialer without an intermediate proxy.
#[derive(Clone, Debug, Default)]
pub struct DirectDialer;

impl OutboundDialer for DirectDialer {
    async fn dial(&self, host: &str, port: u16) -> Result<TcpStream> {
        validate_target(host, port)?;
        let addr = format_host_port(host, port);
        let stream = tokio::time::timeout(DIAL_TIMEOUT, TcpStream::connect(&addr))
            .await
            .context("direct dial timed out")?
            .with_context(|| format!("direct dial failed for {addr}"))?;
        let _ = stream.set_nodelay(true);
        Ok(stream)
    }
}

/// Unified dialer dispatching to direct, SOCKS5, or HTTP CONNECT based on configuration.
#[derive(Clone, Debug)]
pub enum Dialer {
    Direct(DirectDialer),
    Socks5(Socks5Dialer),
    HttpConnect(HttpConnectDialer),
}

impl Dialer {
    pub fn from_proxy(proxy: Option<ProxyConfig>) -> Self {
        match proxy {
            None => Self::Direct(DirectDialer),
            Some(cfg) => match cfg.scheme {
                ProxyScheme::Socks5 => Self::Socks5(Socks5Dialer::new(cfg)),
                ProxyScheme::Http => Self::HttpConnect(HttpConnectDialer::new(cfg)),
            },
        }
    }
}

impl OutboundDialer for Dialer {
    async fn dial(&self, host: &str, port: u16) -> Result<TcpStream> {
        match self {
            Self::Direct(d) => d.dial(host, port).await,
            Self::Socks5(d) => d.dial(host, port).await,
            Self::HttpConnect(d) => d.dial(host, port).await,
        }
    }
}

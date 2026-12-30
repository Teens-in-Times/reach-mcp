//! Pure-Tokio RFC 1928 / RFC 1929 SOCKS5 client dialer with remote DNS resolution (`ATYP = 0x03`).

use super::{DIAL_TIMEOUT, OutboundDialer, ProxyAuth, ProxyConfig, validate_target};
use anyhow::{Context, Result, bail, ensure};
use std::net::{Ipv4Addr, Ipv6Addr};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

#[derive(Clone, Debug)]
pub struct Socks5Dialer {
    proxy: ProxyConfig,
}

impl Socks5Dialer {
    pub fn new(proxy: ProxyConfig) -> Self {
        Self { proxy }
    }

    async fn handshake(&self, stream: &mut TcpStream, host: &str, port: u16) -> Result<()> {
        // 1. Greeting: VER=5, NMETHODS, METHODS
        match &self.proxy.auth {
            Some(_) => {
                stream.write_all(&[0x05, 0x01, 0x02]).await?;
            }
            None => {
                stream.write_all(&[0x05, 0x01, 0x00]).await?;
            }
        }
        let mut greeting_reply = [0u8; 2];
        stream
            .read_exact(&mut greeting_reply)
            .await
            .context("SOCKS5 proxy closed during method negotiation")?;
        ensure!(
            greeting_reply[0] == 0x05,
            "unexpected SOCKS version {}",
            greeting_reply[0]
        );
        match greeting_reply[1] {
            0x00 => {
                ensure!(
                    self.proxy.auth.is_none(),
                    "SOCKS5 proxy selected no-auth despite configured credentials"
                );
            }
            0x02 => {
                let auth = self
                    .proxy
                    .auth
                    .as_ref()
                    .context("SOCKS5 proxy requires username/password authentication")?;
                write_rfc1929_auth(stream, auth).await?;
            }
            0xFF => bail!("SOCKS5 proxy rejected all offered authentication methods"),
            other => bail!("SOCKS5 proxy selected unsupported auth method 0x{other:02x}"),
        }

        // 2. CONNECT request: VER=5, CMD=1 (CONNECT), RSV=0, ATYP, DST.ADDR, DST.PORT
        let bare = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        let mut req = Vec::with_capacity(7 + bare.len());
        req.extend_from_slice(&[0x05, 0x01, 0x00]);
        if let Ok(v4) = bare.parse::<Ipv4Addr>() {
            req.push(0x01);
            req.extend_from_slice(&v4.octets());
        } else if let Ok(v6) = bare.parse::<Ipv6Addr>() {
            req.push(0x04);
            req.extend_from_slice(&v6.octets());
        } else {
            let domain = bare.as_bytes();
            ensure!(
                !domain.is_empty() && domain.len() <= 255,
                "SOCKS5 domain length must be 1..=255 bytes"
            );
            req.push(0x03);
            req.push(u8::try_from(domain.len()).context("domain length overflow")?);
            req.extend_from_slice(domain);
        }
        req.extend_from_slice(&port.to_be_bytes());
        stream.write_all(&req).await?;

        // 3. CONNECT reply: VER, REP, RSV, ATYP, BND.ADDR, BND.PORT
        let mut hdr = [0u8; 4];
        stream
            .read_exact(&mut hdr)
            .await
            .context("SOCKS5 proxy closed during CONNECT reply")?;
        ensure!(hdr[0] == 0x05, "invalid SOCKS5 reply version {}", hdr[0]);
        ensure!(hdr[2] == 0x00, "invalid SOCKS5 reply RSV 0x{:02x}", hdr[2]);
        if hdr[1] != 0x00 {
            bail!(
                "SOCKS5 CONNECT rejected: {} (code 0x{:02x})",
                socks5_reply_reason(hdr[1]),
                hdr[1]
            );
        }
        // Drain BND.ADDR + BND.PORT so zero trailing bytes remain in the tunnel stream.
        match hdr[3] {
            0x01 => {
                let mut skip = [0u8; 6];
                stream.read_exact(&mut skip).await?;
            }
            0x04 => {
                let mut skip = [0u8; 18];
                stream.read_exact(&mut skip).await?;
            }
            0x03 => {
                let len = usize::from(stream.read_u8().await?);
                let mut skip = vec![0u8; len + 2];
                stream.read_exact(&mut skip).await?;
            }
            other => bail!("SOCKS5 reply returned unknown ATYP 0x{other:02x}"),
        }
        Ok(())
    }
}

async fn write_rfc1929_auth(stream: &mut TcpStream, auth: &ProxyAuth) -> Result<()> {
    let u = auth.username.as_bytes();
    let p = auth.password.as_bytes();
    ensure!(
        !u.is_empty() && u.len() <= 255 && p.len() <= 255,
        "SOCKS5 RFC 1929 username/password must be <= 255 bytes"
    );
    let mut buf = Vec::with_capacity(3 + u.len() + p.len());
    buf.push(0x01);
    buf.push(u8::try_from(u.len()).context("username length overflow")?);
    buf.extend_from_slice(u);
    buf.push(u8::try_from(p.len()).context("password length overflow")?);
    buf.extend_from_slice(p);
    stream.write_all(&buf).await?;

    let mut reply = [0u8; 2];
    stream
        .read_exact(&mut reply)
        .await
        .context("SOCKS5 proxy closed during RFC 1929 auth")?;
    ensure!(
        reply[0] == 0x01 && reply[1] == 0x00,
        "SOCKS5 username/password authentication failed (status 0x{:02x})",
        reply[1]
    );
    Ok(())
}

fn socks5_reply_reason(code: u8) -> &'static str {
    match code {
        0x01 => "general SOCKS server failure",
        0x02 => "connection not allowed by ruleset",
        0x03 => "network unreachable",
        0x04 => "host unreachable",
        0x05 => "connection refused",
        0x06 => "TTL expired",
        0x07 => "command not supported",
        0x08 => "address type not supported",
        _ => "unknown error",
    }
}

impl OutboundDialer for Socks5Dialer {
    async fn dial(&self, host: &str, port: u16) -> Result<TcpStream> {
        validate_target(host, port)?;
        let fut = async {
            let mut stream = crate::net_util::happy_eyeballs_connect(
                &self.proxy.host,
                self.proxy.port,
                DIAL_TIMEOUT,
            )
            .await
            .with_context(|| format!("failed to connect to SOCKS5 proxy {}", self.proxy))?;
            self.handshake(&mut stream, host, port).await?;
            Ok::<TcpStream, anyhow::Error>(stream)
        };
        tokio::time::timeout(DIAL_TIMEOUT, fut)
            .await
            .with_context(|| format!("SOCKS5 dial via {} timed out", self.proxy))?
    }
}

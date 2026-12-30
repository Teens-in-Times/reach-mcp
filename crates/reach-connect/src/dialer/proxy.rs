//! Proxy URI parser (`socks5://`, `socks5h://`, `http://`) with credential-redacting Debug/Display.

use anyhow::{Context, Result, bail, ensure};
use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyScheme {
    /// SOCKS5 with remote DNS resolution (`socks5://` and `socks5h://`).
    Socks5,
    /// HTTP CONNECT proxy (`http://`).
    Http,
}

impl ProxyScheme {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Socks5 => "socks5",
            Self::Http => "http",
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct ProxyAuth {
    pub username: String,
    pub password: String,
}

impl fmt::Debug for ProxyAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyAuth")
            .field("username", &"<redacted>")
            .field("password", &"<redacted>")
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct ProxyConfig {
    pub scheme: ProxyScheme,
    pub host: String,
    pub port: u16,
    pub auth: Option<ProxyAuth>,
}

impl fmt::Debug for ProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyConfig")
            .field("scheme", &self.scheme)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("auth", &self.auth.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl fmt::Display for ProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.auth.is_some() {
            write!(
                f,
                "{}://<redacted>@{host}:{}",
                self.scheme.as_str(),
                self.port
            )
        } else {
            write!(f, "{}://{host}:{}", self.scheme.as_str(), self.port)
        }
    }
}

fn percent_decode(raw: &str) -> Result<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            ensure!(
                i + 2 < bytes.len(),
                "incomplete percent-encoding in proxy URI"
            );
            let hi = decode_hex(bytes[i + 1])?;
            let lo = decode_hex(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).context("proxy URI credentials must be valid UTF-8")
}

fn decode_hex(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => bail!("invalid hex escape in proxy URI"),
    }
}

fn parse_host_port(authority: &str) -> Result<(String, u16)> {
    ensure!(!authority.is_empty(), "proxy host:port must be non-empty");
    if let Some(rest) = authority.strip_prefix('[') {
        let (v6, port_part) = rest
            .split_once("]:")
            .context("IPv6 proxy address must be formatted as [addr]:port")?;
        ensure!(
            v6.parse::<std::net::Ipv6Addr>().is_ok(),
            "invalid IPv6 address in proxy URI"
        );
        let port: u16 = port_part.parse().context("invalid proxy port")?;
        ensure!(port > 0, "proxy port must be positive");
        return Ok((v6.to_owned(), port));
    }
    let (host, port_part) = authority
        .rsplit_once(':')
        .context("proxy URI must include an explicit :port")?;
    ensure!(
        !host.is_empty()
            && host.len() <= 255
            && !host.contains(':')
            && !host.contains('[')
            && !host.contains(']')
            && !host.contains('\\'),
        "invalid proxy host"
    );
    let port: u16 = port_part.parse().context("invalid proxy port")?;
    ensure!(port > 0, "proxy port must be positive");
    Ok((host.to_owned(), port))
}

impl ProxyConfig {
    pub fn parse(raw: &str) -> Result<Self> {
        ensure!(
            !raw.is_empty() && !raw.chars().any(|c| c.is_control() || c.is_whitespace()),
            "proxy URI must be non-empty and free of whitespace or control characters"
        );
        let (scheme_raw, rest) = raw
            .split_once("://")
            .context("proxy URI must start with socks5://, socks5h://, or http://")?;
        let scheme = match scheme_raw.to_ascii_lowercase().as_str() {
            "socks5" | "socks5h" => ProxyScheme::Socks5,
            "http" => ProxyScheme::Http,
            other => {
                bail!("unsupported proxy scheme '{other}' (expected socks5, socks5h, or http)")
            }
        };
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        ensure!(
            !rest.contains(['/', '?', '#']),
            "proxy URI must not contain path, query, or fragment"
        );
        let (auth, host_port) = match rest.rsplit_once('@') {
            Some((userinfo, hp)) => {
                let (u_raw, p_raw) = userinfo
                    .split_once(':')
                    .context("proxy URI userinfo must be formatted as user:pass@host:port")?;
                let username = percent_decode(u_raw)?;
                let password = percent_decode(p_raw)?;
                ensure!(
                    !username.is_empty()
                        && !username.chars().any(char::is_control)
                        && !password.chars().any(char::is_control),
                    "proxy credentials must have non-empty username and no control characters"
                );
                if scheme == ProxyScheme::Http {
                    ensure!(
                        !username.contains(':'),
                        "HTTP proxy username must not contain ':'"
                    );
                }
                (Some(ProxyAuth { username, password }), hp)
            }
            None => (None, rest),
        };
        let (host, port) = parse_host_port(host_port)?;
        Ok(Self {
            scheme,
            host,
            port,
            auth,
        })
    }

    pub fn connect_addr(&self) -> String {
        super::format_host_port(&self.host, self.port)
    }
}

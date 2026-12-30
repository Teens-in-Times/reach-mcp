//! Pure-safe HAProxy PROXY protocol v2 binary header parser and trusted-proxy CIDR allowlist.
//!
//! Enables `reach-relay` running behind an L4 reverse proxy (Nginx `stream` with
//! `proxy_protocol on`, HAProxy `send-proxy-v2`, Envoy, Caddy L4) to recover the real
//! client `IpAddr` for per-IP rate limiting and connection quotas without terminating TLS,
//! while strictly rejecting spoofed headers from untrusted TCP peers.

#![forbid(unsafe_code)]

use anyhow::{Context, Result, bail, ensure};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    str::FromStr,
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt};

/// 12-byte HAProxy PROXY protocol v2 binary signature.
pub const PROXY_V2_SIG: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];
const PROXY_V2_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_PROXY_V2_ADDR_LEN: usize = 4096;

/// Parsed IPv4/IPv6 CIDR network or single host address for `trusted_proxies`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpNet {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
}

impl IpNet {
    pub fn contains(&self, raw_ip: IpAddr) -> bool {
        let ip = raw_ip.to_canonical();
        match (*self, ip) {
            (Self::V4 { network, mask }, IpAddr::V4(v4)) => (u32::from(v4) & mask) == network,
            (Self::V6 { network, mask }, IpAddr::V6(v6)) => (u128::from(v6) & mask) == network,
            _ => false,
        }
    }
}

fn ipv4_net_with_prefix(v4: Ipv4Addr, prefix: u32) -> IpNet {
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX.checked_shl(32 - prefix).unwrap_or(0)
    };
    IpNet::V4 {
        network: u32::from(v4) & mask,
        mask,
    }
}

impl FromStr for IpNet {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        let trimmed = s.trim();
        ensure!(!trimmed.is_empty(), "trusted proxy CIDR must not be empty");
        match trimmed.split_once('/') {
            Some((addr_str, prefix_str)) => {
                let ip: IpAddr = addr_str
                    .parse()
                    .with_context(|| format!("invalid IP address in CIDR '{trimmed}'"))?;
                let prefix: u32 = prefix_str
                    .parse()
                    .with_context(|| format!("invalid prefix length in CIDR '{trimmed}'"))?;
                match ip {
                    IpAddr::V4(v4) => {
                        ensure!(
                            prefix <= 32,
                            "IPv4 CIDR prefix must be 0..=32 in '{trimmed}'"
                        );
                        Ok(ipv4_net_with_prefix(v4, prefix))
                    }
                    IpAddr::V6(v6) => {
                        ensure!(
                            prefix <= 128,
                            "IPv6 CIDR prefix must be 0..=128 in '{trimmed}'"
                        );
                        if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                            ensure!(
                                prefix >= 96,
                                "IPv4-mapped IPv6 CIDR '{trimmed}' requires prefix 96..=128"
                            );
                            return Ok(ipv4_net_with_prefix(mapped_v4, prefix - 96));
                        }
                        let mask = if prefix == 0 {
                            0
                        } else {
                            u128::MAX.checked_shl(128 - prefix).unwrap_or(0)
                        };
                        Ok(Self::V6 {
                            network: u128::from(v6) & mask,
                            mask,
                        })
                    }
                }
            }
            None => {
                let ip: IpAddr = trimmed
                    .parse()
                    .with_context(|| format!("invalid trusted proxy IP '{trimmed}'"))?;
                match ip.to_canonical() {
                    IpAddr::V4(v4) => Ok(Self::V4 {
                        network: u32::from(v4),
                        mask: u32::MAX,
                    }),
                    IpAddr::V6(v6) => Ok(Self::V6 {
                        network: u128::from(v6),
                        mask: u128::MAX,
                    }),
                }
            }
        }
    }
}

/// Default loopback-only trusted proxy allowlist (`127.0.0.0/8` and `::1/128`).
pub fn default_loopback_proxies() -> Vec<IpNet> {
    vec![
        IpNet::V4 {
            network: u32::from(Ipv4Addr::new(127, 0, 0, 0)),
            mask: 0xFF00_0000,
        },
        IpNet::V6 {
            network: u128::from(Ipv6Addr::LOCALHOST),
            mask: u128::MAX,
        },
    ]
}

/// Return `true` iff `peer_ip` matches at least one configured trusted proxy CIDR.
pub fn is_trusted_proxy(peer_ip: IpAddr, trusted: &[IpNet]) -> bool {
    trusted.iter().any(|net| net.contains(peer_ip))
}

/// Outcome of parsing a PROXY protocol v2 binary header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyV2Result {
    /// `PROXY` command with extracted real client IPv4 or IPv6 address.
    Proxy(IpAddr),
    /// `LOCAL` command (typically a load balancer healthcheck probe).
    Local,
    /// `PROXY` command with `AF_UNSPEC` / `AF_UNIX` (retain socket peer IP).
    Unspec,
}

/// Parse a PROXY protocol v2 binary header from `stream`.
pub async fn parse_proxy_v2_header<S: AsyncRead + Unpin>(stream: &mut S) -> Result<ProxyV2Result> {
    tokio::time::timeout(PROXY_V2_TIMEOUT, parse_proxy_v2_inner(stream))
        .await
        .map_err(|_| anyhow::anyhow!("PROXY protocol v2 header read timed out"))?
}

async fn parse_proxy_v2_inner<S: AsyncRead + Unpin>(stream: &mut S) -> Result<ProxyV2Result> {
    let mut header = [0u8; 16];
    stream.read_exact(&mut header).await?;
    ensure!(
        header[..12] == PROXY_V2_SIG,
        "invalid PROXY protocol v2 signature"
    );

    let ver_cmd = header[12];
    let version = ver_cmd >> 4;
    let command = ver_cmd & 0x0F;
    ensure!(
        version == 0x2,
        "unsupported PROXY protocol version {version}"
    );
    ensure!(
        matches!(command, 0x0 | 0x1),
        "unsupported PROXY v2 command 0x{command:x}"
    );

    let fam_proto = header[13];
    let family = fam_proto >> 4;
    let proto = fam_proto & 0x0F;
    ensure!(
        matches!(proto, 0x0..=0x2),
        "unsupported PROXY v2 transport protocol 0x{proto:x}"
    );
    if command == 0x1 {
        ensure!(
            matches!(family, 0x0..=0x3),
            "unsupported PROXY v2 address family 0x{family:x}"
        );
    }

    let addr_len = usize::from(u16::from_be_bytes([header[14], header[15]]));
    ensure!(
        addr_len <= MAX_PROXY_V2_ADDR_LEN,
        "PROXY protocol v2 address block {addr_len} exceeds {MAX_PROXY_V2_ADDR_LEN} bytes"
    );
    if command == 0x1 && family == 0x1 {
        ensure!(
            addr_len >= 12,
            "PROXY v2 IPv4 payload too short ({addr_len} bytes)"
        );
    } else if command == 0x1 && family == 0x2 {
        ensure!(
            addr_len >= 36,
            "PROXY v2 IPv6 payload too short ({addr_len} bytes)"
        );
    }

    let mut payload = vec![0u8; addr_len];
    if addr_len > 0 {
        stream.read_exact(&mut payload).await?;
    }

    match command {
        0x0 => Ok(ProxyV2Result::Local),
        0x1 => match family {
            0x0 | 0x3 => Ok(ProxyV2Result::Unspec),
            0x1 => {
                let src = Ipv4Addr::new(payload[0], payload[1], payload[2], payload[3]);
                Ok(ProxyV2Result::Proxy(IpAddr::V4(src)))
            }
            0x2 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&payload[..16]);
                Ok(ProxyV2Result::Proxy(IpAddr::V6(Ipv6Addr::from(octets))))
            }
            other => bail!("unsupported PROXY v2 address family 0x{other:x}"),
        },
        other => bail!("unsupported PROXY v2 command 0x{other:x}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn ip_net_matches_v4_v6_cidr_and_ipv4_mapped_ipv6() {
        let lo = default_loopback_proxies();
        assert!(is_trusted_proxy(IpAddr::V4(Ipv4Addr::LOCALHOST), &lo));
        assert!(is_trusted_proxy(IpAddr::V6(Ipv6Addr::LOCALHOST), &lo));
        assert!(is_trusted_proxy("::ffff:127.0.0.1".parse().unwrap(), &lo));
        assert!(!is_trusted_proxy("203.0.113.10".parse().unwrap(), &lo));

        let net: IpNet = "10.0.0.0/8".parse().unwrap();
        assert!(net.contains("10.255.0.1".parse().unwrap()));
        assert!(!net.contains("192.168.1.1".parse().unwrap()));
        assert!("10.0.0.0/33".parse::<IpNet>().is_err());

        // Valid IPv4-mapped IPv6 CIDRs translate prefix 96..=128 -> IPv4 0..=32.
        let mapped_8: IpNet = "::ffff:10.0.0.0/104".parse().unwrap();
        assert!(mapped_8.contains("10.42.0.1".parse().unwrap()));
        assert!(mapped_8.contains("::ffff:10.42.0.1".parse().unwrap()));
        assert!(!mapped_8.contains("192.168.1.1".parse().unwrap()));

        let mapped_host: IpNet = "::ffff:127.0.0.1/128".parse().unwrap();
        assert!(mapped_host.contains("127.0.0.1".parse().unwrap()));
        assert!(!mapped_host.contains("127.0.0.2".parse().unwrap()));

        // Prefix < 96 on an IPv4-mapped IPv6 address must be rejected instead of widening to IPv4 /8!
        assert!("::ffff:10.0.0.0/8".parse::<IpNet>().is_err());
        assert!("::ffff:10.0.0.0/95".parse::<IpNet>().is_err());
        assert!("::ffff:10.0.0.0/129".parse::<IpNet>().is_err());
    }

    #[tokio::test]
    async fn parses_ipv4_ipv6_local_and_preserves_trailing_tls_bytes() {
        // 1. IPv4 + 4-byte TLV + trailing TLS marker
        let (mut w, mut r) = tokio::io::duplex(256);
        let mut frame = Vec::from(PROXY_V2_SIG);
        frame.push(0x21); // v2 + PROXY
        frame.push(0x11); // AF_INET + STREAM
        frame.extend_from_slice(&16u16.to_be_bytes()); // 12B addr + 4B TLV
        frame.extend_from_slice(&[203, 0, 113, 42]); // src IP
        frame.extend_from_slice(&[198, 51, 100, 1]); // dst IP
        frame.extend_from_slice(&54321u16.to_be_bytes());
        frame.extend_from_slice(&443u16.to_be_bytes());
        frame.extend_from_slice(&[0x01, 0x00, 0x01, 0xAA]); // TLV
        frame.extend_from_slice(&[0x16, 0x03, 0x01]); // trailing ClientHello prefix
        w.write_all(&frame).await.unwrap();
        let res = parse_proxy_v2_header(&mut r).await.unwrap();
        assert_eq!(
            res,
            ProxyV2Result::Proxy(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42)))
        );
        let mut rest = [0u8; 3];
        r.read_exact(&mut rest).await.unwrap();
        assert_eq!(rest, [0x16, 0x03, 0x01]);

        // 2. IPv6
        let (mut w2, mut r2) = tokio::io::duplex(256);
        let src6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x77);
        let dst6 = Ipv6Addr::LOCALHOST;
        let mut f6 = Vec::from(PROXY_V2_SIG);
        f6.push(0x21);
        f6.push(0x21); // AF_INET6 + STREAM
        f6.extend_from_slice(&36u16.to_be_bytes());
        f6.extend_from_slice(&src6.octets());
        f6.extend_from_slice(&dst6.octets());
        f6.extend_from_slice(&44444u16.to_be_bytes());
        f6.extend_from_slice(&443u16.to_be_bytes());
        w2.write_all(&f6).await.unwrap();
        assert_eq!(
            parse_proxy_v2_header(&mut r2).await.unwrap(),
            ProxyV2Result::Proxy(IpAddr::V6(src6))
        );

        // 3. LOCAL command -> ProxyV2Result::Local
        let (mut w3, mut r3) = tokio::io::duplex(64);
        let mut fl = Vec::from(PROXY_V2_SIG);
        fl.push(0x20); // v2 + LOCAL
        fl.push(0x00);
        fl.extend_from_slice(&0u16.to_be_bytes());
        w3.write_all(&fl).await.unwrap();
        assert_eq!(
            parse_proxy_v2_header(&mut r3).await.unwrap(),
            ProxyV2Result::Local
        );
    }

    #[tokio::test]
    async fn rejects_invalid_signature_bad_cmd_family_proto_and_oversized_payload() {
        let (mut w, mut r) = tokio::io::duplex(64);
        w.write_all(&[0x16u8; 16]).await.unwrap();
        assert!(parse_proxy_v2_header(&mut r).await.is_err());

        let (mut w2, mut r2) = tokio::io::duplex(64);
        let mut bad = Vec::from(PROXY_V2_SIG);
        bad.push(0x21);
        bad.push(0x11);
        bad.extend_from_slice(&(MAX_PROXY_V2_ADDR_LEN as u16 + 1).to_be_bytes());
        w2.write_all(&bad).await.unwrap();
        assert!(parse_proxy_v2_header(&mut r2).await.is_err());

        let (mut w3, mut r3) = tokio::io::duplex(64);
        let mut bad_proto = Vec::from(PROXY_V2_SIG);
        bad_proto.push(0x21);
        bad_proto.push(0x1F); // invalid transport protocol nibble 0xF
        bad_proto.extend_from_slice(&12u16.to_be_bytes());
        w3.write_all(&bad_proto).await.unwrap();
        assert!(parse_proxy_v2_header(&mut r3).await.is_err());

        // Invalid command nibble 0x2 must fail immediately on 16-byte header without waiting for payload.
        let (mut w4, mut r4) = tokio::io::duplex(64);
        let mut bad_cmd = Vec::from(PROXY_V2_SIG);
        bad_cmd.push(0x22);
        bad_cmd.push(0x11);
        bad_cmd.extend_from_slice(&512u16.to_be_bytes());
        w4.write_all(&bad_cmd).await.unwrap();
        assert!(parse_proxy_v2_header(&mut r4).await.is_err());

        // Invalid family nibble 0x4 must fail immediately on 16-byte header without waiting for payload.
        let (mut w5, mut r5) = tokio::io::duplex(64);
        let mut bad_fam = Vec::from(PROXY_V2_SIG);
        bad_fam.push(0x21);
        bad_fam.push(0x41);
        bad_fam.extend_from_slice(&512u16.to_be_bytes());
        w5.write_all(&bad_fam).await.unwrap();
        assert!(parse_proxy_v2_header(&mut r5).await.is_err());
    }
}

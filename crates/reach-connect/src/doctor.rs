//! Read-only diagnostic checks for `reach-connect doctor [--json]`.
//!
//! Reuses `Dialer`, `build_tls13_client_config_multi`, and `fingerprint_cert_file`
//! without mutating config, certificates, or daemon state.

use crate::{
    config::{ConnectConfig, EndpointConfig},
    crypto::decode_sha256_hex,
    dialer::{Dialer, OutboundDialer, ProxyConfig},
    keygen::fingerprint_cert_file,
    relay::{RELAY_ALPN, RelayTransport, build_tls13_client_config_multi},
    tls::cert::{parse_pem_certs, read_canonical_file},
};
use anyhow::Result;
use rustls_pki_types::ServerName;
use serde::Serialize;
use std::{
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio_rustls::TlsConnector;

const DOCTOR_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Serialize)]
pub struct CheckItem {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct EndpointReport {
    pub name: String,
    pub kind: String,
    pub ok: bool,
    pub checks: Vec<CheckItem>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub ok: bool,
    pub config_path: String,
    pub ssh_available: bool,
    pub ssh_version: Option<String>,
    pub endpoints: Vec<EndpointReport>,
}

/// Run read-only diagnostics against `config_path` and return a structured report.
pub async fn collect_doctor_report(config_path: &Path) -> Result<DoctorReport> {
    let cfg = ConnectConfig::load(config_path)?;
    let (ssh_available, ssh_version) = probe_ssh_binary().await;
    let mut endpoints = Vec::with_capacity(cfg.endpoints.len());

    for ep in &cfg.endpoints {
        let report = match ep {
            EndpointConfig::Ssh(ssh) => {
                let mut checks = vec![CheckItem {
                    name: "ssh_binary".to_owned(),
                    ok: ssh_available,
                    detail: ssh_version
                        .clone()
                        .unwrap_or_else(|| "ssh binary not found on PATH".to_owned()),
                }];
                if let Some(proxy_raw) = &ssh.proxy {
                    checks.push(probe_proxy_uri(proxy_raw).await);
                }
                EndpointReport {
                    name: ssh.name.clone(),
                    kind: "ssh".to_owned(),
                    ok: checks.iter().all(|c| c.ok),
                    checks,
                }
            }
            EndpointConfig::Tls(tls) => {
                let checks = vec![probe_local_cert(&tls.cert)];
                EndpointReport {
                    name: tls.name.clone(),
                    kind: "tls".to_owned(),
                    ok: checks.iter().all(|c| c.ok),
                    checks,
                }
            }
            EndpointConfig::Relay(relay) => {
                let mut checks = vec![probe_local_cert(&relay.tls_cert)];
                if let Some(proxy_raw) = &relay.proxy {
                    checks.push(probe_proxy_uri(proxy_raw).await);
                }
                let pins = relay
                    .relay_spki_sha256
                    .iter()
                    .map(|p| decode_sha256_hex(p))
                    .collect::<Result<Vec<_>>>();
                let alpn = match relay.transport {
                    RelayTransport::Wss => vec![b"http/1.1".to_vec()],
                    RelayTransport::TlsAlpn => vec![RELAY_ALPN.to_vec()],
                };
                match pins {
                    Ok(pins) => {
                        checks.push(
                            probe_relay_tls(
                                &relay.relay_host,
                                relay.relay_port,
                                &relay.control_sni,
                                &pins,
                                relay.relay_ca.as_deref(),
                                relay.proxy.as_deref(),
                                alpn,
                            )
                            .await,
                        );
                    }
                    Err(e) => checks.push(CheckItem {
                        name: "relay_tls".to_owned(),
                        ok: false,
                        detail: format!("invalid relay_spki_sha256: {e}"),
                    }),
                }
                EndpointReport {
                    name: relay.name.clone(),
                    kind: "relay".to_owned(),
                    ok: checks.iter().all(|c| c.ok),
                    checks,
                }
            }
            EndpointConfig::Proxy(proxy) => {
                let mut checks = Vec::new();
                if let Some(proxy_raw) = &proxy.proxy {
                    checks.push(probe_proxy_uri(proxy_raw).await);
                }
                if let Some(cert) = &proxy.client_cert {
                    checks.push(probe_local_cert(cert));
                }
                let pins = proxy
                    .pinned_spki_sha256
                    .iter()
                    .map(|p| decode_sha256_hex(p))
                    .collect::<Result<Vec<_>>>();
                match pins {
                    Ok(pins) => {
                        checks.push(
                            probe_relay_tls(
                                &proxy.relay_host,
                                proxy.relay_port,
                                &proxy.sni,
                                &pins,
                                None,
                                proxy.proxy.as_deref(),
                                Vec::new(),
                            )
                            .await,
                        );
                    }
                    Err(e) => checks.push(CheckItem {
                        name: "relay_tls".to_owned(),
                        ok: false,
                        detail: format!("invalid pinned_spki_sha256: {e}"),
                    }),
                }
                EndpointReport {
                    name: proxy.name.clone(),
                    kind: "proxy".to_owned(),
                    ok: checks.iter().all(|c| c.ok),
                    checks,
                }
            }
        };
        endpoints.push(report);
    }

    let ok = endpoints.iter().all(|e| e.ok);
    Ok(DoctorReport {
        ok,
        config_path: config_path.display().to_string(),
        ssh_available,
        ssh_version,
        endpoints,
    })
}

/// Print `reach-connect doctor` output in human-readable text or JSON.
pub async fn run_doctor(config_path: &Path, json: bool) -> Result<()> {
    let report = collect_doctor_report(config_path).await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }
    println!(
        "reach-connect doctor: {} (config={})",
        if report.ok { "OK" } else { "ISSUES FOUND" },
        report.config_path
    );
    println!(
        "  ssh: {} ({})",
        if report.ssh_available {
            "ok"
        } else {
            "missing"
        },
        report.ssh_version.as_deref().unwrap_or("not found")
    );
    for ep in &report.endpoints {
        println!(
            "  endpoint '{}' [{}]: {}",
            ep.name,
            ep.kind,
            if ep.ok { "OK" } else { "FAIL" }
        );
        for c in &ep.checks {
            println!(
                "    - {}: {} ({})",
                c.name,
                if c.ok { "ok" } else { "fail" },
                c.detail
            );
        }
    }
    Ok(())
}

async fn probe_ssh_binary() -> (bool, Option<String>) {
    let mut cmd = tokio::process::Command::new("ssh");
    cmd.arg("-V").kill_on_drop(true);
    match tokio::time::timeout(DOCTOR_TIMEOUT, cmd.output()).await {
        Ok(Ok(out)) => {
            let text = String::from_utf8_lossy(&out.stderr);
            let fallback = String::from_utf8_lossy(&out.stdout);
            let line = text
                .lines()
                .next()
                .or_else(|| fallback.lines().next())
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            (out.status.success() || line.is_some(), line)
        }
        _ => (false, None),
    }
}

async fn probe_proxy_uri(proxy_raw: &str) -> CheckItem {
    let parsed = match ProxyConfig::parse(proxy_raw) {
        Ok(p) => p,
        Err(e) => {
            return CheckItem {
                name: "proxy".to_owned(),
                ok: false,
                detail: format!("invalid proxy URI: {e}"),
            };
        }
    };
    let (host, port) = (parsed.host.clone(), parsed.port);
    let dialer = Dialer::from_proxy(None);
    match tokio::time::timeout(DOCTOR_TIMEOUT, dialer.dial(&host, port)).await {
        Ok(Ok(_)) => CheckItem {
            name: "proxy".to_owned(),
            ok: true,
            detail: format!("reachable at {host}:{port}"),
        },
        Ok(Err(e)) => CheckItem {
            name: "proxy".to_owned(),
            ok: false,
            detail: format!("unreachable at {host}:{port}: {e}"),
        },
        Err(_) => CheckItem {
            name: "proxy".to_owned(),
            ok: false,
            detail: format!("timed out connecting to {host}:{port}"),
        },
    }
}

async fn probe_relay_tls(
    relay_host: &str,
    relay_port: u16,
    sni: &str,
    pins: &[[u8; 32]],
    ca_path: Option<&Path>,
    proxy_raw: Option<&str>,
    alpn: Vec<Vec<u8>>,
) -> CheckItem {
    let proxy = match proxy_raw.map(ProxyConfig::parse).transpose() {
        Ok(p) => p,
        Err(e) => {
            return CheckItem {
                name: "relay_tls".to_owned(),
                ok: false,
                detail: format!("invalid proxy URI: {e}"),
            };
        }
    };
    let tls_cfg = match build_tls13_client_config_multi(pins, ca_path, None, alpn) {
        Ok(c) => c,
        Err(e) => {
            return CheckItem {
                name: "relay_tls".to_owned(),
                ok: false,
                detail: format!("failed to build TLS config: {e}"),
            };
        }
    };
    let server_name = match ServerName::try_from(sni.to_owned()) {
        Ok(n) => n,
        Err(_) => {
            return CheckItem {
                name: "relay_tls".to_owned(),
                ok: false,
                detail: format!("invalid SNI '{sni}'"),
            };
        }
    };
    let dialer = Dialer::from_proxy(proxy);
    let tcp = match tokio::time::timeout(DOCTOR_TIMEOUT, dialer.dial(relay_host, relay_port)).await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return CheckItem {
                name: "relay_tls".to_owned(),
                ok: false,
                detail: format!("dial {relay_host}:{relay_port} failed: {e}"),
            };
        }
        Err(_) => {
            return CheckItem {
                name: "relay_tls".to_owned(),
                ok: false,
                detail: format!("dial {relay_host}:{relay_port} timed out"),
            };
        }
    };
    let connector = TlsConnector::from(tls_cfg);
    match tokio::time::timeout(DOCTOR_TIMEOUT, connector.connect(server_name, tcp)).await {
        Ok(Ok(_)) => CheckItem {
            name: "relay_tls".to_owned(),
            ok: true,
            detail: format!(
                "TLS 1.3 handshake and pin/CA check succeeded for {relay_host}:{relay_port}"
            ),
        },
        Ok(Err(e)) => CheckItem {
            name: "relay_tls".to_owned(),
            ok: false,
            detail: format!("TLS 1.3 handshake/pin failed: {e}"),
        },
        Err(_) => CheckItem {
            name: "relay_tls".to_owned(),
            ok: false,
            detail: "TLS 1.3 handshake timed out".to_owned(),
        },
    }
}

fn probe_local_cert(cert_path: &Path) -> CheckItem {
    let fp = match fingerprint_cert_file(cert_path) {
        Ok(f) => f,
        Err(e) => {
            return CheckItem {
                name: "local_cert".to_owned(),
                ok: false,
                detail: format!("failed to read cert '{}': {e}", cert_path.display()),
            };
        }
    };
    let short_fp = fp.get(..12).unwrap_or(&fp);
    let expiry = read_canonical_file(cert_path)
        .ok()
        .and_then(|(bytes, _)| parse_pem_certs(&bytes).ok())
        .and_then(|certs| certs.into_iter().next())
        .and_then(|cert| parse_cert_not_after_unix(cert.as_ref()))
        .map(|not_after| {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            (not_after > now, (not_after - now) / 86_400)
        });
    match expiry {
        Some((valid, days)) => CheckItem {
            name: "local_cert".to_owned(),
            ok: valid,
            detail: format!("spki={short_fp}..., expires_in_days={days}"),
        },
        None => CheckItem {
            name: "local_cert".to_owned(),
            ok: true,
            detail: format!("spki={short_fp}..., expiry=unknown"),
        },
    }
}

/// Minimal DER walker extracting X.509 `TBSCertificate.validity.notAfter` as Unix seconds.
pub(crate) fn parse_cert_not_after_unix(der: &[u8]) -> Option<i64> {
    let (cert_body, _) = read_tlv(der, 0x30)?;
    let (tbs_body, _) = read_tlv(cert_body, 0x30)?;
    let mut cur = tbs_body;
    // Optional explicit [0] version tag
    if cur.first() == Some(&0xA0) {
        let (_, rest) = read_tlv(cur, 0xA0)?;
        cur = rest;
    }
    // serialNumber (INTEGER)
    let (_, cur) = read_tlv(cur, 0x02)?;
    // signature (AlgorithmIdentifier SEQUENCE)
    let (_, cur) = read_tlv(cur, 0x30)?;
    // issuer (Name SEQUENCE)
    let (_, cur) = read_tlv(cur, 0x30)?;
    // validity (SEQUENCE { notBefore, notAfter })
    let (validity, _) = read_tlv(cur, 0x30)?;
    // Skip notBefore (UTCTime 0x17 or GeneralizedTime 0x18)
    let (_, rest) = read_time_tlv(validity)?;
    let (not_after_bytes, _) = read_time_tlv(rest)?;
    parse_asn1_time_to_unix(not_after_bytes)
}

fn read_tlv(input: &[u8], expected_tag: u8) -> Option<(&[u8], &[u8])> {
    if *input.first()? != expected_tag {
        return None;
    }
    let b1 = *input.get(1)?;
    let (len, hdr_len) = if (b1 & 0x80) == 0 {
        (usize::from(b1), 2usize)
    } else {
        let n_octets = usize::from(b1 & 0x7F);
        if n_octets == 0 || n_octets > 4 || input.len() < 2 + n_octets {
            return None;
        }
        let mut len = 0usize;
        for &b in &input[2..2 + n_octets] {
            len = (len << 8) | usize::from(b);
        }
        (len, 2 + n_octets)
    };
    let end = hdr_len.checked_add(len)?;
    if input.len() < end {
        return None;
    }
    Some((&input[hdr_len..end], &input[end..]))
}

fn read_time_tlv(input: &[u8]) -> Option<(&[u8], &[u8])> {
    let tag = *input.first()?;
    if tag != 0x17 && tag != 0x18 {
        return None;
    }
    read_tlv(input, tag)
}

fn parse_asn1_time_to_unix(bytes: &[u8]) -> Option<i64> {
    if !bytes.ends_with(b"Z")
        || (bytes.len() != 13 && bytes.len() != 15)
        || !bytes[..bytes.len() - 1].iter().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let s = std::str::from_utf8(bytes).ok()?;
    let (year, rest) = if s.len() == 13 {
        let yy: i64 = s.get(0..2)?.parse().ok()?;
        let y = if yy >= 50 { 1900 + yy } else { 2000 + yy };
        (y, s.get(2..12)?)
    } else {
        (s.get(0..4)?.parse().ok()?, s.get(4..14)?)
    };
    let month: i64 = rest.get(0..2)?.parse().ok()?;
    let day: i64 = rest.get(2..4)?.parse().ok()?;
    let hour: i64 = rest.get(4..6)?.parse().ok()?;
    let min: i64 = rest.get(6..8)?.parse().ok()?;
    let sec: i64 = rest.get(8..10)?.parse().ok()?;
    if !(0..=23).contains(&hour) || !(0..=59).contains(&min) || !(0..=60).contains(&sec) {
        return None;
    }
    let days = days_from_civil(year, month, day)?;
    Some(days * 86_400 + hour * 3_600 + min * 60 + sec)
}

/// Howard Hinnant's civil-from-days inverse: days since 1970-01-01.
fn days_from_civil(year: i64, month: i64, day: i64) -> Option<i64> {
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap {
                29
            } else {
                28
            }
        }
        _ => return None,
    };
    if !(1..=max_day).contains(&day) {
        return None;
    }
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keygen::generate_self_signed_cert;

    #[test]
    fn probe_local_cert_reports_positive_expiry_countdown() {
        let dir = std::env::temp_dir().join(format!("reach-doctor-cert-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cert = dir.join("cert.pem");
        let key = dir.join("key.pem");
        generate_self_signed_cert("doctor.reach.internal", &cert, &key, 30, true).unwrap();

        let item = probe_local_cert(&cert);
        assert!(item.ok, "fresh 30-day cert must be ok: {}", item.detail);
        assert!(
            item.detail.contains("expires_in_days=29")
                || item.detail.contains("expires_in_days=30"),
            "unexpected expiry detail: {}",
            item.detail
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn doctor_report_serializes_json_for_valid_config() {
        let dir = std::env::temp_dir().join(format!("reach-doctor-json-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cert = dir.join("cert.pem");
        let key = dir.join("key.pem");
        generate_self_signed_cert("node.reach.internal", &cert, &key, 10, true).unwrap();
        let cfg_path = dir.join("connect.json");
        let cfg = serde_json::json!({
            "endpoints": [{
                "name": "tls-ep",
                "kind": "tls",
                "listen": "127.0.0.1:18443",
                "cert": cert,
                "key": key,
                "mtls": "off"
            }]
        });
        std::fs::write(&cfg_path, serde_json::to_vec(&cfg).unwrap()).unwrap();

        let report = collect_doctor_report(&cfg_path).await.unwrap();
        assert!(report.ok);
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["ok"], true);
        assert_eq!(json["endpoints"][0]["name"], "tls-ep");
        assert_eq!(json["endpoints"][0]["checks"][0]["name"], "local_cert");
        assert_eq!(json["endpoints"][0]["checks"][0]["ok"], true);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

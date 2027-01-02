//! Read-only diagnostic checks for `reach-connect doctor [--json]`.
//!
//! Runs endpoint probes concurrently, verifies cert+key cryptographic match, `notBefore`/expiry
//! windows, relay auth keys, mTLS client credentials, gateway peers, and local target reachability
//! without mutating config, certificates, or daemon state.

use crate::{
    config::{ConnectConfig, EndpointConfig, GatewayEndpointConfig},
    crypto::{decode_sha256_hex, hex_encode},
    dialer::{Dialer, OutboundDialer, ProxyConfig},
    relay::{
        RELAY_ALPN, RelayTransport, build_tls13_client_config_multi, load_certs_and_key,
        proto::HostAuthKey,
    },
    tls::{
        cert::{
            parse_cert_validity_unix, parse_pem_certs, parse_pem_private_key, read_canonical_file,
        },
        ring_crypto_provider, spki_sha256_from_cert_der,
    },
};
use anyhow::{Result, bail};
use rustls::sign::CertifiedKey;
use rustls_pki_types::{CertificateDer, ServerName};
use serde::Serialize;
use std::{
    net::SocketAddr,
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpStream,
    task::JoinSet,
};
use tokio_rustls::TlsConnector;

const DOCTOR_TIMEOUT: Duration = Duration::from_secs(5);
const CERT_WARN_DAYS: u64 = 14;

#[derive(Debug, Clone, Serialize)]
pub struct CheckItem {
    pub name: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub degraded: bool,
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
    pub target_check: CheckItem,
    pub endpoints: Vec<EndpointReport>,
}

/// Run read-only diagnostics concurrently against `config_path` and return a structured report.
pub async fn collect_doctor_report(config_path: &Path) -> Result<DoctorReport> {
    let cfg = ConnectConfig::load(config_path)?;
    let ((ssh_available, ssh_version), target_check) =
        tokio::join!(probe_ssh_binary(), probe_local_target(cfg.target));

    let mut set: JoinSet<(usize, EndpointReport)> = JoinSet::new();
    for (idx, ep) in cfg.endpoints.into_iter().enumerate() {
        let ssh_ver = ssh_version.clone();
        set.spawn(async move {
            let rep = check_endpoint(ep, ssh_available, ssh_ver).await;
            (idx, rep)
        });
    }

    let mut indexed = Vec::new();
    while let Some(joined) = set.join_next().await {
        if let Ok(pair) = joined {
            indexed.push(pair);
        }
    }
    indexed.sort_by_key(|(idx, _)| *idx);
    let endpoints: Vec<EndpointReport> = indexed.into_iter().map(|(_, rep)| rep).collect();

    let ok = endpoints.iter().all(|e| e.ok);
    Ok(DoctorReport {
        ok,
        config_path: config_path.display().to_string(),
        ssh_available,
        ssh_version,
        target_check,
        endpoints,
    })
}

async fn check_endpoint(
    ep: EndpointConfig,
    ssh_available: bool,
    ssh_version: Option<String>,
) -> EndpointReport {
    match ep {
        EndpointConfig::Ssh(ssh) => {
            let mut checks = vec![CheckItem {
                name: "ssh_binary".to_owned(),
                ok: ssh_available,
                degraded: false,
                detail: ssh_version.unwrap_or_else(|| "ssh binary not found on PATH".to_owned()),
            }];
            if let Some(id_file) = &ssh.identity_file {
                checks.push(probe_readable_file("identity_file", id_file));
            }
            if let Some(proxy_raw) = &ssh.proxy {
                checks.push(probe_proxy_uri(proxy_raw).await);
            }
            EndpointReport {
                name: ssh.name,
                kind: "ssh".to_owned(),
                ok: checks.iter().all(|c| c.ok),
                checks,
            }
        }
        EndpointConfig::Tls(tls) => {
            let mut checks = vec![probe_local_cert_and_key(&tls.cert, &tls.key)];
            if let Some(ca) = &tls.client_ca {
                checks.push(probe_local_ca_bundle("client_ca", ca));
            }
            EndpointReport {
                name: tls.name,
                kind: "tls".to_owned(),
                ok: checks.iter().all(|c| c.ok),
                checks,
            }
        }
        EndpointConfig::Relay(relay) => {
            let mut checks = vec![
                probe_local_cert_and_key(&relay.tls_cert, &relay.tls_key),
                probe_auth_key(relay.auth.into(), &relay.key_file),
            ];
            if let Some(ca) = &relay.client_ca {
                checks.push(probe_local_ca_bundle("client_ca", ca));
            }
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
                            "relay_tls",
                            &relay.relay_host,
                            relay.relay_port,
                            &relay.control_sni,
                            &pins,
                            relay.relay_ca.as_deref(),
                            None,
                            relay.proxy.as_deref(),
                            alpn,
                        )
                        .await,
                    );
                }
                Err(e) => checks.push(CheckItem {
                    name: "relay_tls".to_owned(),
                    ok: false,
                    degraded: false,
                    detail: format!("invalid relay_spki_sha256: {e}"),
                }),
            }
            EndpointReport {
                name: relay.name,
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
            let client_auth = match (&proxy.client_cert, &proxy.client_key) {
                (Some(cert), Some(key)) => {
                    checks.push(probe_local_cert_and_key(cert, key));
                    Some((cert.as_path(), key.as_path()))
                }
                _ => None,
            };
            let pins = proxy
                .pinned_spki_sha256
                .iter()
                .map(|p| decode_sha256_hex(p))
                .collect::<Result<Vec<_>>>();
            match pins {
                Ok(pins) => {
                    checks.push(
                        probe_relay_tls(
                            "relay_tls",
                            &proxy.relay_host,
                            proxy.relay_port,
                            &proxy.sni,
                            &pins,
                            None,
                            client_auth,
                            proxy.proxy.as_deref(),
                            Vec::new(),
                        )
                        .await,
                    );
                }
                Err(e) => checks.push(CheckItem {
                    name: "relay_tls".to_owned(),
                    ok: false,
                    degraded: false,
                    detail: format!("invalid pinned_spki_sha256: {e}"),
                }),
            }
            EndpointReport {
                name: proxy.name,
                kind: "proxy".to_owned(),
                ok: checks.iter().all(|c| c.ok),
                checks,
            }
        }
        EndpointConfig::Gateway(gw) => check_gateway_endpoint(gw).await,
    }
}

async fn check_gateway_endpoint(gw: GatewayEndpointConfig) -> EndpointReport {
    use crate::relay::{
        gateway_auth::{NodePolicy, load_token_file},
        gateway_routes::GatewayRoute,
    };

    let mut checks = Vec::new();
    let gw_name = gw.name.clone();
    if let Some(auth_path) = &gw.auth_token_file {
        checks.push(
            match load_token_file(auth_path, "gateway auth_token_file") {
                Ok(_) => CheckItem {
                    name: "auth_token_file".to_owned(),
                    ok: true,
                    degraded: false,
                    detail: format!("valid gateway token file '{}'", auth_path.display()),
                },
                Err(e) => CheckItem {
                    name: "auth_token_file".to_owned(),
                    ok: false,
                    degraded: false,
                    detail: e.to_string(),
                },
            },
        );
    }
    if gw.peers.is_empty() {
        checks.push(CheckItem {
            name: "peers".to_owned(),
            ok: true,
            degraded: false,
            detail: format!("no peers configured yet (listening on {})", gw.listen),
        });
    }
    let mut set: JoinSet<(usize, Vec<CheckItem>)> = JoinSet::new();
    for (idx, peer) in gw.peers.into_iter().enumerate() {
        let ep_name = gw_name.clone();
        set.spawn(async move {
            let mut peer_checks = Vec::new();
            if let Some(tok_path) = &peer.token_file {
                peer_checks.push(match load_token_file(tok_path, "peer token_file") {
                    Ok(_) => CheckItem {
                        name: format!("peer:{}:token_file", peer.name),
                        ok: true,
                        degraded: false,
                        detail: format!("valid token file '{}'", tok_path.display()),
                    },
                    Err(e) => CheckItem {
                        name: format!("peer:{}:token_file", peer.name),
                        ok: false,
                        degraded: false,
                        detail: e.to_string(),
                    },
                });
            }
            if let Some(ro_path) = &peer.read_only_token_file {
                peer_checks.push(
                    match load_token_file(ro_path, "peer read_only_token_file") {
                        Ok(_) => CheckItem {
                            name: format!("peer:{}:read_only_token_file", peer.name),
                            ok: true,
                            degraded: false,
                            detail: format!("valid read-only token file '{}'", ro_path.display()),
                        },
                        Err(e) => CheckItem {
                            name: format!("peer:{}:read_only_token_file", peer.name),
                            ok: false,
                            degraded: false,
                            detail: e.to_string(),
                        },
                    },
                );
            }
            if peer.policy == NodePolicy::Paused {
                peer_checks.push(CheckItem {
                    name: format!("peer:{}:policy", peer.name),
                    ok: true,
                    degraded: false,
                    detail: "peer is administratively paused (probe skipped)".to_owned(),
                });
                return (idx, peer_checks);
            }
            let routes = match peer.to_gateway_routes(&ep_name) {
                Ok(r) => r,
                Err(e) => {
                    peer_checks.push(CheckItem {
                        name: format!("peer:{}:routes", peer.name),
                        ok: false,
                        degraded: false,
                        detail: e.to_string(),
                    });
                    return (idx, peer_checks);
                }
            };
            let multi_route = routes.len() > 1;
            let mut route_results = Vec::with_capacity(routes.len());
            for (ridx, route) in routes.iter().enumerate() {
                match route {
                    GatewayRoute::Local {
                        label,
                        target,
                        connect_timeout_ms,
                    } => {
                        let rlabel = label
                            .clone()
                            .unwrap_or_else(|| format!("local-{}", ridx + 1));
                        let check_name = if multi_route {
                            format!("peer:{}:route:{rlabel}", peer.name)
                        } else {
                            format!("peer:{}:local", peer.name)
                        };
                        let route_timeout = connect_timeout_ms
                            .map(Duration::from_millis)
                            .unwrap_or(DOCTOR_TIMEOUT);
                        let res = match tokio::time::timeout(
                            route_timeout,
                            tokio::net::TcpStream::connect(*target),
                        )
                        .await
                        {
                            Ok(Ok(_)) => CheckItem {
                                name: check_name,
                                ok: true,
                                degraded: false,
                                detail: format!("local loopback target reachable at {target}"),
                            },
                            Ok(Err(e)) => CheckItem {
                                name: check_name,
                                ok: false,
                                degraded: false,
                                detail: format!("local target {target} unreachable: {e}"),
                            },
                            Err(_) => CheckItem {
                                name: check_name,
                                ok: false,
                                degraded: false,
                                detail: format!("local target {target} timed out"),
                            },
                        };
                        route_results.push(res);
                    }
                    GatewayRoute::Tls {
                        label,
                        host,
                        port,
                        sni,
                        pinned_spki_sha256,
                        proxy,
                        client_cert,
                        client_key,
                        connect_timeout_ms,
                    } => {
                        let rlabel = label.clone().unwrap_or_else(|| format!("tls-{}", ridx + 1));
                        let client_auth = match (client_cert, client_key) {
                            (Some(cert), Some(key)) => {
                                let mut item = probe_local_cert_and_key(cert, key);
                                item.name = if multi_route {
                                    format!("peer:{}:route:{rlabel}:client_cert", peer.name)
                                } else {
                                    format!("peer:{}:client_cert", peer.name)
                                };
                                peer_checks.push(item);
                                Some((cert.as_path(), key.as_path()))
                            }
                            _ => None,
                        };
                        let check_name = if multi_route {
                            format!("peer:{}:route:{rlabel}", peer.name)
                        } else {
                            format!("peer:{}:tls", peer.name)
                        };
                        let route_timeout = connect_timeout_ms
                            .map(Duration::from_millis)
                            .unwrap_or(DOCTOR_TIMEOUT);
                        let res = probe_relay_tls_parsed_with_timeout(
                            &check_name,
                            host,
                            *port,
                            sni,
                            pinned_spki_sha256,
                            None,
                            client_auth,
                            proxy.clone(),
                            Vec::new(),
                            route_timeout,
                        )
                        .await;
                        route_results.push(res);
                    }
                }
            }
            if multi_route {
                let ok_count = route_results.iter().filter(|r| r.ok).count();
                let total = route_results.len();
                if ok_count > 0 {
                    // At least one failover route is reachable: expose failed standby routes as
                    // `ok: false, degraded: true` without failing the overall multi-route endpoint.
                    for mut r in route_results {
                        if !r.ok {
                            r.degraded = true;
                            r.detail = format!(
                                "standby/degraded ({ok_count}/{total} peer routes reachable): {}",
                                r.detail
                            );
                        }
                        peer_checks.push(r);
                    }
                } else {
                    peer_checks.extend(route_results);
                }
            } else {
                peer_checks.extend(route_results);
            }
            (idx, peer_checks)
        });
    }
    let mut indexed = Vec::new();
    while let Some(joined) = set.join_next().await {
        if let Ok(pair) = joined {
            indexed.push(pair);
        }
    }
    indexed.sort_by_key(|(idx, _)| *idx);
    for (_, mut items) in indexed {
        checks.append(&mut items);
    }
    EndpointReport {
        name: gw.name,
        kind: "gateway".to_owned(),
        ok: checks.iter().all(|c| c.ok || c.degraded),
        checks,
    }
}

/// Print diagnostics for `reach-connect doctor [--json]` and return `Err` when any endpoint fails.
pub async fn run_doctor(config_path: &Path, json: bool) -> Result<()> {
    let report = collect_doctor_report(config_path).await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "reach-connect doctor: {}",
            if report.ok { "OK" } else { "FAILED" }
        );
        println!("  config: {}", report.config_path);
        println!(
            "  ssh: {}",
            report
                .ssh_version
                .as_deref()
                .unwrap_or("not available on PATH")
        );
        println!(
            "  local target: [{}] {}",
            if report.target_check.ok { "ok" } else { "warn" },
            report.target_check.detail
        );
        for ep in &report.endpoints {
            println!(
                "  endpoint {} ({}): {}",
                ep.name,
                ep.kind,
                if ep.ok { "OK" } else { "FAIL" }
            );
            for c in &ep.checks {
                let status_label = if c.ok {
                    "ok"
                } else if c.degraded {
                    "degraded"
                } else {
                    "fail"
                };
                println!("    - {}: [{}] {}", c.name, status_label, c.detail);
            }
        }
    }
    if !report.ok {
        bail!("doctor reported one or more failing endpoint checks");
    }
    Ok(())
}

async fn probe_local_target(target: SocketAddr) -> CheckItem {
    match tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(target)).await {
        Ok(Ok(_)) => CheckItem {
            name: "local_target".to_owned(),
            ok: true,
            degraded: false,
            detail: format!("local MCP target reachable at {target}"),
        },
        Ok(Err(e)) => CheckItem {
            name: "local_target".to_owned(),
            ok: false,
            degraded: false,
            detail: format!("local MCP target {target} not listening yet ({e})"),
        },
        Err(_) => CheckItem {
            name: "local_target".to_owned(),
            ok: false,
            degraded: false,
            detail: format!("local MCP target {target} timed out"),
        },
    }
}

async fn probe_ssh_binary() -> (bool, Option<String>) {
    #[cfg(windows)]
    let mut cmd = {
        let mut c = tokio::process::Command::new(crate::ssh::resolve_windows_ssh_exe());
        c.creation_flags(0x0800_0000);
        c
    };
    #[cfg(not(windows))]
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

fn probe_readable_file(name: &str, path: &Path) -> CheckItem {
    match read_canonical_file(path) {
        Ok((bytes, _)) => CheckItem {
            name: name.to_owned(),
            ok: !bytes.is_empty(),
            degraded: false,
            detail: format!("readable ({} bytes)", bytes.len()),
        },
        Err(e) => CheckItem {
            name: name.to_owned(),
            ok: false,
            degraded: false,
            detail: format!("cannot read '{}': {e}", path.display()),
        },
    }
}

fn probe_auth_key(alg: crate::relay::proto::AuthAlgorithm, path: &Path) -> CheckItem {
    match HostAuthKey::load(alg, path) {
        Ok(_) => CheckItem {
            name: "auth_key".to_owned(),
            ok: true,
            degraded: false,
            detail: format!("valid relay auth key '{}'", path.display()),
        },
        Err(e) => CheckItem {
            name: "auth_key".to_owned(),
            ok: false,
            degraded: false,
            detail: format!("invalid relay auth key '{}': {e}", path.display()),
        },
    }
}

async fn probe_proxy_uri(proxy_raw: &str) -> CheckItem {
    let parsed = match ProxyConfig::parse(proxy_raw) {
        Ok(p) => p,
        Err(e) => {
            return CheckItem {
                name: "proxy".to_owned(),
                ok: false,
                degraded: false,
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
            degraded: false,
            detail: format!("reachable at {host}:{port}"),
        },
        Ok(Err(e)) => CheckItem {
            name: "proxy".to_owned(),
            ok: false,
            degraded: false,
            detail: format!("unreachable at {host}:{port}: {e}"),
        },
        Err(_) => CheckItem {
            name: "proxy".to_owned(),
            ok: false,
            degraded: false,
            detail: format!("timed out connecting to {host}:{port}"),
        },
    }
}

#[allow(clippy::too_many_arguments)]
async fn probe_relay_tls(
    check_name: &str,
    relay_host: &str,
    relay_port: u16,
    sni: &str,
    pins: &[[u8; 32]],
    ca_path: Option<&Path>,
    client_auth: Option<(&Path, &Path)>,
    proxy_raw: Option<&str>,
    alpn: Vec<Vec<u8>>,
) -> CheckItem {
    let proxy = match proxy_raw.map(ProxyConfig::parse).transpose() {
        Ok(p) => p,
        Err(e) => {
            return CheckItem {
                name: check_name.to_owned(),
                ok: false,
                degraded: false,
                detail: format!("invalid proxy URI: {e}"),
            };
        }
    };
    probe_relay_tls_parsed(
        check_name,
        relay_host,
        relay_port,
        sni,
        pins,
        ca_path,
        client_auth,
        proxy,
        alpn,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn probe_relay_tls_parsed(
    check_name: &str,
    relay_host: &str,
    relay_port: u16,
    sni: &str,
    pins: &[[u8; 32]],
    ca_path: Option<&Path>,
    client_auth: Option<(&Path, &Path)>,
    proxy: Option<ProxyConfig>,
    alpn: Vec<Vec<u8>>,
) -> CheckItem {
    probe_relay_tls_parsed_with_timeout(
        check_name,
        relay_host,
        relay_port,
        sni,
        pins,
        ca_path,
        client_auth,
        proxy,
        alpn,
        DOCTOR_TIMEOUT,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn probe_relay_tls_parsed_with_timeout(
    check_name: &str,
    relay_host: &str,
    relay_port: u16,
    sni: &str,
    pins: &[[u8; 32]],
    ca_path: Option<&Path>,
    client_auth: Option<(&Path, &Path)>,
    proxy: Option<ProxyConfig>,
    alpn: Vec<Vec<u8>>,
    probe_timeout: Duration,
) -> CheckItem {
    let client_pair = match client_auth {
        Some((cert, key)) => match load_certs_and_key(cert, key) {
            Ok(pair) => Some(pair),
            Err(e) => {
                return CheckItem {
                    name: check_name.to_owned(),
                    ok: false,
                    degraded: false,
                    detail: format!("failed to load mTLS client cert/key: {e}"),
                };
            }
        },
        None => None,
    };
    let tls_cfg = match build_tls13_client_config_multi(pins, ca_path, client_pair, alpn) {
        Ok(c) => c,
        Err(e) => {
            return CheckItem {
                name: check_name.to_owned(),
                ok: false,
                degraded: false,
                detail: format!("failed to build TLS config: {e}"),
            };
        }
    };
    let server_name = match ServerName::try_from(sni.to_owned()) {
        Ok(n) => n,
        Err(_) => {
            return CheckItem {
                name: check_name.to_owned(),
                ok: false,
                degraded: false,
                detail: format!("invalid SNI '{sni}'"),
            };
        }
    };
    let deadline = tokio::time::Instant::now() + probe_timeout;
    let dialer = Dialer::from_proxy(proxy);
    let tcp = match tokio::time::timeout_at(deadline, dialer.dial(relay_host, relay_port)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return CheckItem {
                name: check_name.to_owned(),
                ok: false,
                degraded: false,
                detail: format!("dial {relay_host}:{relay_port} failed: {e}"),
            };
        }
        Err(_) => {
            return CheckItem {
                name: check_name.to_owned(),
                ok: false,
                degraded: false,
                detail: format!("dial {relay_host}:{relay_port} timed out"),
            };
        }
    };
    let connector = TlsConnector::from(tls_cfg);
    let hs_start = std::time::Instant::now();
    match tokio::time::timeout_at(deadline, connector.connect(server_name, tcp)).await {
        Ok(Ok(mut tls)) => {
            // In TLS 1.3, the client finishes before reading the server's post-handshake mTLS
            // rejection alert (`certificate_required` / `bad_certificate`). Flush our Finished
            // flight and wait at least 2x handshake RTT (bounded to [300ms, 2s]) so high-RTT
            // cross-border mTLS rejections are reliably detected.
            let handshake_rtt = hs_start.elapsed();
            let alert_wait = Duration::from_millis(300)
                .max(handshake_rtt.saturating_mul(2))
                .min(Duration::from_secs(2));
            let _ = tls.flush().await;
            let mut probe = [0u8; 1];
            match tokio::time::timeout(alert_wait, tls.read(&mut probe)).await {
                Ok(Err(e))
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                    ) =>
                {
                    return CheckItem {
                        name: check_name.to_owned(),
                        ok: false,
                        degraded: false,
                        detail: format!(
                            "connection reset immediately after TLS 1.3 handshake: {e}"
                        ),
                    };
                }
                Ok(Err(e))
                    if !matches!(
                        e.kind(),
                        std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::BrokenPipe
                    ) =>
                {
                    return CheckItem {
                        name: check_name.to_owned(),
                        ok: false,
                        degraded: false,
                        detail: format!("TLS 1.3 post-handshake server alert: {e}"),
                    };
                }
                _ => {}
            }
            CheckItem {
                name: check_name.to_owned(),
                ok: true,
                degraded: false,
                detail: format!(
                    "TLS 1.3 handshake and pin/CA check succeeded for {relay_host}:{relay_port}"
                ),
            }
        }
        Ok(Err(e)) => CheckItem {
            name: check_name.to_owned(),
            ok: false,
            degraded: false,
            detail: format!("TLS 1.3 handshake/pin failed: {e}"),
        },
        Err(_) => CheckItem {
            name: check_name.to_owned(),
            ok: false,
            degraded: false,
            detail: format!("TLS 1.3 handshake timed out for {relay_host}:{relay_port}"),
        },
    }
}

#[cfg(test)]
fn probe_local_cert(cert_path: &Path) -> CheckItem {
    probe_local_cert_once("local_cert", cert_path).0
}

fn probe_local_cert_once(
    name: &str,
    cert_path: &Path,
) -> (CheckItem, Option<Vec<CertificateDer<'static>>>) {
    let (bytes, _) = match read_canonical_file(cert_path) {
        Ok(v) => v,
        Err(e) => {
            return (
                CheckItem {
                    name: name.to_owned(),
                    ok: false,
                    degraded: false,
                    detail: format!("cannot read '{}': {e}", cert_path.display()),
                },
                None,
            );
        }
    };
    let certs = match parse_pem_certs(&bytes) {
        Ok(c) => c,
        Err(e) => {
            return (
                CheckItem {
                    name: name.to_owned(),
                    ok: false,
                    degraded: false,
                    detail: format!("cannot parse PEM '{}': {e}", cert_path.display()),
                },
                None,
            );
        }
    };
    let Some(leaf) = certs.first() else {
        return (
            CheckItem {
                name: name.to_owned(),
                ok: false,
                degraded: false,
                detail: "certificate file contained no leaf certificate".to_owned(),
            },
            None,
        );
    };
    let spki = match spki_sha256_from_cert_der(leaf) {
        Ok(digest) => hex_encode(&digest),
        Err(e) => {
            return (
                CheckItem {
                    name: name.to_owned(),
                    ok: false,
                    degraded: false,
                    detail: format!("invalid certificate '{}': {e}", cert_path.display()),
                },
                None,
            );
        }
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0);
    let item = match parse_cert_validity_unix(leaf.as_ref()) {
        Some((not_before, not_after)) => {
            if now < not_before {
                CheckItem {
                    name: name.to_owned(),
                    ok: false,
                    degraded: false,
                    detail: format!("spki={spki} NOT YET VALID (not_before_unix={not_before})"),
                }
            } else if not_after <= now {
                CheckItem {
                    name: name.to_owned(),
                    ok: false,
                    degraded: false,
                    detail: format!("spki={spki} EXPIRED (not_after_unix={not_after})"),
                }
            } else {
                let days = u64::try_from((not_after - now) / 86_400).unwrap_or(0);
                let warn = if days < CERT_WARN_DAYS {
                    " warning=expires_soon"
                } else {
                    ""
                };
                CheckItem {
                    name: name.to_owned(),
                    ok: true,
                    degraded: false,
                    detail: format!("spki={spki} expires_in_days={days}{warn}"),
                }
            }
        }
        None => CheckItem {
            name: name.to_owned(),
            ok: true,
            degraded: false,
            detail: format!("spki={spki} (expiry parse unavailable)"),
        },
    };
    (item, Some(certs))
}

fn probe_local_ca_bundle(name: &str, cert_path: &Path) -> CheckItem {
    let (bytes, _) = match read_canonical_file(cert_path) {
        Ok(v) => v,
        Err(e) => {
            return CheckItem {
                name: name.to_owned(),
                ok: false,
                degraded: false,
                detail: format!("cannot read '{}': {e}", cert_path.display()),
            };
        }
    };
    let certs = match parse_pem_certs(&bytes) {
        Ok(c) => c,
        Err(e) => {
            return CheckItem {
                name: name.to_owned(),
                ok: false,
                degraded: false,
                detail: format!("cannot parse PEM '{}': {e}", cert_path.display()),
            };
        }
    };
    if certs.is_empty() {
        return CheckItem {
            name: name.to_owned(),
            ok: false,
            degraded: false,
            detail: "CA bundle contained no certificates".to_owned(),
        };
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0);
    let mut min_days: Option<u64> = None;
    for (idx, cert) in certs.iter().enumerate() {
        if let Err(e) = spki_sha256_from_cert_der(cert) {
            return CheckItem {
                name: name.to_owned(),
                ok: false,
                degraded: false,
                detail: format!("CA cert #{idx} invalid: {e}"),
            };
        }
        if let Some((not_before, not_after)) = parse_cert_validity_unix(cert.as_ref()) {
            if now < not_before {
                return CheckItem {
                    name: name.to_owned(),
                    ok: false,
                    degraded: false,
                    detail: format!("CA cert #{idx} NOT YET VALID (not_before_unix={not_before})"),
                };
            }
            if not_after <= now {
                return CheckItem {
                    name: name.to_owned(),
                    ok: false,
                    degraded: false,
                    detail: format!("CA cert #{idx} EXPIRED (not_after_unix={not_after})"),
                };
            }
            let days = u64::try_from((not_after - now) / 86_400).unwrap_or(0);
            min_days = Some(min_days.map_or(days, |prev| prev.min(days)));
        }
    }
    let expiry = match min_days {
        Some(days) if days < CERT_WARN_DAYS => {
            format!("min_expires_in_days={days} warning=expires_soon")
        }
        Some(days) => format!("min_expires_in_days={days}"),
        None => "(expiry parse unavailable)".to_owned(),
    };
    CheckItem {
        name: name.to_owned(),
        ok: true,
        degraded: false,
        detail: format!("ca_certs={} {expiry}", certs.len()),
    }
}

fn probe_local_cert_and_key(cert_path: &Path, key_path: &Path) -> CheckItem {
    let (mut item, certs) = probe_local_cert_once("local_cert", cert_path);
    let Some(certs) = certs else {
        return item;
    };
    if !item.ok {
        return item;
    }
    let key_check = (|| -> Result<()> {
        let (key_bytes, _) = read_canonical_file(key_path)?;
        let key = parse_pem_private_key(&key_bytes)?;
        let ck = CertifiedKey::from_der(certs, key, &ring_crypto_provider())
            .map_err(|e| anyhow::anyhow!("cert/key pair invalid: {e}"))?;
        ck.keys_match()
            .map_err(|_| anyhow::anyhow!("private key does not match leaf certificate"))?;
        Ok(())
    })();
    if let Err(err) = key_check {
        item.ok = false;
        item.detail = format!("{} | key_check_failed={err}", item.detail);
    }
    item
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keygen::generate_self_signed_cert;

    #[test]
    fn probe_local_cert_reports_positive_expiry_countdown_and_detects_key_mismatch() {
        let _tmp_guard_1 = tempfile::tempdir().unwrap();
        let dir = _tmp_guard_1.path().to_path_buf();
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cert = dir.join("cert.pem");
        let key = dir.join("key.pem");
        let other_cert = dir.join("other.pem");
        let other_key = dir.join("other.key");
        generate_self_signed_cert("doctor.reach.internal", &cert, &key, 30, true).unwrap();
        generate_self_signed_cert("other.reach.internal", &other_cert, &other_key, 30, true)
            .unwrap();

        let item = probe_local_cert(&cert);
        assert!(item.ok, "fresh 30-day cert must be ok: {}", item.detail);
        assert!(
            item.detail.contains("expires_in_days=29")
                || item.detail.contains("expires_in_days=30"),
            "unexpected expiry detail: {}",
            item.detail
        );

        assert!(probe_local_cert_and_key(&cert, &key).ok);
        let mismatch = probe_local_cert_and_key(&cert, &other_key);
        assert!(
            !mismatch.ok,
            "mismatched key must fail: {}",
            mismatch.detail
        );
        assert!(mismatch.detail.contains("key_check_failed"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn doctor_report_serializes_json_for_valid_config() {
        let _tmp_guard_2 = tempfile::tempdir().unwrap();
        let dir = _tmp_guard_2.path().to_path_buf();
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
        assert!(
            report.endpoints[0].checks[0]
                .detail
                .contains("warning=expires_soon")
        );
        assert!(
            json["endpoints"][0]["checks"][0].get("degraded").is_none(),
            "healthy checks must omit degraded=false from serialized JSON"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn multi_route_gateway_degraded_standby_keeps_endpoint_ok_and_exposes_degraded_flag() {
        let live_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_addr = live_listener.local_addr().unwrap();
        let dead_probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_probe.local_addr().unwrap();
        drop(dead_probe);

        let _tmp_guard_3 = tempfile::tempdir().unwrap();
        let dir = _tmp_guard_3.path().to_path_buf();
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("connect.json");
        let cfg = serde_json::json!({
            "target": live_addr.to_string(),
            "endpoints": [{
                "name": "gw-multi",
                "kind": "gateway",
                "listen": "127.0.0.1:42499",
                "peers": [{
                    "name": "desk",
                    "routes": [
                        {
                            "kind": "local",
                            "label": "lan-up",
                            "target": live_addr.to_string(),
                            "connect_timeout_ms": 500
                        },
                        {
                            "kind": "local",
                            "label": "wan-down",
                            "target": dead_addr.to_string(),
                            "connect_timeout_ms": 300
                        }
                    ]
                }]
            }]
        });
        std::fs::write(&cfg_path, serde_json::to_vec(&cfg).unwrap()).unwrap();

        let report = collect_doctor_report(&cfg_path).await.unwrap();
        assert!(
            report.ok,
            "multi-route gateway with 1 live route must keep doctor report ok"
        );
        assert!(report.endpoints[0].ok);
        let json = serde_json::to_value(&report).unwrap();
        let checks = json["endpoints"][0]["checks"].as_array().unwrap();
        let up_check = checks
            .iter()
            .find(|c| c["name"] == "peer:desk:route:lan-up")
            .expect("lan-up check");
        assert_eq!(up_check["ok"], true);
        assert!(up_check.get("degraded").is_none());

        let down_check = checks
            .iter()
            .find(|c| c["name"] == "peer:desk:route:wan-down")
            .expect("wan-down check");
        assert_eq!(
            down_check["ok"], false,
            "unreachable standby route must report ok=false"
        );
        assert_eq!(
            down_check["degraded"], true,
            "unreachable standby route must report degraded=true"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}

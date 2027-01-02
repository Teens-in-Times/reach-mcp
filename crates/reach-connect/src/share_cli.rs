//! `reach-connect share` CLI subcommand: generates multi-route `reach-peer://v2/...`
//! (or `--v1` single-relay `reach-peer://v1/...`) sharing tickets from local `connect.json`.

use anyhow::{Context, Result, bail, ensure};
use clap::Args;
use reach_connect::{
    config::{ConnectConfig, EndpointConfig},
    keygen::fingerprint_cert_file,
    relay::{
        gateway::validate_peer_name,
        proto::{
            PEER_TICKET_V2_VERSION, PROTOCOL_VERSION, PeerShareRoute, PeerTicket, PeerTicketV2,
        },
    },
};
use serde::Serialize;
use std::path::{Path, PathBuf};

const DEFAULT_LAN_CONNECT_TIMEOUT_MS: u64 = 1500;

#[derive(Args, Debug, Clone)]
pub(crate) struct ShareArgs {
    /// Override peer name embedded in the generated ticket (default: relay node_id or endpoint name).
    #[arg(long)]
    pub name: Option<String>,
    /// Optional human-readable description embedded in v2 tickets (e.g. "Office GPU workstation").
    #[arg(long)]
    pub description: Option<String>,
    /// Explicit LAN host or IP address to advertise for local `tls` endpoints listening on wildcard addresses.
    #[arg(long = "lan-host")]
    pub lan_host: Option<String>,
    /// Explicit TLS SNI to advertise for local `tls` endpoints (default: relay sni_label or lan-host).
    #[arg(long = "lan-sni")]
    pub lan_sni: Option<String>,
    /// Restrict export to specific endpoint name(s) in connect.json (repeatable).
    #[arg(long = "endpoint", action = clap::ArgAction::Append)]
    pub endpoints: Vec<String>,
    /// Emit a legacy single-relay `reach-peer://v1/...` ticket instead of multi-route `reach-peer://v2/...`.
    #[arg(long)]
    pub v1: bool,
    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct ShareOutput {
    pub version: u8,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub ticket: String,
    pub routes: Vec<PeerShareRoute>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

fn resolve_cert_path(base_dir: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base_dir.join(path)
    }
}

fn detect_lan_ipv4() -> Option<std::net::IpAddr> {
    // Kernel routing-table lookup via unconnected UDP socket (transmits zero packets).
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("192.0.2.1:80").ok()?;
    let ip = sock.local_addr().ok()?.ip();
    if !ip.is_loopback() && !ip.is_unspecified() {
        Some(ip)
    } else {
        None
    }
}

fn endpoint_selected(filters: &[String], name: &str) -> bool {
    filters.is_empty() || filters.iter().any(|f| f.eq_ignore_ascii_case(name))
}

pub(crate) fn build_share_output(config_path: &Path, args: &ShareArgs) -> Result<ShareOutput> {
    let cfg = ConnectConfig::load(config_path)?;
    let base_dir = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let mut tls_eps = Vec::new();
    let mut relay_eps = Vec::new();
    for ep in &cfg.endpoints {
        match ep {
            EndpointConfig::Tls(t) if endpoint_selected(&args.endpoints, &t.name) => {
                tls_eps.push(t);
            }
            EndpointConfig::Relay(r) if endpoint_selected(&args.endpoints, &r.name) => {
                relay_eps.push(r);
            }
            _ => {}
        }
    }

    if !args.endpoints.is_empty() && tls_eps.is_empty() && relay_eps.is_empty() {
        bail!(
            "no matching tls or relay endpoints found in {} for --endpoint filter",
            config_path.display()
        );
    }

    let derived_name = args
        .name
        .clone()
        .or_else(|| relay_eps.first().map(|r| r.node_id.clone()))
        .or_else(|| tls_eps.first().map(|t| t.name.clone()))
        .or_else(|| relay_eps.first().map(|r| r.name.clone()))
        .unwrap_or_else(|| "reach-node".to_owned());
    validate_peer_name(&derived_name).context("invalid peer name for share ticket")?;

    let default_lan_sni = args
        .lan_sni
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| relay_eps.first().map(|r| r.sni_label.clone()));

    let mut routes = Vec::new();
    let mut warnings = Vec::new();

    // 1. Direct LAN `tls` routes first for lowest-latency fast failover.
    let multi_tls = tls_eps.len() > 1;
    for t in &tls_eps {
        let host = if let Some(explicit) = args
            .lan_host
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(explicit.to_owned())
        } else if !t.listen.ip().is_unspecified() && !t.listen.ip().is_loopback() {
            Some(t.listen.ip().to_string())
        } else {
            detect_lan_ipv4().map(|ip| ip.to_string())
        };

        let Some(host) = host else {
            warnings.push(format!(
                "skipped wildcard tls endpoint '{}' (pass --lan-host <IP-or-DNS> to include it)",
                t.name
            ));
            continue;
        };

        let cert_path = resolve_cert_path(base_dir, &t.cert);
        let pin = fingerprint_cert_file(&cert_path).with_context(|| {
            format!(
                "failed to fingerprint tls endpoint '{}' cert '{}'",
                t.name,
                cert_path.display()
            )
        })?;
        let sni = default_lan_sni.clone().unwrap_or_else(|| {
            if host.parse::<std::net::IpAddr>().is_ok() {
                format!("{derived_name}.reach.internal")
            } else {
                host.clone()
            }
        });
        let label = if multi_tls {
            format!("lan-{}", t.name)
        } else {
            "lan".to_owned()
        };
        routes.push(PeerShareRoute {
            label: Some(label),
            host,
            port: t.listen.port(),
            sni,
            pinned_spki_sha256: pin,
            connect_timeout_ms: Some(DEFAULT_LAN_CONNECT_TIMEOUT_MS),
        });
    }

    // 2. WAN `relay` routes second as fallback.
    let multi_relay = relay_eps.len() > 1;
    let first_relay_idx = routes.len();
    for r in &relay_eps {
        let cert_path = resolve_cert_path(base_dir, &r.tls_cert);
        let pin = fingerprint_cert_file(&cert_path).with_context(|| {
            format!(
                "failed to fingerprint relay endpoint '{}' tls_cert '{}'",
                r.name,
                cert_path.display()
            )
        })?;
        let label = if multi_relay {
            format!("relay-{}", r.name)
        } else {
            "relay".to_owned()
        };
        routes.push(PeerShareRoute {
            label: Some(label),
            host: r.relay_host.clone(),
            port: r.relay_port,
            sni: r.sni_label.clone(),
            pinned_spki_sha256: pin,
            connect_timeout_ms: None,
        });
    }

    ensure!(
        !routes.is_empty(),
        "no shareable tls or relay routes found in {} (configure a tls or relay endpoint, or pass --lan-host)",
        config_path.display()
    );

    if args.v1 {
        let relay_route = routes
            .get(first_relay_idx)
            .or_else(|| routes.first())
            .context("no route available for v1 ticket")?;
        let v1 = PeerTicket {
            v: PROTOCOL_VERSION,
            name: derived_name.clone(),
            relay_host: relay_route.host.clone(),
            relay_port: relay_route.port,
            sni: relay_route.sni.clone(),
            pinned_spki_sha256: relay_route.pinned_spki_sha256.clone(),
        };
        let uri = v1.encode_uri()?;
        return Ok(ShareOutput {
            version: PROTOCOL_VERSION,
            name: derived_name,
            description: None,
            ticket: uri,
            routes: vec![relay_route.clone()],
            warnings,
        });
    }

    let description = args
        .description
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let v2 = PeerTicketV2 {
        v: PEER_TICKET_V2_VERSION,
        name: derived_name.clone(),
        description: description.clone(),
        routes: routes.clone(),
    };
    let uri = v2.encode_uri()?;
    Ok(ShareOutput {
        version: PEER_TICKET_V2_VERSION,
        name: derived_name,
        description,
        ticket: uri,
        routes,
        warnings,
    })
}

pub(crate) fn run_share(config_path: &Path, args: ShareArgs) -> Result<()> {
    let out = build_share_output(config_path, &args)?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }
    for w in &out.warnings {
        eprintln!("warning: {w}");
    }
    println!(
        "Generated v{} peer ticket for '{}' ({} route(s)):",
        out.version,
        out.name,
        out.routes.len()
    );
    for (idx, r) in out.routes.iter().enumerate() {
        let lbl = r.label.as_deref().unwrap_or("route");
        let to = r
            .connect_timeout_ms
            .map(|ms| format!(" timeout={ms}ms"))
            .unwrap_or_default();
        println!(
            "  {}. [{lbl}] {}:{} (sni={} pin={}...{to})",
            idx + 1,
            r.host,
            r.port,
            r.sni,
            &r.pinned_spki_sha256[..12.min(r.pinned_spki_sha256.len())]
        );
    }
    println!();
    println!("  peer_ticket: {}", out.ticket);
    println!();
    println!("Import on caller gateway:");
    println!("  reach-connect peer add {}", out.ticket);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use reach_connect::{
        config::{
            DEFAULT_TARGET, RelayAdvanced, RelayAuthConfig, RelayEndpointConfig, TlsAdvanced,
            TlsEndpointConfig,
        },
        keygen::{DEFAULT_SELF_SIGNED_DAYS, KeyAlgorithm, generate_self_signed_cert_multi},
        relay::{
            RelayTransport,
            proto::{AnyPeerTicket, PEER_URI_PREFIX, PEER_V2_URI_PREFIX},
        },
        tls::mtls::MtlsMode,
    };

    #[test]
    fn share_emits_multi_route_v2_lan_before_relay_and_v1_fallback() {
        let _tmp_guard_1 = tempfile::tempdir().unwrap();
        let dir = _tmp_guard_1.path().to_path_buf();
        let _ = std::fs::remove_dir_all(&dir);
        let certs = dir.join("certs");
        let keys = dir.join("keys");
        std::fs::create_dir_all(&certs).unwrap();
        std::fs::create_dir_all(&keys).unwrap();

        let lan_cert = certs.join("lan.crt");
        let lan_key = certs.join("lan.key");
        let lan_res = generate_self_signed_cert_multi(
            &["192.168.1.50".to_owned(), "gpu.reach.internal".to_owned()],
            &lan_cert,
            &lan_key,
            DEFAULT_SELF_SIGNED_DAYS,
            KeyAlgorithm::Ed25519,
            true,
        )
        .unwrap();

        let relay_cert = certs.join("relay.crt");
        let relay_key = certs.join("relay.key");
        let relay_res = generate_self_signed_cert_multi(
            &["gpu.reach.internal".to_owned()],
            &relay_cert,
            &relay_key,
            DEFAULT_SELF_SIGNED_DAYS,
            KeyAlgorithm::Ed25519,
            true,
        )
        .unwrap();
        let auth_key = keys.join("gpu.key");
        std::fs::write(&auth_key, b"0123456789abcdef0123456789abcdef").unwrap();

        let cfg = ConnectConfig {
            target: DEFAULT_TARGET,
            endpoints: vec![
                EndpointConfig::Relay(RelayEndpointConfig {
                    name: "wan-relay".to_owned(),
                    relay_host: "relay.example.com".to_owned(),
                    relay_port: 443,
                    control_sni: "ctrl.relay.example.com".to_owned(),
                    node_id: "gpu-box".to_owned(),
                    sni_label: "gpu.reach.internal".to_owned(),
                    auth: RelayAuthConfig::HmacSha256,
                    key_file: PathBuf::from("keys/gpu.key"),
                    tls_cert: PathBuf::from("certs/relay.crt"),
                    tls_key: PathBuf::from("certs/relay.key"),
                    mtls: MtlsMode::Off,
                    client_ca: None,
                    pinned_spki_sha256: Vec::new(),
                    transport: RelayTransport::Wss,
                    relay_spki_sha256: vec!["aa".repeat(32)],
                    relay_ca: None,
                    proxy: None,
                    target: None,
                    advanced: RelayAdvanced::default(),
                }),
                EndpointConfig::Tls(TlsEndpointConfig {
                    name: "lan-tls".to_owned(),
                    listen: "0.0.0.0:8443".parse().unwrap(),
                    cert: PathBuf::from("certs/lan.crt"),
                    key: PathBuf::from("certs/lan.key"),
                    mtls: MtlsMode::Off,
                    client_ca: None,
                    pinned_spki_sha256: Vec::new(),
                    target: None,
                    advanced: TlsAdvanced::default(),
                }),
            ],
        };
        let cfg_path = dir.join("connect.json");
        std::fs::write(&cfg_path, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();

        let out = build_share_output(
            &cfg_path,
            &ShareArgs {
                name: None,
                description: Some("Office GPU".to_owned()),
                lan_host: Some("192.168.1.50".to_owned()),
                lan_sni: None,
                endpoints: Vec::new(),
                v1: false,
                json: false,
            },
        )
        .unwrap();
        assert_eq!(out.version, 2);
        assert_eq!(out.name, "gpu-box");
        assert!(out.ticket.starts_with(PEER_V2_URI_PREFIX));
        assert_eq!(out.routes.len(), 2);
        assert_eq!(out.routes[0].label.as_deref(), Some("lan"));
        assert_eq!(out.routes[0].host, "192.168.1.50");
        assert_eq!(out.routes[0].port, 8443);
        assert_eq!(out.routes[0].pinned_spki_sha256, lan_res.spki_sha256_hex);
        assert_eq!(out.routes[0].connect_timeout_ms, Some(1500));
        assert_eq!(out.routes[1].label.as_deref(), Some("relay"));
        assert_eq!(out.routes[1].host, "relay.example.com");
        assert_eq!(out.routes[1].pinned_spki_sha256, relay_res.spki_sha256_hex);

        let decoded = AnyPeerTicket::decode_uri(&out.ticket).unwrap();
        assert!(matches!(decoded, AnyPeerTicket::V2(v2) if v2.routes.len() == 2));

        let out_v1 = build_share_output(
            &cfg_path,
            &ShareArgs {
                name: Some("custom-gpu".to_owned()),
                description: None,
                lan_host: Some("192.168.1.50".to_owned()),
                lan_sni: None,
                endpoints: Vec::new(),
                v1: true,
                json: true,
            },
        )
        .unwrap();
        assert_eq!(out_v1.version, 1);
        assert!(out_v1.ticket.starts_with(PEER_URI_PREFIX));
        match AnyPeerTicket::decode_uri(&out_v1.ticket).unwrap() {
            AnyPeerTicket::V1(v1) => {
                assert_eq!(v1.name, "custom-gpu");
                assert_eq!(v1.relay_host, "relay.example.com");
                assert_eq!(v1.pinned_spki_sha256, relay_res.spki_sha256_hex);
            }
            other => panic!("expected V1 ticket, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}

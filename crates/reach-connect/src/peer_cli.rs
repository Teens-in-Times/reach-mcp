//! `reach-connect peer` CLI subcommands (`add`, `remove`, `list`) and multi-route ticket merging.

use anyhow::{Context, Result, bail, ensure};
use clap::Subcommand;
use reach_connect::{
    config::{
        ConnectConfig, EndpointConfig, GatewayEndpointConfig, GatewayPeerConfig,
        GatewayRouteConfig, GatewayTlsRouteConfig, NodePolicy,
    },
    daemon::{cmd_reload, is_lock_held},
    dialer::ProxyConfig,
    home::ReachHome,
    relay::{gateway::validate_peer_name, proto::PeerTicket},
};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
};

use crate::{endpoint_cfg_name, load_raw_connect_config_or_empty, save_connect_config_atomic};

pub(crate) fn parse_node_policy(raw: &str) -> std::result::Result<NodePolicy, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "full" => Ok(NodePolicy::Full),
        "read_only" | "read-only" => Ok(NodePolicy::ReadOnly),
        "paused" => Ok(NodePolicy::Paused),
        other => Err(format!(
            "unsupported peer policy '{other}' (expected 'full', 'read_only', or 'paused')"
        )),
    }
}

#[derive(Subcommand)]
pub(crate) enum PeerCommand {
    /// Import a `reach-peer://v1/...` ticket into a local multi-peer gateway endpoint.
    Add {
        /// Peer sharing URI (`reach-peer://v1/...`).
        ticket: String,
        /// Override local peer route name (default: ticket's embedded name).
        #[arg(long)]
        name: Option<String>,
        /// Target gateway endpoint name in connect.json (default: "gateway").
        #[arg(long, default_value = "gateway")]
        gateway: String,
        /// Loopback listen address used if creating a new gateway endpoint.
        #[arg(long, default_value = "127.0.0.1:42400")]
        listen: SocketAddr,
        /// Optional outbound proxy URI for reaching this peer's relay.
        #[arg(long)]
        proxy: Option<String>,
        /// Optional backend Bearer token file brokered for `full` policy requests.
        #[arg(long = "token-file")]
        token_file: Option<PathBuf>,
        /// Optional backend Bearer token file brokered for `read_only` policy requests.
        #[arg(long = "read-only-token-file")]
        read_only_token_file: Option<PathBuf>,
        /// Governance policy for this peer (`full`, `read_only`, or `paused`).
        #[arg(long, value_parser = parse_node_policy)]
        policy: Option<NodePolicy>,
    },
    /// Remove a peer route from the gateway endpoint in connect.json.
    Remove {
        /// Peer name to remove.
        name: String,
        /// Target gateway endpoint name in connect.json (default: "gateway").
        #[arg(long, default_value = "gateway")]
        gateway: String,
    },
    /// List configured gateway endpoints and their peer HTTP routes.
    List,
}

pub(crate) fn merge_peer_ticket_into_existing(
    existing: &mut GatewayPeerConfig,
    parsed: &PeerTicket,
    proxy: Option<String>,
    policy: Option<NodePolicy>,
    token_file: Option<PathBuf>,
    read_only_token_file: Option<PathBuf>,
) {
    if let Some(p) = policy {
        existing.policy = p;
    }
    if let Some(tf) = token_file {
        existing.token_file = Some(tf);
    }
    if let Some(rotf) = read_only_token_file {
        existing.read_only_token_file = Some(rotf);
    }
    if existing.routes.is_empty() {
        if let Some(px) = proxy {
            existing.proxy = Some(px);
        }
        existing.relay_host = Some(parsed.relay_host.clone());
        existing.relay_port = Some(parsed.relay_port);
        existing.sni = Some(parsed.sni.clone());
        existing.pinned_spki_sha256 = vec![parsed.pinned_spki_sha256.clone()];
        return;
    }

    // Multi-route peer: keep legacy flat relay_host/relay_port unset (required by validator)
    // and update the matching relay TLS route in-place without clobbering LAN/local routes or
    // peer-level defaults inherited by sibling TLS routes.
    existing.relay_host = None;
    existing.relay_port = None;
    let peer_default_sni = existing.sni.as_deref();
    let mut tls_indices = Vec::new();
    let mut label_match = None;
    let mut host_match = None;
    let mut explicit_sni_match = None;
    let mut inherited_sni_match = None;
    for (idx, r) in existing.routes.iter().enumerate() {
        if let GatewayRouteConfig::Tls(t) = r {
            tls_indices.push(idx);
            let is_lan_labeled = t
                .label
                .as_deref()
                .is_some_and(|l| l.eq_ignore_ascii_case("lan") || l.eq_ignore_ascii_case("local"));
            if label_match.is_none()
                && t.label
                    .as_deref()
                    .is_some_and(|l| l.eq_ignore_ascii_case("relay"))
            {
                label_match = Some(idx);
            }
            if host_match.is_none() && t.host.eq_ignore_ascii_case(&parsed.relay_host) {
                host_match = Some(idx);
            }
            if explicit_sni_match.is_none()
                && t.sni
                    .as_deref()
                    .is_some_and(|s| s.eq_ignore_ascii_case(&parsed.sni))
            {
                explicit_sni_match = Some(idx);
            }
            if t.sni.is_none()
                && !is_lan_labeled
                && peer_default_sni.is_some_and(|s| s.eq_ignore_ascii_case(&parsed.sni))
            {
                inherited_sni_match = Some(idx);
            }
        }
    }
    let matched_idx = label_match
        .or(host_match)
        .or(explicit_sni_match)
        .or(inherited_sni_match)
        .or_else(|| (tls_indices.len() == 1).then(|| tls_indices[0]));
    if let Some(idx) = matched_idx {
        if let GatewayRouteConfig::Tls(t) = &mut existing.routes[idx] {
            t.host = parsed.relay_host.clone();
            t.port = parsed.relay_port;
            t.sni = Some(parsed.sni.clone());
            t.pinned_spki_sha256 = vec![parsed.pinned_spki_sha256.clone()];
            if let Some(px) = proxy {
                t.proxy = Some(px);
            }
        }
    } else {
        let mut fallback_label = "relay".to_owned();
        let mut suffix = 2usize;
        while existing.routes.iter().any(|r| match r {
            GatewayRouteConfig::Local(l) => l
                .label
                .as_deref()
                .is_some_and(|lbl| lbl.trim().eq_ignore_ascii_case(&fallback_label)),
            GatewayRouteConfig::Tls(t) => t
                .label
                .as_deref()
                .is_some_and(|lbl| lbl.trim().eq_ignore_ascii_case(&fallback_label)),
        }) {
            fallback_label = format!("relay-{suffix}");
            suffix += 1;
        }
        existing
            .routes
            .push(GatewayRouteConfig::Tls(GatewayTlsRouteConfig {
                host: parsed.relay_host.clone(),
                port: parsed.relay_port,
                sni: Some(parsed.sni.clone()),
                pinned_spki_sha256: vec![parsed.pinned_spki_sha256.clone()],
                label: Some(fallback_label),
                proxy,
                client_cert: None,
                client_key: None,
                connect_timeout_ms: None,
            }));
    }
}

fn normalize_cli_path_for_config(
    raw: std::path::PathBuf,
    config_path: &Path,
    cwd: Option<&Path>,
) -> std::path::PathBuf {
    if raw.is_absolute() {
        return raw;
    }
    let Some(cwd_dir) = cwd else {
        return raw;
    };
    let raw_cfg_dir = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let cfg_dir = if raw_cfg_dir.is_absolute() {
        raw_cfg_dir.to_path_buf()
    } else {
        cwd_dir.join(raw_cfg_dir)
    };
    if cfg_dir == cwd_dir {
        return raw;
    }
    let in_cfg_dir = cfg_dir.join(&raw);
    let stripped = raw.strip_prefix(".").unwrap_or(&raw);
    let in_cwd = cwd_dir.join(stripped);
    let has_explicit_cwd_prefix = matches!(
        raw.components().next(),
        Some(std::path::Component::CurDir | std::path::Component::ParentDir)
    );
    if !in_cfg_dir.exists() && (in_cwd.exists() || has_explicit_cwd_prefix) {
        in_cwd
    } else {
        raw
    }
}

pub(crate) fn run_peer(home: &ReachHome, config_path: &Path, action: PeerCommand) -> Result<()> {
    match action {
        PeerCommand::Add {
            ticket,
            name,
            gateway,
            listen,
            proxy,
            token_file,
            read_only_token_file,
            policy,
        } => {
            let parsed = PeerTicket::decode_uri(&ticket)?;
            let peer_name = name.unwrap_or_else(|| parsed.name.clone());
            validate_peer_name(&peer_name)?;
            validate_peer_name(&gateway).context("invalid --gateway endpoint name")?;
            if let Some(p) = &proxy {
                ProxyConfig::parse(p).context("invalid --proxy URI")?;
            }
            if let Some(tf) = &token_file {
                ensure!(!tf.as_os_str().is_empty(), "--token-file must not be empty");
            }
            if let Some(rotf) = &read_only_token_file {
                ensure!(
                    !rotf.as_os_str().is_empty(),
                    "--read-only-token-file must not be empty"
                );
            }
            let cwd = std::env::current_dir().ok();
            let token_file =
                token_file.map(|p| normalize_cli_path_for_config(p, config_path, cwd.as_deref()));
            let read_only_token_file = read_only_token_file
                .map(|p| normalize_cli_path_for_config(p, config_path, cwd.as_deref()));

            let mut cfg = load_raw_connect_config_or_empty(config_path)?;
            if let Some(colliding_ep) = cfg
                .endpoints
                .iter()
                .map(endpoint_cfg_name)
                .find(|existing| existing.eq_ignore_ascii_case(&gateway) && *existing != gateway)
            {
                bail!(
                    "gateway name '{gateway}' collides case-insensitively with existing endpoint '{colliding_ep}' in {}",
                    config_path.display()
                );
            }
            if let Some(existing_ep) = cfg
                .endpoints
                .iter()
                .find(|ep| endpoint_cfg_name(ep) == gateway)
                && !matches!(existing_ep, EndpointConfig::Gateway(_))
            {
                bail!(
                    "endpoint '{gateway}' in {} is not a gateway endpoint",
                    config_path.display()
                );
            }
            let build_fresh_peer = || GatewayPeerConfig {
                name: peer_name.clone(),
                policy: policy.unwrap_or_default(),
                token_file: token_file.clone(),
                read_only_token_file: read_only_token_file.clone(),
                relay_host: Some(parsed.relay_host.clone()),
                relay_port: Some(parsed.relay_port),
                sni: Some(parsed.sni.clone()),
                pinned_spki_sha256: vec![parsed.pinned_spki_sha256.clone()],
                proxy: proxy.clone(),
                ..Default::default()
            };
            let gw_listen = if let Some(EndpointConfig::Gateway(gw)) = cfg
                .endpoints
                .iter_mut()
                .find(|ep| matches!(ep, EndpointConfig::Gateway(g) if g.name == gateway))
            {
                if let Some(colliding_peer) = gw
                    .peers
                    .iter()
                    .find(|p| p.name.eq_ignore_ascii_case(&peer_name) && p.name != peer_name)
                {
                    bail!(
                        "peer name '{peer_name}' collides case-insensitively with existing peer '{}' in gateway '{gateway}'",
                        colliding_peer.name
                    );
                }
                if let Some(existing) = gw.peers.iter_mut().find(|p| p.name == peer_name) {
                    merge_peer_ticket_into_existing(
                        existing,
                        &parsed,
                        proxy,
                        policy,
                        token_file,
                        read_only_token_file,
                    );
                } else {
                    gw.peers.push(build_fresh_peer());
                }
                gw.listen
            } else {
                cfg.endpoints
                    .push(EndpointConfig::Gateway(GatewayEndpointConfig {
                        name: gateway.clone(),
                        listen,
                        default_peer: None,
                        auth_token_file: None,
                        peers: vec![build_fresh_peer()],
                    }));
                listen
            };

            save_connect_config_atomic(home, config_path, &cfg)?;
            println!(
                "Added peer '{peer_name}' to gateway '{gateway}' in {}",
                config_path.display()
            );
            println!("  MCP URL: http://{gw_listen}/peers/{peer_name}/mcp");
            if is_lock_held(home)
                && let Err(err) = cmd_reload(home)
            {
                eprintln!("note: could not auto-reload running daemon: {err}");
            }
            Ok(())
        }
        PeerCommand::Remove { name, gateway } => {
            let mut cfg = load_raw_connect_config_or_empty(config_path)?;
            let Some(EndpointConfig::Gateway(gw)) = cfg
                .endpoints
                .iter_mut()
                .find(|ep| {
                    matches!(ep, EndpointConfig::Gateway(g) if g.name.eq_ignore_ascii_case(&gateway))
                })
            else {
                bail!(
                    "gateway endpoint '{gateway}' not found in {}",
                    config_path.display()
                );
            };
            let gw_actual_name = gw.name.clone();
            let before = gw.peers.len();
            gw.peers.retain(|p| !p.name.eq_ignore_ascii_case(&name));
            ensure!(
                gw.peers.len() < before,
                "peer '{name}' not found in gateway '{gw_actual_name}'"
            );
            if gw
                .default_peer
                .as_deref()
                .is_some_and(|def| def.eq_ignore_ascii_case(&name))
            {
                gw.default_peer = None;
            }
            save_connect_config_atomic(home, config_path, &cfg)?;
            println!(
                "Removed peer '{name}' from gateway '{gateway}' in {}",
                config_path.display()
            );
            if is_lock_held(home)
                && let Err(err) = cmd_reload(home)
            {
                eprintln!("note: could not auto-reload running daemon: {err}");
            }
            Ok(())
        }
        PeerCommand::List => {
            let cfg = ConnectConfig::load(config_path)?;
            let mut found = 0usize;
            for ep in &cfg.endpoints {
                if let EndpointConfig::Gateway(gw) = ep {
                    found += 1;
                    let broker_tag = if gw.auth_token_file.is_some() {
                        " [token-broker]"
                    } else {
                        ""
                    };
                    println!(
                        "gateway '{}' (http://{}/status){broker_tag}:",
                        gw.name, gw.listen
                    );
                    if gw.peers.is_empty() {
                        println!("  (no peers configured)");
                    } else {
                        for p in &gw.peers {
                            let is_def = gw
                                .default_peer
                                .as_deref()
                                .is_some_and(|def| def.eq_ignore_ascii_case(&p.name));
                            let route_summary = p.routes_summary();
                            let tags = format!(
                                "{}{}",
                                if is_def { " [default]" } else { "" },
                                if p.policy.is_full() {
                                    String::new()
                                } else {
                                    format!(" [{}]", p.policy.as_str())
                                }
                            );
                            println!(
                                "  - {:<16} http://{}/peers/{}/mcp  -> {route_summary}{tags}",
                                p.name, gw.listen, p.name
                            );
                        }
                    }
                }
            }
            if found == 0 {
                println!(
                    "No gateway endpoints configured in {} (use `reach-connect peer add <ticket>`)",
                    config_path.display()
                );
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use reach_connect::{config::GatewayLocalRouteConfig, relay::proto::PROTOCOL_VERSION};

    #[test]
    fn merge_peer_ticket_matches_inherited_peer_sni_without_clobbering_lan_route() {
        let pin_lan = "1111111111111111111111111111111111111111111111111111111111111111";
        let pin_old_relay = "2222222222222222222222222222222222222222222222222222222222222222";
        let pin_new_relay = "3333333333333333333333333333333333333333333333333333333333333333";

        let mut peer = GatewayPeerConfig {
            name: "desktop".to_owned(),
            sni: Some("desktop.reach.internal".to_owned()),
            routes: vec![
                GatewayRouteConfig::Local(GatewayLocalRouteConfig {
                    target: "127.0.0.1:42373".parse().unwrap(),
                    label: Some("loopback".to_owned()),
                    connect_timeout_ms: None,
                }),
                GatewayRouteConfig::Tls(GatewayTlsRouteConfig {
                    host: "192.168.1.50".to_owned(),
                    port: 8443,
                    sni: None,
                    pinned_spki_sha256: vec![pin_lan.to_owned()],
                    label: Some("lan".to_owned()),
                    proxy: None,
                    client_cert: None,
                    client_key: None,
                    connect_timeout_ms: Some(1500),
                }),
                GatewayRouteConfig::Tls(GatewayTlsRouteConfig {
                    host: "old-relay.example.com".to_owned(),
                    port: 443,
                    sni: None,
                    pinned_spki_sha256: vec![pin_old_relay.to_owned()],
                    label: Some("wan-fallback".to_owned()),
                    proxy: None,
                    client_cert: None,
                    client_key: None,
                    connect_timeout_ms: None,
                }),
            ],
            ..Default::default()
        };

        let rotated = PeerTicket {
            v: PROTOCOL_VERSION,
            name: "desktop".to_owned(),
            relay_host: "new-relay.example.com".to_owned(),
            relay_port: 8443,
            sni: "desktop.reach.internal".to_owned(),
            pinned_spki_sha256: pin_new_relay.to_owned(),
        };
        merge_peer_ticket_into_existing(&mut peer, &rotated, None, None, None, None);

        assert_eq!(
            peer.routes.len(),
            3,
            "must update inherited-SNI fallback route in place"
        );
        match &peer.routes[1] {
            GatewayRouteConfig::Tls(lan) => {
                assert_eq!(lan.host, "192.168.1.50", "LAN route must remain untouched");
                assert_eq!(lan.pinned_spki_sha256, vec![pin_lan.to_owned()]);
            }
            other => panic!("expected LAN Tls route, got {other:?}"),
        }
        match &peer.routes[2] {
            GatewayRouteConfig::Tls(wan) => {
                assert_eq!(wan.host, "new-relay.example.com");
                assert_eq!(wan.port, 8443);
                assert_eq!(wan.sni.as_deref(), Some("desktop.reach.internal"));
                assert_eq!(wan.pinned_spki_sha256, vec![pin_new_relay.to_owned()]);
            }
            other => panic!("expected updated fallback Tls route, got {other:?}"),
        }
    }

    #[test]
    fn normalize_cli_path_for_config_resolves_cwd_files_when_config_dir_differs() {
        let root = std::env::temp_dir().join(format!("reach-peer-cli-norm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let cwd_dir = root.join("work");
        let cfg_dir = root.join("etc").join("reach");
        std::fs::create_dir_all(&cwd_dir).unwrap();
        std::fs::create_dir_all(cfg_dir.join("keys")).unwrap();

        let cfg_path = cfg_dir.join("connect.json");
        let cwd_tok = cwd_dir.join("peer.token");
        let cfg_tok = cfg_dir.join("keys").join("portable.token");
        std::fs::write(&cwd_tok, "tok1\n").unwrap();
        std::fs::write(&cfg_tok, "tok2\n").unwrap();

        // 1. Relative file existing in CWD (and absent under config_path.parent()) resolves to CWD.
        assert_eq!(
            normalize_cli_path_for_config(
                std::path::PathBuf::from("peer.token"),
                &cfg_path,
                Some(&cwd_dir)
            ),
            cwd_tok
        );

        // 2. Explicit ./ prefix resolves to CWD even before file creation.
        assert_eq!(
            normalize_cli_path_for_config(
                std::path::PathBuf::from("./future.token"),
                &cfg_path,
                Some(&cwd_dir)
            ),
            cwd_dir.join("future.token")
        );

        // 3. Relative path existing under config_path.parent() stays portable-relative.
        assert_eq!(
            normalize_cli_path_for_config(
                std::path::PathBuf::from("keys/portable.token"),
                &cfg_path,
                Some(&cwd_dir)
            ),
            std::path::PathBuf::from("keys/portable.token")
        );

        // 4. Same CWD as config_path.parent() preserves portable relative path.
        assert_eq!(
            normalize_cli_path_for_config(
                std::path::PathBuf::from("keys/local.token"),
                &cfg_path,
                Some(&cfg_dir)
            ),
            std::path::PathBuf::from("keys/local.token")
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}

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
    relay::{
        gateway::validate_peer_name,
        proto::{AnyPeerTicket, PeerShareRoute, PeerTicket, PeerTicketV2},
    },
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
    /// Import a `reach-peer://v1/...` or multi-route `reach-peer://v2/...` ticket into a local gateway endpoint.
    Add {
        /// Peer sharing URI (`reach-peer://v1/...` or `reach-peer://v2/...`).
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
    /// Update governance policy (`full`, `read_only`, `paused`) for a configured gateway peer.
    Policy {
        /// Peer name to update.
        name: String,
        /// New governance policy (`full`, `read_only`, or `paused`).
        #[arg(value_parser = parse_node_policy)]
        policy: NodePolicy,
        /// Target gateway endpoint name in connect.json (default: "gateway").
        #[arg(long, default_value = "gateway")]
        gateway: String,
    },
    /// Bump a peer's `lease_epoch` to immediately revoke all active Fleet leases for that node.
    Revoke {
        /// Peer name whose Fleet leases should be revoked.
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

fn is_lan_route_label(label: Option<&str>) -> bool {
    label.is_some_and(|l| {
        let lower = l.trim().to_ascii_lowercase();
        lower == "lan" || lower == "local" || lower.starts_with("lan-")
    })
}

fn route_from_share(r: &PeerShareRoute, proxy: Option<&str>) -> GatewayRouteConfig {
    let route_proxy = if is_lan_route_label(r.label.as_deref()) {
        None
    } else {
        proxy.map(str::to_owned)
    };
    GatewayRouteConfig::Tls(GatewayTlsRouteConfig {
        host: r.host.clone(),
        port: r.port,
        sni: Some(r.sni.clone()),
        pinned_spki_sha256: vec![r.pinned_spki_sha256.clone()],
        label: r.label.clone(),
        proxy: route_proxy,
        client_cert: None,
        client_key: None,
        connect_timeout_ms: r.connect_timeout_ms,
    })
}

pub(crate) fn merge_peer_v2_ticket_into_existing(
    existing: &mut GatewayPeerConfig,
    parsed: &PeerTicketV2,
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
    if existing.description.is_none() && parsed.description.is_some() {
        existing.description = parsed.description.clone();
    }

    // Preserve any existing Local routes plus route-level mTLS/proxy metadata when matching by label/host/sni.
    let mut local_routes = Vec::new();
    let mut old_tls_routes = Vec::new();
    for r in std::mem::take(&mut existing.routes) {
        match r {
            GatewayRouteConfig::Local(l) => local_routes.push(GatewayRouteConfig::Local(l)),
            GatewayRouteConfig::Tls(t) => old_tls_routes.push(t),
        }
    }
    let inherited_proxy = existing.proxy.take();
    existing.relay_host = None;
    existing.relay_port = None;
    existing.sni = None;
    existing.pinned_spki_sha256.clear();

    let mut used_labels: std::collections::HashSet<String> = local_routes
        .iter()
        .enumerate()
        .map(|(i, r)| match r {
            GatewayRouteConfig::Local(l) => l
                .label
                .as_deref()
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_else(|| format!("local-{}", i + 1)),
            GatewayRouteConfig::Tls(_) => format!("tls-{}", i + 1),
        })
        .collect();
    let local_count = local_routes.len();
    let mut next_routes = local_routes;
    for (idx, r) in parsed.routes.iter().enumerate() {
        let matched = old_tls_routes.iter().find(|old| {
            r.label.as_deref().is_some_and(|lbl| {
                old.label
                    .as_deref()
                    .is_some_and(|o| o.eq_ignore_ascii_case(lbl))
            }) || (old.host.eq_ignore_ascii_case(&r.host) && old.port == r.port)
        });
        let applied_proxy = if is_lan_route_label(r.label.as_deref()) {
            matched.and_then(|o| o.proxy.clone())
        } else {
            proxy
                .clone()
                .or_else(|| matched.and_then(|o| o.proxy.clone()))
                .or_else(|| inherited_proxy.clone())
        };
        let default_auto_label = format!("tls-{}", local_count + idx + 1);
        let desired_label = r.label.as_deref().map(str::trim).filter(|s| !s.is_empty());
        let label = match desired_label {
            Some(trimmed) => {
                if used_labels.insert(trimmed.to_ascii_lowercase()) {
                    Some(trimmed.to_owned())
                } else {
                    let mut n = 2usize;
                    loop {
                        let candidate = format!("{trimmed}-{n}");
                        if used_labels.insert(candidate.to_ascii_lowercase()) {
                            break Some(candidate);
                        }
                        n += 1;
                    }
                }
            }
            None => {
                if used_labels.insert(default_auto_label) {
                    None
                } else {
                    let mut n = 2usize;
                    loop {
                        let candidate = format!("tls-{}-{n}", local_count + idx + 1);
                        if used_labels.insert(candidate.to_ascii_lowercase()) {
                            break Some(candidate);
                        }
                        n += 1;
                    }
                }
            }
        };
        next_routes.push(GatewayRouteConfig::Tls(GatewayTlsRouteConfig {
            host: r.host.clone(),
            port: r.port,
            sni: Some(r.sni.clone()),
            pinned_spki_sha256: vec![r.pinned_spki_sha256.clone()],
            label,
            proxy: applied_proxy,
            client_cert: matched.and_then(|o| o.client_cert.clone()),
            client_key: matched.and_then(|o| o.client_key.clone()),
            connect_timeout_ms: r
                .connect_timeout_ms
                .or_else(|| matched.and_then(|o| o.connect_timeout_ms)),
        }));
    }
    existing.routes = next_routes;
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
            let parsed = AnyPeerTicket::decode_uri(&ticket)?;
            let peer_name = name.unwrap_or_else(|| parsed.name().to_owned());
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
            let build_fresh_peer = || match &parsed {
                AnyPeerTicket::V1(v1) => GatewayPeerConfig {
                    name: peer_name.clone(),
                    policy: policy.unwrap_or_default(),
                    token_file: token_file.clone(),
                    read_only_token_file: read_only_token_file.clone(),
                    relay_host: Some(v1.relay_host.clone()),
                    relay_port: Some(v1.relay_port),
                    sni: Some(v1.sni.clone()),
                    pinned_spki_sha256: vec![v1.pinned_spki_sha256.clone()],
                    proxy: proxy.clone(),
                    ..Default::default()
                },
                AnyPeerTicket::V2(v2) => GatewayPeerConfig {
                    name: peer_name.clone(),
                    description: v2.description.clone(),
                    policy: policy.unwrap_or_default(),
                    token_file: token_file.clone(),
                    read_only_token_file: read_only_token_file.clone(),
                    routes: v2
                        .routes
                        .iter()
                        .map(|r| route_from_share(r, proxy.as_deref()))
                        .collect(),
                    ..Default::default()
                },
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
                    match &parsed {
                        AnyPeerTicket::V1(v1) => merge_peer_ticket_into_existing(
                            existing,
                            v1,
                            proxy,
                            policy,
                            token_file,
                            read_only_token_file,
                        ),
                        AnyPeerTicket::V2(v2) => merge_peer_v2_ticket_into_existing(
                            existing,
                            v2,
                            proxy,
                            policy,
                            token_file,
                            read_only_token_file,
                        ),
                    }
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
                        fleet: None,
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
        PeerCommand::Policy {
            name,
            policy,
            gateway,
        } => {
            let mut cfg = load_raw_connect_config_or_empty(config_path)?;
            let Some(EndpointConfig::Gateway(gw)) = cfg.endpoints.iter_mut().find(|ep| {
                matches!(ep, EndpointConfig::Gateway(g) if g.name.eq_ignore_ascii_case(&gateway))
            }) else {
                bail!(
                    "gateway endpoint '{gateway}' not found in {}",
                    config_path.display()
                );
            };
            let gw_name = gw.name.clone();
            let Some(peer) = gw
                .peers
                .iter_mut()
                .find(|p| p.name.eq_ignore_ascii_case(&name))
            else {
                bail!("peer '{name}' not found in gateway '{gw_name}'");
            };
            let actual_name = peer.name.clone();
            peer.policy = policy;
            save_connect_config_atomic(home, config_path, &cfg)?;
            println!(
                "Updated peer '{actual_name}' policy to '{}' in gateway '{gw_name}'",
                policy.as_str()
            );
            if is_lock_held(home)
                && let Err(err) = cmd_reload(home)
            {
                eprintln!("note: could not auto-reload running daemon: {err}");
            }
            Ok(())
        }
        PeerCommand::Revoke { name, gateway } => {
            let mut cfg = load_raw_connect_config_or_empty(config_path)?;
            let Some(EndpointConfig::Gateway(gw)) = cfg.endpoints.iter_mut().find(|ep| {
                matches!(ep, EndpointConfig::Gateway(g) if g.name.eq_ignore_ascii_case(&gateway))
            }) else {
                bail!(
                    "gateway endpoint '{gateway}' not found in {}",
                    config_path.display()
                );
            };
            let gw_name = gw.name.clone();
            let Some(peer) = gw
                .peers
                .iter_mut()
                .find(|p| p.name.eq_ignore_ascii_case(&name))
            else {
                bail!("peer '{name}' not found in gateway '{gw_name}'");
            };
            let actual_name = peer.name.clone();
            peer.lease_epoch = peer.lease_epoch.saturating_add(1);
            let next_epoch = peer.lease_epoch;
            save_connect_config_atomic(home, config_path, &cfg)?;
            println!(
                "Revoked Fleet leases for peer '{actual_name}' in gateway '{gw_name}' (lease_epoch={next_epoch})"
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
                    let fleet_tag = match &gw.fleet {
                        Some(f) if f.enabled => {
                            format!(" [fleet:{}/{}]", f.mode.as_str(), f.surface.as_str())
                        }
                        _ => String::new(),
                    };
                    println!(
                        "gateway '{}' (http://{}/status){broker_tag}{fleet_tag}:",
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
                            let epoch_tag = if p.lease_epoch > 0 {
                                format!(" [epoch={}]", p.lease_epoch)
                            } else {
                                String::new()
                            };
                            let tags = format!(
                                "{}{}{}",
                                if is_def { " [default]" } else { "" },
                                if p.policy.is_full() {
                                    String::new()
                                } else {
                                    format!(" [{}]", p.policy.as_str())
                                },
                                epoch_tag,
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
        let _tmp_guard_1 = tempfile::tempdir().unwrap();
        let root = _tmp_guard_1.path().to_path_buf();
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

    #[test]
    fn peer_add_v2_policy_and_revoke_roundtrip() {
        let _tmp_guard_2 = tempfile::tempdir().unwrap();
        let dir = _tmp_guard_2.path().to_path_buf();
        let _ = std::fs::remove_dir_all(&dir);
        let home = ReachHome::new(dir.clone());
        let cfg_path = home.connect_config_file();
        let pin_lan = "11".repeat(32);
        let pin_wan = "22".repeat(32);
        let v2_uri = PeerTicketV2 {
            v: reach_connect::relay::proto::PEER_TICKET_V2_VERSION,
            name: "workstation".to_owned(),
            description: Some("Office GPU".to_owned()),
            routes: vec![
                PeerShareRoute {
                    label: Some("lan".to_owned()),
                    host: "192.168.1.99".to_owned(),
                    port: 8443,
                    sni: "ws.reach.internal".to_owned(),
                    pinned_spki_sha256: pin_lan.clone(),
                    connect_timeout_ms: Some(1500),
                },
                PeerShareRoute {
                    label: Some("relay".to_owned()),
                    host: "relay.example.com".to_owned(),
                    port: 443,
                    sni: "ws.reach.internal".to_owned(),
                    pinned_spki_sha256: pin_wan.clone(),
                    connect_timeout_ms: None,
                },
            ],
        }
        .encode_uri()
        .unwrap();

        run_peer(
            &home,
            &cfg_path,
            PeerCommand::Add {
                ticket: v2_uri,
                name: None,
                gateway: "gateway".to_owned(),
                listen: "127.0.0.1:42400".parse().unwrap(),
                proxy: Some("socks5://127.0.0.1:1080".to_owned()),
                token_file: None,
                read_only_token_file: None,
                policy: None,
            },
        )
        .unwrap();

        let loaded = ConnectConfig::load(&cfg_path).unwrap();
        let EndpointConfig::Gateway(gw) = &loaded.endpoints[0] else {
            panic!("expected gateway endpoint");
        };
        assert_eq!(gw.peers.len(), 1);
        let p = &gw.peers[0];
        assert_eq!(p.description.as_deref(), Some("Office GPU"));
        assert_eq!(p.routes.len(), 2);
        match (&p.routes[0], &p.routes[1]) {
            (GatewayRouteConfig::Tls(lan), GatewayRouteConfig::Tls(wan)) => {
                assert_eq!(lan.proxy, None, "LAN route must bypass WAN proxy");
                assert_eq!(lan.connect_timeout_ms, Some(1500));
                assert_eq!(wan.proxy.as_deref(), Some("socks5://127.0.0.1:1080"));
            }
            other => panic!("expected 2 TLS routes, got {other:?}"),
        }

        // Policy (`paused`) & Revoke commands work without token broker; `read_only` requires token broker.
        run_peer(
            &home,
            &cfg_path,
            PeerCommand::Policy {
                name: "WORKSTATION".to_owned(),
                policy: NodePolicy::Paused,
                gateway: "gateway".to_owned(),
            },
        )
        .unwrap();
        run_peer(
            &home,
            &cfg_path,
            PeerCommand::Revoke {
                name: "workstation".to_owned(),
                gateway: "gateway".to_owned(),
            },
        )
        .unwrap();
        let loaded2 = ConnectConfig::load(&cfg_path).unwrap();
        let EndpointConfig::Gateway(gw2) = &loaded2.endpoints[0] else {
            panic!("expected gateway endpoint");
        };
        assert_eq!(gw2.peers[0].policy, NodePolicy::Paused);
        assert_eq!(gw2.peers[0].lease_epoch, 1);

        // With gateway auth_token_file + peer read_only_token_file configured, `read_only` succeeds.
        let gw_tok = dir.join("gw.token");
        let ro_tok = dir.join("ro.token");
        std::fs::write(&gw_tok, "gw-tok\n").unwrap();
        std::fs::write(&ro_tok, "ro-tok\n").unwrap();
        let mut raw_cfg = load_raw_connect_config_or_empty(&cfg_path).unwrap();
        if let EndpointConfig::Gateway(gw) = &mut raw_cfg.endpoints[0] {
            gw.auth_token_file = Some(gw_tok);
            gw.peers[0].read_only_token_file = Some(ro_tok);
        }
        save_connect_config_atomic(&home, &cfg_path, &raw_cfg).unwrap();
        run_peer(
            &home,
            &cfg_path,
            PeerCommand::Policy {
                name: "workstation".to_owned(),
                policy: NodePolicy::ReadOnly,
                gateway: "gateway".to_owned(),
            },
        )
        .unwrap();
        let loaded3 = ConnectConfig::load(&cfg_path).unwrap();
        let EndpointConfig::Gateway(gw3) = &loaded3.endpoints[0] else {
            panic!("expected gateway endpoint");
        };
        assert_eq!(gw3.peers[0].policy, NodePolicy::ReadOnly);

        let _ = std::fs::remove_dir_all(&dir);
    }
}

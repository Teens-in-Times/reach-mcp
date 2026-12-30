//! `reach-relay` standalone single-port blind-forwarding server and operator CLI.
//!
//! Backwards-compatible flat invocation (`reach-relay --config relay.json` or CLI flags) runs the
//! relay server directly; operational subcommands (`serve`, `check`, `init`, `invite`, `revoke`,
//! `status`) provide zero-touch onboarding, pre-flight validation, and loopback telemetry inspection.

use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand};
use reach_connect::{
    forward::{MAX_YAMUX_STREAMS, MAX_YAMUX_WINDOW_PER_STREAM, MIN_YAMUX_WINDOW_PER_STREAM},
    fs_util::{read_regular_file_bounded, write_file_atomic},
    home::ReachHome,
    keygen::{DEFAULT_SELF_SIGNED_DAYS, fingerprint_cert_file, generate_self_signed_cert},
    net_util::wait_for_shutdown_signal,
    relay::{
        RELAY_ALPN, RelayTransport,
        proto::{InviteTicket, PROTOCOL_VERSION},
        server::{
            HotReloadRelayParams, RelayServerExtras, bind_dual_stack_listener,
            invites::InviteStore,
            limits::{DEFAULT_MAX_PREAUTH_HANDSHAKES, RelayLimits, RelayLimitsConfig},
            metrics::RelayMetrics,
            proxy_proto::IpNet,
            reload::ReloadableRegistry,
            run_relay_server_with_reloader_and_extras,
            sni::validate_sni_hostname,
            validate_ws_path,
        },
        ws::DEFAULT_WS_PATH,
    },
    tls::{
        cert::{DEFAULT_RELOAD_POLL_SECS, MIN_RELOAD_POLL_SECS},
        server::{TlsServerConfig, TlsStreamAcceptor},
    },
};
use serde::{Deserialize, Serialize};
use std::{
    io::{Read as _, Write as _},
    net::{SocketAddr, TcpStream},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio_util::sync::CancellationToken;

const DEFAULT_LISTEN: &str = "0.0.0.0:443";
const DEFAULT_MAX_STREAMS_PER_NODE: usize = 64;
const DEFAULT_MAX_CONNS_PER_IP: usize = 32;
const DEFAULT_CONN_RATE_PER_SEC: f64 = 20.0;
const DEFAULT_CONN_BURST: f64 = 40.0;
const DEFAULT_MAX_GLOBAL_STREAMS: usize = 4096;
const MAX_RELAY_CONFIG_BYTES: u64 = 4 * 1024 * 1024;
const MAX_ADMIN_STATUS_RESPONSE_BYTES: u64 = 1024 * 1024;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RelayFileAdvanced {
    #[serde(default = "default_max_streams_per_node")]
    max_streams_per_node: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    yamux_window_bytes: Option<usize>,
    #[serde(default = "default_max_conns_per_ip")]
    max_conns_per_ip: usize,
    #[serde(default = "default_conn_rate_per_sec")]
    conn_rate_per_sec: f64,
    #[serde(default = "default_conn_burst")]
    conn_burst: f64,
    #[serde(default = "default_max_global_streams")]
    max_global_streams: usize,
    #[serde(default = "default_max_preauth_handshakes")]
    max_preauth_handshakes: usize,
    #[serde(default = "default_reload_poll_secs")]
    reload_poll_secs: u64,
}

impl Default for RelayFileAdvanced {
    fn default() -> Self {
        Self {
            max_streams_per_node: DEFAULT_MAX_STREAMS_PER_NODE,
            yamux_window_bytes: None,
            max_conns_per_ip: DEFAULT_MAX_CONNS_PER_IP,
            conn_rate_per_sec: DEFAULT_CONN_RATE_PER_SEC,
            conn_burst: DEFAULT_CONN_BURST,
            max_global_streams: DEFAULT_MAX_GLOBAL_STREAMS,
            max_preauth_handshakes: DEFAULT_MAX_PREAUTH_HANDSHAKES,
            reload_poll_secs: DEFAULT_RELOAD_POLL_SECS,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RelayFileConfig {
    #[serde(default = "default_listen")]
    listen: SocketAddr,
    control_sni: String,
    cert: PathBuf,
    key: PathBuf,
    nodes: PathBuf,
    #[serde(default)]
    transport: RelayTransport,
    #[serde(default = "default_ws_path")]
    ws_path: String,
    /// Optional loopback-only HTTP admin endpoint (`GET /health` & `GET /metrics`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    admin_listen: Option<SocketAddr>,
    /// Enable HAProxy PROXY protocol v2 binary header parsing behind L4 reverse proxies.
    #[serde(default)]
    proxy_protocol: bool,
    /// CIDRs/IPs trusted to send HAProxy PROXY protocol v2 headers when `proxy_protocol: true`.
    /// Empty defaults strictly to loopback (`127.0.0.0/8`, `::1/128`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    trusted_proxies: Vec<String>,
    /// Optional custom path for one-time hashed invite store (defaults to `invites.json` beside `nodes`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    invites: Option<PathBuf>,
    #[serde(default)]
    advanced: RelayFileAdvanced,
}

fn default_listen() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 443))
}
fn default_ws_path() -> String {
    DEFAULT_WS_PATH.to_owned()
}
fn default_max_streams_per_node() -> usize {
    DEFAULT_MAX_STREAMS_PER_NODE
}
fn default_max_conns_per_ip() -> usize {
    DEFAULT_MAX_CONNS_PER_IP
}
fn default_conn_rate_per_sec() -> f64 {
    DEFAULT_CONN_RATE_PER_SEC
}
fn default_conn_burst() -> f64 {
    DEFAULT_CONN_BURST
}
fn default_max_global_streams() -> usize {
    DEFAULT_MAX_GLOBAL_STREAMS
}
fn default_max_preauth_handshakes() -> usize {
    DEFAULT_MAX_PREAUTH_HANDSHAKES
}
fn default_reload_poll_secs() -> u64 {
    DEFAULT_RELOAD_POLL_SECS
}

fn resolve_rel(base: &Path, path: PathBuf) -> PathBuf {
    if !path.as_os_str().is_empty() && path.is_relative() {
        base.join(path)
    } else {
        path
    }
}

#[derive(Subcommand)]
enum RelayCommand {
    /// Run the blind-forwarding relay server (default when no subcommand is given).
    Serve,
    /// Validate relay.json, TLS cert+key, and nodes.json without binding sockets.
    Check,
    /// Scaffold a fresh relay directory (`relay.json`, empty `nodes.json`, self-signed TLS cert/key).
    /// Uses global `--control-sni` (required), `--listen` (default `0.0.0.0:443`), and `--admin-listen` (default `127.0.0.1:9191`).
    Init {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        force: bool,
    },
    /// Mint a one-time hashed onboarding invite (`reach-invite://v1/...`) for a friend/host.
    Invite {
        #[arg(long = "node-id")]
        node_id: String,
        /// Routing SNI label (default: `<node-id>.reach.internal`).
        #[arg(long)]
        sni: Option<String>,
        /// Public hostname/IP clients dial for this relay (default: `control_sni`).
        #[arg(long = "relay-host")]
        relay_host: Option<String>,
        /// Public port clients dial for this relay (default: `listen` port).
        #[arg(long = "relay-port")]
        relay_port: Option<u16>,
        /// Invite validity window in seconds (default: 3600 = 1 hour).
        #[arg(long = "ttl-secs", default_value_t = 3600)]
        ttl_secs: u64,
    },
    /// Revoke an enrolled node from `nodes.json` and trigger live reload.
    Revoke {
        #[arg(long = "node-id")]
        node_id: String,
    },
    /// Query the loopback admin `/metrics` endpoint and print JSON status.
    Status {
        #[arg(long = "admin-addr")]
        admin_addr: Option<SocketAddr>,
    },
}

#[derive(Parser)]
#[command(
    name = "reach-relay",
    version,
    about = "Single-port blind-forwarding relay server for Reach MCP"
)]
struct Args {
    /// Optional JSON configuration file (`relay.json`) with core fields and optional `advanced` limits.
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    #[arg(long, global = true)]
    listen: Option<SocketAddr>,
    #[arg(long = "control-sni", global = true)]
    control_sni: Option<String>,
    #[arg(long, global = true)]
    cert: Option<PathBuf>,
    #[arg(long, global = true)]
    key: Option<PathBuf>,
    #[arg(long, global = true)]
    nodes: Option<PathBuf>,
    #[arg(long, global = true)]
    transport: Option<RelayTransport>,
    #[arg(long = "ws-path", global = true)]
    ws_path: Option<String>,
    #[arg(long = "admin-listen", global = true)]
    admin_listen: Option<SocketAddr>,
    #[arg(long = "proxy-protocol", global = true)]
    proxy_protocol: bool,
    /// Trusted proxy IPs or CIDRs allowed to send PROXY protocol v2 headers (repeatable).
    #[arg(long = "trusted-proxies", global = true, action = clap::ArgAction::Append)]
    trusted_proxies: Vec<String>,
    #[arg(long, global = true)]
    invites: Option<PathBuf>,
    #[arg(long = "max-streams-per-node", global = true)]
    max_streams_per_node: Option<usize>,
    #[arg(long = "yamux-window-bytes", global = true)]
    yamux_window_bytes: Option<usize>,
    #[arg(long = "max-conns-per-ip", global = true)]
    max_conns_per_ip: Option<usize>,
    #[arg(long = "conn-rate-per-sec", global = true)]
    conn_rate_per_sec: Option<f64>,
    #[arg(long = "conn-burst", global = true)]
    conn_burst: Option<f64>,
    #[arg(long = "max-global-streams", global = true)]
    max_global_streams: Option<usize>,
    #[arg(long = "max-preauth-handshakes", global = true)]
    max_preauth_handshakes: Option<usize>,
    #[arg(long = "reload-poll-secs", global = true)]
    reload_poll_secs: Option<u64>,
    #[command(subcommand)]
    command: Option<RelayCommand>,
}

#[derive(Debug)]
struct EffectiveRelayArgs {
    config_path: Option<PathBuf>,
    listen: SocketAddr,
    control_sni: String,
    cert: PathBuf,
    key: PathBuf,
    nodes: PathBuf,
    invites: PathBuf,
    transport: RelayTransport,
    ws_path: String,
    admin_listen: Option<SocketAddr>,
    proxy_protocol: bool,
    trusted_proxies: Vec<IpNet>,
    max_streams_per_node: usize,
    yamux_window_bytes: Option<usize>,
    limits: RelayLimitsConfig,
    max_preauth_handshakes: usize,
    reload_poll_secs: u64,
}

fn load_relay_file_config(cfg_path: &Path) -> Result<RelayFileConfig> {
    let (bytes, _) =
        read_regular_file_bounded(cfg_path, false, MAX_RELAY_CONFIG_BYTES, "relay config")?;
    let mut cfg: RelayFileConfig = serde_json::from_slice(&bytes)
        .with_context(|| format!("failed to parse relay config {}", cfg_path.display()))?;
    if let Some(base) = cfg_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        cfg.cert = resolve_rel(base, cfg.cert);
        cfg.key = resolve_rel(base, cfg.key);
        cfg.nodes = resolve_rel(base, cfg.nodes);
        if let Some(inv) = cfg.invites.take() {
            cfg.invites = Some(resolve_rel(base, inv));
        }
    }
    Ok(cfg)
}

fn resolve_effective_args(args: Args) -> Result<EffectiveRelayArgs> {
    let file_cfg = match &args.config {
        Some(cfg_path) => Some(load_relay_file_config(cfg_path)?),
        None => None,
    };

    let adv = file_cfg
        .as_ref()
        .map(|f| f.advanced.clone())
        .unwrap_or_default();
    let default_listen_addr: SocketAddr = DEFAULT_LISTEN
        .parse()
        .context("invalid built-in default listen address")?;

    let listen = args
        .listen
        .or_else(|| file_cfg.as_ref().map(|f| f.listen))
        .unwrap_or(default_listen_addr);
    let control_sni = args
        .control_sni
        .or_else(|| file_cfg.as_ref().map(|f| f.control_sni.clone()))
        .context("missing --control-sni (or `control_sni` in --config)")?;
    let cert = args
        .cert
        .or_else(|| file_cfg.as_ref().map(|f| f.cert.clone()))
        .context("missing --cert (or `cert` in --config)")?;
    let key = args
        .key
        .or_else(|| file_cfg.as_ref().map(|f| f.key.clone()))
        .context("missing --key (or `key` in --config)")?;
    let nodes = args
        .nodes
        .or_else(|| file_cfg.as_ref().map(|f| f.nodes.clone()))
        .context("missing --nodes (or `nodes` in --config)")?;
    let invites = args
        .invites
        .or_else(|| file_cfg.as_ref().and_then(|f| f.invites.clone()))
        .unwrap_or_else(|| InviteStore::default_path_for_nodes(&nodes));
    let transport = args
        .transport
        .or_else(|| file_cfg.as_ref().map(|f| f.transport))
        .unwrap_or_default();
    let ws_path_raw = args
        .ws_path
        .or_else(|| file_cfg.as_ref().map(|f| f.ws_path.clone()))
        .unwrap_or_else(default_ws_path);
    let ws_path = validate_ws_path(&ws_path_raw)?;
    let admin_listen = args
        .admin_listen
        .or_else(|| file_cfg.as_ref().and_then(|f| f.admin_listen));
    if let Some(admin) = admin_listen {
        ensure!(
            admin.ip().is_loopback(),
            "admin_listen ({admin}) must be a loopback address (127.0.0.1 or ::1)"
        );
    }
    let proxy_protocol = args.proxy_protocol || file_cfg.as_ref().is_some_and(|f| f.proxy_protocol);
    let trusted_proxy_raw: Vec<String> = if !args.trusted_proxies.is_empty() {
        args.trusted_proxies
    } else {
        file_cfg
            .as_ref()
            .map(|f| f.trusted_proxies.clone())
            .unwrap_or_default()
    };
    let trusted_proxies = trusted_proxy_raw
        .iter()
        .map(|raw| raw.parse::<IpNet>())
        .collect::<Result<Vec<_>>>()
        .context("invalid trusted_proxies entry")?;

    let max_streams_per_node = args
        .max_streams_per_node
        .unwrap_or(adv.max_streams_per_node);
    let yamux_window_bytes = args.yamux_window_bytes.or(adv.yamux_window_bytes);
    let max_preauth_handshakes = args
        .max_preauth_handshakes
        .unwrap_or(adv.max_preauth_handshakes);
    let reload_poll_secs = args.reload_poll_secs.unwrap_or(adv.reload_poll_secs);
    let limits = RelayLimitsConfig {
        max_conns_per_ip: args.max_conns_per_ip.unwrap_or(adv.max_conns_per_ip),
        conn_rate_per_sec: args.conn_rate_per_sec.unwrap_or(adv.conn_rate_per_sec),
        conn_burst: args.conn_burst.unwrap_or(adv.conn_burst),
        max_global_streams: args.max_global_streams.unwrap_or(adv.max_global_streams),
    };
    ensure!(
        (1..=MAX_YAMUX_STREAMS).contains(&max_streams_per_node),
        "max_streams_per_node must be between 1 and {MAX_YAMUX_STREAMS}"
    );
    if let Some(window) = yamux_window_bytes {
        ensure!(
            (MIN_YAMUX_WINDOW_PER_STREAM..=MAX_YAMUX_WINDOW_PER_STREAM).contains(&window),
            "yamux_window_bytes must be between {MIN_YAMUX_WINDOW_PER_STREAM} and {MAX_YAMUX_WINDOW_PER_STREAM}"
        );
    }
    ensure!(
        limits.max_conns_per_ip >= 1,
        "max_conns_per_ip must be at least 1"
    );
    ensure!(
        limits.max_global_streams >= 1,
        "max_global_streams must be at least 1"
    );
    ensure!(
        max_preauth_handshakes >= 1,
        "max_preauth_handshakes must be at least 1"
    );
    ensure!(
        reload_poll_secs >= MIN_RELOAD_POLL_SECS,
        "reload_poll_secs must be at least {MIN_RELOAD_POLL_SECS}"
    );
    ensure!(
        limits.conn_rate_per_sec.is_finite() && limits.conn_rate_per_sec > 0.0,
        "conn_rate_per_sec must be finite and > 0"
    );
    ensure!(
        limits.conn_burst.is_finite() && limits.conn_burst >= 1.0,
        "conn_burst must be finite and >= 1"
    );

    Ok(EffectiveRelayArgs {
        config_path: args.config,
        listen,
        control_sni,
        cert,
        key,
        nodes,
        invites,
        transport,
        ws_path,
        admin_listen,
        proxy_protocol,
        trusted_proxies,
        max_streams_per_node,
        yamux_window_bytes,
        limits,
        max_preauth_handshakes,
        reload_poll_secs,
    })
}

fn build_tls_acceptor(eff: &EffectiveRelayArgs) -> Result<Arc<TlsStreamAcceptor>> {
    let mut tls_cfg = TlsServerConfig::new(&eff.cert, &eff.key);
    tls_cfg.reload_poll_secs = eff.reload_poll_secs;
    tls_cfg.alpn_protocols = match eff.transport {
        RelayTransport::Wss => vec![b"http/1.1".to_vec()],
        RelayTransport::TlsAlpn => vec![RELAY_ALPN.to_vec()],
    };
    Ok(Arc::new(TlsStreamAcceptor::new(tls_cfg)?))
}

fn run_init(
    dir: &Path,
    control_sni: &str,
    listen: SocketAddr,
    admin_listen: SocketAddr,
    force: bool,
) -> Result<()> {
    let control_sni = validate_sni_hostname(control_sni)?;
    ensure!(
        admin_listen.ip().is_loopback(),
        "admin_listen ({admin_listen}) must be a loopback address"
    );
    std::fs::create_dir_all(dir)
        .with_context(|| format!("failed to create relay dir '{}'", dir.display()))?;

    let relay_json = dir.join("relay.json");
    let nodes_json = dir.join("nodes.json");
    let cert_path = dir.join("relay.crt");
    let key_path = dir.join("relay.key");
    if !force && relay_json.exists() {
        bail!(
            "{} already exists (pass --force to overwrite)",
            relay_json.display()
        );
    }

    let cert_res = generate_self_signed_cert(
        &control_sni,
        &cert_path,
        &key_path,
        DEFAULT_SELF_SIGNED_DAYS,
        force,
    )?;

    if force || !nodes_json.exists() {
        write_file_atomic(&nodes_json, b"{\n  \"nodes\": []\n}\n", true)?;
    }

    let cfg = RelayFileConfig {
        listen,
        control_sni: control_sni.clone(),
        cert: PathBuf::from("relay.crt"),
        key: PathBuf::from("relay.key"),
        nodes: PathBuf::from("nodes.json"),
        transport: RelayTransport::Wss,
        ws_path: DEFAULT_WS_PATH.to_owned(),
        admin_listen: Some(admin_listen),
        proxy_protocol: false,
        trusted_proxies: Vec::new(),
        invites: Some(PathBuf::from("invites.json")),
        advanced: RelayFileAdvanced::default(),
    };
    let json = serde_json::to_string_pretty(&cfg)?;
    write_file_atomic(&relay_json, format!("{json}\n").as_bytes(), true)?;

    println!("Initialized reach-relay in {}", dir.display());
    println!("  config:           {}", relay_json.display());
    println!("  control_sni:      {control_sni}");
    println!("  relay_spki_sha256: {}", cert_res.spki_sha256_hex);
    println!("  admin_listen:     http://{admin_listen}");
    println!("Start relay with:");
    println!("  reach-relay --config {}", relay_json.display());
    Ok(())
}

fn run_check(eff: &EffectiveRelayArgs) -> Result<()> {
    let _ = validate_sni_hostname(&eff.control_sni)?;
    let _ = build_tls_acceptor(eff)?;
    let reg = ReloadableRegistry::load_file(&eff.nodes)?;
    let spki = fingerprint_cert_file(&eff.cert)?;
    println!(
        "OK: relay config valid (control_sni={}, nodes={}, spki={spki}, transport={:?}, proxy_protocol={})",
        eff.control_sni,
        reg.snapshot().len(),
        eff.transport,
        eff.proxy_protocol
    );
    Ok(())
}

fn run_invite(
    eff: &EffectiveRelayArgs,
    node_id: &str,
    sni_opt: Option<String>,
    relay_host_opt: Option<String>,
    relay_port_opt: Option<u16>,
    ttl_secs: u64,
) -> Result<()> {
    let sni_label = sni_opt.unwrap_or_else(|| format!("{node_id}.reach.internal"));
    let relay_host = relay_host_opt.unwrap_or_else(|| eff.control_sni.clone());
    let relay_port = relay_port_opt.unwrap_or_else(|| eff.listen.port());
    let relay_spki_sha256 = fingerprint_cert_file(&eff.cert)?;

    let store = InviteStore::new(&eff.invites, &eff.nodes);
    let (token, normalized_sni, expires_at_unix) =
        store.create_invite(node_id, &sni_label, ttl_secs)?;

    let ticket = InviteTicket {
        v: PROTOCOL_VERSION,
        relay_host,
        relay_port,
        control_sni: eff.control_sni.clone(),
        relay_spki_sha256,
        transport: eff.transport,
        ws_path: eff.ws_path.clone(),
        node_id: node_id.to_owned(),
        sni_label: normalized_sni.clone(),
        invite_token: token,
        expires_at_unix,
    };
    let uri = ticket.encode_uri()?;

    println!("Created one-time onboarding invite for node '{node_id}' ({normalized_sni}):");
    println!("  expires_at_unix: {expires_at_unix}");
    println!("  invite_uri:      {uri}");
    println!("On the friend's host, run:");
    println!("  reach-connect join {uri}");
    Ok(())
}

fn resolve_revoke_paths(args: &Args) -> Result<(PathBuf, PathBuf, Option<PathBuf>)> {
    let file_cfg = match &args.config {
        Some(cfg_path) => Some(load_relay_file_config(cfg_path)?),
        None => None,
    };
    let nodes = args
        .nodes
        .clone()
        .or_else(|| file_cfg.as_ref().map(|f| f.nodes.clone()))
        .context("missing --nodes (or --config with `nodes`)")?;
    let invites = args
        .invites
        .clone()
        .or_else(|| file_cfg.as_ref().and_then(|f| f.invites.clone()))
        .unwrap_or_else(|| InviteStore::default_path_for_nodes(&nodes));
    Ok((nodes, invites, args.config.clone()))
}

fn resolve_relay_reload_req_path(
    _config_path: Option<&Path>,
    nodes_path: &Path,
) -> Option<PathBuf> {
    ReachHome::resolve(None, Some(nodes_path))
        .ok()
        .map(|(h, _)| h.relay_reload_req_file())
}

fn run_revoke(
    nodes_path: &Path,
    invites_path: &Path,
    config_path: Option<&Path>,
    node_id: &str,
) -> Result<()> {
    let store = InviteStore::new(invites_path, nodes_path);
    let (removed_node, removed_invite) = store.revoke_node_or_invite(node_id)?;
    ensure!(
        removed_node || removed_invite,
        "node_id '{node_id}' was not found in {} or {}",
        nodes_path.display(),
        invites_path.display()
    );
    let mut reload_triggered = false;
    if removed_node && let Some(req) = resolve_relay_reload_req_path(config_path, nodes_path) {
        match write_file_atomic(&req, b"1\n", true) {
            Ok(()) => reload_triggered = true,
            Err(err) => eprintln!(
                "warning: failed to write reload marker {}: {err}",
                req.display()
            ),
        }
        if let Some(cfg) = config_path
            && let Ok((cfg_home, _)) = ReachHome::resolve(None, Some(cfg))
        {
            let alt_req = cfg_home.relay_reload_req_file();
            if alt_req != req {
                match write_file_atomic(&alt_req, b"1\n", true) {
                    Ok(()) => reload_triggered = true,
                    Err(err) => eprintln!(
                        "warning: failed to write reload marker {}: {err}",
                        alt_req.display()
                    ),
                }
            }
        }
    }
    let reload_note = if reload_triggered {
        "reload marker triggered"
    } else {
        "reload marker NOT written; relay will apply on next poll/SIGHUP"
    };
    match (removed_node, removed_invite) {
        (true, true) => {
            println!("Revoked enrolled node and pending invite for '{node_id}' ({reload_note})")
        }
        (true, false) => println!(
            "Revoked node '{node_id}' from {} ({reload_note})",
            nodes_path.display()
        ),
        (false, true) => println!(
            "Revoked pending invite for '{node_id}' from {}",
            invites_path.display()
        ),
        (false, false) => {}
    }
    Ok(())
}

fn run_status(admin_addr: SocketAddr) -> Result<()> {
    ensure!(
        admin_addr.ip().is_loopback(),
        "admin address ({admin_addr}) must be loopback"
    );
    let mut stream =
        TcpStream::connect_timeout(&admin_addr, Duration::from_secs(3)).with_context(|| {
            format!("failed to connect to reach-relay admin server at {admin_addr}")
        })?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    let req = format!("GET /metrics HTTP/1.1\r\nHost: {admin_addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes())?;
    let mut resp = Vec::new();
    stream
        .take(MAX_ADMIN_STATUS_RESPONSE_BYTES + 1)
        .read_to_end(&mut resp)?;
    ensure!(
        (resp.len() as u64) <= MAX_ADMIN_STATUS_RESPONSE_BYTES,
        "relay admin /metrics response exceeded {MAX_ADMIN_STATUS_RESPONSE_BYTES} bytes"
    );
    let resp_str = String::from_utf8_lossy(&resp);
    let Some((head, body)) = resp_str.split_once("\r\n\r\n") else {
        bail!("malformed HTTP response from relay admin server");
    };
    let status_line = head.lines().next().unwrap_or("");
    let is_200 = status_line
        .split_whitespace()
        .nth(1)
        .is_some_and(|code| code == "200");
    ensure!(
        is_200,
        "relay admin server returned non-200 status ({status_line}): {}",
        body.trim()
    );
    let parsed: serde_json::Value =
        serde_json::from_str(body).context("failed to parse /metrics JSON response")?;
    println!("{}", serde_json::to_string_pretty(&parsed)?);
    Ok(())
}

async fn run_serve(eff: EffectiveRelayArgs) -> Result<()> {
    let tls_acceptor = build_tls_acceptor(&eff)?;
    let registry = Arc::new(ReloadableRegistry::load_file(&eff.nodes)?);
    let limits =
        RelayLimits::new(eff.limits).with_max_preauth_handshakes(eff.max_preauth_handshakes);
    let reload_req_file = resolve_relay_reload_req_path(eff.config_path.as_deref(), &eff.nodes);

    let params = HotReloadRelayParams {
        control_sni: eff.control_sni,
        tls_acceptor,
        registry,
        transport: eff.transport,
        ws_path: eff.ws_path,
        max_streams_per_node: eff.max_streams_per_node,
        yamux_window_bytes: eff.yamux_window_bytes,
        limits,
        reload_poll_interval: Duration::from_secs(eff.reload_poll_secs),
        reload_req_file,
    };
    let extras = RelayServerExtras {
        proxy_protocol: eff.proxy_protocol,
        trusted_proxies: eff.trusted_proxies,
        invites: Some(Arc::new(InviteStore::new(&eff.invites, &eff.nodes))),
        metrics: Some(Arc::new(RelayMetrics::new())),
        admin_listen: eff.admin_listen,
    };
    let listener = bind_dual_stack_listener(eff.listen)?;
    let stop = CancellationToken::new();
    let server_stop = stop.clone();
    let mut task = tokio::spawn(async move {
        run_relay_server_with_reloader_and_extras(listener, params, extras, server_stop).await
    });
    tokio::select! {
        res = &mut task => {
            return res?;
        }
        _ = wait_for_shutdown_signal() => {
            stop.cancel();
            let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
        }
    }
    Ok(())
}

fn main() -> Result<()> {
    let mut args = Args::parse();
    let cmd = args.command.take();

    match cmd {
        Some(RelayCommand::Init { dir, force }) => {
            let control_sni = args
                .control_sni
                .context("missing --control-sni for `reach-relay init`")?;
            let listen = match args.listen {
                Some(l) => l,
                None => DEFAULT_LISTEN
                    .parse()
                    .context("invalid built-in default listen address")?,
            };
            let admin_listen = args
                .admin_listen
                .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 9191)));
            run_init(&dir, &control_sni, listen, admin_listen, force)
        }
        Some(RelayCommand::Check) => {
            let eff = resolve_effective_args(args)?;
            run_check(&eff)
        }
        Some(RelayCommand::Invite {
            node_id,
            sni,
            relay_host,
            relay_port,
            ttl_secs,
        }) => {
            let eff = resolve_effective_args(args)?;
            run_invite(&eff, &node_id, sni, relay_host, relay_port, ttl_secs)
        }
        Some(RelayCommand::Revoke { node_id }) => {
            let (nodes_path, invites_path, config_path) = resolve_revoke_paths(&args)?;
            run_revoke(&nodes_path, &invites_path, config_path.as_deref(), &node_id)
        }
        Some(RelayCommand::Status { admin_addr }) => {
            let addr = if let Some(a) = admin_addr.or(args.admin_listen) {
                a
            } else if let Some(cfg_path) = args.config.as_deref() {
                load_relay_file_config(cfg_path)?
                    .admin_listen
                    .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 9191)))
            } else {
                SocketAddr::from(([127, 0, 0, 1], 9191))
            };
            run_status(addr)
        }
        None | Some(RelayCommand::Serve) => {
            let eff = resolve_effective_args(args)?;
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .context("failed to initialize async runtime")?;
            rt.block_on(run_serve(eff))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory as _;

    #[test]
    fn relay_config_file_and_cli_override_work() {
        let dir = std::env::temp_dir().join(format!("reach-relay-cfg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("relay.json");
        std::fs::write(
            &cfg_path,
            serde_json::to_string_pretty(&serde_json::json!({
                "listen": "127.0.0.1:8443",
                "control_sni": "ctrl.relay.example.com",
                "cert": "cert.pem",
                "key": "key.pem",
                "nodes": "nodes.json",
                "ws_path": "/from-file",
                "proxy_protocol": true,
                "admin_listen": "127.0.0.1:9191",
                "advanced": {
                    "max_streams_per_node": 128,
                    "max_conns_per_ip": 64
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let args = Args::try_parse_from([
            "reach-relay",
            "--config",
            cfg_path.to_str().unwrap(),
            "--max-conns-per-ip",
            "99",
            "--ws-path",
            "/_custom/ws",
        ])
        .unwrap();
        let eff = resolve_effective_args(args).unwrap();
        assert_eq!(eff.listen, "127.0.0.1:8443".parse::<SocketAddr>().unwrap());
        assert_eq!(eff.cert, dir.join("cert.pem"));
        assert_eq!(eff.ws_path, "/_custom/ws");
        assert!(eff.proxy_protocol);
        assert_eq!(
            eff.admin_listen,
            Some("127.0.0.1:9191".parse::<SocketAddr>().unwrap())
        );
        assert_eq!(eff.max_streams_per_node, 128);
        assert_eq!(eff.limits.max_conns_per_ip, 99);
        assert_eq!(eff.limits.max_global_streams, DEFAULT_MAX_GLOBAL_STREAMS);
        assert_eq!(eff.max_preauth_handshakes, DEFAULT_MAX_PREAUTH_HANDSHAKES);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn relay_init_check_invite_lifecycle() {
        let dir = std::env::temp_dir().join(format!("reach-relay-ops-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        run_init(
            &dir,
            "ctrl.relay.test",
            "127.0.0.1:8443".parse().unwrap(),
            "127.0.0.1:9191".parse().unwrap(),
            false,
        )
        .unwrap();
        let cfg_path = dir.join("relay.json");
        let args = Args::try_parse_from([
            "reach-relay",
            "--config",
            cfg_path.to_str().unwrap(),
            "check",
        ])
        .unwrap();
        let eff = resolve_effective_args(args).unwrap();
        run_check(&eff).unwrap();
        run_invite(&eff, "alice", None, None, None, 600).unwrap();
        assert!(dir.join("invites.json").is_file());
        // Subcommand-trailing flags + lightweight revoke without cert/key/control-sni.
        Args::command().debug_assert();
        let after_sub = Args::try_parse_from([
            "reach-relay",
            "check",
            "--config",
            cfg_path.to_str().unwrap(),
            "--trusted-proxies",
            "10.0.0.0/8",
        ])
        .unwrap();
        let eff_after = resolve_effective_args(after_sub).unwrap();
        assert_eq!(eff_after.trusted_proxies.len(), 1);

        let rev_args = Args::try_parse_from([
            "reach-relay",
            "revoke",
            "--nodes",
            dir.join("nodes.json").to_str().unwrap(),
            "--node-id",
            "alice",
        ])
        .unwrap();
        let (rev_nodes, rev_invites, rev_cfg) = resolve_revoke_paths(&rev_args).unwrap();
        assert_eq!(rev_nodes, dir.join("nodes.json"));
        assert_eq!(rev_invites, dir.join("invites.json"));
        run_revoke(&rev_nodes, &rev_invites, rev_cfg.as_deref(), "alice").unwrap();
        assert!(
            run_revoke(&rev_nodes, &rev_invites, rev_cfg.as_deref(), "alice").is_err(),
            "second revoke after invite removal must return not-found error"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_effective_args_rejects_invalid_limit_bounds_and_ws_path() {
        let base = |max_streams, max_ip, rate, burst, max_global, ws_path: &str| Args {
            config: None,
            listen: Some("127.0.0.1:4443".parse().unwrap()),
            control_sni: Some("ctrl.example.com".to_owned()),
            cert: Some(PathBuf::from("cert.pem")),
            key: Some(PathBuf::from("key.pem")),
            nodes: Some(PathBuf::from("nodes.json")),
            transport: None,
            ws_path: Some(ws_path.to_owned()),
            admin_listen: None,
            proxy_protocol: false,
            trusted_proxies: Vec::new(),
            invites: None,
            max_streams_per_node: Some(max_streams),
            yamux_window_bytes: None,
            max_conns_per_ip: Some(max_ip),
            conn_rate_per_sec: Some(rate),
            conn_burst: Some(burst),
            max_global_streams: Some(max_global),
            max_preauth_handshakes: None,
            reload_poll_secs: None,
            command: None,
        };
        assert!(resolve_effective_args(base(0, 10, 10.0, 10.0, 100, DEFAULT_WS_PATH)).is_err());
        assert!(resolve_effective_args(base(4097, 10, 10.0, 10.0, 100, DEFAULT_WS_PATH)).is_err());
        assert!(resolve_effective_args(base(64, 0, 10.0, 10.0, 100, DEFAULT_WS_PATH)).is_err());
        assert!(resolve_effective_args(base(64, 10, 0.0, 10.0, 100, DEFAULT_WS_PATH)).is_err());
        assert!(
            resolve_effective_args(base(64, 10, f64::NAN, 10.0, 100, DEFAULT_WS_PATH)).is_err()
        );
        assert!(
            resolve_effective_args(base(64, 10, f64::INFINITY, 10.0, 100, DEFAULT_WS_PATH))
                .is_err()
        );
        assert!(resolve_effective_args(base(64, 10, 10.0, 0.5, 100, DEFAULT_WS_PATH)).is_err());
        assert!(resolve_effective_args(base(64, 10, 10.0, 10.0, 0, DEFAULT_WS_PATH)).is_err());
        assert!(resolve_effective_args(base(64, 10, 10.0, 10.0, 100, "no-slash")).is_err());
        assert!(resolve_effective_args(base(64, 10, 10.0, 10.0, 100, "/bad path")).is_err());
        assert!(resolve_effective_args(base(64, 10, 10.0, 10.0, 100, "/custom/ws")).is_ok());
    }
}

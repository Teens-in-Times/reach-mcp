//! `reach-relay` standalone single-port blind-forwarding server binary.

use anyhow::{Context, Result};
use clap::Parser;
use reach_connect::{
    forward::{MAX_YAMUX_STREAMS, MAX_YAMUX_WINDOW_PER_STREAM, MIN_YAMUX_WINDOW_PER_STREAM},
    home::ReachHome,
    relay::{
        RELAY_ALPN, RelayTransport,
        server::{
            HotReloadRelayParams, bind_dual_stack_listener,
            limits::{DEFAULT_MAX_PREAUTH_HANDSHAKES, RelayLimits, RelayLimitsConfig},
            reload::ReloadableRegistry,
            run_relay_server_with_reloader, validate_ws_path,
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
    net::SocketAddr,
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

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RelayFileAdvanced {
    #[serde(default = "default_max_streams_per_node")]
    max_streams_per_node: usize,
    #[serde(default)]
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

#[derive(Parser)]
#[command(
    name = "reach-relay",
    version,
    about = "Single-port blind-forwarding relay server for Reach MCP"
)]
struct Args {
    /// Optional JSON configuration file (`relay.json`) with core fields and optional `advanced` limits.
    #[arg(long)]
    config: Option<PathBuf>,
    #[arg(long)]
    listen: Option<SocketAddr>,
    #[arg(long = "control-sni")]
    control_sni: Option<String>,
    #[arg(long)]
    cert: Option<PathBuf>,
    #[arg(long)]
    key: Option<PathBuf>,
    #[arg(long)]
    nodes: Option<PathBuf>,
    #[arg(long)]
    transport: Option<RelayTransport>,
    /// WebSocket upgrade path for `wss` transport (must start with `/`).
    #[arg(long = "ws-path")]
    ws_path: Option<String>,
    #[arg(long = "max-streams-per-node", hide_short_help = true)]
    max_streams_per_node: Option<usize>,
    #[arg(long = "yamux-window-bytes", hide_short_help = true)]
    yamux_window_bytes: Option<usize>,
    #[arg(long = "max-conns-per-ip", hide_short_help = true)]
    max_conns_per_ip: Option<usize>,
    #[arg(long = "conn-rate-per-sec", hide_short_help = true)]
    conn_rate_per_sec: Option<f64>,
    #[arg(long = "conn-burst", hide_short_help = true)]
    conn_burst: Option<f64>,
    #[arg(long = "max-global-streams", hide_short_help = true)]
    max_global_streams: Option<usize>,
    #[arg(long = "max-preauth-handshakes", hide_short_help = true)]
    max_preauth_handshakes: Option<usize>,
    #[arg(long = "reload-poll-secs", hide_short_help = true)]
    reload_poll_secs: Option<u64>,
}

struct EffectiveRelayArgs {
    config_path: Option<PathBuf>,
    listen: SocketAddr,
    control_sni: String,
    cert: PathBuf,
    key: PathBuf,
    nodes: PathBuf,
    transport: RelayTransport,
    ws_path: String,
    max_streams_per_node: usize,
    yamux_window_bytes: Option<usize>,
    limits: RelayLimitsConfig,
    max_preauth_handshakes: usize,
    reload_poll_secs: u64,
}

fn resolve_effective_args(args: Args) -> Result<EffectiveRelayArgs> {
    let file_cfg = match &args.config {
        Some(path) => {
            let bytes = std::fs::read(path)
                .with_context(|| format!("failed to read relay config {}", path.display()))?;
            let mut parsed: RelayFileConfig = serde_json::from_slice(&bytes)
                .with_context(|| format!("failed to parse relay config {}", path.display()))?;
            if let Some(base) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                parsed.cert = resolve_rel(base, parsed.cert);
                parsed.key = resolve_rel(base, parsed.key);
                parsed.nodes = resolve_rel(base, parsed.nodes);
            }
            Some(parsed)
        }
        None => None,
    };

    let listen = args
        .listen
        .or_else(|| file_cfg.as_ref().map(|c| c.listen))
        .unwrap_or_else(|| DEFAULT_LISTEN.parse().unwrap_or_else(|_| default_listen()));
    let control_sni = args
        .control_sni
        .or_else(|| file_cfg.as_ref().map(|c| c.control_sni.clone()))
        .context("--control-sni is required (or specify control_sni in --config)")?;
    let cert = args
        .cert
        .or_else(|| file_cfg.as_ref().map(|c| c.cert.clone()))
        .context("--cert is required (or specify cert in --config)")?;
    let key = args
        .key
        .or_else(|| file_cfg.as_ref().map(|c| c.key.clone()))
        .context("--key is required (or specify key in --config)")?;
    let nodes = args
        .nodes
        .or_else(|| file_cfg.as_ref().map(|c| c.nodes.clone()))
        .context("--nodes is required (or specify nodes in --config)")?;
    let transport = args
        .transport
        .or_else(|| file_cfg.as_ref().map(|c| c.transport))
        .unwrap_or_default();
    let ws_path_raw = args
        .ws_path
        .or_else(|| file_cfg.as_ref().map(|c| c.ws_path.clone()))
        .unwrap_or_else(default_ws_path);
    let ws_path = validate_ws_path(&ws_path_raw)?;

    let adv = file_cfg
        .as_ref()
        .map(|c| c.advanced.clone())
        .unwrap_or_default();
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
    anyhow::ensure!(
        (1..=MAX_YAMUX_STREAMS).contains(&max_streams_per_node),
        "max_streams_per_node must be between 1 and {MAX_YAMUX_STREAMS}"
    );
    if let Some(window) = yamux_window_bytes {
        anyhow::ensure!(
            (MIN_YAMUX_WINDOW_PER_STREAM..=MAX_YAMUX_WINDOW_PER_STREAM).contains(&window),
            "yamux_window_bytes must be between {MIN_YAMUX_WINDOW_PER_STREAM} and {MAX_YAMUX_WINDOW_PER_STREAM}"
        );
    }
    anyhow::ensure!(
        limits.max_conns_per_ip >= 1,
        "max_conns_per_ip must be at least 1"
    );
    anyhow::ensure!(
        limits.max_global_streams >= 1,
        "max_global_streams must be at least 1"
    );
    anyhow::ensure!(
        max_preauth_handshakes >= 1,
        "max_preauth_handshakes must be at least 1"
    );
    anyhow::ensure!(
        reload_poll_secs >= MIN_RELOAD_POLL_SECS,
        "reload_poll_secs must be at least {MIN_RELOAD_POLL_SECS}"
    );
    anyhow::ensure!(
        limits.conn_rate_per_sec.is_finite() && limits.conn_rate_per_sec > 0.0,
        "conn_rate_per_sec must be finite and > 0"
    );
    anyhow::ensure!(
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
        transport,
        ws_path,
        max_streams_per_node,
        yamux_window_bytes,
        limits,
        max_preauth_handshakes,
        reload_poll_secs,
    })
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut sigterm) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = sigterm.recv() => {}
            }
        } else {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let eff = resolve_effective_args(args)?;

    let mut tls_cfg = TlsServerConfig::new(&eff.cert, &eff.key);
    tls_cfg.reload_poll_secs = eff.reload_poll_secs;
    tls_cfg.alpn_protocols = match eff.transport {
        RelayTransport::Wss => vec![b"http/1.1".to_vec()],
        RelayTransport::TlsAlpn => vec![RELAY_ALPN.to_vec()],
    };
    let tls_acceptor = Arc::new(TlsStreamAcceptor::new(tls_cfg)?);
    let registry = Arc::new(ReloadableRegistry::load_file(&eff.nodes)?);
    let limits =
        RelayLimits::new(eff.limits).with_max_preauth_handshakes(eff.max_preauth_handshakes);
    let reload_req_file = ReachHome::resolve(None, eff.config_path.as_deref())
        .ok()
        .map(|(h, _)| h.relay_reload_req_file());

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
    let listener = bind_dual_stack_listener(eff.listen)?;
    let stop = CancellationToken::new();
    let server_stop = stop.clone();
    let mut task =
        tokio::spawn(
            async move { run_relay_server_with_reloader(listener, params, server_stop).await },
        );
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

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(eff.max_streams_per_node, 128);
        assert_eq!(eff.limits.max_conns_per_ip, 99);
        assert_eq!(eff.limits.max_global_streams, DEFAULT_MAX_GLOBAL_STREAMS);
        assert_eq!(eff.max_preauth_handshakes, DEFAULT_MAX_PREAUTH_HANDSHAKES);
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
            max_streams_per_node: Some(max_streams),
            yamux_window_bytes: None,
            max_conns_per_ip: Some(max_ip),
            conn_rate_per_sec: Some(rate),
            conn_burst: Some(burst),
            max_global_streams: Some(max_global),
            max_preauth_handshakes: None,
            reload_poll_secs: None,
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

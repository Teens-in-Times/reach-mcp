//! `reach-relay` standalone single-port blind-forwarding server binary.

use anyhow::Result;
use clap::Parser;
use reach_connect::relay::{
    RelayTransport,
    server::{
        RelayServerConfig, bind_dual_stack_listener, limits::RelayLimitsConfig,
        run_relay_server_on_listener,
    },
};
use std::{net::SocketAddr, path::PathBuf};
use tokio_util::sync::CancellationToken;

#[derive(Parser)]
#[command(
    name = "reach-relay",
    version,
    about = "Single-port blind-forwarding relay server for Reach MCP"
)]
struct Args {
    #[arg(long, default_value = "0.0.0.0:443")]
    listen: SocketAddr,
    #[arg(long = "control-sni")]
    control_sni: String,
    #[arg(long)]
    cert: PathBuf,
    #[arg(long)]
    key: PathBuf,
    #[arg(long)]
    nodes: PathBuf,
    #[arg(long, default_value = "wss")]
    transport: RelayTransport,
    #[arg(long = "max-streams-per-node", default_value_t = 64)]
    max_streams_per_node: usize,
    #[arg(long = "max-conns-per-ip", default_value_t = 32)]
    max_conns_per_ip: usize,
    #[arg(long = "conn-rate-per-sec", default_value_t = 20.0)]
    conn_rate_per_sec: f64,
    #[arg(long = "conn-burst", default_value_t = 40.0)]
    conn_burst: f64,
    #[arg(long = "max-global-streams", default_value_t = 4096)]
    max_global_streams: usize,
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
    let limits = RelayLimitsConfig {
        max_conns_per_ip: args.max_conns_per_ip,
        conn_rate_per_sec: args.conn_rate_per_sec,
        conn_burst: args.conn_burst,
        max_global_streams: args.max_global_streams,
    };
    let cfg = RelayServerConfig::from_files(
        args.control_sni,
        &args.cert,
        &args.key,
        &args.nodes,
        args.transport,
        args.max_streams_per_node,
        limits,
    )?;
    let listener = bind_dual_stack_listener(args.listen)?;
    let stop = CancellationToken::new();
    let server_stop = stop.clone();
    let mut task =
        tokio::spawn(async move { run_relay_server_on_listener(listener, cfg, server_stop).await });
    tokio::select! {
        res = &mut task => {
            return res?;
        }
        _ = wait_for_shutdown_signal() => {
            stop.cancel();
            let _ = tokio::time::timeout(std::time::Duration::from_secs(5), task).await;
        }
    }
    Ok(())
}

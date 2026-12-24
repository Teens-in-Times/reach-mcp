//! `reach-connect` CLI entrypoint: `run`, `ssh`, `check`, and hidden `__dial`.

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use reach_connect::{
    config::{ConnectConfig, EndpointConfig, SshEndpointConfig},
    dialer::{Dialer, OutboundDialer, ProxyConfig},
    forward::copy_split_stdio,
    ssh::{PROXY_ENV_VAR, run_ssh_tunnel},
    status::ConnectStatus,
};
use std::{net::SocketAddr, path::PathBuf};
use tokio_util::sync::CancellationToken;

#[derive(Parser)]
#[command(
    name = "reach-connect",
    version,
    about = "Standalone reverse-tunnel connector for Reach MCP"
)]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Supervise all endpoints declared in a connect.json file.
    Run {
        #[arg(long)]
        config: PathBuf,
    },
    /// Run a single ad-hoc SSH -R reverse tunnel without writing a config file.
    Ssh {
        #[arg(long, default_value = "127.0.0.1:42373")]
        target: SocketAddr,
        #[arg(long)]
        host: String,
        #[arg(long)]
        hostname: String,
        #[arg(long = "host-key-alias")]
        host_key_alias: String,
        #[arg(long = "remote-port")]
        remote_port: u16,
        #[arg(long)]
        proxy: Option<String>,
        #[arg(long, default_value = "ssh")]
        name: String,
    },
    /// Validate a connect.json file or preview migration from a legacy reach config.json.
    Check {
        #[arg(long, required_unless_present = "from_reach_config")]
        config: Option<PathBuf>,
        #[arg(long = "from-reach-config")]
        from_reach_config: Option<PathBuf>,
    },
    /// Internal OpenSSH ProxyCommand helper: dial `<host>:<port>` via `REACH_CONNECT_PROXY` or `--proxy`.
    #[command(name = "__dial", hide = true)]
    Dial {
        #[arg(long)]
        proxy: Option<String>,
        host: String,
        port: u16,
    },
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

async fn run_endpoints(cfg: ConnectConfig) -> Result<()> {
    let stop = CancellationToken::new();
    let mut handles = Vec::with_capacity(cfg.endpoints.len());
    for ep in cfg.endpoints {
        match ep {
            EndpointConfig::Ssh(ssh) => {
                let status = ConnectStatus::new(ssh.name.clone(), true);
                let ep_stop = stop.clone();
                let target = cfg.target;
                handles.push(tokio::spawn(async move {
                    run_ssh_tunnel(ssh, target, ep_stop, status).await;
                }));
            }
        }
    }
    wait_for_shutdown_signal().await;
    stop.cancel();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    for handle in handles {
        let _ = tokio::time::timeout_at(deadline, handle).await;
    }
    Ok(())
}

async fn run_dial(proxy_arg: Option<String>, host: String, port: u16) -> Result<()> {
    let proxy_raw = std::env::var(PROXY_ENV_VAR)
        .ok()
        .filter(|v| !v.is_empty())
        .or(proxy_arg);
    let proxy = proxy_raw
        .as_deref()
        .map(ProxyConfig::parse)
        .transpose()
        .context("invalid proxy configuration for __dial")?;
    let dialer = Dialer::from_proxy(proxy);
    let stream = dialer.dial(&host, port).await?;
    let stop = CancellationToken::new();
    copy_split_stdio(tokio::io::stdin(), tokio::io::stdout(), stream, &stop).await?;
    Ok(())
}

fn main() -> Result<()> {
    let args = Args::parse();
    let is_dial = matches!(args.command, Command::Dial { .. });
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let result = rt.block_on(async_main(args));
    if is_dial {
        // `tokio::io::stdin()` parks a blocking-pool thread in `read()`. When the remote peer
        // closes before OpenSSH closes our stdin pipe, bound runtime teardown so `__dial` exits
        // promptly and closes stdout for OpenSSH.
        rt.shutdown_timeout(std::time::Duration::from_millis(50));
    }
    result
}

async fn async_main(args: Args) -> Result<()> {
    match args.command {
        Command::Run { config } => {
            let cfg = ConnectConfig::load(&config)?;
            run_endpoints(cfg).await
        }
        Command::Ssh {
            target,
            host,
            hostname,
            host_key_alias,
            remote_port,
            proxy,
            name,
        } => {
            let effective_proxy =
                proxy.or_else(|| std::env::var(PROXY_ENV_VAR).ok().filter(|v| !v.is_empty()));
            let cfg = ConnectConfig {
                target,
                endpoints: vec![EndpointConfig::Ssh(SshEndpointConfig {
                    name,
                    host,
                    hostname,
                    host_key_alias,
                    remote_port,
                    target: None,
                    proxy: effective_proxy,
                })],
            };
            cfg.validate()?;
            run_endpoints(cfg).await
        }
        Command::Check {
            config,
            from_reach_config,
        } => {
            if let Some(legacy_path) = from_reach_config {
                let migrated = ConnectConfig::from_legacy_reach_config(&legacy_path)?;
                println!("{}", serde_json::to_string_pretty(&migrated)?);
                return Ok(());
            }
            let path = config.context("--config is required")?;
            let cfg = ConnectConfig::load(&path)?;
            println!(
                "Connect configuration is valid ({} endpoint(s), target={})",
                cfg.endpoints.len(),
                cfg.target
            );
            Ok(())
        }
        Command::Dial { proxy, host, port } => run_dial(proxy, host, port).await,
    }
}

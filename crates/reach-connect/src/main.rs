//! `reach-connect` CLI entrypoint: `run`, `ssh`, `tls`, `relay`, `proxy`, `check`, and hidden `__dial`.

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use reach_connect::{
    config::{ConnectConfig, EndpointConfig, SshEndpointConfig, TlsEndpointConfig},
    crypto::decode_sha256_hex,
    dialer::{Dialer, OutboundDialer, ProxyConfig},
    forward::copy_split_stdio,
    relay::{
        RelayTransport,
        host::{RelayHostConfig, run_relay_host},
        proto::AuthAlgorithm,
        proxy::{ProxyClientConfig, run_proxy_client_on_listener},
        ws::DEFAULT_WS_PATH,
    },
    ssh::{PROXY_ENV_VAR, run_ssh_tunnel},
    status::ConnectStatus,
    tls::{
        cert::DEFAULT_RELOAD_POLL_SECS,
        listener::{
            DEFAULT_HANDSHAKE_TIMEOUT_MS, DEFAULT_MAX_CONNECTIONS, prepare_tls_endpoint,
            run_prepared_tls_endpoint,
        },
        mtls::{MtlsConfig, MtlsMode},
        server::{TlsServerConfig, TlsStreamAcceptor},
    },
};
use std::{net::SocketAddr, path::PathBuf, sync::Arc};
use tokio_util::sync::CancellationToken;

#[derive(Clone, Copy, Debug, ValueEnum)]
enum CliMtlsMode {
    Off,
    Optional,
    Required,
}

impl From<CliMtlsMode> for MtlsMode {
    fn from(value: CliMtlsMode) -> Self {
        match value {
            CliMtlsMode::Off => Self::Off,
            CliMtlsMode::Optional => Self::Optional,
            CliMtlsMode::Required => Self::Required,
        }
    }
}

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
    /// Run a direct TLS/mTLS listener forwarding L4 traffic to a local target.
    Tls {
        #[arg(long, default_value = "127.0.0.1:42373")]
        target: SocketAddr,
        #[arg(long, default_value = "[::]:8443")]
        listen: SocketAddr,
        #[arg(long)]
        cert: PathBuf,
        #[arg(long)]
        key: PathBuf,
        #[arg(long = "ipv6-only")]
        ipv6_only: bool,
        #[arg(long = "tls12")]
        tls12: bool,
        #[arg(long, value_enum, default_value_t = CliMtlsMode::Off)]
        mtls: CliMtlsMode,
        #[arg(long = "client-ca")]
        client_ca: Option<PathBuf>,
        #[arg(long = "pin-spki")]
        pin_spki: Vec<String>,
        #[arg(long = "max-conns", default_value_t = DEFAULT_MAX_CONNECTIONS)]
        max_conns: usize,
        #[arg(long = "handshake-timeout-ms", default_value_t = DEFAULT_HANDSHAKE_TIMEOUT_MS)]
        handshake_timeout_ms: u64,
        #[arg(long = "reload-poll-secs", default_value_t = DEFAULT_RELOAD_POLL_SECS)]
        reload_poll_secs: u64,
        #[arg(long, default_value = "tls")]
        name: String,
    },
    /// Run an outbound reverse tunnel to a `reach-relay` server using hot-reloading TLS/mTLS.
    Relay {
        #[arg(long, default_value = "127.0.0.1:42373")]
        target: SocketAddr,
        #[arg(long = "relay-host")]
        relay_host: String,
        #[arg(long = "relay-port", default_value_t = 443)]
        relay_port: u16,
        #[arg(long = "control-sni")]
        control_sni: String,
        #[arg(long = "node-id")]
        node_id: String,
        #[arg(long = "sni-label")]
        sni_label: String,
        #[arg(long = "auth", default_value = "ed25519")]
        auth: String,
        #[arg(long = "key-file")]
        key_file: PathBuf,
        #[arg(long = "tls-cert")]
        tls_cert: PathBuf,
        #[arg(long = "tls-key")]
        tls_key: PathBuf,
        #[arg(long = "tls12")]
        tls12: bool,
        #[arg(long, value_enum, default_value_t = CliMtlsMode::Off)]
        mtls: CliMtlsMode,
        #[arg(long = "client-ca")]
        client_ca: Option<PathBuf>,
        #[arg(long = "pin-spki")]
        pin_spki: Vec<String>,
        #[arg(long = "reload-poll-secs", default_value_t = DEFAULT_RELOAD_POLL_SECS)]
        reload_poll_secs: u64,
        #[arg(long, default_value = "wss")]
        transport: RelayTransport,
        #[arg(long = "relay-spki")]
        relay_spki: Option<String>,
        #[arg(long = "relay-ca")]
        relay_ca: Option<PathBuf>,
        #[arg(long)]
        proxy: Option<String>,
        #[arg(long = "max-streams", default_value_t = 64)]
        max_streams: usize,
        #[arg(long, default_value = "relay")]
        name: String,
    },
    /// Run Mode B local loopback proxy with mandatory host leaf SPKI pinning.
    Proxy {
        #[arg(long, default_value = "127.0.0.1:42375")]
        listen: SocketAddr,
        #[arg(long = "relay-host")]
        relay_host: String,
        #[arg(long = "relay-port", default_value_t = 443)]
        relay_port: u16,
        #[arg(long)]
        sni: String,
        #[arg(long = "pin-spki")]
        pin_spki: String,
        #[arg(long)]
        proxy: Option<String>,
        #[arg(long = "client-cert")]
        client_cert: Option<PathBuf>,
        #[arg(long = "client-key")]
        client_key: Option<PathBuf>,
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
    let mut prepared_tls = Vec::new();
    let mut ssh_endpoints = Vec::new();

    // Prepare all TLS endpoints before spawning so certificate/key/bind errors fail fast.
    for ep in cfg.endpoints {
        match ep {
            EndpointConfig::Ssh(ssh) => ssh_endpoints.push(ssh),
            EndpointConfig::Tls(tls) => {
                let name = tls.name.clone();
                let prepared = prepare_tls_endpoint(
                    tls.to_server_config(),
                    tls.to_listener_config(cfg.target),
                )
                .with_context(|| format!("failed to initialize TLS endpoint '{name}'"))?;
                prepared_tls.push((name, prepared));
            }
        }
    }

    let mut handles = Vec::with_capacity(ssh_endpoints.len() + prepared_tls.len());
    for ssh in ssh_endpoints {
        let status = ConnectStatus::new(ssh.name.clone(), true);
        let ep_stop = stop.clone();
        let target = cfg.target;
        handles.push(tokio::spawn(async move {
            run_ssh_tunnel(ssh, target, ep_stop, status).await;
        }));
    }
    for (name, (listener, acceptor, listener_cfg)) in prepared_tls {
        let status = ConnectStatus::new(name, true);
        let ep_stop = stop.clone();
        handles.push(tokio::spawn(async move {
            run_prepared_tls_endpoint(listener, acceptor, listener_cfg, ep_stop, status).await;
        }));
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

fn parse_auth_algorithm(raw: &str) -> Result<AuthAlgorithm> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ed25519" => Ok(AuthAlgorithm::Ed25519),
        "hmac-sha256" | "hmac" | "psk" => Ok(AuthAlgorithm::HmacSha256),
        other => anyhow::bail!(
            "unsupported auth algorithm '{other}' (expected 'ed25519' or 'hmac-sha256')"
        ),
    }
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
        Command::Tls {
            target,
            listen,
            cert,
            key,
            ipv6_only,
            tls12,
            mtls,
            client_ca,
            pin_spki,
            max_conns,
            handshake_timeout_ms,
            reload_poll_secs,
            name,
        } => {
            let cfg = ConnectConfig {
                target,
                endpoints: vec![EndpointConfig::Tls(TlsEndpointConfig {
                    name,
                    listen,
                    cert,
                    key,
                    ipv6_only,
                    tls13_only: !tls12,
                    mtls: mtls.into(),
                    client_ca,
                    pinned_spki_sha256: pin_spki,
                    max_connections: max_conns,
                    handshake_timeout_ms,
                    reload_poll_secs,
                    target: None,
                })],
            };
            cfg.validate()?;
            run_endpoints(cfg).await
        }
        Command::Relay {
            target,
            relay_host,
            relay_port,
            control_sni,
            node_id,
            sni_label,
            auth,
            key_file,
            tls_cert,
            tls_key,
            tls12,
            mtls,
            client_ca,
            pin_spki,
            reload_poll_secs,
            transport,
            relay_spki,
            relay_ca,
            proxy,
            max_streams,
            name,
        } => {
            let effective_proxy = proxy
                .or_else(|| std::env::var(PROXY_ENV_VAR).ok().filter(|v| !v.is_empty()))
                .as_deref()
                .map(ProxyConfig::parse)
                .transpose()
                .context("invalid proxy configuration for relay")?;
            let relay_spki_sha256 = relay_spki
                .as_deref()
                .map(decode_sha256_hex)
                .transpose()
                .context("invalid --relay-spki SHA-256 hex digest")?;
            let auth_alg = parse_auth_algorithm(&auth)?;
            let tls_server_cfg = TlsServerConfig {
                cert_path: tls_cert,
                key_path: tls_key,
                tls13_only: !tls12,
                mtls: MtlsConfig {
                    mode: mtls.into(),
                    client_ca_path: client_ca,
                    pinned_spki_sha256: pin_spki,
                },
                reload_poll_secs,
            };
            let acceptor = Arc::new(TlsStreamAcceptor::new(tls_server_cfg)?);
            let cfg = RelayHostConfig {
                relay_host,
                relay_port,
                control_sni,
                node_id,
                sni_label,
                auth_alg,
                key_file,
                transport,
                ws_path: DEFAULT_WS_PATH.to_owned(),
                relay_spki_sha256,
                relay_ca_cert: relay_ca,
                proxy: effective_proxy,
                target,
                max_streams,
            };
            let stop = CancellationToken::new();
            let reloader = acceptor.spawn_reloader(stop.clone());
            let status = ConnectStatus::new(name, true);
            let task_stop = stop.clone();
            let mut task =
                tokio::spawn(async move { run_relay_host(cfg, acceptor, task_stop, status).await });
            let run_result = tokio::select! {
                res = &mut task => res?,
                _ = wait_for_shutdown_signal() => {
                    stop.cancel();
                    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), task).await;
                    Ok(())
                }
            };
            stop.cancel();
            let _ = tokio::time::timeout(std::time::Duration::from_secs(2), reloader).await;
            run_result
        }
        Command::Proxy {
            listen,
            relay_host,
            relay_port,
            sni,
            pin_spki,
            proxy,
            client_cert,
            client_key,
        } => {
            let effective_proxy = proxy
                .or_else(|| std::env::var(PROXY_ENV_VAR).ok().filter(|v| !v.is_empty()))
                .as_deref()
                .map(ProxyConfig::parse)
                .transpose()
                .context("invalid proxy configuration for proxy")?;
            let pinned_spki_sha256 =
                decode_sha256_hex(&pin_spki).context("invalid --pin-spki SHA-256 hex digest")?;
            let cfg = ProxyClientConfig {
                listen,
                relay_host,
                relay_port,
                sni,
                pinned_spki_sha256,
                proxy: effective_proxy,
                client_cert,
                client_key,
            };
            let listener = tokio::net::TcpListener::bind(cfg.listen)
                .await
                .with_context(|| format!("failed to bind proxy listener on {}", cfg.listen))?;
            let stop = CancellationToken::new();
            let task_stop = stop.clone();
            let mut task = tokio::spawn(async move {
                run_proxy_client_on_listener(listener, cfg, task_stop).await
            });
            tokio::select! {
                res = &mut task => res?,
                _ = wait_for_shutdown_signal() => {
                    stop.cancel();
                    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), task).await;
                    Ok(())
                }
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tls_subcommand_defaults_and_full_flags() {
        let minimal = Args::try_parse_from([
            "reach-connect",
            "tls",
            "--cert",
            "fullchain.pem",
            "--key",
            "privkey.pem",
        ])
        .expect("minimal tls args");
        match minimal.command {
            Command::Tls {
                target,
                listen,
                cert,
                key,
                ipv6_only,
                tls12,
                mtls,
                client_ca,
                pin_spki,
                max_conns,
                handshake_timeout_ms,
                reload_poll_secs,
                name,
            } => {
                assert_eq!(target, "127.0.0.1:42373".parse::<SocketAddr>().unwrap());
                assert_eq!(listen, "[::]:8443".parse::<SocketAddr>().unwrap());
                assert_eq!(cert, PathBuf::from("fullchain.pem"));
                assert_eq!(key, PathBuf::from("privkey.pem"));
                assert!(!ipv6_only);
                assert!(!tls12);
                assert_eq!(MtlsMode::from(mtls), MtlsMode::Off);
                assert!(client_ca.is_none());
                assert!(pin_spki.is_empty());
                assert_eq!(max_conns, DEFAULT_MAX_CONNECTIONS);
                assert_eq!(handshake_timeout_ms, DEFAULT_HANDSHAKE_TIMEOUT_MS);
                assert_eq!(reload_poll_secs, DEFAULT_RELOAD_POLL_SECS);
                assert_eq!(name, "tls");
            }
            _ => panic!("expected Command::Tls"),
        }

        let pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let full = Args::try_parse_from([
            "reach-connect",
            "tls",
            "--target",
            "127.0.0.1:40000",
            "--listen",
            "[::1]:9443",
            "--cert",
            "cert.pem",
            "--key",
            "key.pem",
            "--ipv6-only",
            "--tls12",
            "--mtls",
            "required",
            "--client-ca",
            "ca.pem",
            "--pin-spki",
            pin,
            "--max-conns",
            "64",
            "--handshake-timeout-ms",
            "5000",
            "--reload-poll-secs",
            "15",
            "--name",
            "prod-tls",
        ])
        .expect("full tls args");
        match full.command {
            Command::Tls {
                target,
                listen,
                ipv6_only,
                tls12,
                mtls,
                client_ca,
                pin_spki,
                max_conns,
                handshake_timeout_ms,
                reload_poll_secs,
                name,
                ..
            } => {
                assert_eq!(target, "127.0.0.1:40000".parse::<SocketAddr>().unwrap());
                assert_eq!(listen, "[::1]:9443".parse::<SocketAddr>().unwrap());
                assert!(ipv6_only);
                assert!(tls12);
                assert_eq!(MtlsMode::from(mtls), MtlsMode::Required);
                assert_eq!(client_ca, Some(PathBuf::from("ca.pem")));
                assert_eq!(pin_spki, vec![pin.to_owned()]);
                assert_eq!(max_conns, 64);
                assert_eq!(handshake_timeout_ms, 5000);
                assert_eq!(reload_poll_secs, 15);
                assert_eq!(name, "prod-tls");
            }
            _ => panic!("expected Command::Tls"),
        }
    }

    #[test]
    fn parses_relay_and_proxy_subcommands_with_mtls_flags() {
        let pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let relay = Args::try_parse_from([
            "reach-connect",
            "relay",
            "--relay-host",
            "relay.example.com",
            "--control-sni",
            "ctrl.relay.example.com",
            "--node-id",
            "node-1",
            "--sni-label",
            "n1.reach.internal",
            "--key-file",
            "node.key",
            "--tls-cert",
            "fullchain.pem",
            "--tls-key",
            "privkey.pem",
            "--mtls",
            "required",
            "--pin-spki",
            pin,
            "--reload-poll-secs",
            "15",
            "--relay-spki",
            pin,
        ])
        .expect("relay args");
        match relay.command {
            Command::Relay {
                mtls,
                pin_spki,
                reload_poll_secs,
                relay_spki,
                ..
            } => {
                assert_eq!(MtlsMode::from(mtls), MtlsMode::Required);
                assert_eq!(pin_spki, vec![pin.to_owned()]);
                assert_eq!(reload_poll_secs, 15);
                assert_eq!(relay_spki.as_deref(), Some(pin));
            }
            _ => panic!("expected Command::Relay"),
        }

        let proxy = Args::try_parse_from([
            "reach-connect",
            "proxy",
            "--relay-host",
            "relay.example.com",
            "--sni",
            "n1.reach.internal",
            "--pin-spki",
            pin,
            "--client-cert",
            "client.pem",
            "--client-key",
            "client.key",
        ])
        .expect("proxy args");
        match proxy.command {
            Command::Proxy {
                listen,
                sni,
                pin_spki,
                client_cert,
                client_key,
                ..
            } => {
                assert_eq!(listen, "127.0.0.1:42375".parse::<SocketAddr>().unwrap());
                assert_eq!(sni, "n1.reach.internal");
                assert_eq!(pin_spki, pin);
                assert_eq!(client_cert, Some(PathBuf::from("client.pem")));
                assert_eq!(client_key, Some(PathBuf::from("client.key")));
            }
            _ => panic!("expected Command::Proxy"),
        }
    }
}

//! `reach-connect` CLI entrypoint: `run`, `serve`, `stop`, `status`, `keygen`, `fingerprint`,
//! `ssh`, `tls`, `relay`, `proxy`, `check`, and hidden `__dial`.

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
mod runner;

use reach_connect::{
    config::{
        ConnectConfig, EndpointConfig, ProxyEndpointConfig, RelayAuthConfig, RelayEndpointConfig,
        SshEndpointConfig, TlsEndpointConfig,
    },
    daemon::{cmd_serve_background, cmd_status, cmd_stop, resolve_pid_file},
    keygen::{
        DEFAULT_SELF_SIGNED_DAYS, fingerprint_cert_file, generate_ed25519_keypair, generate_psk,
        generate_self_signed_cert,
    },
    relay::{RelayTransport, ws::DEFAULT_WS_PATH},
    ssh::PROXY_ENV_VAR,
    tls::{
        cert::DEFAULT_RELOAD_POLL_SECS,
        listener::{DEFAULT_HANDSHAKE_TIMEOUT_MS, DEFAULT_MAX_CONNECTIONS},
        mtls::MtlsMode,
    },
};
use runner::{parse_auth_algorithm, run_dial, run_endpoints};
use std::{net::SocketAddr, path::PathBuf};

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
enum KeygenCommand {
    /// Generate an Ed25519 PKCS#8 private key (`0600`) and optional hex public key.
    Ed25519 {
        #[arg(long = "out-key")]
        out_key: PathBuf,
        #[arg(long = "out-pub")]
        out_pub: Option<PathBuf>,
        #[arg(long)]
        force: bool,
    },
    /// Generate a 32-byte random hex PSK (`0600`) for HMAC-SHA256 relay authentication.
    Psk {
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        force: bool,
    },
    /// Generate a pure-Rust RFC 5280 X.509 v3 Ed25519 self-signed certificate and private key PEM.
    SelfSigned {
        #[arg(long)]
        san: String,
        #[arg(long = "out-cert")]
        out_cert: PathBuf,
        #[arg(long = "out-key")]
        out_key: PathBuf,
        #[arg(long, default_value_t = DEFAULT_SELF_SIGNED_DAYS)]
        days: u32,
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum Command {
    /// Supervise all endpoints declared in a connect.json file.
    Run {
        #[arg(long)]
        config: PathBuf,
        #[arg(long = "status-file")]
        status_file: Option<PathBuf>,
    },
    /// Run as a managed foreground or detached background daemon using connect.json.
    Serve {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        background: bool,
        #[arg(long = "status-file")]
        status_file: Option<PathBuf>,
    },
    /// Stop a background reach-connect daemon referenced by connect.json / pid_file.
    Stop {
        #[arg(long)]
        config: PathBuf,
    },
    /// Output JSON daemon liveness and endpoint status snapshot for connect.json.
    Status {
        #[arg(long)]
        config: PathBuf,
        #[arg(long = "status-file")]
        status_file: Option<PathBuf>,
    },
    /// Generate Ed25519 keys, PSKs, or self-signed X.509 v3 certificates without OpenSSL.
    Keygen {
        #[command(subcommand)]
        action: KeygenCommand,
    },
    /// Print the 64-char lowercase SPKI SHA-256 hex fingerprint of a PEM leaf certificate.
    Fingerprint {
        #[arg(long)]
        cert: PathBuf,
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

fn run_keygen(action: KeygenCommand) -> Result<()> {
    match action {
        KeygenCommand::Ed25519 {
            out_key,
            out_pub,
            force,
        } => {
            let res = generate_ed25519_keypair(&out_key, out_pub.as_deref(), force)?;
            println!("public_key_hex: {}", res.public_key_hex);
            println!("tenants.json snippet:\n{}", res.tenants_snippet);
            Ok(())
        }
        KeygenCommand::Psk { out, force } => {
            let hex = generate_psk(&out, force)?;
            println!(
                "wrote 32-byte PSK to {} ({} hex chars)",
                out.display(),
                hex.len()
            );
            Ok(())
        }
        KeygenCommand::SelfSigned {
            san,
            out_cert,
            out_key,
            days,
            force,
        } => {
            let res = generate_self_signed_cert(&san, &out_cert, &out_key, days, force)?;
            println!("san: {}", res.san);
            println!("spki_sha256: {}", res.spki_sha256_hex);
            Ok(())
        }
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
        Command::Run {
            config,
            status_file,
        } => {
            let cfg = ConnectConfig::load(&config)?;
            run_endpoints(cfg, status_file, None).await
        }
        Command::Serve {
            config,
            background,
            status_file,
        } => {
            let cfg = ConnectConfig::load(&config)?;
            if background {
                return cmd_serve_background(&cfg, &config, status_file.as_deref());
            }
            let pid_file = resolve_pid_file(&cfg, &config);
            run_endpoints(cfg, status_file, Some(pid_file)).await
        }
        Command::Stop { config } => {
            let cfg = ConnectConfig::load(&config)?;
            cmd_stop(&cfg, &config)
        }
        Command::Status {
            config,
            status_file,
        } => {
            let cfg = ConnectConfig::load(&config)?;
            cmd_status(&cfg, &config, status_file.as_deref())
        }
        Command::Keygen { action } => run_keygen(action),
        Command::Fingerprint { cert } => {
            let fp = fingerprint_cert_file(&cert)?;
            println!("{fp}");
            Ok(())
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
                status_file: None,
                pid_file: None,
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
            run_endpoints(cfg, None, None).await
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
                status_file: None,
                pid_file: None,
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
            run_endpoints(cfg, None, None).await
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
            let effective_proxy =
                proxy.or_else(|| std::env::var(PROXY_ENV_VAR).ok().filter(|v| !v.is_empty()));
            let auth_cfg = match parse_auth_algorithm(&auth)? {
                reach_connect::relay::proto::AuthAlgorithm::Ed25519 => RelayAuthConfig::Ed25519,
                reach_connect::relay::proto::AuthAlgorithm::HmacSha256 => {
                    RelayAuthConfig::HmacSha256
                }
            };
            let cfg = ConnectConfig {
                target,
                status_file: None,
                pid_file: None,
                endpoints: vec![EndpointConfig::Relay(RelayEndpointConfig {
                    name,
                    relay_host,
                    relay_port,
                    control_sni,
                    node_id,
                    sni_label,
                    auth: auth_cfg,
                    key_file,
                    tls_cert,
                    tls_key,
                    tls13_only: !tls12,
                    mtls: mtls.into(),
                    client_ca,
                    pinned_spki_sha256: pin_spki,
                    reload_poll_secs,
                    transport,
                    ws_path: DEFAULT_WS_PATH.to_owned(),
                    relay_spki_sha256: relay_spki,
                    relay_ca,
                    proxy: effective_proxy,
                    max_streams,
                    target: None,
                })],
            };
            cfg.validate()?;
            run_endpoints(cfg, None, None).await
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
            let effective_proxy =
                proxy.or_else(|| std::env::var(PROXY_ENV_VAR).ok().filter(|v| !v.is_empty()));
            let cfg = ConnectConfig {
                target: "127.0.0.1:42373".parse()?,
                status_file: None,
                pid_file: None,
                endpoints: vec![EndpointConfig::Proxy(ProxyEndpointConfig {
                    name: "proxy".to_owned(),
                    listen,
                    relay_host,
                    relay_port,
                    sni,
                    pinned_spki_sha256: pin_spki,
                    proxy: effective_proxy,
                    client_cert,
                    client_key,
                })],
            };
            cfg.validate()?;
            run_endpoints(cfg, None, None).await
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
    }

    #[test]
    fn parses_serve_stop_status_keygen_and_fingerprint_subcommands() {
        let serve = Args::try_parse_from([
            "reach-connect",
            "serve",
            "--config",
            "connect.json",
            "--background",
            "--status-file",
            "status.json",
        ])
        .expect("serve args");
        assert!(matches!(
            serve.command,
            Command::Serve {
                background: true,
                status_file: Some(_),
                ..
            }
        ));

        let stop = Args::try_parse_from(["reach-connect", "stop", "--config", "connect.json"])
            .expect("stop args");
        assert!(matches!(stop.command, Command::Stop { .. }));

        let status = Args::try_parse_from(["reach-connect", "status", "--config", "connect.json"])
            .expect("status args");
        assert!(matches!(status.command, Command::Status { .. }));

        let kg = Args::try_parse_from([
            "reach-connect",
            "keygen",
            "self-signed",
            "--san",
            "node-1.reach.internal",
            "--out-cert",
            "cert.pem",
            "--out-key",
            "key.pem",
        ])
        .expect("keygen self-signed args");
        assert!(matches!(
            kg.command,
            Command::Keygen {
                action: KeygenCommand::SelfSigned {
                    days: DEFAULT_SELF_SIGNED_DAYS,
                    force: false,
                    ..
                }
            }
        ));

        let fp = Args::try_parse_from(["reach-connect", "fingerprint", "--cert", "fullchain.pem"])
            .expect("fingerprint args");
        assert!(matches!(fp.command, Command::Fingerprint { .. }));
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

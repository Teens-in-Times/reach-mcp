//! `reach-connect` CLI entrypoint: `init`, `serve`, `stop`, `status`, `check`,
//! `ssh`, `proxy`, `keygen`, `fingerprint`, and hidden `__dial`.

use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand, ValueEnum};
mod runner;

use reach_connect::{
    config::{
        ConnectConfig, DEFAULT_RELAY_PORT, DEFAULT_TARGET, EndpointConfig, ProxyEndpointConfig,
        RelayAdvanced, RelayAuthConfig, RelayEndpointConfig, SshEndpointConfig, TlsAdvanced,
        TlsEndpointConfig,
    },
    daemon::{cmd_serve_background, cmd_status, cmd_stop},
    doctor::run_doctor,
    home::ReachHome,
    keygen::{
        DEFAULT_SELF_SIGNED_DAYS, fingerprint_cert_file, generate_ed25519_keypair, generate_psk,
        generate_self_signed_cert,
    },
    relay::RelayTransport,
    ssh::PROXY_ENV_VAR,
    tls::mtls::MtlsMode,
};
use runner::{run_dial, run_endpoints};
use std::{net::SocketAddr, path::PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum InitKind {
    Ssh,
    Tls,
    Relay,
    Proxy,
}

#[derive(Parser)]
#[command(
    name = "reach-connect",
    version,
    about = "Standalone reverse-tunnel connector for Reach MCP"
)]
struct Args {
    /// Override REACH_HOME directory (default: REACH_HOME env, portable dir, or OS config dir).
    #[arg(short = 'H', long = "home", global = true)]
    home: Option<PathBuf>,
    /// Override connect.json path directly (derives REACH_HOME from parent directory).
    #[arg(long = "config", global = true)]
    config: Option<PathBuf>,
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
    /// Generate a clean starter connect.json inside REACH_HOME.
    Init {
        #[arg(long, value_enum, default_value_t = InitKind::Ssh)]
        kind: InitKind,
        #[arg(long)]
        force: bool,
    },
    /// Run as a managed foreground or detached background daemon using connect.json.
    Serve {
        #[arg(long)]
        background: bool,
    },
    /// Stop a background reach-connect daemon in REACH_HOME.
    Stop,
    /// Output JSON daemon liveness and endpoint status snapshot for REACH_HOME.
    Status,
    /// Validate connect.json resolved via REACH_HOME / --config.
    Check,
    /// Run read-only diagnostics against connect.json endpoints.
    Doctor {
        /// Output machine-readable JSON diagnostics.
        #[arg(long)]
        json: bool,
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
        #[arg(long = "pin-spki", required = true, action = clap::ArgAction::Append)]
        pin_spki: Vec<String>,
        #[arg(long)]
        proxy: Option<String>,
        #[arg(long = "client-cert")]
        client_cert: Option<PathBuf>,
        #[arg(long = "client-key")]
        client_key: Option<PathBuf>,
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

fn starter_config(kind: InitKind) -> ConnectConfig {
    let endpoint = match kind {
        InitKind::Ssh => EndpointConfig::Ssh(SshEndpointConfig {
            name: "primary-ssh".to_owned(),
            host: "your-ssh-config-alias".to_owned(),
            hostname: "YOUR_SERVER_IP".to_owned(),
            host_key_alias: "YOUR_KNOWN_HOST_ENTRY".to_owned(),
            remote_port: 18080,
            target: None,
            proxy: None,
        }),
        InitKind::Tls => EndpointConfig::Tls(TlsEndpointConfig {
            name: "direct-tls".to_owned(),
            listen: SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 0], 8443)),
            cert: PathBuf::from("certs/fullchain.pem"),
            key: PathBuf::from("certs/privkey.pem"),
            mtls: MtlsMode::Off,
            client_ca: None,
            pinned_spki_sha256: Vec::new(),
            target: None,
            advanced: TlsAdvanced::default(),
        }),
        InitKind::Relay => EndpointConfig::Relay(RelayEndpointConfig {
            name: "relay-host".to_owned(),
            relay_host: "relay.example.com".to_owned(),
            relay_port: DEFAULT_RELAY_PORT,
            control_sni: "ctrl.relay.example.com".to_owned(),
            node_id: "node-1".to_owned(),
            sni_label: "node-1.reach.internal".to_owned(),
            auth: RelayAuthConfig::Ed25519,
            key_file: PathBuf::from("keys/node.key"),
            tls_cert: PathBuf::from("certs/fullchain.pem"),
            tls_key: PathBuf::from("certs/privkey.pem"),
            mtls: MtlsMode::Off,
            client_ca: None,
            pinned_spki_sha256: Vec::new(),
            transport: RelayTransport::Wss,
            relay_spki_sha256: vec![
                "0000000000000000000000000000000000000000000000000000000000000000".to_owned(),
            ],
            relay_ca: None,
            proxy: None,
            target: None,
            advanced: RelayAdvanced::default(),
        }),
        InitKind::Proxy => EndpointConfig::Proxy(ProxyEndpointConfig {
            name: "mode-b-proxy".to_owned(),
            listen: SocketAddr::from(([127, 0, 0, 1], 42375)),
            relay_host: "relay.example.com".to_owned(),
            relay_port: DEFAULT_RELAY_PORT,
            sni: "node-1.reach.internal".to_owned(),
            pinned_spki_sha256: vec![
                "0000000000000000000000000000000000000000000000000000000000000000".to_owned(),
            ],
            proxy: None,
            client_cert: None,
            client_key: None,
        }),
    };
    ConnectConfig {
        target: DEFAULT_TARGET,
        endpoints: vec![endpoint],
    }
}

fn run_init(home: &ReachHome, config_path: &PathBuf, kind: InitKind, force: bool) -> Result<()> {
    ensure!(
        force || !config_path.exists(),
        "connect config already exists at {} (pass --force to overwrite)",
        config_path.display()
    );
    std::fs::create_dir_all(home.root())
        .with_context(|| format!("failed to create REACH_HOME {}", home.root().display()))?;
    if let Some(parent) = config_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let cfg = starter_config(kind);
    cfg.validate()?;
    if let Ok(meta) = std::fs::symlink_metadata(config_path) {
        ensure!(
            !meta.file_type().is_symlink(),
            "refusing to overwrite symlink {}",
            config_path.display()
        );
    }
    let json = serde_json::to_string_pretty(&cfg)?;
    let parent = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let tmp_path = parent.join(format!(".connect.json.tmp.{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp_path);
    let write_res = (|| -> Result<()> {
        use std::io::Write as _;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp_path)?;
        f.write_all(format!("{json}\n").as_bytes())?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp_path, config_path)?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err).with_context(|| format!("failed to write {}", config_path.display()));
    }
    println!(
        "Initialized starter connect config at {}",
        config_path.display()
    );
    Ok(())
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
        rt.shutdown_timeout(std::time::Duration::from_millis(50));
    }
    result
}

async fn async_main(args: Args) -> Result<()> {
    match args.command {
        Command::Init { kind, force } => {
            let (home, config_path) =
                ReachHome::resolve(args.home.as_deref(), args.config.as_deref())?;
            run_init(&home, &config_path, kind, force)
        }
        Command::Serve { background } => {
            let (home, config_path) =
                ReachHome::resolve(args.home.as_deref(), args.config.as_deref())?;
            let cfg = ConnectConfig::load(&config_path)?;
            if background {
                return cmd_serve_background(&home, &config_path);
            }
            run_endpoints(cfg, Some(&home)).await
        }
        Command::Stop => {
            let (home, _) = ReachHome::resolve(args.home.as_deref(), args.config.as_deref())?;
            cmd_stop(&home)
        }
        Command::Status => {
            let (home, _) = ReachHome::resolve(args.home.as_deref(), args.config.as_deref())?;
            cmd_status(&home)
        }
        Command::Check => {
            let (_, config_path) =
                ReachHome::resolve(args.home.as_deref(), args.config.as_deref())?;
            let cfg = ConnectConfig::load(&config_path)?;
            println!(
                "Connect configuration is valid ({} endpoint(s), target={})",
                cfg.endpoints.len(),
                cfg.target
            );
            Ok(())
        }
        Command::Doctor { json } => {
            let (_, config_path) =
                ReachHome::resolve(args.home.as_deref(), args.config.as_deref())?;
            run_doctor(&config_path, json).await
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
            run_endpoints(cfg, None).await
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
                target: DEFAULT_TARGET,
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
            run_endpoints(cfg, None).await
        }
        Command::Dial { proxy, host, port } => run_dial(proxy, host, port).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_global_home_and_v4_subcommands() {
        let serve = Args::try_parse_from([
            "reach-connect",
            "-H",
            "/tmp/reach-home",
            "serve",
            "--background",
        ])
        .expect("serve args");
        assert_eq!(serve.home, Some(PathBuf::from("/tmp/reach-home")));
        assert!(matches!(serve.command, Command::Serve { background: true }));

        let stop = Args::try_parse_from(["reach-connect", "stop", "--home", "/tmp/reach-home"])
            .expect("stop args");
        assert_eq!(stop.home, Some(PathBuf::from("/tmp/reach-home")));
        assert!(matches!(stop.command, Command::Stop));

        let status = Args::try_parse_from(["reach-connect", "status"]).expect("status args");
        assert!(matches!(status.command, Command::Status));

        let init = Args::try_parse_from(["reach-connect", "init", "--kind", "relay", "--force"])
            .expect("init args");
        assert!(matches!(
            init.command,
            Command::Init {
                kind: InitKind::Relay,
                force: true
            }
        ));

        let check = Args::try_parse_from(["reach-connect", "check", "--config", "connect.json"])
            .expect("check args");
        assert_eq!(check.config, Some(PathBuf::from("connect.json")));
        assert!(matches!(check.command, Command::Check));

        let doctor =
            Args::try_parse_from(["reach-connect", "doctor", "--json"]).expect("doctor args");
        assert!(matches!(doctor.command, Command::Doctor { json: true }));

        let pin1 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let pin2 = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
        let proxy = Args::try_parse_from([
            "reach-connect",
            "proxy",
            "--relay-host",
            "relay.example.com",
            "--sni",
            "n1.reach.internal",
            "--pin-spki",
            pin1,
            "--pin-spki",
            pin2,
        ])
        .expect("proxy multi-pin args");
        match proxy.command {
            Command::Proxy { pin_spki, .. } => assert_eq!(pin_spki, vec![pin1, pin2]),
            _ => panic!("expected Proxy"),
        }
    }

    #[test]
    fn rejects_deleted_legacy_subcommands_and_flags() {
        assert!(Args::try_parse_from(["reach-connect", "run", "--config", "c.json"]).is_err());
        assert!(
            Args::try_parse_from(["reach-connect", "tls", "--cert", "a", "--key", "b"]).is_err()
        );
        assert!(Args::try_parse_from(["reach-connect", "relay", "--relay-host", "h"]).is_err());
        assert!(
            Args::try_parse_from(["reach-connect", "serve", "--status-file", "status.json"])
                .is_err()
        );
        assert!(
            Args::try_parse_from([
                "reach-connect",
                "check",
                "--from-reach-config",
                "config.json"
            ])
            .is_err()
        );
    }

    #[test]
    fn init_generates_valid_starter_configs_and_refuses_overwrite_without_force() {
        let dir =
            std::env::temp_dir().join(format!("reach-connect-init-starter-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let home = ReachHome::new(dir.clone());
        let cfg_path = home.connect_config_file();

        for kind in [
            InitKind::Ssh,
            InitKind::Tls,
            InitKind::Relay,
            InitKind::Proxy,
        ] {
            let _ = std::fs::remove_file(&cfg_path);
            run_init(&home, &cfg_path, kind, false).unwrap();
            let loaded = ConnectConfig::load(&cfg_path).unwrap();
            assert_eq!(loaded.endpoints.len(), 1);
            // Second init without --force fails
            assert!(run_init(&home, &cfg_path, kind, false).is_err());
            // With --force succeeds
            run_init(&home, &cfg_path, kind, true).unwrap();
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn run_init_writes_0600_and_refuses_symlink() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir =
            std::env::temp_dir().join(format!("reach-connect-init-perms-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let home = ReachHome::new(dir.clone());
        let cfg_path = home.connect_config_file();
        run_init(&home, &cfg_path, InitKind::Ssh, false).expect("init ssh");
        let mode = std::fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let target = dir.join("other.json");
        std::fs::write(&target, b"{}").unwrap();
        let sym_path = dir.join("sym-connect.json");
        std::os::unix::fs::symlink(&target, &sym_path).unwrap();
        let err = run_init(&home, &sym_path, InitKind::Ssh, true).expect_err("must refuse symlink");
        assert!(err.to_string().contains("symlink"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

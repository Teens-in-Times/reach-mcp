//! `reach-connect` CLI entrypoint: `init`, `serve`, `stop`, `reload`, `status`, `check`,
//! `doctor`, `ssh`, `proxy`, `join`, `peer`, `keygen`, `fingerprint`, and hidden `__dial`.

use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand, ValueEnum};
mod runner;

use reach_connect::{
    config::{
        ConnectConfig, DEFAULT_RELAY_PORT, DEFAULT_TARGET, EndpointConfig, GatewayEndpointConfig,
        GatewayPeerConfig, GatewayRouteConfig, GatewayTlsRouteConfig, NodePolicy,
        ProxyEndpointConfig, RelayAdvanced, RelayAuthConfig, RelayEndpointConfig,
        SshEndpointConfig, TlsAdvanced, TlsEndpointConfig,
    },
    daemon::{
        DEFAULT_LOG_MAX_BYTES, cmd_reload, cmd_serve_background, cmd_status, cmd_stop, is_lock_held,
    },
    dialer::ProxyConfig,
    doctor::run_doctor,
    fs_util::{rename_with_retry, write_file_atomic},
    home::ReachHome,
    keygen::{
        DEFAULT_SELF_SIGNED_DAYS, KeyAlgorithm, fingerprint_cert_file, generate_ca_cert,
        generate_ed25519_keypair, generate_psk, generate_self_signed_cert_multi, sign_leaf_cert,
    },
    log_util,
    relay::{
        RelayTransport,
        gateway::validate_peer_name,
        host::perform_enrollment,
        proto::{InviteTicket, PROTOCOL_VERSION, PeerTicket},
        server::invites::validate_invite_node_id,
    },
    ssh::PROXY_ENV_VAR,
    tls::mtls::MtlsMode,
};
use runner::{run_dial, run_endpoints};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum InitKind {
    Ssh,
    Tls,
    Relay,
    Proxy,
    Gateway,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum KeyAlgArg {
    Ed25519,
    #[value(name = "ecdsa-p256", alias = "p256")]
    EcdsaP256,
}

impl From<KeyAlgArg> for KeyAlgorithm {
    fn from(value: KeyAlgArg) -> Self {
        match value {
            KeyAlgArg::Ed25519 => Self::Ed25519,
            KeyAlgArg::EcdsaP256 => Self::EcdsaP256,
        }
    }
}

#[derive(Parser)]
#[command(
    name = "reach-connect",
    version,
    about = "Standalone reverse-tunnel connector and peer gateway for Reach MCP"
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
    /// Generate a pure-Rust RFC 5280 X.509 v3 self-signed certificate (DNS and/or IP SANs).
    SelfSigned {
        /// DNS hostname or IP address SAN (repeatable for multi-SAN certificates).
        #[arg(long, required = true, action = clap::ArgAction::Append)]
        san: Vec<String>,
        #[arg(long = "out-cert")]
        out_cert: PathBuf,
        #[arg(long = "out-key")]
        out_key: PathBuf,
        #[arg(long, default_value_t = DEFAULT_SELF_SIGNED_DAYS)]
        days: u32,
        #[arg(long, value_enum, default_value_t = KeyAlgArg::Ed25519)]
        alg: KeyAlgArg,
        #[arg(long)]
        force: bool,
    },
    /// Generate a private root CA certificate and key (`0600`) for zero-OpenSSL mTLS.
    Ca {
        #[arg(long, default_value = "Reach Private CA")]
        cn: String,
        #[arg(long = "out-cert")]
        out_cert: PathBuf,
        #[arg(long = "out-key")]
        out_key: PathBuf,
        #[arg(long, default_value_t = DEFAULT_SELF_SIGNED_DAYS)]
        days: u32,
        #[arg(long, value_enum, default_value_t = KeyAlgArg::EcdsaP256)]
        alg: KeyAlgArg,
        #[arg(long)]
        force: bool,
    },
    /// Sign a leaf server/client X.509 certificate with an existing private CA.
    Sign {
        #[arg(long = "ca-cert")]
        ca_cert: PathBuf,
        #[arg(long = "ca-key")]
        ca_key: PathBuf,
        /// DNS hostname or IP address SAN (repeatable).
        #[arg(long, required = true, action = clap::ArgAction::Append)]
        san: Vec<String>,
        #[arg(long = "out-cert")]
        out_cert: PathBuf,
        #[arg(long = "out-key")]
        out_key: PathBuf,
        #[arg(long, default_value_t = 365)]
        days: u32,
        #[arg(long, value_enum, default_value_t = KeyAlgArg::Ed25519)]
        alg: KeyAlgArg,
        /// Restrict Extended Key Usage to ClientAuth only (for mTLS client certificates).
        #[arg(long)]
        client: bool,
        #[arg(long)]
        force: bool,
    },
}

fn parse_node_policy(raw: &str) -> std::result::Result<NodePolicy, String> {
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
enum PeerCommand {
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
        /// Internal flag set by `serve --background` so the child owns rotating `connect.log`.
        #[arg(long = "background-child", hide = true)]
        background_child: bool,
    },
    /// Stop a background reach-connect daemon in REACH_HOME.
    Stop,
    /// Trigger an in-place config and TLS hot reload on a running reach-connect daemon.
    Reload,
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
    /// Enroll this host into a relay using a one-time `reach-invite://v1/...` URI and print a `reach-peer://v1/...` sharing ticket.
    Join {
        /// One-time invite URI issued by `reach-relay invite` (omit with `--invite-stdin` or pass `-` to read from stdin).
        #[arg(required_unless_present = "invite_stdin")]
        invite: Option<String>,
        /// Read the one-time `reach-invite://v1/...` URI from stdin instead of argv to keep tokens out of process listings and shell history.
        #[arg(long = "invite-stdin", conflicts_with = "invite")]
        invite_stdin: bool,
        /// Local endpoint name in connect.json (default: invite's node_id).
        #[arg(long)]
        name: Option<String>,
        /// Optional outbound proxy URI (`socks5://...`, `http://...`).
        #[arg(long)]
        proxy: Option<String>,
        /// Optional per-endpoint local Reach MCP target address override.
        #[arg(long)]
        target: Option<SocketAddr>,
        /// Overwrite existing keys/certs for this endpoint name if present.
        #[arg(long)]
        force: bool,
    },
    /// Manage remote peer routes exposed by the local multi-peer HTTP gateway.
    Peer {
        #[command(subcommand)]
        action: PeerCommand,
    },
    /// Generate Ed25519 keys, PSKs, self-signed certificates, or private CA chains without OpenSSL.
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
            port: None,
            user: None,
            identity_file: None,
            remote_bind_addr: None,
            server_alive_interval: None,
            server_alive_count_max: None,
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
        InitKind::Gateway => EndpointConfig::Gateway(GatewayEndpointConfig {
            name: "gateway".to_owned(),
            listen: SocketAddr::from(([127, 0, 0, 1], 42400)),
            default_peer: None,
            auth_token_file: None,
            peers: Vec::new(),
        }),
    };
    ConnectConfig {
        target: DEFAULT_TARGET,
        endpoints: vec![endpoint],
    }
}

fn save_connect_config_atomic(
    home: &ReachHome,
    config_path: &Path,
    cfg: &ConnectConfig,
) -> Result<()> {
    std::fs::create_dir_all(home.root())
        .with_context(|| format!("failed to create REACH_HOME {}", home.root().display()))?;
    if let Some(parent) = config_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    cfg.validate()?;
    if let Ok(meta) = std::fs::symlink_metadata(config_path) {
        ensure!(
            !meta.file_type().is_symlink(),
            "refusing to overwrite symlink {}",
            config_path.display()
        );
    }
    let json = serde_json::to_string_pretty(cfg)?;
    write_file_atomic(config_path, format!("{json}\n").as_bytes(), true)
        .with_context(|| format!("failed to write {}", config_path.display()))
}

fn load_raw_connect_config_or_empty(config_path: &Path) -> Result<ConnectConfig> {
    if matches!(
        std::fs::symlink_metadata(config_path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound
    ) {
        return Ok(ConnectConfig {
            target: DEFAULT_TARGET,
            endpoints: Vec::new(),
        });
    }
    let (bytes, _) = reach_connect::fs_util::read_regular_file_bounded(
        config_path,
        true,
        4 * 1024 * 1024,
        "connect config",
    )?;
    serde_json::from_slice(&bytes)
        .with_context(|| format!("failed to parse connect config {}", config_path.display()))
}

fn run_init(home: &ReachHome, config_path: &Path, kind: InitKind, force: bool) -> Result<()> {
    ensure!(
        force || !config_path.exists(),
        "connect config already exists at {} (pass --force to overwrite)",
        config_path.display()
    );
    let cfg = starter_config(kind);
    save_connect_config_atomic(home, config_path, &cfg)?;
    println!("Wrote starter connect config to {}", config_path.display());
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
            println!("Generated Ed25519 keypair:");
            println!("private_key: {}", out_key.display());
            if let Some(p) = &out_pub {
                println!("public_key:  {}", p.display());
            }
            println!("public_key_hex: {}", res.public_key_hex);
            println!("tenants.json snippet:\n{}", res.tenants_snippet);
        }
        KeygenCommand::Psk { out, force } => {
            let hex = generate_psk(&out, force)?;
            println!("Generated 32-byte PSK:");
            println!("path: {}", out.display());
            println!("sha256_len: {} hex chars", hex.len());
        }
        KeygenCommand::SelfSigned {
            san,
            out_cert,
            out_key,
            days,
            alg,
            force,
        } => {
            let res = generate_self_signed_cert_multi(
                &san,
                &out_cert,
                &out_key,
                days,
                alg.into(),
                force,
            )?;
            println!("Generated self-signed X.509 v3 certificate:");
            println!("san: {}", res.san);
            if res.sans.len() > 1 {
                println!("sans: {}", res.sans.join(", "));
            }
            println!("cert: {}", out_cert.display());
            println!("key:  {}", out_key.display());
            println!("spki_sha256: {}", res.spki_sha256_hex);
        }
        KeygenCommand::Ca {
            cn,
            out_cert,
            out_key,
            days,
            alg,
            force,
        } => {
            let res = generate_ca_cert(&cn, &out_cert, &out_key, days, alg.into(), force)?;
            println!("Generated private X.509 v3 CA certificate:");
            println!("cn: {}", res.cn);
            println!("cert: {}", out_cert.display());
            println!("key:  {}", out_key.display());
            println!("spki_sha256: {}", res.spki_sha256_hex);
        }
        KeygenCommand::Sign {
            ca_cert,
            ca_key,
            san,
            out_cert,
            out_key,
            days,
            alg,
            client,
            force,
        } => {
            let res = sign_leaf_cert(
                &ca_cert,
                &ca_key,
                &san,
                &out_cert,
                &out_key,
                days,
                alg.into(),
                client,
                force,
            )?;
            println!("Signed X.509 v3 leaf certificate:");
            println!("san: {}", res.san);
            if res.sans.len() > 1 {
                println!("sans: {}", res.sans.join(", "));
            }
            println!("cert: {}", out_cert.display());
            println!("key:  {}", out_key.display());
            println!("spki_sha256: {}", res.spki_sha256_hex);
        }
    }
    Ok(())
}

fn endpoint_cfg_name(ep: &EndpointConfig) -> &str {
    match ep {
        EndpointConfig::Ssh(c) => &c.name,
        EndpointConfig::Tls(c) => &c.name,
        EndpointConfig::Relay(c) => &c.name,
        EndpointConfig::Proxy(c) => &c.name,
        EndpointConfig::Gateway(c) => &c.name,
    }
}

fn ensure_join_target_writable(path: &Path, force: bool) -> Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        ensure!(
            !meta.file_type().is_symlink(),
            "refusing to overwrite symlink {}",
            path.display()
        );
        ensure!(
            !meta.is_dir(),
            "refusing to overwrite directory {}",
            path.display()
        );
        ensure!(
            force,
            "credential file already exists at {} (pass --force to overwrite)",
            path.display()
        );
    }
    Ok(())
}

async fn run_join(
    home: &ReachHome,
    config_path: &Path,
    invite_uri: &str,
    name_override: Option<String>,
    proxy_raw: Option<String>,
    target: Option<SocketAddr>,
    force: bool,
) -> Result<()> {
    let ticket = InviteTicket::decode_uri(invite_uri)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    ensure!(
        ticket.expires_at_unix > now,
        "invite ticket expired at unix timestamp {}",
        ticket.expires_at_unix
    );
    let ep_name = name_override.unwrap_or_else(|| ticket.node_id.clone());
    validate_peer_name(&ep_name).context("invalid endpoint name for join")?;
    validate_invite_node_id(&ep_name).context("endpoint name is not a safe credential filename")?;

    let proxy_cfg = proxy_raw
        .as_deref()
        .map(ProxyConfig::parse)
        .transpose()
        .context("invalid --proxy URI")?;

    // Validate existing config & endpoint name collision BEFORE generating keys or consuming the invite.
    let mut cfg = load_raw_connect_config_or_empty(config_path)?;
    if let Some(colliding) = cfg
        .endpoints
        .iter()
        .map(endpoint_cfg_name)
        .find(|existing| existing.eq_ignore_ascii_case(&ep_name) && *existing != ep_name)
    {
        bail!(
            "endpoint name '{ep_name}' collides case-insensitively with existing endpoint '{colliding}' in {} (would clobber credential files on case-insensitive filesystems)",
            config_path.display()
        );
    }
    let existing_slot = cfg
        .endpoints
        .iter()
        .position(|ep| endpoint_cfg_name(ep) == ep_name);
    if let Some(idx) = existing_slot {
        ensure!(
            force,
            "endpoint '{ep_name}' already exists in {} (pass --force to overwrite)",
            config_path.display()
        );
        ensure!(
            matches!(cfg.endpoints.get(idx), Some(EndpointConfig::Relay(_))),
            "endpoint '{ep_name}' in {} is not a relay endpoint; refusing to overwrite with join --force",
            config_path.display()
        );
    }

    let base_dir = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| home.root());
    let rel_key = PathBuf::from(format!("keys/{ep_name}.key"));
    let rel_pub = PathBuf::from(format!("keys/{ep_name}.pub"));
    let rel_cert = PathBuf::from(format!("certs/{ep_name}.crt"));
    let rel_tls_key = PathBuf::from(format!("certs/{ep_name}.key"));

    let abs_key = base_dir.join(&rel_key);
    let abs_pub = base_dir.join(&rel_pub);
    let abs_cert = base_dir.join(&rel_cert);
    let abs_tls_key = base_dir.join(&rel_tls_key);

    // Pre-validate final credential paths and candidate ConnectConfig BEFORE staging or consuming the remote invite.
    for dst in [&abs_key, &abs_pub, &abs_cert, &abs_tls_key] {
        ensure_join_target_writable(dst, force)?;
    }
    let normalized_sni =
        reach_connect::relay::server::sni::validate_sni_hostname(&ticket.sni_label)
            .context("invalid sni_label in invite ticket")?;
    {
        let mut candidate_cfg = cfg.clone();
        let preview_ep = EndpointConfig::Relay(RelayEndpointConfig {
            name: ep_name.clone(),
            relay_host: ticket.relay_host.clone(),
            relay_port: ticket.relay_port,
            control_sni: ticket.control_sni.clone(),
            node_id: ticket.node_id.clone(),
            sni_label: normalized_sni,
            auth: RelayAuthConfig::Ed25519,
            key_file: rel_key.clone(),
            tls_cert: rel_cert.clone(),
            tls_key: rel_tls_key.clone(),
            mtls: MtlsMode::Off,
            client_ca: None,
            pinned_spki_sha256: Vec::new(),
            transport: ticket.transport,
            relay_spki_sha256: vec![ticket.relay_spki_sha256.clone()],
            relay_ca: None,
            proxy: proxy_raw.clone(),
            target,
            advanced: RelayAdvanced {
                ws_path: ticket.ws_path.clone(),
                ..RelayAdvanced::default()
            },
        });
        if let Some(idx) = existing_slot
            && let Some(slot) = candidate_cfg.endpoints.get_mut(idx)
        {
            *slot = preview_ep;
        } else {
            candidate_cfg.endpoints.push(preview_ep);
        }
        candidate_cfg.validate().with_context(|| {
            format!(
                "existing config {} would fail validation",
                config_path.display()
            )
        })?;
    }

    // Generate credentials into same-directory staged temp files so a failed `join --force`
    // enrollment NEVER clobbers existing live keys or certificates on disk.
    let pid = std::process::id();
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let staged_key = base_dir.join(format!("keys/.{ep_name}.join.{pid}.{nonce}.key"));
    let staged_pub = base_dir.join(format!("keys/.{ep_name}.join.{pid}.{nonce}.pub"));
    let staged_cert = base_dir.join(format!("certs/.{ep_name}.join.{pid}.{nonce}.crt"));
    let staged_tls_key = base_dir.join(format!("certs/.{ep_name}.join.{pid}.{nonce}.key"));

    struct StagedJoinGuard {
        paths: [PathBuf; 4],
        committed: bool,
    }
    impl Drop for StagedJoinGuard {
        fn drop(&mut self) {
            if !self.committed {
                for p in &self.paths {
                    let _ = std::fs::remove_file(p);
                }
            }
        }
    }
    let mut staged_guard = StagedJoinGuard {
        paths: [
            staged_key.clone(),
            staged_pub.clone(),
            staged_cert.clone(),
            staged_tls_key.clone(),
        ],
        committed: false,
    };

    let ed_res = generate_ed25519_keypair(&staged_key, Some(&staged_pub), true)?;
    let cert_res = generate_self_signed_cert_multi(
        std::slice::from_ref(&ticket.sni_label),
        &staged_cert,
        &staged_tls_key,
        DEFAULT_SELF_SIGNED_DAYS,
        KeyAlgorithm::Ed25519,
        true,
    )?;

    let outcome = perform_enrollment(&ticket, proxy_cfg, &ed_res.public_key_hex).await?;

    // Enrollment succeeded on the relay: promote staged credentials with rollback on mid-way failure.
    let promotion_plan = [
        (&staged_key, &abs_key, true),
        (&staged_pub, &abs_pub, false),
        (&staged_cert, &abs_cert, false),
        (&staged_tls_key, &abs_tls_key, true),
    ];
    let backups: [Option<Vec<u8>>; 4] = [
        std::fs::read(&abs_key).ok(),
        std::fs::read(&abs_pub).ok(),
        std::fs::read(&abs_cert).ok(),
        std::fs::read(&abs_tls_key).ok(),
    ];
    for (idx, (staged, dst, _private)) in promotion_plan.iter().enumerate() {
        let step_res = ensure_join_target_writable(dst, true)
            .and_then(|()| rename_with_retry(staged, dst).map_err(anyhow::Error::from))
            .with_context(|| {
                format!(
                    "relay invite was consumed for '{}' but promoting credential to '{}' failed",
                    outcome.node_id,
                    dst.display()
                )
            });
        if let Err(err) = step_res {
            for prev_idx in (0..idx).rev() {
                let (_, prev_dst, prev_priv) = promotion_plan[prev_idx];
                match &backups[prev_idx] {
                    Some(bytes) => {
                        let _ = write_file_atomic(prev_dst, bytes, prev_priv);
                    }
                    None => {
                        let _ = std::fs::remove_file(prev_dst);
                    }
                }
            }
            return Err(err);
        }
    }
    staged_guard.committed = true;
    let new_ep = EndpointConfig::Relay(RelayEndpointConfig {
        name: ep_name.clone(),
        relay_host: ticket.relay_host.clone(),
        relay_port: ticket.relay_port,
        control_sni: ticket.control_sni.clone(),
        node_id: outcome.node_id.clone(),
        sni_label: outcome.sni_label.clone(),
        auth: RelayAuthConfig::Ed25519,
        key_file: rel_key,
        tls_cert: rel_cert,
        tls_key: rel_tls_key,
        mtls: MtlsMode::Off,
        client_ca: None,
        pinned_spki_sha256: Vec::new(),
        transport: ticket.transport,
        relay_spki_sha256: vec![ticket.relay_spki_sha256.clone()],
        relay_ca: None,
        proxy: proxy_raw,
        target,
        advanced: RelayAdvanced {
            ws_path: ticket.ws_path.clone(),
            ..RelayAdvanced::default()
        },
    });
    if let Some(slot) = cfg.endpoints.iter_mut().find(|ep| match ep {
        EndpointConfig::Ssh(c) => c.name == ep_name,
        EndpointConfig::Tls(c) => c.name == ep_name,
        EndpointConfig::Relay(c) => c.name == ep_name,
        EndpointConfig::Proxy(c) => c.name == ep_name,
        EndpointConfig::Gateway(c) => c.name == ep_name,
    }) {
        *slot = new_ep;
    } else {
        cfg.endpoints.push(new_ep);
    }
    save_connect_config_atomic(home, config_path, &cfg).with_context(|| {
        format!(
            "relay invite was already consumed for node '{}' ({}); enrolled credentials were preserved at '{}', '{}', and '{}'",
            outcome.node_id,
            outcome.sni_label,
            abs_key.display(),
            abs_cert.display(),
            abs_tls_key.display()
        )
    })?;

    let peer_ticket = PeerTicket {
        v: PROTOCOL_VERSION,
        name: ep_name.clone(),
        relay_host: ticket.relay_host,
        relay_port: ticket.relay_port,
        sni: outcome.sni_label,
        pinned_spki_sha256: cert_res.spki_sha256_hex.clone(),
    };
    let peer_uri = peer_ticket.encode_uri()?;

    println!(
        "Enrolled node '{}' into relay and updated {}",
        outcome.node_id,
        config_path.display()
    );
    println!("  leaf_spki_sha256: {}", cert_res.spki_sha256_hex);
    println!("  peer_ticket:      {peer_uri}");
    println!("Share the peer_ticket with a caller so they can run:");
    println!("  reach-connect peer add {peer_uri}");

    if is_lock_held(home) {
        if let Err(err) = cmd_reload(home) {
            eprintln!("note: could not auto-reload running daemon: {err}");
        }
    } else {
        println!(
            "Start the tunnel with: reach-connect --home {} serve --background",
            home.root().display()
        );
    }
    Ok(())
}

fn merge_peer_ticket_into_existing(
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
    let mut tls_indices = Vec::new();
    let mut label_match = None;
    let mut host_match = None;
    let mut sni_match = None;
    for (idx, r) in existing.routes.iter().enumerate() {
        if let GatewayRouteConfig::Tls(t) = r {
            tls_indices.push(idx);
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
            if sni_match.is_none()
                && t.sni
                    .as_deref()
                    .is_some_and(|s| s.eq_ignore_ascii_case(&parsed.sni))
            {
                sni_match = Some(idx);
            }
        }
    }
    let matched_idx = label_match
        .or(host_match)
        .or(sni_match)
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
        existing
            .routes
            .push(GatewayRouteConfig::Tls(GatewayTlsRouteConfig {
                host: parsed.relay_host.clone(),
                port: parsed.relay_port,
                sni: Some(parsed.sni.clone()),
                pinned_spki_sha256: vec![parsed.pinned_spki_sha256.clone()],
                label: Some("relay".to_owned()),
                proxy,
                client_cert: None,
                client_key: None,
                connect_timeout_ms: None,
            }));
    }
}

fn run_peer(home: &ReachHome, config_path: &Path, action: PeerCommand) -> Result<()> {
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

fn build_multi_thread_rt() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed to initialize async runtime")
}

fn build_current_thread_rt() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("failed to initialize lightweight async runtime")
}

fn run_cli(args: Args) -> Result<()> {
    // Purely local/sync subcommands skip Tokio runtime initialization completely.
    match args.command {
        Command::Keygen { action } => return run_keygen(action),
        Command::Fingerprint { cert } => {
            let hex = fingerprint_cert_file(&cert)?;
            println!("{hex}");
            return Ok(());
        }
        Command::Dial { proxy, host, port } => {
            let rt = build_current_thread_rt()?;
            return rt.block_on(run_dial(proxy, host, port));
        }
        _ => {}
    }

    let (home, config_path) = ReachHome::resolve(args.home.as_deref(), args.config.as_deref())?;

    match args.command {
        Command::Init { kind, force } => run_init(&home, &config_path, kind, force),
        Command::Check => {
            let cfg = ConnectConfig::load(&config_path)?;
            println!(
                "OK: {} valid ({} endpoint(s), target {})",
                config_path.display(),
                cfg.endpoints.len(),
                cfg.target
            );
            Ok(())
        }
        Command::Stop => cmd_stop(&home),
        Command::Reload => cmd_reload(&home),
        Command::Status => cmd_status(&home),
        Command::Peer { action } => run_peer(&home, &config_path, action),
        Command::Doctor { json } => {
            let rt = build_multi_thread_rt()?;
            rt.block_on(run_doctor(&config_path, json))
        }
        Command::Join {
            invite,
            invite_stdin,
            name,
            proxy,
            target,
            force,
        } => {
            let invite_uri = if invite_stdin || invite.as_deref() == Some("-") {
                use std::io::Read as _;
                let mut buf = Vec::with_capacity(512);
                std::io::stdin()
                    .take(8193)
                    .read_to_end(&mut buf)
                    .context("failed to read invite URI from stdin")?;
                ensure!(
                    buf.len() <= 8192,
                    "invite URI read from stdin exceeds 8192 bytes"
                );
                let text = std::str::from_utf8(&buf)
                    .context("invite URI read from stdin is not valid UTF-8")?
                    .trim()
                    .to_owned();
                ensure!(!text.is_empty(), "no invite URI provided on stdin");
                text
            } else {
                invite
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .context("missing invite URI (pass <INVITE> or --invite-stdin)")?
            };
            let rt = build_multi_thread_rt()?;
            rt.block_on(run_join(
                &home,
                &config_path,
                &invite_uri,
                name,
                proxy,
                target,
                force,
            ))
        }
        Command::Serve {
            background,
            background_child,
        } => {
            if background {
                return cmd_serve_background(&home, &config_path);
            }
            if background_child {
                log_util::init_rotating_log(&home.connect_log_file(), DEFAULT_LOG_MAX_BYTES)?;
                std::panic::set_hook(Box::new(|info| {
                    let payload = if let Some(s) = info.payload().downcast_ref::<&str>() {
                        (*s).to_owned()
                    } else if let Some(s) = info.payload().downcast_ref::<String>() {
                        s.clone()
                    } else {
                        "non-string panic payload".to_owned()
                    };
                    let loc = info
                        .location()
                        .map(|l| format!(" at {}:{}:{}", l.file(), l.line(), l.column()))
                        .unwrap_or_default();
                    log_util::log_error("panic", &format!("daemon panic{loc}: {payload}"));
                }));
            }
            let cfg = match ConnectConfig::load(&config_path) {
                Ok(c) => c,
                Err(err) => {
                    if background_child {
                        log_util::log_error("reach-connect", &format!("{err:#}"));
                    }
                    return Err(err);
                }
            };
            let rt = match build_multi_thread_rt() {
                Ok(rt) => rt,
                Err(err) => {
                    if background_child {
                        log_util::log_error("reach-connect", &format!("{err:#}"));
                    }
                    return Err(err);
                }
            };
            let res = rt.block_on(run_endpoints(cfg, Some(config_path), Some(&home)));
            if let Err(err) = &res
                && background_child
            {
                log_util::log_error("reach-connect", &format!("{err:#}"));
            }
            res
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
            let proxy =
                proxy.or_else(|| std::env::var(PROXY_ENV_VAR).ok().filter(|v| !v.is_empty()));
            let cfg = ConnectConfig {
                target,
                endpoints: vec![EndpointConfig::Ssh(SshEndpointConfig {
                    name,
                    host,
                    hostname,
                    host_key_alias,
                    remote_port,
                    target: Some(target),
                    proxy,
                    port: None,
                    user: None,
                    identity_file: None,
                    remote_bind_addr: None,
                    server_alive_interval: None,
                    server_alive_count_max: None,
                })],
            };
            cfg.validate()?;
            let rt = build_multi_thread_rt()?;
            rt.block_on(run_endpoints(cfg, None, None))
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
            let proxy =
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
                    proxy,
                    client_cert,
                    client_key,
                })],
            };
            cfg.validate()?;
            let rt = build_multi_thread_rt()?;
            rt.block_on(run_endpoints(cfg, None, None))
        }
        Command::Keygen { .. } | Command::Fingerprint { .. } | Command::Dial { .. } => Ok(()),
    }
}

fn main() -> Result<()> {
    let args = Args::parse();
    run_cli(args)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_new_subcommands_and_multi_san_keygen() {
        let a1 = Args::try_parse_from([
            "reach-connect",
            "keygen",
            "self-signed",
            "--san",
            "10.144.0.5",
            "--san",
            "node.lan",
            "--alg",
            "ecdsa-p256",
            "--out-cert",
            "a.crt",
            "--out-key",
            "a.key",
        ])
        .unwrap();
        assert!(matches!(
            a1.command,
            Command::Keygen {
                action: KeygenCommand::SelfSigned { .. }
            }
        ));

        let a2 = Args::try_parse_from(["reach-connect", "reload"]).unwrap();
        assert!(matches!(a2.command, Command::Reload));

        let a3 = Args::try_parse_from(["reach-connect", "serve", "--background-child"]).unwrap();
        assert!(matches!(
            a3.command,
            Command::Serve {
                background: false,
                background_child: true
            }
        ));
    }

    #[test]
    fn peer_add_list_remove_roundtrip() {
        let dir =
            std::env::temp_dir().join(format!("reach-connect-peer-cli-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let home = ReachHome::new(dir.clone());
        let cfg_path = home.connect_config_file();

        let ticket = PeerTicket {
            v: PROTOCOL_VERSION,
            name: "alice".to_owned(),
            relay_host: "relay.example.com".to_owned(),
            relay_port: 443,
            sni: "alice.reach.internal".to_owned(),
            pinned_spki_sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                .to_owned(),
        };
        let uri = ticket.encode_uri().unwrap();

        run_peer(
            &home,
            &cfg_path,
            PeerCommand::Add {
                ticket: uri,
                name: None,
                gateway: "gateway".to_owned(),
                listen: "127.0.0.1:42400".parse().unwrap(),
                proxy: None,
                token_file: None,
                read_only_token_file: None,
                policy: None,
            },
        )
        .unwrap();

        let loaded = ConnectConfig::load(&cfg_path).unwrap();
        assert_eq!(loaded.endpoints.len(), 1);
        match &loaded.endpoints[0] {
            EndpointConfig::Gateway(gw) => {
                assert_eq!(gw.peers.len(), 1);
                assert_eq!(gw.peers[0].name, "alice");
            }
            other => panic!("expected gateway, got {other:?}"),
        }

        // Case-insensitive peer collision (`ALICE` vs existing `alice`) must fail closed.
        let collide_err = run_peer(
            &home,
            &cfg_path,
            PeerCommand::Add {
                ticket: ticket.encode_uri().unwrap(),
                name: Some("ALICE".to_owned()),
                gateway: "gateway".to_owned(),
                listen: "127.0.0.1:42400".parse().unwrap(),
                proxy: None,
                token_file: None,
                read_only_token_file: None,
                policy: None,
            },
        )
        .expect_err("case-insensitive peer name collision must be rejected");
        assert!(
            format!("{collide_err:#}").contains("collides case-insensitively"),
            "unexpected error: {collide_err:#}"
        );

        run_peer(&home, &cfg_path, PeerCommand::List).unwrap();
        run_peer(
            &home,
            &cfg_path,
            PeerCommand::Remove {
                name: "alice".to_owned(),
                gateway: "gateway".to_owned(),
            },
        )
        .unwrap();

        let loaded2 = ConnectConfig::load(&cfg_path).unwrap();
        match &loaded2.endpoints[0] {
            EndpointConfig::Gateway(gw) => assert!(gw.peers.is_empty()),
            other => panic!("expected gateway, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_init_writes_valid_configs_for_all_kinds_and_respects_force() {
        let dir = std::env::temp_dir().join(format!("reach-connect-init-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let home = ReachHome::new(dir.clone());
        let cfg_path = home.connect_config_file();
        for kind in [
            InitKind::Ssh,
            InitKind::Tls,
            InitKind::Relay,
            InitKind::Proxy,
            InitKind::Gateway,
        ] {
            let _ = std::fs::remove_file(&cfg_path);
            run_init(&home, &cfg_path, kind, false).unwrap();
            let loaded = ConnectConfig::load(&cfg_path).unwrap();
            assert_eq!(loaded.endpoints.len(), 1);
            assert!(run_init(&home, &cfg_path, kind, false).is_err());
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

    #[tokio::test]
    async fn join_force_failure_preserves_existing_credentials_and_rejects_reserved_names() {
        let dir =
            std::env::temp_dir().join(format!("reach-connect-join-stage-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let home = ReachHome::new(dir.clone());
        let cfg_path = home.connect_config_file();
        let keys_dir = dir.join("keys");
        let certs_dir = dir.join("certs");
        std::fs::create_dir_all(&keys_dir).unwrap();
        std::fs::create_dir_all(&certs_dir).unwrap();

        let live_key = keys_dir.join("alice.key");
        let live_pub = keys_dir.join("alice.pub");
        let live_cert = certs_dir.join("alice.crt");
        let live_tls_key = certs_dir.join("alice.key");
        std::fs::write(&live_key, b"OLD_AUTH_KEY").unwrap();
        std::fs::write(&live_pub, b"OLD_AUTH_PUB").unwrap();
        std::fs::write(&live_cert, b"OLD_TLS_CERT").unwrap();
        std::fs::write(&live_tls_key, b"OLD_TLS_KEY").unwrap();

        // Reserve and immediately release a loopback port so enrollment deterministically fails.
        let closed_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = closed_listener.local_addr().unwrap().port();
        drop(closed_listener);

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let ticket = InviteTicket {
            v: PROTOCOL_VERSION,
            relay_host: "127.0.0.1".to_owned(),
            relay_port: closed_port,
            control_sni: "ctrl.relay.test".to_owned(),
            relay_spki_sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                .to_owned(),
            transport: RelayTransport::Wss,
            ws_path: "/_reach_relay/ws".to_owned(),
            node_id: "alice".to_owned(),
            sni_label: "alice.reach.internal".to_owned(),
            invite_token: "deadbeef".to_owned(),
            expires_at_unix: now + 300,
        };
        let uri = ticket.encode_uri().unwrap();

        // 1. Windows reserved device names & trailing dot must be rejected before any I/O.
        for bad_name in ["NUL", "con", "COM1", "alice."] {
            let err = run_join(
                &home,
                &cfg_path,
                &uri,
                Some(bad_name.to_owned()),
                None,
                None,
                true,
            )
            .await
            .expect_err("reserved/unsafe join name must fail");
            assert!(
                !format!("{err:#}").is_empty(),
                "expected clear error for {bad_name}"
            );
        }

        // 2. Failed `join --force` must NOT clobber existing live credentials or leave temp files.
        let err = run_join(&home, &cfg_path, &uri, None, None, None, true)
            .await
            .expect_err("enrollment against closed port must fail");
        assert!(!format!("{err:#}").is_empty());
        assert_eq!(std::fs::read(&live_key).unwrap(), b"OLD_AUTH_KEY");
        assert_eq!(std::fs::read(&live_pub).unwrap(), b"OLD_AUTH_PUB");
        assert_eq!(std::fs::read(&live_cert).unwrap(), b"OLD_TLS_CERT");
        assert_eq!(std::fs::read(&live_tls_key).unwrap(), b"OLD_TLS_KEY");
        for entry in std::fs::read_dir(&keys_dir).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            assert!(!name.contains(".join."), "leftover staged key file: {name}");
        }
        for entry in std::fs::read_dir(&certs_dir).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            assert!(
                !name.contains(".join."),
                "leftover staged cert file: {name}"
            );
        }

        // 3. Case-insensitive endpoint collision (`Alice` already configured vs `alice` join --force)
        // must fail closed BEFORE touching Alice's live credentials on case-insensitive filesystems!
        let existing_cfg = ConnectConfig {
            target: DEFAULT_TARGET,
            endpoints: vec![EndpointConfig::Ssh(SshEndpointConfig {
                name: "Alice".to_owned(),
                host: "vps".to_owned(),
                hostname: "203.0.113.1".to_owned(),
                host_key_alias: "vps-key".to_owned(),
                remote_port: 18080,
                target: None,
                proxy: None,
                port: None,
                user: None,
                identity_file: None,
                remote_bind_addr: None,
                server_alive_interval: None,
                server_alive_count_max: None,
            })],
        };
        save_connect_config_atomic(&home, &cfg_path, &existing_cfg).unwrap();
        let collide_err = run_join(&home, &cfg_path, &uri, None, None, None, true)
            .await
            .expect_err("case-insensitive join --force collision must fail closed");
        assert!(
            format!("{collide_err:#}").contains("collides case-insensitively"),
            "unexpected error: {collide_err:#}"
        );
        assert_eq!(std::fs::read(&live_key).unwrap(), b"OLD_AUTH_KEY");

        // 4. Exact-name non-Relay endpoint ('alice' is an Ssh endpoint) must ALSO be refused under --force!
        let same_name_ssh_cfg = ConnectConfig {
            target: DEFAULT_TARGET,
            endpoints: vec![EndpointConfig::Ssh(SshEndpointConfig {
                name: "alice".to_owned(),
                host: "vps".to_owned(),
                hostname: "203.0.113.1".to_owned(),
                host_key_alias: "vps-key".to_owned(),
                remote_port: 18080,
                target: None,
                proxy: None,
                port: None,
                user: None,
                identity_file: None,
                remote_bind_addr: None,
                server_alive_interval: None,
                server_alive_count_max: None,
            })],
        };
        save_connect_config_atomic(&home, &cfg_path, &same_name_ssh_cfg).unwrap();
        let non_relay_err = run_join(&home, &cfg_path, &uri, None, None, None, true)
            .await
            .expect_err("join --force must not clobber a non-Relay endpoint");
        assert!(
            format!("{non_relay_err:#}").contains("not a relay endpoint"),
            "unexpected error: {non_relay_err:#}"
        );
        assert_eq!(std::fs::read(&live_key).unwrap(), b"OLD_AUTH_KEY");

        // 5. PeerCommand::Remove matches gateway and peer names case-insensitively.
        let gw_cfg_path = dir.join("peer-remove.json");
        let pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let p_ticket = PeerTicket {
            v: PROTOCOL_VERSION,
            name: "FriendBox".to_owned(),
            relay_host: "relay.example.com".to_owned(),
            relay_port: 443,
            sni: "friend.reach.internal".to_owned(),
            pinned_spki_sha256: pin.to_owned(),
        }
        .encode_uri()
        .unwrap();
        run_peer(
            &home,
            &gw_cfg_path,
            PeerCommand::Add {
                ticket: p_ticket,
                name: None,
                gateway: "MainGateway".to_owned(),
                listen: "127.0.0.1:42400".parse().unwrap(),
                proxy: None,
                token_file: None,
                read_only_token_file: None,
                policy: None,
            },
        )
        .unwrap();

        // Set default_peer (different case), description, Token Broker config, and multi-route on FriendBox,
        // then verify `peer add` preserves non-ticket fields & routes while updating rotated pin,
        // and `peer remove` clears `default_peer` without breaking validation!
        let gw_tok = dir.join("gw.token");
        let ro_tok = dir.join("friend-ro.token");
        std::fs::write(&gw_tok, "gw-secret-123\n").unwrap();
        std::fs::write(&ro_tok, "ro-secret-456\n").unwrap();
        let mut seeded = load_raw_connect_config_or_empty(&gw_cfg_path).unwrap();
        if let EndpointConfig::Gateway(gw) = &mut seeded.endpoints[0] {
            gw.default_peer = Some("FRIENDBOX".to_owned());
            gw.auth_token_file = Some(gw_tok);
            let p = &mut gw.peers[0];
            p.description = Some("friend workstation".to_owned());
            p.relay_host = None;
            p.relay_port = None;
            p.routes = vec![
                reach_connect::config::GatewayRouteConfig::Local(
                    reach_connect::config::GatewayLocalRouteConfig {
                        target: "127.0.0.1:42373".parse().unwrap(),
                        label: Some("local".to_owned()),
                        connect_timeout_ms: Some(500),
                    },
                ),
                reach_connect::config::GatewayRouteConfig::Tls(GatewayTlsRouteConfig {
                    host: "relay.example.com".to_owned(),
                    port: 443,
                    sni: Some("friend.reach.internal".to_owned()),
                    pinned_spki_sha256: vec![pin.to_owned()],
                    label: Some("relay".to_owned()),
                    proxy: None,
                    client_cert: None,
                    client_key: None,
                    connect_timeout_ms: None,
                }),
            ];
            p.read_only_token_file = Some(ro_tok.clone());
            p.policy = NodePolicy::ReadOnly;
        }
        save_connect_config_atomic(&home, &gw_cfg_path, &seeded).unwrap();

        let new_pin = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
        let rotated_ticket = PeerTicket {
            v: PROTOCOL_VERSION,
            name: "FriendBox".to_owned(),
            relay_host: "relay2.example.com".to_owned(),
            relay_port: 8443,
            sni: "friend.reach.internal".to_owned(),
            pinned_spki_sha256: new_pin.to_owned(),
        }
        .encode_uri()
        .unwrap();
        run_peer(
            &home,
            &gw_cfg_path,
            PeerCommand::Add {
                ticket: rotated_ticket,
                name: None,
                gateway: "MainGateway".to_owned(),
                listen: "127.0.0.1:42400".parse().unwrap(),
                proxy: Some("socks5://127.0.0.1:1080".to_owned()),
                token_file: None,
                read_only_token_file: None,
                policy: None,
            },
        )
        .unwrap();

        let after_update = ConnectConfig::load(&gw_cfg_path).unwrap();
        match &after_update.endpoints[0] {
            EndpointConfig::Gateway(gw) => {
                let p = &gw.peers[0];
                assert_eq!(p.description.as_deref(), Some("friend workstation"));
                assert_eq!(p.policy, NodePolicy::ReadOnly);
                assert_eq!(p.read_only_token_file.as_deref(), Some(ro_tok.as_path()));
                assert_eq!(
                    p.proxy, None,
                    "multi-route --proxy must target relay route only"
                );
                assert_eq!(p.routes.len(), 2, "local + relay routes must be preserved");
                match &p.routes[1] {
                    GatewayRouteConfig::Tls(t) => {
                        assert_eq!(t.host, "relay2.example.com");
                        assert_eq!(t.port, 8443);
                        assert_eq!(t.pinned_spki_sha256, vec![new_pin.to_owned()]);
                        assert_eq!(t.proxy.as_deref(), Some("socks5://127.0.0.1:1080"));
                    }
                    other => panic!("expected Tls route, got {other:?}"),
                }
            }
            other => panic!("expected gateway endpoint, got {other:?}"),
        }

        run_peer(
            &home,
            &gw_cfg_path,
            PeerCommand::Remove {
                name: "friendbox".to_owned(),
                gateway: "maingateway".to_owned(),
            },
        )
        .unwrap();
        let after_rm = ConnectConfig::load(&gw_cfg_path).unwrap();
        match &after_rm.endpoints[0] {
            EndpointConfig::Gateway(gw) => {
                assert!(gw.peers.is_empty());
                assert_eq!(gw.default_peer, None, "removing default_peer must clear it");
            }
            other => panic!("expected gateway endpoint, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}

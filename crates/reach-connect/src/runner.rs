//! Multi-endpoint supervisor (`run_endpoints`), signal handling, and `__dial` helper.

use anyhow::{Context, Result};
use reach_connect::{
    config::{ConnectConfig, EndpointConfig},
    daemon::PidFileGuard,
    dialer::{Dialer, OutboundDialer, ProxyConfig},
    forward::copy_split_stdio,
    relay::{
        host::run_relay_host,
        load_certs_and_key,
        proto::{AuthAlgorithm, HostAuthKey},
        proxy::run_proxy_client_on_listener,
    },
    ssh::{PROXY_ENV_VAR, run_ssh_tunnel},
    status_file::{StatusRegistry, spawn_status_writer, write_status_snapshot_atomic},
    tls::{
        listener::{prepare_tls_endpoint, run_prepared_tls_endpoint},
        server::TlsStreamAcceptor,
    },
};
use std::{path::PathBuf, sync::Arc};
use tokio_util::sync::CancellationToken;

pub(crate) async fn wait_for_shutdown_signal() {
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

pub(crate) async fn run_endpoints(
    cfg: ConnectConfig,
    status_file_override: Option<PathBuf>,
    pid_file: Option<PathBuf>,
) -> Result<()> {
    let stop = CancellationToken::new();
    let status_file = status_file_override.or_else(|| cfg.status_file.clone());
    let mut registry = StatusRegistry::new(cfg.target.to_string());

    let mut ssh_endpoints = Vec::new();
    let mut prepared_tls = Vec::new();
    let mut prepared_relay = Vec::new();
    let mut prepared_proxy = Vec::new();

    // Prepare all endpoints before spawning so cert/key/auth/bind errors fail fast.
    for ep in cfg.endpoints {
        match ep {
            EndpointConfig::Ssh(ssh) => {
                let st = registry.register("ssh", ssh.name.clone());
                ssh_endpoints.push((ssh, st));
            }
            EndpointConfig::Tls(tls) => {
                let name = tls.name.clone();
                let prepared = prepare_tls_endpoint(
                    tls.to_server_config(),
                    tls.to_listener_config(cfg.target),
                )
                .with_context(|| format!("failed to initialize TLS endpoint '{name}'"))?;
                let st = registry.register("tls", name);
                prepared_tls.push((prepared, st));
            }
            EndpointConfig::Relay(relay) => {
                let name = relay.name.clone();
                let relay_cfg = relay.to_relay_host_config(cfg.target)?;
                let _ = HostAuthKey::load(relay_cfg.auth_alg, &relay_cfg.key_file)
                    .with_context(|| format!("failed to load relay auth key for '{name}'"))?;
                let acceptor = Arc::new(
                    TlsStreamAcceptor::new(relay.to_server_config())
                        .with_context(|| format!("failed to initialize relay TLS for '{name}'"))?,
                );
                let st = registry.register("relay", name);
                prepared_relay.push((relay_cfg, acceptor, st));
            }
            EndpointConfig::Proxy(proxy) => {
                let name = proxy.name.clone();
                let proxy_cfg = proxy.to_proxy_client_config()?;
                if let (Some(c), Some(k)) = (&proxy_cfg.client_cert, &proxy_cfg.client_key) {
                    let _ = load_certs_and_key(c, k).with_context(|| {
                        format!("failed to load proxy mTLS client cert/key for '{name}'")
                    })?;
                }
                let listener = tokio::net::TcpListener::bind(proxy_cfg.listen)
                    .await
                    .with_context(|| {
                        format!(
                            "failed to bind proxy endpoint '{name}' on {}",
                            proxy_cfg.listen
                        )
                    })?;
                let st = registry.register("proxy", name);
                prepared_proxy.push((listener, proxy_cfg, st));
            }
        }
    }

    let _pid_guard = match &pid_file {
        Some(path) => Some(PidFileGuard::acquire(path.clone())?),
        None => None,
    };

    #[cfg(windows)]
    let shutdown_watcher = pid_file.as_ref().map(|path| {
        let dir = reach_connect::daemon::pid_dir_for(path);
        reach_connect::daemon::spawn_shutdown_req_watcher(dir, std::process::id(), stop.clone())
    });

    let registry = Arc::new(registry);
    let status_writer = status_file
        .clone()
        .map(|path| spawn_status_writer(path, Arc::clone(&registry), stop.clone()));

    let mut handles = Vec::new();
    for (ssh, status) in ssh_endpoints {
        let ep_stop = stop.clone();
        let target = cfg.target;
        handles.push(tokio::spawn(async move {
            run_ssh_tunnel(ssh, target, ep_stop, status).await;
        }));
    }
    for ((listener, acceptor, listener_cfg), status) in prepared_tls {
        let ep_stop = stop.clone();
        handles.push(tokio::spawn(async move {
            run_prepared_tls_endpoint(listener, acceptor, listener_cfg, ep_stop, status).await;
        }));
    }
    for (relay_cfg, acceptor, status) in prepared_relay {
        let reloader_stop = stop.clone();
        handles.push(acceptor.spawn_reloader(reloader_stop));
        let ep_stop = stop.clone();
        handles.push(tokio::spawn(async move {
            if let Err(err) = run_relay_host(relay_cfg, acceptor, ep_stop, status.clone()).await {
                status.set("stopped", Some(err.to_string()), false);
            }
        }));
    }
    for (listener, proxy_cfg, status) in prepared_proxy {
        let ep_stop = stop.clone();
        handles.push(tokio::spawn(async move {
            status.set("connected", None, false);
            if let Err(err) = run_proxy_client_on_listener(listener, proxy_cfg, ep_stop).await {
                status.set("stopped", Some(err.to_string()), false);
            } else {
                status.set("stopped", None, false);
            }
        }));
    }

    tokio::select! {
        _ = wait_for_shutdown_signal() => {}
        _ = stop.cancelled() => {}
    }
    stop.cancel();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    for handle in handles {
        let _ = tokio::time::timeout_at(deadline, handle).await;
    }
    #[cfg(windows)]
    if let Some(watcher) = shutdown_watcher {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), watcher).await;
    }
    if let Some(writer) = status_writer {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), writer).await;
    }
    if let Some(path) = status_file {
        let final_snap = registry.snapshot(true);
        let _ =
            tokio::task::spawn_blocking(move || write_status_snapshot_atomic(&path, &final_snap))
                .await;
    }
    Ok(())
}

pub(crate) async fn run_dial(proxy_arg: Option<String>, host: String, port: u16) -> Result<()> {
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

pub(crate) fn parse_auth_algorithm(raw: &str) -> Result<AuthAlgorithm> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ed25519" => Ok(AuthAlgorithm::Ed25519),
        "hmac-sha256" | "hmac" | "psk" => Ok(AuthAlgorithm::HmacSha256),
        other => anyhow::bail!(
            "unsupported auth algorithm '{other}' (expected 'ed25519' or 'hmac-sha256')"
        ),
    }
}

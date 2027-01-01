//! Multi-endpoint supervisor (`run_endpoints`) with incremental `connect.json` diff hot-reload,
//! cross-platform reload signaling, persisted relay epochs, and `__dial` helper.

use anyhow::{Context, Result};
use reach_connect::{
    config::{ConnectConfig, EndpointConfig},
    daemon::{DaemonLockGuard, spawn_reload_req_watcher},
    dialer::{Dialer, OutboundDialer, ProxyConfig},
    forward::copy_split_stdio,
    home::ReachHome,
    log_util,
    net_util::wait_for_shutdown_signal,
    relay::{
        epoch_store::EpochStore,
        gateway::{
            DEFAULT_GATEWAY_MAX_CONNECTIONS, GatewayPeerTable, run_gateway_on_listener_with_table,
        },
        host::run_relay_host_with_epoch_store,
        load_certs_and_key,
        proto::HostAuthKey,
        proxy::{DEFAULT_PROXY_MAX_CONNECTIONS, run_proxy_client_on_listener_with_status},
    },
    ssh::{PROXY_ENV_VAR, run_ssh_tunnel},
    status::ConnectStatus,
    status_file::{StatusRegistry, spawn_status_writer, write_status_snapshot_atomic},
    tls::{
        listener::{bind_dual_stack_listener, run_prepared_tls_endpoint_with_trigger},
        server::TlsStreamAcceptor,
    },
};
use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{sync::Notify, task::JoinHandle};
use tokio_util::sync::CancellationToken;

const ENDPOINT_STOP_DRAIN: Duration = Duration::from_secs(6);

struct RunningEndpoint {
    config: EndpointConfig,
    effective_target: Option<SocketAddr>,
    stop: CancellationToken,
    tasks: Vec<JoinHandle<()>>,
    tls_reload_trigger: Option<Arc<Notify>>,
    gateway_table: Option<GatewayPeerTable>,
}

enum PreparedEndpoint {
    Ssh {
        name: String,
        cfg: reach_connect::config::SshEndpointConfig,
        target: SocketAddr,
        ep_cfg: EndpointConfig,
    },
    Tls {
        name: String,
        prepared: (
            tokio::net::TcpListener,
            Arc<TlsStreamAcceptor>,
            reach_connect::tls::listener::TlsListenerConfig,
        ),
        target: SocketAddr,
        ep_cfg: EndpointConfig,
    },
    Relay {
        name: String,
        relay_cfg: reach_connect::relay::host::RelayHostConfig,
        acceptor: Arc<TlsStreamAcceptor>,
        target: SocketAddr,
        ep_cfg: EndpointConfig,
    },
    Proxy {
        name: String,
        listener: tokio::net::TcpListener,
        proxy_cfg: reach_connect::relay::proxy::ProxyClientConfig,
        ep_cfg: EndpointConfig,
    },
    Gateway {
        name: String,
        listener: tokio::net::TcpListener,
        table: GatewayPeerTable,
        ep_cfg: EndpointConfig,
    },
}

fn endpoint_name(ep: &EndpointConfig) -> &str {
    match ep {
        EndpointConfig::Ssh(c) => &c.name,
        EndpointConfig::Tls(c) => &c.name,
        EndpointConfig::Relay(c) => &c.name,
        EndpointConfig::Proxy(c) => &c.name,
        EndpointConfig::Gateway(c) => &c.name,
    }
}

fn effective_endpoint_target(
    ep: &EndpointConfig,
    default_target: SocketAddr,
) -> Option<SocketAddr> {
    match ep {
        EndpointConfig::Ssh(c) => Some(c.effective_target(default_target)),
        EndpointConfig::Tls(c) => Some(c.effective_target(default_target)),
        EndpointConfig::Relay(c) => Some(c.effective_target(default_target)),
        EndpointConfig::Proxy(_) | EndpointConfig::Gateway(_) => None,
    }
}

enum ValidatedEndpoint {
    Ssh {
        name: String,
        cfg: reach_connect::config::SshEndpointConfig,
        target: SocketAddr,
        ep_cfg: EndpointConfig,
    },
    Tls {
        name: String,
        acceptor: Arc<TlsStreamAcceptor>,
        listener_cfg: reach_connect::tls::listener::TlsListenerConfig,
        target: SocketAddr,
        ep_cfg: EndpointConfig,
    },
    Relay {
        name: String,
        relay_cfg: reach_connect::relay::host::RelayHostConfig,
        acceptor: Arc<TlsStreamAcceptor>,
        target: SocketAddr,
        ep_cfg: EndpointConfig,
    },
    Proxy {
        name: String,
        proxy_cfg: reach_connect::relay::proxy::ProxyClientConfig,
        ep_cfg: EndpointConfig,
    },
    Gateway {
        name: String,
        listen: SocketAddr,
        table: GatewayPeerTable,
        ep_cfg: EndpointConfig,
    },
}

fn prevalidate_endpoint_sync(
    ep: EndpointConfig,
    default_target: SocketAddr,
    fleet_key_file: Option<PathBuf>,
) -> Result<ValidatedEndpoint> {
    match ep.clone() {
        EndpointConfig::Ssh(ssh) => {
            let target = ssh.effective_target(default_target);
            Ok(ValidatedEndpoint::Ssh {
                name: ssh.name.clone(),
                cfg: ssh,
                target,
                ep_cfg: ep,
            })
        }
        EndpointConfig::Tls(tls) => {
            let name = tls.name.clone();
            let target = tls.effective_target(default_target);
            let server_cfg = tls.to_server_config();
            let listener_cfg = tls.to_listener_config(default_target);
            server_cfg
                .validate()
                .with_context(|| format!("invalid TLS server config for '{name}'"))?;
            listener_cfg
                .validate()
                .with_context(|| format!("invalid TLS listener config for '{name}'"))?;
            let acceptor = Arc::new(
                TlsStreamAcceptor::new(server_cfg)
                    .with_context(|| format!("failed to initialize TLS endpoint '{name}'"))?,
            );
            Ok(ValidatedEndpoint::Tls {
                name,
                acceptor,
                listener_cfg,
                target,
                ep_cfg: ep,
            })
        }
        EndpointConfig::Relay(relay) => {
            let name = relay.name.clone();
            let target = relay.effective_target(default_target);
            let relay_cfg = relay.to_relay_host_config(default_target)?;
            let _ = HostAuthKey::load(relay_cfg.auth_alg, &relay_cfg.key_file)
                .with_context(|| format!("failed to load relay auth key for '{name}'"))?;
            let acceptor = Arc::new(
                TlsStreamAcceptor::new(relay.to_server_config())
                    .with_context(|| format!("failed to initialize relay TLS for '{name}'"))?,
            );
            Ok(ValidatedEndpoint::Relay {
                name,
                relay_cfg,
                acceptor,
                target,
                ep_cfg: ep,
            })
        }
        EndpointConfig::Proxy(proxy) => {
            let name = proxy.name.clone();
            let proxy_cfg = proxy.to_proxy_client_config()?;
            if let (Some(c), Some(k)) = (&proxy_cfg.client_cert, &proxy_cfg.client_key) {
                let _ = load_certs_and_key(c, k).with_context(|| {
                    format!("failed to load proxy mTLS client cert/key for '{name}'")
                })?;
            }
            Ok(ValidatedEndpoint::Proxy {
                name,
                proxy_cfg,
                ep_cfg: ep,
            })
        }
        EndpointConfig::Gateway(gw) => {
            let name = gw.name.clone();
            let gw_cfg = gw.to_gateway_config_with_fleet_key(fleet_key_file)?;
            anyhow::ensure!(
                gw_cfg.listen.ip().is_loopback(),
                "gateway endpoint '{name}' listen ({}) must be a loopback address",
                gw_cfg.listen
            );
            let table = GatewayPeerTable::from_config(&gw_cfg)
                .with_context(|| format!("failed to initialize gateway peers for '{name}'"))?;
            Ok(ValidatedEndpoint::Gateway {
                name,
                listen: gw_cfg.listen,
                table,
                ep_cfg: ep,
            })
        }
    }
}

async fn prevalidate_endpoint(
    ep: EndpointConfig,
    default_target: SocketAddr,
    fleet_key_file: Option<PathBuf>,
) -> Result<ValidatedEndpoint> {
    tokio::task::spawn_blocking(move || {
        prevalidate_endpoint_sync(ep, default_target, fleet_key_file)
    })
    .await
    .context("endpoint validation task panicked")?
}

async fn bind_validated_endpoint(validated: ValidatedEndpoint) -> Result<PreparedEndpoint> {
    match validated {
        ValidatedEndpoint::Ssh {
            name,
            cfg,
            target,
            ep_cfg,
        } => Ok(PreparedEndpoint::Ssh {
            name,
            cfg,
            target,
            ep_cfg,
        }),
        ValidatedEndpoint::Tls {
            name,
            acceptor,
            listener_cfg,
            target,
            ep_cfg,
        } => {
            let listener = bind_dual_stack_listener(listener_cfg.listen, listener_cfg.ipv6_only)
                .with_context(|| {
                    format!(
                        "failed to bind TLS endpoint '{name}' on {}",
                        listener_cfg.listen
                    )
                })?;
            Ok(PreparedEndpoint::Tls {
                name,
                prepared: (listener, acceptor, listener_cfg),
                target,
                ep_cfg,
            })
        }
        ValidatedEndpoint::Relay {
            name,
            relay_cfg,
            acceptor,
            target,
            ep_cfg,
        } => Ok(PreparedEndpoint::Relay {
            name,
            relay_cfg,
            acceptor,
            target,
            ep_cfg,
        }),
        ValidatedEndpoint::Proxy {
            name,
            proxy_cfg,
            ep_cfg,
        } => {
            let listener = tokio::net::TcpListener::bind(proxy_cfg.listen)
                .await
                .with_context(|| {
                    format!(
                        "failed to bind proxy endpoint '{name}' on {}",
                        proxy_cfg.listen
                    )
                })?;
            Ok(PreparedEndpoint::Proxy {
                name,
                listener,
                proxy_cfg,
                ep_cfg,
            })
        }
        ValidatedEndpoint::Gateway {
            name,
            listen,
            table,
            ep_cfg,
        } => {
            let listener = tokio::net::TcpListener::bind(listen)
                .await
                .with_context(|| format!("failed to bind gateway endpoint '{name}' on {listen}"))?;
            Ok(PreparedEndpoint::Gateway {
                name,
                listener,
                table,
                ep_cfg,
            })
        }
    }
}

async fn prepare_endpoint(
    ep: EndpointConfig,
    default_target: SocketAddr,
    fleet_key_file: Option<PathBuf>,
) -> Result<PreparedEndpoint> {
    let validated = prevalidate_endpoint(ep, default_target, fleet_key_file).await?;
    bind_validated_endpoint(validated).await
}

fn spawn_prepared_endpoint(
    prepared: PreparedEndpoint,
    registry: &StatusRegistry,
    epoch_store: Option<Arc<EpochStore>>,
    parent_stop: &CancellationToken,
) -> (String, RunningEndpoint) {
    let ep_stop = parent_stop.child_token();
    match prepared {
        PreparedEndpoint::Ssh {
            name,
            cfg,
            target,
            ep_cfg,
        } => {
            let status: ConnectStatus = registry.register("ssh", name.clone());
            let stop_task = ep_stop.clone();
            let handle = tokio::spawn(async move {
                run_ssh_tunnel(cfg, target, stop_task, status).await;
            });
            (
                name,
                RunningEndpoint {
                    config: ep_cfg,
                    effective_target: Some(target),
                    stop: ep_stop,
                    tasks: vec![handle],
                    tls_reload_trigger: None,
                    gateway_table: None,
                },
            )
        }
        PreparedEndpoint::Tls {
            name,
            prepared: (listener, acceptor, listener_cfg),
            target,
            ep_cfg,
        } => {
            let status = registry.register("tls", name.clone());
            let reload_trigger = Arc::new(Notify::new());
            let trigger_clone = Arc::clone(&reload_trigger);
            let stop_task = ep_stop.clone();
            let handle = tokio::spawn(async move {
                run_prepared_tls_endpoint_with_trigger(
                    listener,
                    acceptor,
                    listener_cfg,
                    Some(trigger_clone),
                    stop_task,
                    status,
                )
                .await;
            });
            (
                name,
                RunningEndpoint {
                    config: ep_cfg,
                    effective_target: Some(target),
                    stop: ep_stop,
                    tasks: vec![handle],
                    tls_reload_trigger: Some(reload_trigger),
                    gateway_table: None,
                },
            )
        }
        PreparedEndpoint::Relay {
            name,
            relay_cfg,
            acceptor,
            target,
            ep_cfg,
        } => {
            let status = registry.register("relay", name.clone());
            status.set_cert_expires_at(acceptor.leaf_cert_not_after_unix());
            let reload_trigger = Arc::new(Notify::new());
            let reloader_handle = acceptor.spawn_reloader_with_trigger_and_status(
                acceptor.reload_poll_interval(),
                Some(Arc::clone(&reload_trigger)),
                Some(status.clone()),
                ep_stop.clone(),
            );
            let stop_task = ep_stop.clone();
            let host_handle = tokio::spawn(async move {
                if let Err(err) = run_relay_host_with_epoch_store(
                    relay_cfg,
                    acceptor,
                    epoch_store,
                    stop_task,
                    status.clone(),
                )
                .await
                {
                    status.set("stopped", Some(err.to_string()), false);
                }
            });
            (
                name,
                RunningEndpoint {
                    config: ep_cfg,
                    effective_target: Some(target),
                    stop: ep_stop,
                    tasks: vec![reloader_handle, host_handle],
                    tls_reload_trigger: Some(reload_trigger),
                    gateway_table: None,
                },
            )
        }
        PreparedEndpoint::Proxy {
            name,
            listener,
            proxy_cfg,
            ep_cfg,
        } => {
            let status = registry.register("proxy", name.clone());
            let stop_task = ep_stop.clone();
            let handle = tokio::spawn(async move {
                if let Err(err) = run_proxy_client_on_listener_with_status(
                    listener,
                    proxy_cfg,
                    DEFAULT_PROXY_MAX_CONNECTIONS,
                    Some(status.clone()),
                    stop_task,
                )
                .await
                {
                    status.set("stopped", Some(err.to_string()), false);
                }
            });
            (
                name,
                RunningEndpoint {
                    config: ep_cfg,
                    effective_target: None,
                    stop: ep_stop,
                    tasks: vec![handle],
                    tls_reload_trigger: None,
                    gateway_table: None,
                },
            )
        }
        PreparedEndpoint::Gateway {
            name,
            listener,
            table,
            ep_cfg,
        } => {
            let status = registry.register("gateway", name.clone());
            let stop_task = ep_stop.clone();
            let table_run = table.clone();
            let handle = tokio::spawn(async move {
                if let Err(err) = run_gateway_on_listener_with_table(
                    listener,
                    table_run,
                    DEFAULT_GATEWAY_MAX_CONNECTIONS,
                    Some(status.clone()),
                    stop_task,
                )
                .await
                {
                    status.set("stopped", Some(err.to_string()), false);
                }
            });
            (
                name,
                RunningEndpoint {
                    config: ep_cfg,
                    effective_target: None,
                    stop: ep_stop,
                    tasks: vec![handle],
                    tls_reload_trigger: None,
                    gateway_table: Some(table),
                },
            )
        }
    }
}

async fn stop_running_endpoint(ep: RunningEndpoint) {
    ep.stop.cancel();
    let deadline = tokio::time::Instant::now() + ENDPOINT_STOP_DRAIN;
    for mut handle in ep.tasks {
        if tokio::time::timeout_at(deadline, &mut handle)
            .await
            .is_err()
        {
            handle.abort();
        }
    }
}

async fn apply_incremental_reload(
    config_path: &Path,
    running: &mut HashMap<String, RunningEndpoint>,
    registry: &StatusRegistry,
    epoch_store: Option<Arc<EpochStore>>,
    fleet_key_file: Option<PathBuf>,
    parent_stop: &CancellationToken,
) {
    // 1. Always wake active TLS certificate reloaders immediately.
    for ep in running.values() {
        if let Some(trigger) = &ep.tls_reload_trigger {
            trigger.notify_one();
        }
    }

    // 2. Re-load & validate connect.json off-thread; keep active endpoints intact on failure.
    let path_clone = config_path.to_path_buf();
    let loaded = tokio::task::spawn_blocking(move || ConnectConfig::load(&path_clone)).await;
    let new_cfg = match loaded {
        Ok(Ok(cfg)) => cfg,
        Ok(Err(err)) => {
            log_util::log_warn(
                "runner",
                &format!("config reload rejected (keeping running endpoints): {err}"),
            );
            return;
        }
        Err(err) => {
            log_util::log_warn("runner", &format!("config reload worker error: {err}"));
            return;
        }
    };

    let mut desired_by_name: HashMap<String, EndpointConfig> = HashMap::new();
    for ep in new_cfg.endpoints {
        desired_by_name.insert(endpoint_name(&ep).to_owned(), ep);
    }

    // 3. Identify untouched & in-place-swappable endpoints, and pre-validate all changed/added
    //    endpoints BEFORE tearing down live endpoints so invalid certs/keys never cause downtime.
    let mut to_stop = Vec::new();
    let mut rollback_candidates: HashMap<String, (EndpointConfig, Option<SocketAddr>)> =
        HashMap::new();
    let mut kept_names = HashSet::new();
    let mut prevalidated: HashMap<String, ValidatedEndpoint> = HashMap::new();
    let existing_names: Vec<String> = running.keys().cloned().collect();

    for name in existing_names {
        let Some(new_ep) = desired_by_name.get(&name) else {
            if let Some(old) = running.remove(&name) {
                to_stop.push((name, old));
            }
            continue;
        };
        let new_eff_target = effective_endpoint_target(new_ep, new_cfg.target);
        if let Some(cur) = running.get_mut(&name) {
            if cur.config == *new_ep
                && cur.effective_target == new_eff_target
                && !matches!(new_ep, EndpointConfig::Gateway(_))
            {
                kept_names.insert(name);
                continue;
            }
            // In-place Gateway peer-list hot swap without unbinding listener or dropping active streams.
            // Run PEM/cert preparation off the async worker pool via `spawn_blocking`.
            if let (EndpointConfig::Gateway(old_gw), EndpointConfig::Gateway(new_gw), Some(table)) =
                (&cur.config, new_ep, &cur.gateway_table)
                && old_gw.listen == new_gw.listen
            {
                let new_gw_cloned = new_gw.clone();
                let table_cloned = table.clone();
                let fleet_key_cloned = fleet_key_file.clone();
                let swap_res = tokio::task::spawn_blocking(move || {
                    let gw_cfg =
                        new_gw_cloned.to_gateway_config_with_fleet_key(fleet_key_cloned)?;
                    table_cloned.replace_config(&gw_cfg)
                })
                .await
                .unwrap_or_else(|e| Err(anyhow::anyhow!("gateway reload worker failed: {e}")));
                match swap_res {
                    Ok(()) => {
                        cur.config = new_ep.clone();
                        kept_names.insert(name.clone());
                        log_util::log_info(
                            "runner",
                            &format!(
                                "hot-updated gateway '{name}' peers in place ({} peers)",
                                new_gw.peers.len()
                            ),
                        );
                        continue;
                    }
                    Err(err) => {
                        log_util::log_warn(
                            "runner",
                            &format!("failed to hot-update gateway '{name}' peers: {err}"),
                        );
                        kept_names.insert(name);
                        continue;
                    }
                }
            }
        }
        match prevalidate_endpoint(new_ep.clone(), new_cfg.target, fleet_key_file.clone()).await {
            Ok(valid) => {
                prevalidated.insert(name.clone(), valid);
                if let Some(old) = running.remove(&name) {
                    rollback_candidates
                        .insert(name.clone(), (old.config.clone(), old.effective_target));
                    to_stop.push((name, old));
                }
            }
            Err(err) => {
                log_util::log_warn(
                    "runner",
                    &format!(
                        "reload pre-validation failed for endpoint '{name}' (keeping running endpoint active): {err}"
                    ),
                );
                kept_names.insert(name);
            }
        }
    }

    for (name, new_ep) in &desired_by_name {
        if kept_names.contains(name) || prevalidated.contains_key(name) {
            continue;
        }
        match prevalidate_endpoint(new_ep.clone(), new_cfg.target, fleet_key_file.clone()).await {
            Ok(valid) => {
                prevalidated.insert(name.clone(), valid);
            }
            Err(err) => {
                log_util::log_warn(
                    "runner",
                    &format!("failed to validate new endpoint '{name}' during reload: {err}"),
                );
            }
        }
    }

    // Stop removed/validated-replacement endpoints BEFORE binding replacements so ports are freed first.
    for (name, old_ep) in to_stop {
        log_util::log_info("runner", &format!("stopping endpoint '{name}' for reload"));
        stop_running_endpoint(old_ep).await;
        registry.unregister(&name);
    }

    // 4. Bind and spawn pre-validated newly added or changed endpoints (rolling back on bind error).
    for (name, valid_ep) in prevalidated {
        match bind_validated_endpoint(valid_ep).await {
            Ok(prepared) => {
                let (ep_name, run_ep) =
                    spawn_prepared_endpoint(prepared, registry, epoch_store.clone(), parent_stop);
                log_util::log_info("runner", &format!("started endpoint '{ep_name}' on reload"));
                running.insert(ep_name, run_ep);
            }
            Err(err) => {
                log_util::log_warn(
                    "runner",
                    &format!("failed to start endpoint '{name}' during reload: {err}"),
                );
                if let Some((old_cfg, old_eff_target)) = rollback_candidates.remove(&name) {
                    let fallback_target = old_eff_target.unwrap_or(new_cfg.target);
                    match prepare_endpoint(old_cfg, fallback_target, fleet_key_file.clone()).await {
                        Ok(restored) => {
                            let (ep_name, run_ep) = spawn_prepared_endpoint(
                                restored,
                                registry,
                                epoch_store.clone(),
                                parent_stop,
                            );
                            log_util::log_info(
                                "runner",
                                &format!(
                                    "restored previous endpoint '{ep_name}' after reload failure"
                                ),
                            );
                            running.insert(ep_name, run_ep);
                        }
                        Err(rb_err) => {
                            log_util::log_warn(
                                "runner",
                                &format!(
                                    "failed to restore previous endpoint '{name}' after reload failure: {rb_err}"
                                ),
                            );
                        }
                    }
                }
            }
        }
    }

    // Only publish `new_cfg.target` as the global status target if no active endpoint relying on
    // the global default target remained pinned to a previous target due to reload failure.
    let global_target_consistent = running.values().all(|ep| {
        let uses_global_default = match &ep.config {
            EndpointConfig::Ssh(c) => c.target.is_none(),
            EndpointConfig::Tls(c) => c.target.is_none(),
            EndpointConfig::Relay(c) => c.target.is_none(),
            EndpointConfig::Proxy(_) | EndpointConfig::Gateway(_) => false,
        };
        !uses_global_default || ep.effective_target == Some(new_cfg.target)
    });
    if global_target_consistent {
        registry.set_target(new_cfg.target.to_string());
    }
}

#[cfg(unix)]
async fn wait_sighup(sig: Option<&mut tokio::signal::unix::Signal>) {
    match sig {
        Some(s) => {
            let _ = s.recv().await;
        }
        None => std::future::pending::<()>().await,
    }
}

pub(crate) async fn run_endpoints(
    cfg: ConnectConfig,
    config_path: Option<PathBuf>,
    managed_home: Option<&ReachHome>,
) -> Result<()> {
    let _lock_guard = match managed_home {
        Some(home) => {
            let guard = DaemonLockGuard::acquire(home)?;
            log_util::log_info(
                "daemon",
                &format!(
                    "started reach-connect PID {} (home={})",
                    std::process::id(),
                    home.root().display()
                ),
            );
            Some(guard)
        }
        None => None,
    };

    let stop = CancellationToken::new();
    let status_file = managed_home.map(ReachHome::connect_status_file);
    let fleet_key_file = managed_home.map(ReachHome::fleet_lease_key_file);
    let epoch_store = managed_home.map(|h| Arc::new(EpochStore::open(h.relay_epochs_file())));
    let registry = Arc::new(StatusRegistry::new(cfg.target.to_string()));

    // Prepare all initial endpoints before spawning so cert/key/auth/bind errors fail fast.
    let mut initial_prepared = Vec::with_capacity(cfg.endpoints.len());
    for ep in cfg.endpoints {
        initial_prepared.push(prepare_endpoint(ep, cfg.target, fleet_key_file.clone()).await?);
    }

    let mut running: HashMap<String, RunningEndpoint> = HashMap::new();
    for prepared in initial_prepared {
        let (name, ep) = spawn_prepared_endpoint(prepared, &registry, epoch_store.clone(), &stop);
        running.insert(name, ep);
    }

    #[cfg(windows)]
    let shutdown_watcher = managed_home.map(|home| {
        reach_connect::daemon::spawn_shutdown_req_watcher(
            home.connect_shutdown_req_file(),
            std::process::id(),
            stop.clone(),
        )
    });

    let reload_notify = Arc::new(Notify::new());
    let reload_watcher = managed_home.map(|home| {
        spawn_reload_req_watcher(
            home.connect_reload_req_file(),
            std::process::id(),
            Arc::clone(&reload_notify),
            stop.clone(),
        )
    });

    let status_writer = status_file
        .clone()
        .map(|path| spawn_status_writer(path, Arc::clone(&registry), stop.clone()));

    #[cfg(unix)]
    let mut sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok();
    #[cfg(unix)]
    let reload_req_path = managed_home.map(ReachHome::connect_reload_req_file);

    let shutdown_fut = wait_for_shutdown_signal();
    tokio::pin!(shutdown_fut);

    loop {
        #[cfg(unix)]
        let trigger_reload = tokio::select! {
            biased;
            _ = &mut shutdown_fut => false,
            _ = stop.cancelled() => false,
            _ = wait_sighup(sighup.as_mut()) => true,
            _ = reload_notify.notified() => true,
        };
        #[cfg(not(unix))]
        let trigger_reload = tokio::select! {
            biased;
            _ = &mut shutdown_fut => false,
            _ = stop.cancelled() => false,
            _ = reload_notify.notified() => true,
        };

        if !trigger_reload {
            break;
        }
        #[cfg(unix)]
        if let Some(req_path) = reload_req_path.clone() {
            let pid = std::process::id();
            let _ = tokio::task::spawn_blocking(move || {
                reach_connect::daemon::check_and_consume_reload_request(&req_path, pid);
            })
            .await;
        }
        // Coalesce simultaneous SIGHUP + connect.reload.req watcher permit into a single reload pass.
        tokio::select! {
            biased;
            _ = reload_notify.notified() => {}
            _ = std::future::ready(()) => {}
        }
        if let Some(cfg_path) = &config_path {
            apply_incremental_reload(
                cfg_path,
                &mut running,
                &registry,
                epoch_store.clone(),
                fleet_key_file.clone(),
                &stop,
            )
            .await;
        } else {
            for ep in running.values() {
                if let Some(trigger) = &ep.tls_reload_trigger {
                    trigger.notify_one();
                }
            }
        }
    }

    stop.cancel();
    let deadline = tokio::time::Instant::now() + ENDPOINT_STOP_DRAIN;
    for (_, ep) in running {
        for mut handle in ep.tasks {
            if tokio::time::timeout_at(deadline, &mut handle)
                .await
                .is_err()
            {
                handle.abort();
            }
        }
    }
    #[cfg(windows)]
    if let Some(watcher) = shutdown_watcher {
        let _ = tokio::time::timeout(Duration::from_secs(2), watcher).await;
    }
    if let Some(watcher) = reload_watcher {
        let _ = tokio::time::timeout(Duration::from_secs(2), watcher).await;
    }
    if let Some(writer) = status_writer {
        let _ = tokio::time::timeout(Duration::from_secs(2), writer).await;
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

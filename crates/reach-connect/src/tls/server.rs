//! `TlsStreamAcceptor` implementing the frozen `StreamAcceptor` contract with
//! TLS 1.3-by-default, explicitly disabled 0-RTT, and atomic hot reload.

use crate::sync_util::{lock_or_recover, rwlock_read_or_recover, rwlock_write_or_recover};
use crate::tls::{
    AcceptedPeerInfo, BoxStream, StreamAcceptor, accept_tls_stream,
    cert::{
        CertFingerprint, CertStore, DEFAULT_RELOAD_POLL_SECS, FileFingerprint,
        MIN_RELOAD_POLL_SECS, read_canonical_file, retry_delay_for_failure,
    },
    mtls::{MtlsConfig, MtlsMode, build_client_verifier, build_client_verifier_with_ca_bytes},
    ring_crypto_provider,
};
use anyhow::{Result, anyhow, ensure};
use rustls::{
    ServerConfig,
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use std::{
    io,
    path::PathBuf,
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

/// Server-side TLS termination configuration.
#[derive(Debug, Clone)]
pub struct TlsServerConfig {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub mtls: MtlsConfig,
    /// Periodic certificate/CA reload polling interval in seconds (`>= 5`).
    pub reload_poll_secs: u64,
    /// Optional ALPN protocol names (applied when non-empty).
    pub alpn_protocols: Vec<Vec<u8>>,
}

impl TlsServerConfig {
    pub fn new(cert_path: impl Into<PathBuf>, key_path: impl Into<PathBuf>) -> Self {
        Self {
            cert_path: cert_path.into(),
            key_path: key_path.into(),
            mtls: MtlsConfig::default(),
            reload_poll_secs: DEFAULT_RELOAD_POLL_SECS,
            alpn_protocols: Vec::new(),
        }
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.cert_path.as_os_str().is_empty(),
            "TLS cert path must not be empty"
        );
        ensure!(
            !self.key_path.as_os_str().is_empty(),
            "TLS key path must not be empty"
        );
        ensure!(
            self.reload_poll_secs >= MIN_RELOAD_POLL_SECS,
            "reload_poll_secs must be at least {MIN_RELOAD_POLL_SECS}"
        );
        let _ = self.mtls.validate_and_parse_pins()?;
        Ok(())
    }
}

#[derive(Debug)]
struct StaticCertResolver(Arc<CertifiedKey>);

impl ResolvesServerCert for StaticCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

/// Build an immutable `rustls::ServerConfig` using the frozen `ring_crypto_provider()`,
/// configured protocol versions, mTLS client verifier, and `max_early_data_size = 0` (0-RTT disabled).
pub fn build_rustls_server_config(
    cfg: &TlsServerConfig,
    certified_key: Arc<CertifiedKey>,
) -> Result<(ServerConfig, Option<FileFingerprint>)> {
    cfg.validate()?;
    let provider = ring_crypto_provider();
    let (client_verifier, ca_fingerprint) = build_client_verifier(&cfg.mtls, &provider)?;
    let server_config = assemble_server_config(
        provider,
        client_verifier,
        certified_key,
        &cfg.alpn_protocols,
    )?;
    Ok((server_config, ca_fingerprint))
}

fn build_rustls_server_config_with_ca(
    cfg: &TlsServerConfig,
    certified_key: Arc<CertifiedKey>,
    preloaded_ca: Option<(Vec<u8>, FileFingerprint)>,
) -> Result<(ServerConfig, Option<FileFingerprint>)> {
    cfg.validate()?;
    let provider = ring_crypto_provider();
    let (client_verifier, ca_fingerprint) =
        build_client_verifier_with_ca_bytes(&cfg.mtls, preloaded_ca, &provider)?;
    let server_config = assemble_server_config(
        provider,
        client_verifier,
        certified_key,
        &cfg.alpn_protocols,
    )?;
    Ok((server_config, ca_fingerprint))
}

fn assemble_server_config(
    provider: Arc<rustls::crypto::CryptoProvider>,
    client_verifier: Arc<dyn rustls::server::danger::ClientCertVerifier>,
    certified_key: Arc<CertifiedKey>,
    alpn_protocols: &[Vec<u8>],
) -> Result<ServerConfig> {
    let mut server_config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| anyhow!("failed to configure TLS protocol versions: {err}"))?
        .with_client_cert_verifier(client_verifier)
        .with_cert_resolver(Arc::new(StaticCertResolver(certified_key)));

    // Explicitly disable TLS 1.3 0-RTT early data to prevent replay attacks on L4 tunnels.
    server_config.max_early_data_size = 0;

    if !alpn_protocols.is_empty() {
        server_config.alpn_protocols = alpn_protocols.to_vec();
    }

    Ok(server_config)
}

/// Hot-reloadable TLS stream acceptor implementing `crate::tls::StreamAcceptor`.
///
/// Rebuilds an immutable `Arc<tokio_rustls::TlsAcceptor>` whenever server certificates
/// or client CA bundles change on disk, avoiding `ClientCertVerifier::root_hint_subjects`
/// lifetime pitfalls.
struct ReloadState {
    cert_fp: CertFingerprint,
    ca_fp: Option<FileFingerprint>,
}

pub struct TlsStreamAcceptor {
    cfg: TlsServerConfig,
    cert_store: Arc<CertStore>,
    /// Serializes `reload_if_changed` and owns the active cert/CA fingerprints installed in
    /// `acceptor` so concurrent reload attempts never interleave or diverge from `cert_store`.
    reload_state: Mutex<ReloadState>,
    acceptor: RwLock<Arc<TlsAcceptor>>,
}

impl TlsStreamAcceptor {
    /// Load certificates and mTLS verifiers and construct an initial `TlsStreamAcceptor`.
    pub fn new(cfg: TlsServerConfig) -> Result<Self> {
        cfg.validate()?;
        let cert_store = Arc::new(CertStore::load(&cfg.cert_path, &cfg.key_path)?);
        let (initial_key, initial_cert_fp) = cert_store.current_snapshot();
        let (server_config, ca_fingerprint) = build_rustls_server_config(&cfg, initial_key)?;
        let acceptor = Arc::new(TlsAcceptor::from(Arc::new(server_config)));
        Ok(Self {
            cfg,
            cert_store,
            reload_state: Mutex::new(ReloadState {
                cert_fp: initial_cert_fp,
                ca_fp: ca_fingerprint,
            }),
            acceptor: RwLock::new(acceptor),
        })
    }

    /// Return a snapshot of the currently active `Arc<TlsAcceptor>`.
    pub fn current_acceptor(&self) -> Arc<TlsAcceptor> {
        rwlock_read_or_recover(&self.acceptor).clone()
    }

    /// Return a reference to the underlying `CertStore`.
    pub fn cert_store(&self) -> &Arc<CertStore> {
        &self.cert_store
    }

    /// Return the configured periodic reload polling interval.
    pub fn reload_poll_interval(&self) -> Duration {
        Duration::from_secs(self.cfg.reload_poll_secs)
    }

    /// Return the configured leaf certificate's `notAfter` Unix timestamp (seconds), if parseable.
    pub fn leaf_cert_not_after_unix(&self) -> Option<u64> {
        let key = self.cert_store.current_key();
        let leaf = key.cert.first()?;
        let ts = crate::tls::cert::parse_cert_not_after_unix(leaf.as_ref())?;
        u64::try_from(ts).ok()
    }

    /// Check server cert/key and optional client CA file for canonical-path or SHA-256 changes.
    ///
    /// Executes disk reads, SHA-256 hashing, PEM parsing, and `rustls::ServerConfig` construction
    /// completely outside locks, acquiring brief locks only to compare baseline fingerprints and
    /// atomically swap `Arc<TlsAcceptor>`.
    pub fn reload_if_changed(&self) -> Result<bool> {
        for _ in 0..2 {
            let (prev_cert_fp, prev_ca_fp) = {
                let guard = lock_or_recover(&self.reload_state);
                (guard.cert_fp.clone(), guard.ca_fp.clone())
            };

            let staged_cert = self.cert_store.stage_reload_if_changed()?;
            let preloaded_ca = match &self.cfg.mtls.client_ca_path {
                Some(ca_path) if self.cfg.mtls.mode != MtlsMode::Off => {
                    Some(read_canonical_file(ca_path)?)
                }
                _ => None,
            };
            let ca_changed = match &preloaded_ca {
                Some((_bytes, next_ca_fp)) => prev_ca_fp.as_ref() != Some(next_ca_fp),
                None => false,
            };

            let (next_key, target_cert_fp) = match &staged_cert {
                Some(staged) => (Arc::clone(staged.key()), staged.next_fingerprint().clone()),
                None => {
                    let (store_key, store_fp) = self.cert_store.current_snapshot();
                    if store_fp == prev_cert_fp && !ca_changed {
                        return Ok(false);
                    }
                    (store_key, store_fp)
                }
            };

            let (server_config, next_ca_fp) =
                build_rustls_server_config_with_ca(&self.cfg, next_key, preloaded_ca)?;
            let next_acceptor = Arc::new(TlsAcceptor::from(Arc::new(server_config)));

            let mut state_guard = lock_or_recover(&self.reload_state);
            if state_guard.cert_fp != prev_cert_fp || state_guard.ca_fp != prev_ca_fp {
                if state_guard.cert_fp == target_cert_fp && state_guard.ca_fp == next_ca_fp {
                    return Ok(false);
                }
                continue;
            }
            if let Some(staged) = staged_cert {
                if !self.cert_store.commit_staged(staged) {
                    drop(state_guard);
                    continue;
                }
            } else if self.cert_store.current_fingerprint() != target_cert_fp {
                drop(state_guard);
                continue;
            }
            state_guard.cert_fp = target_cert_fp;
            state_guard.ca_fp = next_ca_fp;
            *rwlock_write_or_recover(&self.acceptor) = next_acceptor;
            return Ok(true);
        }
        Ok(false)
    }

    /// Spawn a background hot-reload watcher using periodic polling (`reload_poll_secs`),
    /// `2s -> 5s -> 15s` retry backoff on transient ACME/mismatch errors, and `SIGHUP` on Unix.
    pub fn spawn_reloader(
        self: &Arc<Self>,
        stop: CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        let poll_interval = Duration::from_secs(self.cfg.reload_poll_secs);
        self.spawn_reloader_with_interval(poll_interval, stop)
    }

    /// Spawn a background hot-reload watcher with an explicit polling interval.
    pub fn spawn_reloader_with_interval(
        self: &Arc<Self>,
        poll_interval: Duration,
        stop: CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        self.spawn_reloader_with_trigger(poll_interval, None, stop)
    }

    /// Spawn a background hot-reload watcher with an explicit polling interval and an optional
    /// cross-platform `Notify` wakeup trigger (wired to `connect.reload.req` / `SIGHUP`).
    pub fn spawn_reloader_with_trigger(
        self: &Arc<Self>,
        poll_interval: Duration,
        trigger: Option<Arc<tokio::sync::Notify>>,
        stop: CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        self.spawn_reloader_with_trigger_and_status(poll_interval, trigger, None, stop)
    }

    /// Spawn a background hot-reload watcher with optional `Notify` trigger and live `ConnectStatus`
    /// expiry telemetry refresh (`cert_expires_at_unix`).
    pub fn spawn_reloader_with_trigger_and_status(
        self: &Arc<Self>,
        poll_interval: Duration,
        trigger: Option<Arc<tokio::sync::Notify>>,
        status: Option<crate::status::ConnectStatus>,
        stop: CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        let acceptor = Arc::clone(self);
        tokio::spawn(async move {
            run_reloader_loop(acceptor, poll_interval, trigger, status, stop).await;
        })
    }
}

impl StreamAcceptor for TlsStreamAcceptor {
    async fn accept(&self, stream: BoxStream) -> io::Result<(BoxStream, AcceptedPeerInfo)> {
        let acceptor = self.current_acceptor();
        accept_tls_stream(&acceptor, stream).await
    }
}

#[cfg(unix)]
async fn wait_reload_signal(sighup: Option<&mut tokio::signal::unix::Signal>) {
    match sighup {
        Some(sig) => {
            let _ = sig.recv().await;
        }
        None => std::future::pending::<()>().await,
    }
}

#[cfg(not(unix))]
async fn wait_reload_signal() {
    std::future::pending::<()>().await;
}

async fn wait_notify_opt(trigger: Option<&Arc<tokio::sync::Notify>>) {
    match trigger {
        Some(n) => n.notified().await,
        None => std::future::pending::<()>().await,
    }
}

async fn run_reloader_loop(
    acceptor: Arc<TlsStreamAcceptor>,
    poll_interval: Duration,
    trigger: Option<Arc<tokio::sync::Notify>>,
    status: Option<crate::status::ConnectStatus>,
    stop: CancellationToken,
) {
    // Only register an independent SIGHUP watcher when no supervisor `trigger` owns SIGHUP.
    #[cfg(unix)]
    let mut sighup = if trigger.is_none() {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok()
    } else {
        None
    };

    let mut consecutive_failures = 0usize;
    loop {
        let wait_dur = if consecutive_failures == 0 {
            poll_interval
        } else {
            retry_delay_for_failure(consecutive_failures, poll_interval)
        };

        #[cfg(unix)]
        let triggered = tokio::select! {
            biased;
            _ = stop.cancelled() => false,
            _ = wait_notify_opt(trigger.as_ref()) => true,
            _ = tokio::time::sleep(wait_dur) => true,
            _ = wait_reload_signal(sighup.as_mut()) => true,
        };

        #[cfg(not(unix))]
        let triggered = tokio::select! {
            biased;
            _ = stop.cancelled() => false,
            _ = wait_notify_opt(trigger.as_ref()) => true,
            _ = tokio::time::sleep(wait_dur) => true,
            _ = wait_reload_signal() => true,
        };

        if !triggered {
            break;
        }

        let acc = Arc::clone(&acceptor);
        let outcome = tokio::task::spawn_blocking(move || acc.reload_if_changed()).await;
        match outcome {
            Ok(Ok(reloaded)) => {
                consecutive_failures = 0;
                if reloaded {
                    if let Some(st) = &status {
                        st.set_cert_expires_at(acceptor.leaf_cert_not_after_unix());
                    }
                    crate::log_util::log_info("tls", "reloaded TLS server certificate / client CA");
                }
            }
            Ok(Err(err)) => {
                consecutive_failures = consecutive_failures.saturating_add(1);
                crate::log_util::log_warn(
                    "tls",
                    &format!("certificate reload failed (keeping active cert): {err}"),
                );
            }
            Err(join_err) => {
                consecutive_failures = consecutive_failures.saturating_add(1);
                crate::log_util::log_warn(
                    "tls",
                    &format!("certificate reload task failed (keeping active cert): {join_err}"),
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::generate_simple_self_signed;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("reach-tls-srv-{tag}-{}-{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn tls_server_config_applies_alpn_and_preserves_on_reload() {
        let dir = temp_dir("alpn");
        let cert1 = generate_simple_self_signed(vec!["relay.test".to_owned()]).unwrap();
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        std::fs::write(&cert_path, cert1.cert.pem()).unwrap();
        std::fs::write(&key_path, cert1.signing_key.serialize_pem()).unwrap();

        let mut cfg = TlsServerConfig::new(&cert_path, &key_path);
        assert!(cfg.alpn_protocols.is_empty());
        cfg.alpn_protocols = vec![b"reach-relay/1".to_vec(), b"http/1.1".to_vec()];

        let acceptor = TlsStreamAcceptor::new(cfg.clone()).unwrap();
        assert_eq!(
            acceptor.current_acceptor().config().alpn_protocols,
            vec![b"reach-relay/1".to_vec(), b"http/1.1".to_vec()]
        );
        assert!(!acceptor.reload_if_changed().unwrap());

        // Rotate certificate on disk; ALPN list must remain applied.
        let cert2 = generate_simple_self_signed(vec!["relay.test".to_owned()]).unwrap();
        std::fs::write(&cert_path, cert2.cert.pem()).unwrap();
        std::fs::write(&key_path, cert2.signing_key.serialize_pem()).unwrap();
        assert!(acceptor.reload_if_changed().unwrap());
        assert_eq!(
            acceptor.current_acceptor().config().alpn_protocols,
            vec![b"reach-relay/1".to_vec(), b"http/1.1".to_vec()]
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cert_store_concurrent_stage_cas_prevents_stale_overwrite() {
        let dir = temp_dir("cas");
        let cert0 = generate_simple_self_signed(vec!["v0.test".to_owned()]).unwrap();
        let cert1 = generate_simple_self_signed(vec!["v1.test".to_owned()]).unwrap();
        let cert2 = generate_simple_self_signed(vec!["v2.test".to_owned()]).unwrap();
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        std::fs::write(&cert_path, cert0.cert.pem()).unwrap();
        std::fs::write(&key_path, cert0.signing_key.serialize_pem()).unwrap();

        let store = CertStore::load(&cert_path, &key_path).unwrap();

        // Caller A stages v1 against baseline v0.
        std::fs::write(&cert_path, cert1.cert.pem()).unwrap();
        std::fs::write(&key_path, cert1.signing_key.serialize_pem()).unwrap();
        let staged_a = store.stage_reload_if_changed().unwrap().expect("staged v1");

        // Caller B stages v2 against the same baseline v0 before either commits.
        std::fs::write(&cert_path, cert2.cert.pem()).unwrap();
        std::fs::write(&key_path, cert2.signing_key.serialize_pem()).unwrap();
        let staged_b = store.stage_reload_if_changed().unwrap().expect("staged v2");
        let fp_b = staged_b.next_fingerprint().clone();

        // Caller B commits first -> succeeds.
        assert!(store.commit_staged(staged_b));
        assert_eq!(store.current_fingerprint(), fp_b);

        // Caller A attempts stale commit -> MUST be rejected by CAS and preserve v2.
        assert!(!store.commit_staged(staged_a));
        assert_eq!(store.current_fingerprint(), fp_b);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tls_stream_acceptor_converges_when_cert_store_updated_directly() {
        let dir = temp_dir("direct-store");
        let cert1 = generate_simple_self_signed(vec!["v1.test".to_owned()]).unwrap();
        let cert2 = generate_simple_self_signed(vec!["v2.test".to_owned()]).unwrap();
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        std::fs::write(&cert_path, cert1.cert.pem()).unwrap();
        std::fs::write(&key_path, cert1.signing_key.serialize_pem()).unwrap();

        let acceptor = TlsStreamAcceptor::new(TlsServerConfig::new(&cert_path, &key_path)).unwrap();
        let before_ptr = Arc::as_ptr(&acceptor.current_acceptor());

        std::fs::write(&cert_path, cert2.cert.pem()).unwrap();
        std::fs::write(&key_path, cert2.signing_key.serialize_pem()).unwrap();
        // Direct CertStore reload advances the store ahead of TlsStreamAcceptor.
        assert!(matches!(
            acceptor.cert_store().reload_if_changed().unwrap(),
            crate::tls::cert::CertReloadOutcome::Reloaded(_)
        ));
        // TlsStreamAcceptor must detect the store advancement and rebuild its acceptor.
        assert!(acceptor.reload_if_changed().unwrap());
        let after_ptr = Arc::as_ptr(&acceptor.current_acceptor());
        assert_ne!(before_ptr, after_ptr);
        assert!(!acceptor.reload_if_changed().unwrap());

        let _ = std::fs::remove_dir_all(&dir);
    }
}

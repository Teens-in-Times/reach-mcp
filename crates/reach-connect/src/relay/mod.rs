//! Reach relay tunnel: host connector, Mode B proxy client, multi-peer HTTP gateway,
//! and single-port blind-forward server.

pub mod epoch_store;
pub mod fleet;
pub mod fleet_schema;
mod fleet_upstream;
pub mod gateway;
pub mod gateway_auth;
mod gateway_http;
pub mod gateway_routes;
pub mod host;
pub mod keepalive;
pub mod mux;
pub mod proto;
pub mod proxy;
pub mod server;
pub mod ws;

#[cfg(test)]
mod tests;

use anyhow::{Context, Result, anyhow, ensure};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as TlsError, RootCertStore, ServerConfig,
    SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{verify_tls12_signature, verify_tls13_signature},
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime, pem::PemObject};
use std::{io, path::Path, str::FromStr, sync::Arc};
use tokio::net::TcpStream;
use tokio_rustls::TlsAcceptor;

use crate::{
    crypto::ct_eq,
    tls::{
        AcceptedPeerInfo, BoxStream, StreamAcceptor, accept_tls_stream, ring_crypto_provider,
        spki_sha256_from_cert_der,
    },
};

/// ALPN protocol token used when running the control plane directly over TLS 1.3 (`tls-alpn`).
pub const RELAY_ALPN: &[u8] = b"reach-relay-v1";

/// Control-plane transport framing mode between host (`reach-connect relay`) and `reach-relay`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub enum RelayTransport {
    #[default]
    #[serde(rename = "wss")]
    Wss,
    #[serde(rename = "tls-alpn", alias = "alpn")]
    TlsAlpn,
}

impl FromStr for RelayTransport {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "wss" => Ok(Self::Wss),
            "tls-alpn" | "alpn" => Ok(Self::TlsAlpn),
            other => Err(anyhow!(
                "unsupported relay transport '{other}' (expected 'wss' or 'tls-alpn')"
            )),
        }
    }
}

/// Apply `TCP_NODELAY = true` and OS TCP keepalive probes to a connected socket.
pub fn configure_tcp_stream(stream: &TcpStream) {
    crate::net_util::configure_tcp_stream(stream);
}

/// Load PEM-encoded certificate chain and private key via `rustls-pki-types` (`PemObject`).
pub fn load_certs_and_key(
    cert_path: &Path,
    key_path: &Path,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let (certs, key, _, _) = load_certs_and_key_with_fingerprints(cert_path, key_path)?;
    Ok((certs, key))
}

/// Loaded PEM certificate chain, private key, and their canonical SHA-256 file fingerprints.
pub type CertsAndKeyWithFingerprints = (
    Vec<CertificateDer<'static>>,
    PrivateKeyDer<'static>,
    [u8; 32],
    [u8; 32],
);

/// Load PEM-encoded certificate chain and private key alongside their canonical SHA-256 hashes.
pub fn load_certs_and_key_with_fingerprints(
    cert_path: &Path,
    key_path: &Path,
) -> Result<CertsAndKeyWithFingerprints> {
    let (cert_bytes, cert_fp) = crate::tls::cert::read_canonical_file(cert_path)
        .with_context(|| format!("failed to read certificate PEM '{}'", cert_path.display()))?;
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_bytes)
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("failed to parse certificate PEM '{}'", cert_path.display()))?;
    ensure!(
        !certs.is_empty(),
        "certificate PEM '{}' contained no certificates",
        cert_path.display()
    );
    let (key_bytes, key_fp) = crate::tls::cert::read_canonical_file(key_path)
        .with_context(|| format!("failed to read private key PEM '{}'", key_path.display()))?;
    let key = PrivateKeyDer::from_pem_slice(&key_bytes)
        .with_context(|| format!("failed to load private key PEM '{}'", key_path.display()))?;
    Ok((certs, key, cert_fp.sha256, key_fp.sha256))
}

/// Build a hardened TLS 1.3 `ServerConfig` using `ring_crypto_provider()` and zero early data.
pub fn build_tls13_server_config(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<Arc<ServerConfig>> {
    let mut cfg = ServerConfig::builder_with_provider(ring_crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("failed to configure TLS 1.3 server protocol version")?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("failed to install server certificate and private key")?;
    cfg.max_early_data_size = 0;
    cfg.alpn_protocols = alpn_protocols;
    Ok(Arc::new(cfg))
}

/// Static TLS 1.3 `StreamAcceptor` helper for tests and fixed-certificate harnesses.
/// Production endpoints use hot-reloading `crate::tls::server::TlsStreamAcceptor`.
#[derive(Clone)]
pub struct SimpleTlsAcceptor {
    inner: TlsAcceptor,
}

impl SimpleTlsAcceptor {
    pub fn from_pem_files(cert_path: &Path, key_path: &Path) -> Result<Self> {
        let (certs, key) = load_certs_and_key(cert_path, key_path)?;
        let cfg = build_tls13_server_config(certs, key, vec![])?;
        Ok(Self {
            inner: TlsAcceptor::from(cfg),
        })
    }

    pub fn from_server_config(cfg: Arc<ServerConfig>) -> Self {
        Self {
            inner: TlsAcceptor::from(cfg),
        }
    }
}

impl StreamAcceptor for SimpleTlsAcceptor {
    async fn accept(&self, stream: BoxStream) -> io::Result<(BoxStream, AcceptedPeerInfo)> {
        accept_tls_stream(&self.inner, stream).await
    }
}

/// `ServerCertVerifier` that strictly enforces leaf-certificate SPKI SHA-256 pinning
/// (ignoring WebPKI CA chains so opaque `.reach.internal` SNI works safely).
/// Supports multiple pins for zero-downtime key/certificate rotation.
#[derive(Debug)]
pub struct SpkiPinVerifier {
    expected_spki_sha256: Vec<[u8; 32]>,
    algs: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl SpkiPinVerifier {
    pub fn new(expected_spki_sha256: [u8; 32]) -> Self {
        Self::from_pins(vec![expected_spki_sha256])
    }

    pub fn from_pins(expected_spki_sha256: Vec<[u8; 32]>) -> Self {
        let algs = ring_crypto_provider().signature_verification_algorithms;
        Self {
            expected_spki_sha256,
            algs,
        }
    }

    fn matches_any_pin(&self, actual: &[u8; 32]) -> bool {
        self.expected_spki_sha256
            .iter()
            .fold(false, |matched, pin| matched | ct_eq(actual, pin))
    }
}

impl ServerCertVerifier for SpkiPinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, TlsError> {
        let actual = spki_sha256_from_cert_der(end_entity)
            .map_err(|_| TlsError::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
        if self.matches_any_pin(&actual) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(TlsError::InvalidCertificate(
                rustls::CertificateError::Other(rustls::OtherError(Arc::new(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "server leaf SPKI SHA-256 pin mismatch",
                )))),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

/// Build a TLS 1.3 `ClientConfig` with either mandatory single SPKI pin or explicit CA roots.
pub fn build_tls13_client_config(
    pinned_spki_sha256: Option<[u8; 32]>,
    ca_cert_path: Option<&Path>,
    client_cert_and_key: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<Arc<ClientConfig>> {
    let pins: &[[u8; 32]] = match &pinned_spki_sha256 {
        Some(pin) => std::slice::from_ref(pin),
        None => &[],
    };
    build_tls13_client_config_multi(pins, ca_cert_path, client_cert_and_key, alpn_protocols)
}

/// Build a TLS 1.3 `ClientConfig` with either mandatory multi-SPKI pinning or explicit CA roots.
pub fn build_tls13_client_config_multi(
    pinned_spki_sha256: &[[u8; 32]],
    ca_cert_path: Option<&Path>,
    client_cert_and_key: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<Arc<ClientConfig>> {
    let ca_bytes = if pinned_spki_sha256.is_empty() {
        let ca_path = ca_cert_path.ok_or_else(|| {
            anyhow!("either SPKI pin or CA certificate path must be configured for TLS 1.3 client")
        })?;
        let (bytes, _fp) = crate::tls::cert::read_canonical_file(ca_path)
            .with_context(|| format!("failed to read CA cert PEM '{}'", ca_path.display()))?;
        Some(bytes)
    } else {
        None
    };
    build_tls13_client_config_from_ca_pem(
        pinned_spki_sha256,
        ca_bytes.as_deref(),
        client_cert_and_key,
        alpn_protocols,
    )
}

/// Build a TLS 1.3 `ClientConfig` from pre-read CA PEM bytes (avoids double-reading CA files).
pub fn build_tls13_client_config_from_ca_pem(
    pinned_spki_sha256: &[[u8; 32]],
    ca_pem: Option<&[u8]>,
    client_cert_and_key: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<Arc<ClientConfig>> {
    let builder = ClientConfig::builder_with_provider(ring_crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("failed to configure TLS 1.3 client protocol version")?;

    let mut cfg = if !pinned_spki_sha256.is_empty() {
        let with_verifier = builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SpkiPinVerifier::from_pins(
                pinned_spki_sha256.to_vec(),
            )));
        match client_cert_and_key {
            Some((certs, key)) => with_verifier
                .with_client_auth_cert(certs, key)
                .context("failed to configure client mTLS certificate")?,
            None => with_verifier.with_no_client_auth(),
        }
    } else {
        let ca_bytes = ca_pem.ok_or_else(|| {
            anyhow!("either SPKI pin or CA certificate PEM must be provided for TLS 1.3 client")
        })?;
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(ca_bytes) {
            let cert = cert.context("failed to parse CA cert PEM")?;
            roots
                .add(cert)
                .context("failed to add CA certificate to root store")?;
        }
        let with_roots = builder.with_root_certificates(roots);
        match client_cert_and_key {
            Some((certs, key)) => with_roots
                .with_client_auth_cert(certs, key)
                .context("failed to configure client mTLS certificate")?,
            None => with_roots.with_no_client_auth(),
        }
    };
    cfg.alpn_protocols = alpn_protocols;
    Ok(Arc::new(cfg))
}

/// Spawn a keepalive monitor driving periodic Ping frames, RTT updates, sleep/wake checks,
/// and Pong timeout enforcement.
pub fn spawn_ws_keepalive(
    keepalive: Arc<ws::WsKeepaliveState>,
    stop: tokio_util::sync::CancellationToken,
) -> tokio::task::JoinHandle<()> {
    keepalive::spawn_keepalive_monitor(keepalive, None, stop)
}

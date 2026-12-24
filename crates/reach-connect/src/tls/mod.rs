//! Frozen inbound stream termination contract shared by Phase 2 (`tls-direct`)
//! and Phase 3 (`relay`).

pub mod cert;
pub mod listener;
pub mod mtls;
pub mod server;

use anyhow::{Result, anyhow};
use ring::rand::SecureRandom as _;
use rustls::{
    SignatureScheme,
    crypto::{
        CryptoProvider, GetRandomFailed, KeyProvider, SecureRandom, WebPkiSupportedAlgorithms,
    },
    server::ParsedCertificate,
    sign::SigningKey,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use std::{future::Future, io, pin::Pin, sync::Arc};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::TlsAcceptor;
use webpki::ring as webpki_algs;

/// Object-safe bidirectional async byte stream.
pub trait AsyncStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> AsyncStream for T {}

/// Type-erased bidirectional async stream passed across transport boundaries.
pub type BoxStream = Pin<Box<dyn AsyncStream>>;

/// Wrap any `AsyncStream` into a `BoxStream`.
pub fn box_stream<S: AsyncStream + 'static>(stream: S) -> BoxStream {
    Box::pin(stream)
}

#[derive(Debug)]
struct RingBackend;

impl SecureRandom for RingBackend {
    fn fill(&self, buf: &mut [u8]) -> std::result::Result<(), GetRandomFailed> {
        ring::rand::SystemRandom::new()
            .fill(buf)
            .map_err(|_| GetRandomFailed)
    }
}

impl KeyProvider for RingBackend {
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> std::result::Result<Arc<dyn SigningKey>, rustls::Error> {
        rustls::crypto::ring::sign::any_supported_type(&key_der)
    }
}

static RING_SUPPORTED_SIG_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[
        webpki_algs::ECDSA_P256_SHA256,
        webpki_algs::ECDSA_P256_SHA384,
        webpki_algs::ECDSA_P384_SHA256,
        webpki_algs::ECDSA_P384_SHA384,
        webpki_algs::ED25519,
        webpki_algs::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
        webpki_algs::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
        webpki_algs::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
        webpki_algs::RSA_PKCS1_2048_8192_SHA256,
        webpki_algs::RSA_PKCS1_2048_8192_SHA384,
        webpki_algs::RSA_PKCS1_2048_8192_SHA512,
        webpki_algs::RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS,
        webpki_algs::RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS,
        webpki_algs::RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS,
    ],
    mapping: &[
        (
            SignatureScheme::ECDSA_NISTP384_SHA384,
            &[
                webpki_algs::ECDSA_P384_SHA384,
                webpki_algs::ECDSA_P256_SHA384,
            ],
        ),
        (
            SignatureScheme::ECDSA_NISTP256_SHA256,
            &[
                webpki_algs::ECDSA_P256_SHA256,
                webpki_algs::ECDSA_P384_SHA256,
            ],
        ),
        (SignatureScheme::ED25519, &[webpki_algs::ED25519]),
        (
            SignatureScheme::RSA_PSS_SHA512,
            &[webpki_algs::RSA_PSS_2048_8192_SHA512_LEGACY_KEY],
        ),
        (
            SignatureScheme::RSA_PSS_SHA384,
            &[webpki_algs::RSA_PSS_2048_8192_SHA384_LEGACY_KEY],
        ),
        (
            SignatureScheme::RSA_PSS_SHA256,
            &[webpki_algs::RSA_PSS_2048_8192_SHA256_LEGACY_KEY],
        ),
        (
            SignatureScheme::RSA_PKCS1_SHA512,
            &[webpki_algs::RSA_PKCS1_2048_8192_SHA512],
        ),
        (
            SignatureScheme::RSA_PKCS1_SHA384,
            &[webpki_algs::RSA_PKCS1_2048_8192_SHA384],
        ),
        (
            SignatureScheme::RSA_PKCS1_SHA256,
            &[webpki_algs::RSA_PKCS1_2048_8192_SHA256],
        ),
    ],
};

/// Shared `ring`-only `rustls` crypto provider (zero `aws-lc-rs`, zero deprecation warnings).
pub fn ring_crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        cipher_suites: rustls::crypto::ring::DEFAULT_CIPHER_SUITES.to_vec(),
        kx_groups: rustls::crypto::ring::DEFAULT_KX_GROUPS.to_vec(),
        signature_verification_algorithms: RING_SUPPORTED_SIG_ALGS,
        secure_random: &RingBackend,
        key_provider: &RingBackend,
    })
}

/// Extract RFC 5280 `SubjectPublicKeyInfo` SHA-256 fingerprint from an X.509 DER certificate
/// without adding `x509-parser` or `sha2`.
pub fn spki_sha256_from_cert_der(cert: &CertificateDer<'_>) -> Result<[u8; 32]> {
    let parsed = ParsedCertificate::try_from(cert)
        .map_err(|err| anyhow!("failed to parse X.509 certificate for SPKI: {err}"))?;
    Ok(crate::crypto::sha256(
        parsed.subject_public_key_info().as_ref(),
    ))
}

/// Authenticated peer metadata extracted during inbound stream termination
/// (e.g., TLS SNI and optional client leaf certificate SPKI SHA-256).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AcceptedPeerInfo {
    pub sni: Option<String>,
    pub client_spki_sha256: Option<[u8; 32]>,
}

/// Unified inbound stream terminator implemented by `TlsStreamAcceptor` (Phase 2)
/// and consumed generically by the `relay` host tunnel (Phase 3).
pub trait StreamAcceptor: Send + Sync + 'static {
    fn accept(
        &self,
        stream: BoxStream,
    ) -> impl Future<Output = io::Result<(BoxStream, AcceptedPeerInfo)>> + Send;
}

/// Accept a `BoxStream` with a `tokio_rustls::TlsAcceptor`, extracting SNI and optional
/// client leaf SPKI SHA-256 into `AcceptedPeerInfo`.
pub async fn accept_tls_stream(
    acceptor: &TlsAcceptor,
    stream: BoxStream,
) -> io::Result<(BoxStream, AcceptedPeerInfo)> {
    let tls = acceptor.accept(stream).await?;
    let (_, conn) = tls.get_ref();
    let sni = conn.server_name().map(str::to_owned);
    let client_spki_sha256 = conn
        .peer_certificates()
        .and_then(|certs| certs.first())
        .and_then(|leaf| spki_sha256_from_cert_der(leaf).ok());
    Ok((
        box_stream(tls),
        AcceptedPeerInfo {
            sni,
            client_spki_sha256,
        },
    ))
}

/// Pass-through acceptor useful for unit tests and plaintext diagnostics.
#[derive(Debug, Clone, Copy, Default)]
pub struct PassthroughAcceptor;

impl StreamAcceptor for PassthroughAcceptor {
    async fn accept(&self, stream: BoxStream) -> io::Result<(BoxStream, AcceptedPeerInfo)> {
        Ok((stream, AcceptedPeerInfo::default()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn passthrough_acceptor_preserves_stream_bytes() {
        let (mut client, server) = tokio::io::duplex(64);
        let acceptor = PassthroughAcceptor;
        let (mut accepted, info) = acceptor.accept(box_stream(server)).await.unwrap();
        assert_eq!(info, AcceptedPeerInfo::default());
        client.write_all(b"hello").await.unwrap();
        let mut buf = [0u8; 5];
        accepted.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
    }

    #[test]
    fn extracts_spki_sha256_from_generated_cert() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let digest = spki_sha256_from_cert_der(cert.cert.der()).unwrap();
        assert_ne!(digest, [0u8; 32]);
        assert!(!ring_crypto_provider().cipher_suites.is_empty());
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod phase2_tests;

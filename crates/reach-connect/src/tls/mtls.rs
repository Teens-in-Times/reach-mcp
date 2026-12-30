//! Optional mutual TLS (mTLS) client certificate verification with CA chain validation
//! and constant-time leaf SPKI SHA-256 pinning.

use anyhow::{Context, Result, anyhow, bail, ensure};
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, Error as TlsError, RootCertStore,
    SignatureScheme,
    client::danger::HandshakeSignatureValid,
    crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature},
    server::{
        NoClientAuth, WebPkiClientVerifier,
        danger::{ClientCertVerified, ClientCertVerifier},
    },
};
use rustls_pki_types::{CertificateDer, UnixTime};
use serde::{Deserialize, Serialize};
use std::{fmt, path::PathBuf, str::FromStr, sync::Arc};

/// Client authentication enforcement mode for inbound TLS listeners.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MtlsMode {
    #[default]
    Off,
    Optional,
    Required,
}

impl fmt::Display for MtlsMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Off => f.write_str("off"),
            Self::Optional => f.write_str("optional"),
            Self::Required => f.write_str("required"),
        }
    }
}

impl FromStr for MtlsMode {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" => Ok(Self::Off),
            "optional" => Ok(Self::Optional),
            "required" => Ok(Self::Required),
            other => bail!("invalid mTLS mode '{other}' (expected off, optional, or required)"),
        }
    }
}

/// Configuration for optional mTLS verification.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MtlsConfig {
    pub mode: MtlsMode,
    pub client_ca_path: Option<PathBuf>,
    pub pinned_spki_sha256: Vec<String>,
}

impl MtlsConfig {
    /// Validate mTLS configuration and decode all configured SPKI SHA-256 hex pins.
    pub fn validate_and_parse_pins(&self) -> Result<Vec<[u8; 32]>> {
        let mut pins = Vec::with_capacity(self.pinned_spki_sha256.len());
        for raw in &self.pinned_spki_sha256 {
            let decoded = crate::crypto::decode_sha256_hex(raw)
                .with_context(|| "invalid SPKI SHA-256 pin (expected 64 hex characters)")?;
            pins.push(decoded);
        }
        if self.mode == MtlsMode::Off {
            ensure!(
                self.client_ca_path.is_none() && pins.is_empty(),
                "client_ca and pinned_spki_sha256 cannot be set when mTLS mode is 'off'"
            );
        } else {
            ensure!(
                self.client_ca_path.is_some() || !pins.is_empty(),
                "mTLS mode '{}' requires at least one of client_ca or pinned_spki_sha256",
                self.mode
            );
        }
        if let Some(ca_path) = &self.client_ca_path {
            ensure!(
                !ca_path.as_os_str().is_empty(),
                "client_ca path must not be empty"
            );
        }
        Ok(pins)
    }
}

/// Build a `rustls` `ClientCertVerifier` implementing the configured mTLS policy,
/// reading `client_ca_path` from disk when configured.
pub fn build_client_verifier(
    cfg: &MtlsConfig,
    provider: &Arc<CryptoProvider>,
) -> Result<(
    Arc<dyn ClientCertVerifier>,
    Option<crate::tls::cert::FileFingerprint>,
)> {
    let preloaded_ca = match &cfg.client_ca_path {
        Some(ca_path) if cfg.mode != MtlsMode::Off => {
            Some(crate::tls::cert::read_canonical_file(ca_path)?)
        }
        _ => None,
    };
    build_client_verifier_with_ca_bytes(cfg, preloaded_ca, provider)
}

/// Build a `rustls` `ClientCertVerifier` using pre-read CA PEM bytes to avoid
/// double-reading `client_ca_path` across fingerprint checks and verifier construction.
pub fn build_client_verifier_with_ca_bytes(
    cfg: &MtlsConfig,
    preloaded_ca: Option<(Vec<u8>, crate::tls::cert::FileFingerprint)>,
    provider: &Arc<CryptoProvider>,
) -> Result<(
    Arc<dyn ClientCertVerifier>,
    Option<crate::tls::cert::FileFingerprint>,
)> {
    let pins = cfg.validate_and_parse_pins()?;
    if cfg.mode == MtlsMode::Off {
        return Ok((Arc::new(NoClientAuth), None));
    }

    let (ca_verifier, ca_fp) = match preloaded_ca {
        Some((ca_bytes, fp)) => {
            let ca_certs = crate::tls::cert::parse_pem_certs(&ca_bytes)?;
            let mut roots = RootCertStore::empty();
            let (added, ignored) = roots.add_parsable_certificates(ca_certs);
            if ignored > 0 {
                crate::log_util::log_warn(
                    "tls",
                    &format!("ignored {ignored} unparsable certificate(s) in client CA bundle"),
                );
            }
            ensure!(
                added > 0,
                "client CA file contains no valid trust anchor certificates"
            );
            let mut builder =
                WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(provider));
            if cfg.mode == MtlsMode::Optional {
                builder = builder.allow_unauthenticated();
            }
            let verifier = builder
                .build()
                .map_err(|err| anyhow!("failed to build WebPkiClientVerifier: {err}"))?;
            (Some(verifier), Some(fp))
        }
        None => (None, None),
    };

    if pins.is_empty() {
        let verifier = ca_verifier.ok_or_else(|| {
            anyhow!("mTLS requires client_ca_path when no SPKI pins are configured")
        })?;
        return Ok((verifier, ca_fp));
    }

    Ok((
        Arc::new(PinnedClientCertVerifier {
            mode: cfg.mode,
            ca_verifier,
            pins,
            provider: Arc::clone(provider),
        }),
        ca_fp,
    ))
}

#[derive(Debug)]
struct PinnedClientCertVerifier {
    mode: MtlsMode,
    ca_verifier: Option<Arc<dyn ClientCertVerifier>>,
    pins: Vec<[u8; 32]>,
    provider: Arc<CryptoProvider>,
}

impl PinnedClientCertVerifier {
    fn spki_matches_any_pin(&self, digest: &[u8; 32]) -> bool {
        self.pins.iter().fold(false, |matched, pin| {
            matched | crate::crypto::ct_eq(pin, digest)
        })
    }
}

impl ClientCertVerifier for PinnedClientCertVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        self.mode == MtlsMode::Required
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        match &self.ca_verifier {
            Some(inner) => inner.root_hint_subjects(),
            None => &[],
        }
    }

    /// Verify client leaf certificate:
    /// - When `client_ca_path` is configured, first delegates full X.509 chain, expiry,
    ///   and EKU verification to `WebPkiClientVerifier`, then requires leaf SPKI pin match.
    /// - In SPKI-pin-only mode (`client_ca_path == None`), authenticates the client purely
    ///   by leaf SPKI SHA-256 pin match combined with TLS `CertificateVerify` proof-of-possession.
    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> std::result::Result<ClientCertVerified, TlsError> {
        if let Some(inner) = &self.ca_verifier {
            inner.verify_client_cert(end_entity, intermediates, now)?;
        }
        let spki_digest = crate::tls::spki_sha256_from_cert_der(end_entity)
            .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        if self.spki_matches_any_pin(&spki_digest) {
            Ok(ClientCertVerified::assertion())
        } else {
            Err(TlsError::InvalidCertificate(
                CertificateError::UnknownIssuer,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        match &self.ca_verifier {
            Some(inner) => inner.verify_tls12_signature(message, cert, dss),
            None => verify_tls12_signature(
                message,
                cert,
                dss,
                &self.provider.signature_verification_algorithms,
            ),
        }
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        match &self.ca_verifier {
            Some(inner) => inner.verify_tls13_signature(message, cert, dss),
            None => verify_tls13_signature(
                message,
                cert,
                dss,
                &self.provider.signature_verification_algorithms,
            ),
        }
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        match &self.ca_verifier {
            Some(inner) => inner.supported_verify_schemes(),
            None => self
                .provider
                .signature_verification_algorithms
                .supported_schemes(),
        }
    }
}

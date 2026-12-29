//! Process-wide `OnceLock`-cached PKI fixture (`CachedPkiPool::global()`) backed by `rcgen`.
//!
//! Generates CA, alternate CA, Server leaf, rotated Server leaf, Client mTLS leaf, untrusted Client
//! leaf, SPKI SHA-256 pins, and pre-built `ring`-only TLS 1.3 `ServerConfig` / `ClientConfig` once
//! per test binary so TLS/relay tests pay zero repeated keygen overhead.

use crate::{
    crypto::hex_encode,
    relay::build_tls13_client_config,
    tls::{
        cert::FileFingerprint,
        mtls::{MtlsConfig, MtlsMode, build_client_verifier_with_ca_bytes},
        ring_crypto_provider, spki_sha256_from_cert_der,
    },
};
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{Arc, OnceLock},
};

/// Single pre-generated certificate + private key + SPKI SHA-256 digest.
#[derive(Clone, Debug)]
pub(crate) struct CachedCert {
    pub(crate) cert_pem: String,
    pub(crate) key_pem: String,
    pub(crate) cert_der: CertificateDer<'static>,
    pub(crate) spki_sha256: [u8; 32],
    pub(crate) spki_sha256_hex: String,
}

impl CachedCert {
    pub(crate) fn private_key_der(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::from_pem_slice(self.key_pem.as_bytes()).expect("parse cached PrivateKeyDer")
    }

    pub(crate) fn write_pem_pair(
        &self,
        dir: &Path,
        cert_filename: &str,
        key_filename: &str,
    ) -> (PathBuf, PathBuf) {
        fs::create_dir_all(dir).expect("mkdir pki target dir");
        let cert_path = dir.join(cert_filename);
        let key_path = dir.join(key_filename);
        fs::write(&cert_path, &self.cert_pem).expect("write cert PEM");
        fs::write(&key_path, &self.key_pem).expect("write key PEM");
        (cert_path, key_path)
    }
}

/// Process-global cached PKI pool shared across all `reach-connect` unit tests with zero contention.
pub(crate) struct CachedPkiPool {
    pub(crate) ca: CachedCert,
    pub(crate) alt_ca: CachedCert,
    pub(crate) server: CachedCert,
    pub(crate) server_rotated: CachedCert,
    pub(crate) client: CachedCert,
    pub(crate) untrusted_client: CachedCert,
    tls13_server_no_mtls: Arc<ServerConfig>,
    tls13_server_required_mtls: Arc<ServerConfig>,
    tls13_client_ca_trusted: Arc<ClientConfig>,
    tls13_client_spki_pinned: Arc<ClientConfig>,
    tls13_client_mtls: Arc<ClientConfig>,
    tls13_client_untrusted_mtls: Arc<ClientConfig>,
}

impl CachedPkiPool {
    /// Obtain the process-wide singleton `CachedPkiPool`, generating certificates at most once.
    pub(crate) fn global() -> &'static Self {
        static POOL: OnceLock<CachedPkiPool> = OnceLock::new();
        POOL.get_or_init(Self::generate)
    }

    fn generate() -> Self {
        let (ca_params, ca_key, ca) = generate_ca("Reach Test Root CA");
        let (alt_ca_params, alt_ca_key, alt_ca) = generate_ca("Reach Untrusted Alt CA");

        let server_sans = &[
            "localhost",
            "127.0.0.1",
            "::1",
            "relay.reach.test",
            "node-pq.reach.internal",
        ];
        let server = generate_signed_leaf(
            server_sans,
            ExtendedKeyUsagePurpose::ServerAuth,
            &ca_params,
            &ca_key,
        );
        let server_rotated = generate_signed_leaf(
            server_sans,
            ExtendedKeyUsagePurpose::ServerAuth,
            &ca_params,
            &ca_key,
        );
        let client = generate_signed_leaf(
            &["client.reach.test"],
            ExtendedKeyUsagePurpose::ClientAuth,
            &ca_params,
            &ca_key,
        );
        let untrusted_client = generate_signed_leaf(
            &["rogue.reach.test"],
            ExtendedKeyUsagePurpose::ClientAuth,
            &alt_ca_params,
            &alt_ca_key,
        );

        let provider = ring_crypto_provider();
        let mut no_mtls_srv = ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 version")
            .with_no_client_auth()
            .with_single_cert(vec![server.cert_der.clone()], server.private_key_der())
            .expect("server cert");
        no_mtls_srv.max_early_data_size = 0;

        let mtls_cfg = MtlsConfig {
            mode: MtlsMode::Required,
            client_ca_path: Some(PathBuf::from("in-memory-ca.pem")),
            pinned_spki_sha256: vec![client.spki_sha256_hex.clone()],
        };
        let preloaded_ca = (
            ca.cert_pem.as_bytes().to_vec(),
            FileFingerprint {
                canonical_path: PathBuf::from("in-memory-ca.pem"),
                sha256: ca.spki_sha256,
            },
        );
        let (verifier, _) =
            build_client_verifier_with_ca_bytes(&mtls_cfg, Some(preloaded_ca), &provider)
                .expect("build required mTLS verifier");
        let mut req_mtls_srv = ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 version")
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![server.cert_der.clone()], server.private_key_der())
            .expect("mTLS server cert");
        req_mtls_srv.max_early_data_size = 0;

        let mut roots = RootCertStore::empty();
        roots.add(ca.cert_der.clone()).expect("add CA root");
        let client_ca = ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("client TLS 1.3")
            .with_root_certificates(roots.clone())
            .with_no_client_auth();

        let client_mtls = ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("client mTLS TLS 1.3")
            .with_root_certificates(roots.clone())
            .with_client_auth_cert(vec![client.cert_der.clone()], client.private_key_der())
            .expect("client auth cert");

        let client_untrusted_mtls = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("untrusted client mTLS TLS 1.3")
            .with_root_certificates(roots)
            .with_client_auth_cert(
                vec![untrusted_client.cert_der.clone()],
                untrusted_client.private_key_der(),
            )
            .expect("untrusted client auth cert");

        let client_pinned =
            build_tls13_client_config(Some(server.spki_sha256), None, None, Vec::new())
                .expect("SPKI-pinned TLS 1.3 client config");

        Self {
            ca,
            alt_ca,
            server,
            server_rotated,
            client,
            untrusted_client,
            tls13_server_no_mtls: Arc::new(no_mtls_srv),
            tls13_server_required_mtls: Arc::new(req_mtls_srv),
            tls13_client_ca_trusted: Arc::new(client_ca),
            tls13_client_spki_pinned: client_pinned,
            tls13_client_mtls: Arc::new(client_mtls),
            tls13_client_untrusted_mtls: Arc::new(client_untrusted_mtls),
        }
    }

    pub(crate) fn tls13_server_config(&self) -> Arc<ServerConfig> {
        Arc::clone(&self.tls13_server_no_mtls)
    }

    pub(crate) fn tls13_mtls_server_config(&self) -> Arc<ServerConfig> {
        Arc::clone(&self.tls13_server_required_mtls)
    }

    pub(crate) fn tls13_client_config_with_ca(&self) -> Arc<ClientConfig> {
        Arc::clone(&self.tls13_client_ca_trusted)
    }

    pub(crate) fn tls13_spki_pinned_client_config(&self) -> Arc<ClientConfig> {
        Arc::clone(&self.tls13_client_spki_pinned)
    }

    pub(crate) fn tls13_mtls_client_config(&self) -> Arc<ClientConfig> {
        Arc::clone(&self.tls13_client_mtls)
    }

    pub(crate) fn tls13_untrusted_mtls_client_config(&self) -> Arc<ClientConfig> {
        Arc::clone(&self.tls13_client_untrusted_mtls)
    }
}

fn generate_ca(cn: &str) -> (CertificateParams, KeyPair, CachedCert) {
    let mut params = CertificateParams::new(Vec::<String>::new()).expect("CA params");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, cn);
    let key = KeyPair::generate().expect("CA keypair");
    let cert = params.self_signed(&key).expect("self-sign CA");
    let cert_der = cert.der().clone();
    let spki_sha256 = spki_sha256_from_cert_der(&cert_der).expect("CA SPKI SHA-256");
    let cached = CachedCert {
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
        cert_der,
        spki_sha256,
        spki_sha256_hex: hex_encode(&spki_sha256),
    };
    (params, key, cached)
}

fn generate_signed_leaf(
    sans: &[&str],
    eku: ExtendedKeyUsagePurpose,
    ca_params: &CertificateParams,
    ca_key: &KeyPair,
) -> CachedCert {
    let mut params =
        CertificateParams::new(sans.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
            .expect("leaf params");
    params.extended_key_usages = vec![eku];
    let key = KeyPair::generate().expect("leaf keypair");
    let issuer = Issuer::from_params(ca_params, ca_key);
    let cert = params.signed_by(&key, &issuer).expect("sign leaf");
    let cert_der = cert.der().clone();
    let spki_sha256 = spki_sha256_from_cert_der(&cert_der).expect("leaf SPKI SHA-256");
    CachedCert {
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
        cert_der,
        spki_sha256,
        spki_sha256_hex: hex_encode(&spki_sha256),
    }
}

#![forbid(unsafe_code)]
//! Cryptographic key and RFC 5280 X.509 v3 self-signed certificate generator
//! (`reach-connect keygen` and `reach-connect fingerprint`) backed exclusively by `ring` + `rcgen`.

use crate::{
    crypto::{hex_encode, random_bytes},
    tls::{
        cert::{parse_pem_certs, read_canonical_file},
        spki_sha256_from_cert_der,
    },
};
use anyhow::{Context, Result, anyhow, bail, ensure};
use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, PKCS_ED25519,
};
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair as _},
};
use std::{
    fs::{self, OpenOptions},
    io::Write as _,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use time::OffsetDateTime;

/// Default validity period (10 years) for self-signed Mode B / `tls-direct` certificates.
pub const DEFAULT_SELF_SIGNED_DAYS: u32 = 3650;
const MAX_SELF_SIGNED_DAYS: u32 = 36_500;
const BACKDATE_SECS: u64 = 300;
const SECONDS_PER_DAY: u64 = 86_400;

#[derive(Debug, Clone)]
pub struct Ed25519KeygenResult {
    pub public_key_hex: String,
    pub tenants_snippet: String,
}

#[derive(Debug, Clone)]
pub struct SelfSignedCertResult {
    pub san: String,
    pub spki_sha256_hex: String,
}

/// Generate a new Ed25519 keypair, writing PKCS#8 DER private key to `out_key` (`0600` on Unix)
/// and optional 64-char hex public key to `out_pub`.
pub fn generate_ed25519_keypair(
    out_key: &Path,
    out_pub: Option<&Path>,
    force: bool,
) -> Result<Ed25519KeygenResult> {
    if let Some(pub_path) = out_pub {
        ensure!(
            pub_path != out_key,
            "--out-pub must not be the same path as --out-key"
        );
    }
    ensure_writable_target(out_key, force)?;
    if let Some(pub_path) = out_pub {
        ensure_writable_target(pub_path, force)?;
    }
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| anyhow!("failed to generate Ed25519 keypair"))?;
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .map_err(|_| anyhow!("failed to parse generated Ed25519 PKCS#8 keypair"))?;
    let public_key_hex = hex_encode(kp.public_key().as_ref());

    write_file_checked(out_key, pkcs8.as_ref(), force, true)?;
    if let Some(pub_path) = out_pub {
        let content = format!("{public_key_hex}\n");
        write_file_checked(pub_path, content.as_bytes(), force, false)?;
    }

    let tenants_snippet = serde_json::to_string_pretty(&serde_json::json!({
        "node_id": "node-1",
        "sni_label": "node-1.reach.internal",
        "auth": "ed25519",
        "key_file": out_pub.map(|p| p.display().to_string()).unwrap_or_else(|| "node.pub".to_owned()),
    }))
    .unwrap_or_default();

    Ok(Ed25519KeygenResult {
        public_key_hex,
        tenants_snippet,
    })
}

/// Generate a 32-byte random PSK encoded as 64 lowercase hex characters (`0600` on Unix).
pub fn generate_psk(out_path: &Path, force: bool) -> Result<String> {
    ensure_writable_target(out_path, force)?;
    let bytes = random_bytes::<32>()?;
    let hex = hex_encode(&bytes);
    let content = format!("{hex}\n");
    write_file_checked(out_path, content.as_bytes(), force, true)?;
    Ok(hex)
}

/// Generate an RFC 5280 X.509 v3 Ed25519 self-signed certificate and PKCS#8 PEM keypair via `rcgen`.
pub fn generate_self_signed_cert(
    san: &str,
    out_cert: &Path,
    out_key: &Path,
    days: u32,
    force: bool,
) -> Result<SelfSignedCertResult> {
    let normalized_san = validate_dns_san(san)?;
    ensure!(
        out_cert != out_key,
        "--out-cert must not be the same path as --out-key"
    );
    ensure!(
        (1..=MAX_SELF_SIGNED_DAYS).contains(&days),
        "--days must be between 1 and {MAX_SELF_SIGNED_DAYS}"
    );
    ensure_writable_target(out_cert, force)?;
    ensure_writable_target(out_key, force)?;

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| anyhow!("system clock is before UNIX_EPOCH"))?
        .as_secs();
    let not_before_ts = i64::try_from(now_unix.saturating_sub(BACKDATE_SECS))
        .context("not_before timestamp out of range")?;
    let not_after_u64 = now_unix
        .checked_add(u64::from(days).saturating_mul(SECONDS_PER_DAY))
        .ok_or_else(|| anyhow!("certificate validity overflows timestamp range"))?;
    let not_after_ts = i64::try_from(not_after_u64).context("not_after timestamp out of range")?;

    let key_pair =
        KeyPair::generate_for(&PKCS_ED25519).context("failed to generate Ed25519 keypair")?;
    let mut params =
        CertificateParams::new(vec![normalized_san.clone()]).context("invalid certificate SAN")?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, normalized_san.clone());
    params.distinguished_name = dn;
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    params.not_before = OffsetDateTime::from_unix_timestamp(not_before_ts)
        .context("invalid certificate not_before timestamp")?;
    params.not_after = OffsetDateTime::from_unix_timestamp(not_after_ts)
        .context("invalid certificate not_after timestamp")?;

    let cert = params
        .self_signed(&key_pair)
        .context("failed to self-sign X.509 certificate")?;
    let spki = spki_sha256_from_cert_der(cert.der())
        .context("self-check failed on generated X.509 certificate")?;
    let spki_sha256_hex = hex_encode(&spki);

    write_file_checked(out_cert, cert.pem().as_bytes(), force, false)?;
    write_file_checked(out_key, key_pair.serialize_pem().as_bytes(), force, true)?;

    Ok(SelfSignedCertResult {
        san: normalized_san,
        spki_sha256_hex,
    })
}

/// Extract and return the lowercase 64-char hex SPKI SHA-256 fingerprint of a PEM leaf certificate.
pub fn fingerprint_cert_file(cert_path: &Path) -> Result<String> {
    let (bytes, _) = read_canonical_file(cert_path)?;
    let certs = parse_pem_certs(&bytes)?;
    let leaf = certs
        .first()
        .ok_or_else(|| anyhow!("certificate file contained no leaf certificate"))?;
    let spki = spki_sha256_from_cert_der(leaf)?;
    Ok(hex_encode(&spki))
}

fn validate_dns_san(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('.');
    ensure!(
        !trimmed.is_empty() && trimmed.len() <= 253,
        "SAN DNS name must be between 1 and 253 ASCII characters"
    );
    ensure!(
        trimmed.is_ascii(),
        "SAN DNS name must be ASCII (use punycode for IDNs)"
    );
    for label in trimmed.split('.') {
        ensure!(
            !label.is_empty() && label.len() <= 63,
            "SAN DNS name contains an empty or oversized label"
        );
        ensure!(
            !label.starts_with('-') && !label.ends_with('-'),
            "SAN DNS label must not start or end with '-'"
        );
        ensure!(
            label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-'),
            "SAN DNS label contains invalid character"
        );
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn ensure_writable_target(path: &Path, force: bool) -> Result<()> {
    ensure!(
        !path.as_os_str().is_empty(),
        "output path must not be empty"
    );
    if !force && fs::symlink_metadata(path).is_ok() {
        bail!(
            "refusing to overwrite existing file '{}' (pass --force to overwrite)",
            path.display()
        );
    }
    Ok(())
}

fn write_file_checked(path: &Path, data: &[u8], force: bool, private: bool) -> Result<()> {
    #[cfg(not(unix))]
    let _ = private;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create directory '{}'", parent.display()))?;
    }

    if !force {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(if private { 0o600 } else { 0o644 });
        }
        let mut file = opts.open(path).with_context(|| {
            format!(
                "refusing to overwrite or failed to create '{}' (pass --force to overwrite)",
                path.display()
            )
        })?;
        file.write_all(data)
            .with_context(|| format!("failed to write '{}'", path.display()))?;
        file.sync_all()
            .with_context(|| format!("failed to sync '{}'", path.display()))?;
        return Ok(());
    }

    crate::fs_util::write_file_atomic(path, data, private)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);
    use crate::{
        crypto::decode_sha256_hex,
        relay::{
            build_tls13_client_config,
            proto::{AuthAlgorithm, HostAuthKey, ServerAuthKey},
        },
        tls::{
            StreamAcceptor as _, box_stream,
            mtls::MtlsConfig,
            server::{TlsServerConfig, TlsStreamAcceptor},
        },
    };
    use rustls_pki_types::ServerName;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio_rustls::TlsConnector;

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "reach-connect-keygen-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn keygen_ed25519_and_psk_and_force_guard() {
        let dir = temp_dir("ed25519-psk");
        let key_path = dir.join("node.key");
        let pub_path = dir.join("node.pub");
        let res = generate_ed25519_keypair(&key_path, Some(&pub_path), false).unwrap();
        assert_eq!(res.public_key_hex.len(), 64);

        let snippet: serde_json::Value = serde_json::from_str(&res.tenants_snippet).unwrap();
        assert_eq!(
            snippet.get("node_id").and_then(|v| v.as_str()),
            Some("node-1")
        );
        assert_eq!(
            snippet.get("sni_label").and_then(|v| v.as_str()),
            Some("node-1.reach.internal")
        );
        assert_eq!(
            snippet.get("auth").and_then(|v| v.as_str()),
            Some("ed25519")
        );
        assert!(snippet.get("key_file").and_then(|v| v.as_str()).is_some());
        assert!(
            snippet.get("public_key_hex").is_none(),
            "tenants_snippet must not include unused public_key_hex: {}",
            res.tenants_snippet
        );

        let _host_key = HostAuthKey::load(AuthAlgorithm::Ed25519, &key_path).unwrap();
        let _server_key = ServerAuthKey::load(AuthAlgorithm::Ed25519, &pub_path).unwrap();

        assert!(generate_ed25519_keypair(&key_path, Some(&pub_path), false).is_err());
        let res2 = generate_ed25519_keypair(&key_path, Some(&pub_path), true).unwrap();
        assert_ne!(res.public_key_hex, res2.public_key_hex);

        let psk_path = dir.join("node.psk");
        let psk1 = generate_psk(&psk_path, false).unwrap();
        assert_eq!(psk1.len(), 64);
        let _host_psk = HostAuthKey::load(AuthAlgorithm::HmacSha256, &psk_path).unwrap();
        assert!(generate_psk(&psk_path, false).is_err());
        let psk2 = generate_psk(&psk_path, true).unwrap();
        assert_ne!(psk1, psk2);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn self_signed_cert_completes_real_tls13_handshake_with_spki_pinning() {
        let dir = temp_dir("self-signed");
        let cert_path = dir.join("fullchain.pem");
        let key_path = dir.join("privkey.pem");
        let generated = generate_self_signed_cert(
            "node-1.reach.internal",
            &cert_path,
            &key_path,
            DEFAULT_SELF_SIGNED_DAYS,
            false,
        )
        .unwrap();
        assert_eq!(generated.san, "node-1.reach.internal");
        assert_eq!(generated.spki_sha256_hex.len(), 64);

        let fp = fingerprint_cert_file(&cert_path).unwrap();
        assert_eq!(fp, generated.spki_sha256_hex);

        assert!(
            generate_self_signed_cert("node-1.reach.internal", &cert_path, &key_path, 30, false)
                .is_err()
        );

        let acceptor = TlsStreamAcceptor::new(TlsServerConfig {
            cert_path: cert_path.clone(),
            key_path: key_path.clone(),
            mtls: MtlsConfig::default(),
            reload_poll_secs: 60,
            alpn_protocols: vec![],
        })
        .unwrap();
        let pin = decode_sha256_hex(&fp).unwrap();
        let client_cfg = build_tls13_client_config(Some(pin), None, None, vec![]).unwrap();
        let connector = TlsConnector::from(client_cfg);

        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let server_task = tokio::spawn(async move {
            let (mut tls, info) = acceptor.accept(box_stream(server_io)).await.unwrap();
            assert_eq!(info.sni.as_deref(), Some("node-1.reach.internal"));
            let mut buf = [0u8; 4];
            tls.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
            tls.write_all(b"pong").await.unwrap();
            tls.shutdown().await.unwrap();
        });

        let sni = ServerName::try_from("node-1.reach.internal".to_owned()).unwrap();
        let mut client_tls = connector.connect(sni, client_io).await.unwrap();
        client_tls.write_all(b"ping").await.unwrap();
        client_tls.flush().await.unwrap();
        let mut reply = [0u8; 4];
        client_tls.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"pong");
        server_task.await.unwrap();

        let wrong_pin = [0xaa; 32];
        let bad_cfg = build_tls13_client_config(Some(wrong_pin), None, None, vec![]).unwrap();
        let bad_connector = TlsConnector::from(bad_cfg);
        let acceptor2 = TlsStreamAcceptor::new(TlsServerConfig {
            cert_path,
            key_path,
            mtls: MtlsConfig::default(),
            reload_poll_secs: 60,
            alpn_protocols: vec![],
        })
        .unwrap();
        let (c2, s2) = tokio::io::duplex(16 * 1024);
        let s2_task = tokio::spawn(async move { acceptor2.accept(box_stream(s2)).await });
        let sni2 = ServerName::try_from("node-1.reach.internal".to_owned()).unwrap();
        assert!(bad_connector.connect(sni2, c2).await.is_err());
        let _ = s2_task.await;

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn self_signed_cert_supports_post_2049_generalized_time_validity() {
        let dir = temp_dir("post-2049");
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        let res = generate_self_signed_cert(
            "long-lived.reach.internal",
            &cert_path,
            &key_path,
            MAX_SELF_SIGNED_DAYS,
            false,
        )
        .unwrap();
        assert_eq!(
            fingerprint_cert_file(&cert_path).unwrap(),
            res.spki_sha256_hex
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

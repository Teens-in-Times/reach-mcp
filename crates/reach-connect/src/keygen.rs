#![forbid(unsafe_code)]
//! Zero-dependency cryptographic key and RFC 5280 X.509 v3 self-signed certificate generator
//! (`reach-connect keygen` and `reach-connect fingerprint`) backed exclusively by `ring`.

use crate::{
    crypto::{hex_encode, random_bytes},
    tls::{
        cert::{parse_pem_certs, read_canonical_file},
        spki_sha256_from_cert_der,
    },
};
use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::Engine as _;
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair as _},
};
use rustls_pki_types::CertificateDer;
use std::{
    fs::{self, OpenOptions},
    io::Write as _,
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

/// Default validity period (10 years) for self-signed Mode B / `tls-direct` certificates.
pub const DEFAULT_SELF_SIGNED_DAYS: u32 = 3650;
const MAX_SELF_SIGNED_DAYS: u32 = 36_500;
const BACKDATE_SECS: u64 = 300;
const SECONDS_PER_DAY: u64 = 86_400;

/// RFC 8410 Ed25519 AlgorithmIdentifier (`SEQUENCE { OID 1.3.101.112 }`, parameters absent).
const ED25519_ALG_ID_DER: &[u8] = &[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];
/// OID 2.5.4.3 (`commonName`).
const OID_COMMON_NAME: &[u8] = &[0x06, 0x03, 0x55, 0x04, 0x03];
/// OID 2.5.29.19 (`basicConstraints`).
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x13];
/// OID 2.5.29.15 (`keyUsage`).
const OID_KEY_USAGE: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x0f];
/// OID 2.5.29.37 (`extKeyUsage`).
const OID_EXT_KEY_USAGE: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x25];
/// OID 2.5.29.17 (`subjectAltName`).
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x11];
/// OID 1.3.6.1.5.5.7.3.1 (`id-kp-serverAuth`).
const OID_EKU_SERVER_AUTH: &[u8] = &[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
/// OID 1.3.6.1.5.5.7.3.2 (`id-kp-clientAuth`).
const OID_EKU_CLIENT_AUTH: &[u8] = &[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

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

/// Generate a pure-Rust RFC 5280 X.509 v3 Ed25519 self-signed certificate and PKCS#8 PEM keypair.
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

    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| anyhow!("failed to generate Ed25519 keypair"))?;
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .map_err(|_| anyhow!("failed to parse generated Ed25519 PKCS#8 keypair"))?;

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| anyhow!("system clock is before UNIX_EPOCH"))?
        .as_secs();
    let not_before = now_unix.saturating_sub(BACKDATE_SECS);
    let not_after = now_unix
        .checked_add(u64::from(days).saturating_mul(SECONDS_PER_DAY))
        .ok_or_else(|| anyhow!("certificate validity overflows timestamp range"))?;

    let cert_der = build_ed25519_self_signed_der(&kp, &normalized_san, not_before, not_after)?;
    let spki = spki_sha256_from_cert_der(&CertificateDer::from(cert_der.as_slice()))
        .context("self-check failed on generated X.509 certificate")?;
    let spki_sha256_hex = hex_encode(&spki);

    let cert_pem = encode_pem("CERTIFICATE", &cert_der);
    let key_pem = encode_pem("PRIVATE KEY", pkcs8.as_ref());

    write_file_checked(out_cert, cert_pem.as_bytes(), force, false)?;
    write_file_checked(out_key, key_pem.as_bytes(), force, true)?;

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

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy())
        .unwrap_or_else(|| "key".into());
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nonce = hex_encode(&random_bytes::<8>()?);
    let tmp_path = parent.join(format!(
        ".{file_name}.{}.{seq}.{nonce}.tmp",
        std::process::id()
    ));

    let write_res = (|| -> Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(if private { 0o600 } else { 0o644 });
        }
        let mut file = opts
            .open(&tmp_path)
            .with_context(|| format!("failed to create temp file '{}'", tmp_path.display()))?;
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, path)
            .with_context(|| format!("failed to replace '{}'", path.display()))?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

fn encode_pem(label: &str, der: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = String::with_capacity(b64.len() + label.len() * 2 + 64);
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

fn build_ed25519_self_signed_der(
    kp: &Ed25519KeyPair,
    san: &str,
    not_before_unix: u64,
    not_after_unix: u64,
) -> Result<Vec<u8>> {
    let mut serial = random_bytes::<16>()?;
    serial[0] &= 0x7f;
    if serial[0] == 0 {
        serial[0] = 1;
    }

    let version_ext = der_tlv(0xa0, &der_tlv(0x02, &[0x02])); // [0] EXPLICIT INTEGER 2 (v3)
    let serial_der = der_tlv(0x02, &serial);

    let cn_atv = der_sequence(&[OID_COMMON_NAME, &der_tlv(0x0c, san.as_bytes())]);
    let name_der = der_sequence(&[&der_tlv(0x31, &cn_atv)]);

    let validity_der = der_sequence(&[
        &der_x509_time(not_before_unix)?,
        &der_x509_time(not_after_unix)?,
    ]);

    let mut pub_bits = Vec::with_capacity(33);
    pub_bits.push(0x00); // 0 unused bits
    pub_bits.extend_from_slice(kp.public_key().as_ref());
    let spki_der = der_sequence(&[ED25519_ALG_ID_DER, &der_tlv(0x03, &pub_bits)]);

    // Extensions: BasicConstraints (cA=FALSE), KeyUsage (digitalSignature), EKU, SAN (DNSName).
    let bc_ext = der_extension(OID_BASIC_CONSTRAINTS, true, &der_sequence(&[]));
    let ku_ext = der_extension(OID_KEY_USAGE, true, &der_tlv(0x03, &[0x07, 0x80]));
    let eku_ext = der_extension(
        OID_EXT_KEY_USAGE,
        false,
        &der_sequence(&[OID_EKU_SERVER_AUTH, OID_EKU_CLIENT_AUTH]),
    );
    let san_entry = der_tlv(0x82, san.as_bytes()); // [2] IMPLICIT IA5String (dNSName)
    let san_ext = der_extension(OID_SUBJECT_ALT_NAME, false, &der_sequence(&[&san_entry]));
    let extensions_seq = der_sequence(&[&bc_ext, &ku_ext, &eku_ext, &san_ext]);
    let extensions_field = der_tlv(0xa3, &extensions_seq); // [3] EXPLICIT Extensions

    let tbs_der = der_sequence(&[
        &version_ext,
        &serial_der,
        ED25519_ALG_ID_DER,
        &name_der,
        &validity_der,
        &name_der,
        &spki_der,
        &extensions_field,
    ]);

    let sig = kp.sign(&tbs_der);
    let mut sig_bits = Vec::with_capacity(65);
    sig_bits.push(0x00); // 0 unused bits
    sig_bits.extend_from_slice(sig.as_ref());

    Ok(der_sequence(&[
        &tbs_der,
        ED25519_ALG_ID_DER,
        &der_tlv(0x03, &sig_bits),
    ]))
}

fn der_extension(oid_der: &[u8], critical: bool, value_der: &[u8]) -> Vec<u8> {
    let octet_val = der_tlv(0x04, value_der);
    if critical {
        der_sequence(&[oid_der, &[0x01, 0x01, 0xff], &octet_val])
    } else {
        der_sequence(&[oid_der, &octet_val])
    }
}

fn der_sequence(parts: &[&[u8]]) -> Vec<u8> {
    let total: usize = parts.iter().map(|p| p.len()).sum();
    let mut body = Vec::with_capacity(total);
    for part in parts {
        body.extend_from_slice(part);
    }
    der_tlv(0x30, &body)
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 5 + value.len());
    out.push(tag);
    let len = value.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xff) as u8);
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push(((len >> 8) & 0xff) as u8);
        out.push((len & 0xff) as u8);
    }
    out.extend_from_slice(value);
    out
}

/// Encode a Unix timestamp as RFC 5280 `Time` (`UTCTime` for 1950..=2049, `GeneralizedTime` otherwise).
fn der_x509_time(unix_secs: u64) -> Result<Vec<u8>> {
    let days = i64::try_from(unix_secs / SECONDS_PER_DAY)
        .map_err(|_| anyhow!("timestamp out of range"))?;
    let rem = unix_secs % SECONDS_PER_DAY;
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;
    let (year, month, day) = civil_from_days(days);
    ensure!(
        (1950..=9999).contains(&year),
        "certificate year {year} out of RFC 5280 range"
    );
    if (1950..=2049).contains(&year) {
        let yy = year % 100;
        let s = format!("{yy:02}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z");
        Ok(der_tlv(0x17, s.as_bytes()))
    } else {
        let s = format!("{year:04}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z");
        Ok(der_tlv(0x18, s.as_bytes()))
    }
}

/// Howard Hinnant's exact civil-from-days conversion (days since 1970-01-01).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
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

        // Must load cleanly into HostAuthKey and ServerAuthKey.
        let _host_key = HostAuthKey::load(AuthAlgorithm::Ed25519, &key_path).unwrap();
        let _server_key = ServerAuthKey::load(AuthAlgorithm::Ed25519, &pub_path).unwrap();

        // Refuses overwrite without --force, allows with --force.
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

        // fingerprint command must match generated SPKI SHA-256 identically.
        let fp = fingerprint_cert_file(&cert_path).unwrap();
        assert_eq!(fp, generated.spki_sha256_hex);

        // Refuses overwrite without --force.
        assert!(
            generate_self_signed_cert("node-1.reach.internal", &cert_path, &key_path, 30, false)
                .is_err()
        );

        // Real TLS 1.3 handshake: TlsStreamAcceptor (server) <-> SpkiPinVerifier (client).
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

        // Wrong SPKI pin must be rejected by SpkiPinVerifier.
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
    fn civil_date_and_x509_time_handle_utc_and_generalized_time() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(20_811), (2026, 12, 24));
        let utc = der_x509_time(1_798_070_400).unwrap();
        assert_eq!(utc[0], 0x17); // UTCTime
        // Year 2060 -> GeneralizedTime
        let gen_time = der_x509_time(2_840_140_800).unwrap();
        assert_eq!(gen_time[0], 0x18); // GeneralizedTime
    }
}

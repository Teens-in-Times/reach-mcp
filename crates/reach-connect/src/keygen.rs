#![forbid(unsafe_code)]
//! Cryptographic key, RFC 5280 X.509 v3 self-signed (multi-SAN DNS + IP), and private CA
//! certificate generator (`reach-connect keygen` and `reach-connect fingerprint`) backed
//! exclusively by `ring` + `rcgen`.

use crate::{
    crypto::{hex_encode, random_bytes},
    tls::{
        cert::{parse_pem_certs, parse_pem_private_key, read_canonical_file},
        ring_crypto_provider, spki_sha256_from_cert_der,
    },
};
use anyhow::{Context, Result, anyhow, bail, ensure};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, DnValue,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose,
    PKCS_ECDSA_P256_SHA256, PKCS_ED25519, SanType,
    string::{BmpString, Ia5String, PrintableString, TeletexString, UniversalString},
};
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair as _},
};
use rustls::sign::CertifiedKey;
use std::{
    fs::{self, OpenOptions},
    io::Write as _,
    net::IpAddr,
    path::Path,
    str::FromStr,
    time::{SystemTime, UNIX_EPOCH},
};
use time::OffsetDateTime;

/// Default validity period (10 years) for self-signed Mode B / `tls-direct` certificates.
pub const DEFAULT_SELF_SIGNED_DAYS: u32 = 3650;
const MAX_SELF_SIGNED_DAYS: u32 = 36_500;
const BACKDATE_SECS: u64 = 300;
const SECONDS_PER_DAY: u64 = 86_400;

/// Supported X.509 leaf/CA signature key algorithms (all backed by `ring`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KeyAlgorithm {
    #[default]
    Ed25519,
    EcdsaP256,
}

impl FromStr for KeyAlgorithm {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "ed25519" => Ok(Self::Ed25519),
            "ecdsa-p256" | "p256" | "secp256r1" => Ok(Self::EcdsaP256),
            other => {
                bail!("unsupported key algorithm '{other}' (expected 'ed25519' or 'ecdsa-p256')")
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct Ed25519KeygenResult {
    pub public_key_hex: String,
    /// Kept as `tenants_snippet` for API compatibility with `reach-core` (`nodes.json` entry).
    pub tenants_snippet: String,
}

#[derive(Debug, Clone)]
pub struct SelfSignedCertResult {
    pub san: String,
    pub sans: Vec<String>,
    pub spki_sha256_hex: String,
}

#[derive(Debug, Clone)]
pub struct CaCertResult {
    pub cn: String,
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

    let prev_key = if force { fs::read(out_key).ok() } else { None };
    let key_existed = prev_key.is_some() || fs::symlink_metadata(out_key).is_ok();
    write_file_checked(out_key, pkcs8.as_ref(), force, true)?;
    if let Some(pub_path) = out_pub {
        let content = format!("{public_key_hex}\n");
        if let Err(err) = write_file_checked(pub_path, content.as_bytes(), force, false) {
            if let Some(prev) = prev_key {
                let _ = crate::fs_util::write_file_atomic(out_key, &prev, true);
            } else if !key_existed {
                let _ = fs::remove_file(out_key);
            }
            return Err(err);
        }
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

/// Generate an RFC 5280 X.509 v3 Ed25519 self-signed certificate for a single DNS or IP SAN.
pub fn generate_self_signed_cert(
    san: &str,
    out_cert: &Path,
    out_key: &Path,
    days: u32,
    force: bool,
) -> Result<SelfSignedCertResult> {
    generate_self_signed_cert_multi(
        &[san.to_owned()],
        out_cert,
        out_key,
        days,
        KeyAlgorithm::Ed25519,
        force,
    )
}

/// Generate an RFC 5280 X.509 v3 self-signed certificate supporting multiple DNS and IP SANs
/// (ideal for EasyTier / Tailscale / LAN direct TLS) and selectable Ed25519 or ECDSA P-256 keys.
pub fn generate_self_signed_cert_multi(
    sans: &[String],
    out_cert: &Path,
    out_key: &Path,
    days: u32,
    alg: KeyAlgorithm,
    force: bool,
) -> Result<SelfSignedCertResult> {
    let (normalized, san_types) = parse_and_validate_sans(sans)?;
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

    let (not_before, not_after) = validity_window(days)?;
    let key_pair = generate_rcgen_keypair(alg)?;
    let primary_cn = normalized[0].clone();

    let mut params = CertificateParams::default();
    params.subject_alt_names = san_types;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, primary_cn.clone());
    params.distinguished_name = dn;
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    params.not_before = not_before;
    params.not_after = not_after;

    let cert = params
        .self_signed(&key_pair)
        .context("failed to self-sign X.509 certificate")?;
    let spki = spki_sha256_from_cert_der(cert.der())
        .context("self-check failed on generated X.509 certificate")?;
    let spki_sha256_hex = hex_encode(&spki);

    write_cert_and_key_pair(
        out_cert,
        cert.pem().as_bytes(),
        out_key,
        key_pair.serialize_pem().as_bytes(),
        force,
    )?;

    Ok(SelfSignedCertResult {
        san: primary_cn,
        sans: normalized,
        spki_sha256_hex,
    })
}

/// Generate a private root CA certificate and key (`0600`) for zero-`openssl` mTLS deployments.
pub fn generate_ca_cert(
    cn: &str,
    out_cert: &Path,
    out_key: &Path,
    days: u32,
    alg: KeyAlgorithm,
    force: bool,
) -> Result<CaCertResult> {
    let cn_trimmed = cn.trim();
    ensure!(
        !cn_trimmed.is_empty()
            && cn_trimmed.len() <= 128
            && !cn_trimmed.chars().any(char::is_control),
        "CA Common Name must be 1..=128 characters without control chars"
    );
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

    let (not_before, not_after) = validity_window(days)?;
    let key_pair = generate_rcgen_keypair(alg)?;

    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, cn_trimmed.to_owned());
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.not_before = not_before;
    params.not_after = not_after;

    let cert = params
        .self_signed(&key_pair)
        .context("failed to self-sign CA X.509 certificate")?;
    let spki = spki_sha256_from_cert_der(cert.der())
        .context("self-check failed on generated CA certificate")?;

    write_cert_and_key_pair(
        out_cert,
        cert.pem().as_bytes(),
        out_key,
        key_pair.serialize_pem().as_bytes(),
        force,
    )?;

    Ok(CaCertResult {
        cn: cn_trimmed.to_owned(),
        spki_sha256_hex: hex_encode(&spki),
    })
}

/// Sign a leaf server/client certificate with an existing private CA cert + key.
///
/// Supports DNS and IP SANs, verifies that `ca_key_path` cryptographically matches `ca_cert_path`,
/// extracts the CA's Subject DN directly from DER (zero external ASN.1 crates required), and writes
/// the signed leaf cert and private key (`0600`).
#[allow(clippy::too_many_arguments)]
pub fn sign_leaf_cert(
    ca_cert_path: &Path,
    ca_key_path: &Path,
    sans: &[String],
    out_cert: &Path,
    out_key: &Path,
    days: u32,
    alg: KeyAlgorithm,
    client_auth_only: bool,
    force: bool,
) -> Result<SelfSignedCertResult> {
    let (normalized, san_types) = parse_and_validate_sans(sans)?;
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

    let (ca_cert_bytes, _) = read_canonical_file(ca_cert_path)
        .with_context(|| format!("failed to read CA cert '{}'", ca_cert_path.display()))?;
    let (ca_key_bytes, _) = read_canonical_file(ca_key_path)
        .with_context(|| format!("failed to read CA key '{}'", ca_key_path.display()))?;
    let ca_certs = parse_pem_certs(&ca_cert_bytes)?;
    let ca_leaf = ca_certs
        .first()
        .ok_or_else(|| anyhow!("CA certificate file contained no certificate"))?;
    let ca_rustls_key = parse_pem_private_key(&ca_key_bytes)?;
    // Verify CA private key cryptographically matches CA certificate before signing.
    let ck = CertifiedKey::from_der(ca_certs.clone(), ca_rustls_key, &ring_crypto_provider())
        .map_err(|e| anyhow!("invalid CA cert/key pair: {e}"))?;
    ck.keys_match()
        .map_err(|_| anyhow!("CA private key does not match CA certificate public key"))?;

    let ca_ski = verify_cert_is_ca_and_extract_ski(ca_leaf.as_ref())
        .context("CA certificate validation failed (refusing to sign with non-CA certificate)")?;
    let ca_dn = parse_cert_subject_dn(ca_leaf.as_ref())
        .context("failed to extract Subject DN from CA certificate")?;
    let ca_key_str =
        std::str::from_utf8(&ca_key_bytes).context("CA private key is not UTF-8 PEM")?;
    let ca_key_pair =
        KeyPair::from_pem(ca_key_str).context("failed to parse CA private key PEM")?;
    let has_ca_ski = ca_ski.is_some();
    let mut ca_params = CertificateParams::default();
    ca_params.distinguished_name = ca_dn;
    if let Some(ski) = ca_ski {
        ca_params.key_identifier_method = KeyIdMethod::PreSpecified(ski);
    }
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let issuer = Issuer::new(ca_params, ca_key_pair);

    let (not_before, not_after) = validity_window(days)?;
    let leaf_key = generate_rcgen_keypair(alg)?;
    let primary_cn = normalized[0].clone();

    let mut params = CertificateParams::default();
    params.use_authority_key_identifier_extension = has_ca_ski;
    params.subject_alt_names = san_types;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, primary_cn.clone());
    params.distinguished_name = dn;
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = if client_auth_only {
        vec![ExtendedKeyUsagePurpose::ClientAuth]
    } else {
        vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ]
    };
    params.not_before = not_before;
    params.not_after = not_after;

    let cert = params
        .signed_by(&leaf_key, &issuer)
        .context("failed to sign leaf certificate with CA")?;
    let spki = spki_sha256_from_cert_der(cert.der())
        .context("self-check failed on signed leaf certificate")?;

    write_cert_and_key_pair(
        out_cert,
        cert.pem().as_bytes(),
        out_key,
        leaf_key.serialize_pem().as_bytes(),
        force,
    )?;

    Ok(SelfSignedCertResult {
        san: primary_cn,
        sans: normalized,
        spki_sha256_hex: hex_encode(&spki),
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

fn generate_rcgen_keypair(alg: KeyAlgorithm) -> Result<KeyPair> {
    match alg {
        KeyAlgorithm::Ed25519 => {
            KeyPair::generate_for(&PKCS_ED25519).context("failed to generate Ed25519 keypair")
        }
        KeyAlgorithm::EcdsaP256 => KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .context("failed to generate ECDSA P-256 keypair"),
    }
}

fn validity_window(days: u32) -> Result<(OffsetDateTime, OffsetDateTime)> {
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
    let not_before = OffsetDateTime::from_unix_timestamp(not_before_ts)
        .context("invalid certificate not_before timestamp")?;
    let not_after = OffsetDateTime::from_unix_timestamp(not_after_ts)
        .context("invalid certificate not_after timestamp")?;
    Ok((not_before, not_after))
}

fn parse_and_validate_sans(raw_sans: &[String]) -> Result<(Vec<String>, Vec<SanType>)> {
    ensure!(!raw_sans.is_empty(), "at least one --san must be provided");
    let mut normalized = Vec::with_capacity(raw_sans.len());
    let mut san_types = Vec::with_capacity(raw_sans.len());
    for raw in raw_sans {
        let trimmed = raw.trim();
        let parsed_ip =
            if let Some(v6_raw) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                v6_raw.parse::<std::net::Ipv6Addr>().ok().map(IpAddr::V6)
            } else {
                trimmed.parse::<IpAddr>().ok()
            };
        if let Some(ip) = parsed_ip {
            normalized.push(ip.to_string());
            san_types.push(SanType::IpAddress(ip));
        } else {
            let dns = validate_dns_san(trimmed)?;
            let ia5 = Ia5String::try_from(dns.clone())
                .map_err(|_| anyhow!("SAN DNS name '{dns}' is not a valid IA5String"))?;
            normalized.push(dns);
            san_types.push(SanType::DnsName(ia5));
        }
    }
    Ok((normalized, san_types))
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

/// Verify that an X.509 v3 certificate DER blob contains `BasicConstraints` (`2.5.29.19`)
/// with `cA = TRUE`, and extract its `SubjectKeyIdentifier` (`2.5.29.14`) if present so signed
/// leaf certificates emit an exact matching `AuthorityKeyIdentifier` even for external OpenSSL/mkcert CAs.
fn verify_cert_is_ca_and_extract_ski(der: &[u8]) -> Result<Option<Vec<u8>>> {
    const OID_SUBJECT_KEY_IDENTIFIER: &[u8] = &[0x55, 0x1D, 0x0E];
    const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x13];

    let (tag, cert_body, cert_after) = read_der_tlv(der)?;
    ensure!(
        tag == 0x30 && cert_after.is_empty(),
        "expected outer Certificate SEQUENCE without trailing bytes"
    );
    let (tbs_tag, tbs_body, _) = read_der_tlv(cert_body)?;
    ensure!(tbs_tag == 0x30, "expected TBSCertificate SEQUENCE");

    let mut rest = tbs_body;
    ensure!(
        rest.first() == Some(&0xA0),
        "CA certificate must be X.509 v3 with BasicConstraints(cA=true)"
    );
    let (_, _, after_ver) = read_der_tlv(rest)?;
    rest = after_ver;
    for _ in 0..6 {
        let (_, _, after) = read_der_tlv(rest)?;
        rest = after;
    }
    let mut is_ca = false;
    let mut bc_seen = false;
    let mut ski: Option<Vec<u8>> = None;
    let mut exts_seen = false;
    while !rest.is_empty() {
        let (field_tag, field_body, after_field) = read_der_tlv(rest)?;
        rest = after_field;
        if field_tag != 0xA3 {
            continue;
        }
        ensure!(
            !exts_seen,
            "duplicate Extensions [3] field in TBSCertificate"
        );
        exts_seen = true;
        let (exts_tag, mut exts_body, exts_after) = read_der_tlv(field_body)?;
        ensure!(
            exts_tag == 0x30 && exts_after.is_empty(),
            "expected Extensions SEQUENCE"
        );
        while !exts_body.is_empty() {
            let (ext_tag, ext_body, after_ext) = read_der_tlv(exts_body)?;
            exts_body = after_ext;
            ensure!(ext_tag == 0x30, "expected Extension SEQUENCE");
            let (oid_tag, oid_val, after_oid) = read_der_tlv(ext_body)?;
            ensure!(oid_tag == 0x06, "expected Extension OID");
            let mut ext_rest = after_oid;
            if ext_rest.first() == Some(&0x01) {
                let (_, crit_val, after_crit) = read_der_tlv(ext_rest)?;
                ensure!(
                    crit_val == [0xFF] || crit_val == [0x00],
                    "non-canonical DER BOOLEAN in extension criticality"
                );
                ext_rest = after_crit;
            }
            let (oct_tag, oct_val, ext_after) = read_der_tlv(ext_rest)?;
            ensure!(
                oct_tag == 0x04 && ext_after.is_empty(),
                "expected X.509 extension OCTET STRING"
            );
            if oid_val == OID_BASIC_CONSTRAINTS {
                ensure!(
                    !bc_seen,
                    "duplicate BasicConstraints extension in CA certificate"
                );
                bc_seen = true;
                let (bc_tag, bc_body, bc_after) = read_der_tlv(oct_val)?;
                ensure!(
                    bc_tag == 0x30 && bc_after.is_empty(),
                    "expected BasicConstraints SEQUENCE"
                );
                let Some(&0x01) = bc_body.first() else {
                    bail!("CA certificate BasicConstraints extension has cA=false");
                };
                let (_, bool_val, after_bool) = read_der_tlv(bc_body)?;
                if bool_val == [0x00] {
                    bail!("CA certificate BasicConstraints extension has cA=false");
                }
                ensure!(
                    bool_val == [0xFF],
                    "non-canonical DER BOOLEAN in BasicConstraints"
                );
                if !after_bool.is_empty() {
                    let (plen_tag, plen_val, after_plen) = read_der_tlv(after_bool)?;
                    ensure!(
                        plen_tag == 0x02
                            && !plen_val.is_empty()
                            && (plen_val[0] & 0x80) == 0
                            && after_plen.is_empty(),
                        "invalid pathLenConstraint in BasicConstraints"
                    );
                }
                is_ca = true;
            } else if oid_val == OID_SUBJECT_KEY_IDENTIFIER {
                ensure!(
                    ski.is_none(),
                    "duplicate SubjectKeyIdentifier extension in CA certificate"
                );
                let (ski_tag, key_id, ski_after) = read_der_tlv(oct_val)?;
                ensure!(
                    ski_tag == 0x04 && !key_id.is_empty() && ski_after.is_empty(),
                    "invalid SubjectKeyIdentifier OCTET STRING"
                );
                ski = Some(key_id.to_vec());
            }
        }
    }
    ensure!(
        is_ca,
        "CA certificate is missing BasicConstraints(cA=true) extension"
    );
    Ok(ski)
}

/// Decode a DER OBJECT IDENTIFIER body per ITU-T X.690 §8.19 (supporting multi-byte first
/// subidentifiers such as `2.999.*`, rejecting non-minimal leading `0x80` octets, and detecting
/// `u64` arc overflow instead of silently shifting high bits out).
fn decode_der_oid(bytes: &[u8]) -> Result<Vec<u64>> {
    ensure!(!bytes.is_empty(), "empty DER OID");
    let mut arcs = Vec::new();
    let mut acc = 0u128;
    let mut in_arc = false;
    let mut is_first = true;
    for &b in bytes {
        if !in_arc && b == 0x80 {
            bail!("non-minimal leading 0x80 in DER OID subidentifier");
        }
        ensure!(acc >> 121 == 0, "DER OID arc overflow");
        acc = (acc << 7) | u128::from(b & 0x7F);
        in_arc = true;
        if b & 0x80 == 0 {
            if is_first {
                let (arc0, arc1_raw) = if acc < 40 {
                    (0u64, acc)
                } else if acc < 80 {
                    (1u64, acc - 40)
                } else {
                    (2u64, acc - 80)
                };
                let arc1 =
                    u64::try_from(arc1_raw).map_err(|_| anyhow!("DER OID arc exceeds u64"))?;
                arcs.push(arc0);
                arcs.push(arc1);
                is_first = false;
            } else {
                let arc = u64::try_from(acc).map_err(|_| anyhow!("DER OID arc exceeds u64"))?;
                arcs.push(arc);
            }
            acc = 0;
            in_arc = false;
        }
    }
    ensure!(!in_arc, "truncated multi-byte DER OID arc");
    Ok(arcs)
}

fn decode_dn_value(tag: u8, bytes: &[u8]) -> Result<DnValue> {
    match tag {
        0x0C => {
            let s = std::str::from_utf8(bytes)
                .context("invalid UTF-8 in CA Subject UTF8String")?
                .to_owned();
            Ok(DnValue::Utf8String(s))
        }
        0x13 => {
            let s = std::str::from_utf8(bytes)
                .context("invalid ASCII in CA Subject PrintableString")?
                .to_owned();
            let ps = PrintableString::try_from(s)
                .map_err(|_| anyhow!("invalid PrintableString in CA Subject DN"))?;
            Ok(DnValue::PrintableString(ps))
        }
        0x14 => {
            let s = std::str::from_utf8(bytes)
                .context("invalid UTF-8 in CA Subject TeletexString")?
                .to_owned();
            let ts = TeletexString::try_from(s)
                .map_err(|_| anyhow!("invalid TeletexString in CA Subject DN"))?;
            Ok(DnValue::TeletexString(ts))
        }
        0x16 => {
            let s = std::str::from_utf8(bytes)
                .context("invalid ASCII in CA Subject IA5String")?
                .to_owned();
            let ia5 = Ia5String::try_from(s)
                .map_err(|_| anyhow!("invalid IA5String in CA Subject DN"))?;
            Ok(DnValue::Ia5String(ia5))
        }
        0x1C => {
            let us = UniversalString::from_utf32be(bytes.to_vec())
                .map_err(|_| anyhow!("invalid UniversalString in CA Subject DN"))?;
            Ok(DnValue::UniversalString(us))
        }
        0x1E => {
            ensure!(
                bytes.len().is_multiple_of(2),
                "BMPString byte length must be a multiple of 2"
            );
            let units: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&c| u16::from_be_bytes(c))
                .collect();
            let s =
                String::from_utf16(&units).context("invalid UTF-16BE in CA Subject BMPString")?;
            let bmp = BmpString::try_from(s)
                .map_err(|_| anyhow!("invalid BMPString in CA Subject DN"))?;
            Ok(DnValue::BmpString(bmp))
        }
        other => bail!("unsupported ASN.1 string tag 0x{other:02x} in CA Subject DN"),
    }
}

/// DER walker faithfully extracting the CA certificate's Subject DN (preserving ASN.1 string tags
/// and arbitrary OIDs via `DnType::CustomDnType`) so `rcgen::Issuer::new` emits byte-exact
/// Issuer DER matching `rustls-webpki`.
fn parse_cert_subject_dn(der: &[u8]) -> Result<DistinguishedName> {
    let (tag, cert_body, _) = read_der_tlv(der)?;
    ensure!(tag == 0x30, "expected outer Certificate SEQUENCE");
    let (tbs_tag, tbs_body, _) = read_der_tlv(cert_body)?;
    ensure!(tbs_tag == 0x30, "expected TBSCertificate SEQUENCE");

    let mut rest = tbs_body;
    if rest.first() == Some(&0xA0) {
        let (_, _, after) = read_der_tlv(rest)?;
        rest = after;
    }
    for _ in 0..4 {
        let (_, _, after) = read_der_tlv(rest)?;
        rest = after;
    }
    let (subj_tag, mut subj_body, _) = read_der_tlv(rest)?;
    ensure!(subj_tag == 0x30, "expected Subject Name SEQUENCE");

    let mut dn = DistinguishedName::new();
    let mut seen_types: Vec<DnType> = Vec::new();
    let mut found = 0usize;
    while !subj_body.is_empty() {
        let (set_tag, mut rdn_body, after_set) = read_der_tlv(subj_body)?;
        subj_body = after_set;
        ensure!(set_tag == 0x31, "expected RDN SET in CA Subject DN");
        let mut rdn_attrs = 0usize;
        while !rdn_body.is_empty() {
            rdn_attrs += 1;
            ensure!(
                rdn_attrs == 1,
                "multi-valued RDN in CA Subject DN cannot be faithfully reproduced"
            );
            let (atv_tag, atv_body, after_atv) = read_der_tlv(rdn_body)?;
            rdn_body = after_atv;
            ensure!(atv_tag == 0x30, "expected AttributeTypeAndValue SEQUENCE");
            let (oid_tag, oid_val, after_oid) = read_der_tlv(atv_body)?;
            ensure!(oid_tag == 0x06, "expected OID in AttributeTypeAndValue");
            let (val_tag, val_bytes, after_val) = read_der_tlv(after_oid)?;
            ensure!(
                after_val.is_empty(),
                "unexpected trailing bytes in AttributeTypeAndValue"
            );
            let dn_type = match oid_val {
                [0x55, 0x04, 0x03] => DnType::CommonName,
                [0x55, 0x04, 0x06] => DnType::CountryName,
                [0x55, 0x04, 0x07] => DnType::LocalityName,
                [0x55, 0x04, 0x08] => DnType::StateOrProvinceName,
                [0x55, 0x04, 0x0A] => DnType::OrganizationName,
                [0x55, 0x04, 0x0B] => DnType::OrganizationalUnitName,
                other => DnType::CustomDnType(decode_der_oid(other)?),
            };
            ensure!(
                !seen_types.contains(&dn_type),
                "duplicate RDN attribute type in CA Subject DN cannot be faithfully reproduced"
            );
            seen_types.push(dn_type.clone());
            let dn_val = decode_dn_value(val_tag, val_bytes)?;
            dn.push(dn_type, dn_val);
            found += 1;
        }
    }
    ensure!(
        found > 0,
        "CA certificate Subject DN contained no attributes"
    );
    Ok(dn)
}

fn read_der_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8])> {
    ensure!(input.len() >= 2, "truncated DER TLV");
    let tag = input[0];
    let len_byte = input[1];
    let (len, hdr_len) = if len_byte & 0x80 == 0 {
        (usize::from(len_byte), 2usize)
    } else {
        let count = usize::from(len_byte & 0x7F);
        ensure!(
            (1..=4).contains(&count) && input.len() >= 2 + count && input[2] != 0,
            "invalid or non-minimal DER length encoding"
        );
        let mut len = 0usize;
        for &b in &input[2..2 + count] {
            len = (len << 8) | usize::from(b);
        }
        ensure!(len >= 128, "non-minimal DER long-form length");
        (len, 2 + count)
    };
    let end = hdr_len
        .checked_add(len)
        .ok_or_else(|| anyhow!("DER length overflow"))?;
    ensure!(end <= input.len(), "DER value exceeds input buffer");
    Ok((tag, &input[hdr_len..end], &input[end..]))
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

fn write_cert_and_key_pair(
    out_cert: &Path,
    cert_pem: &[u8],
    out_key: &Path,
    key_pem: &[u8],
    force: bool,
) -> Result<()> {
    ensure!(
        out_cert != out_key,
        "certificate and private key output paths must differ"
    );
    let prev_cert = if force { fs::read(out_cert).ok() } else { None };
    let cert_existed = prev_cert.is_some() || fs::symlink_metadata(out_cert).is_ok();
    write_file_checked(out_cert, cert_pem, force, false)?;
    if let Err(err) = write_file_checked(out_key, key_pem, force, true) {
        if let Some(prev) = prev_cert {
            let _ = crate::fs_util::write_file_atomic(out_cert, &prev, false);
        } else if !cert_existed {
            let _ = fs::remove_file(out_cert);
        }
        return Err(err);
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
            build_tls13_client_config, load_certs_and_key,
            proto::{AuthAlgorithm, HostAuthKey, ServerAuthKey},
        },
        tls::{
            StreamAcceptor as _, box_stream,
            mtls::{MtlsConfig, MtlsMode},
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
    fn decode_der_oid_handles_multibyte_first_arc_and_rejects_overflow_or_nonminimal() {
        // 2.5.4.3 -> [0x55, 0x04, 0x03]
        assert_eq!(
            decode_der_oid(&[0x55, 0x04, 0x03]).unwrap(),
            vec![2, 5, 4, 3]
        );
        // Multi-byte first subidentifier: 2.100.3 -> first = 80 + 100 = 180 = (1 << 7) | 52 -> [0x81, 0x34, 0x03]
        assert_eq!(
            decode_der_oid(&[0x81, 0x34, 0x03]).unwrap(),
            vec![2, 100, 3]
        );
        // Max u64 subsequent arc: 2^64 - 1 = 10 base-128 bytes: [0x81, 0xFF x 8, 0x7F]
        let max_u64_oid = [
            0x55, 0x81, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F,
        ];
        assert_eq!(decode_der_oid(&max_u64_oid).unwrap(), vec![2, 5, u64::MAX]);
        // > u64::MAX arc MUST fail instead of silently truncating via checked_shl(7)!
        let overflow_oid = [
            0x55, 0x82, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00,
        ];
        assert!(decode_der_oid(&overflow_oid).is_err());
        // Leading 0x80 non-minimal subidentifier MUST fail.
        assert!(decode_der_oid(&[0x80, 0x55, 0x01]).is_err());
        assert!(decode_der_oid(&[0x55, 0x80, 0x01]).is_err());
    }

    #[test]
    fn keygen_ed25519_and_psk_and_force_guard() {
        let dir = temp_dir("ed25519-psk");
        let key_path = dir.join("node.key");
        let pub_path = dir.join("node.pub");
        let res = generate_ed25519_keypair(&key_path, Some(&pub_path), false).unwrap();
        assert_eq!(res.public_key_hex.len(), 64);

        let snippet: serde_json::Value = serde_json::from_str(&res.tenants_snippet).unwrap();
        assert_eq!(snippet["auth"], "ed25519");
        assert!(
            snippet.get("public_key_hex").is_none(),
            "tenants_snippet must not include unused public_key_hex: {}",
            res.tenants_snippet
        );

        let _hk = HostAuthKey::load(AuthAlgorithm::Ed25519, &key_path).unwrap();
        let _sk = ServerAuthKey::load(AuthAlgorithm::Ed25519, &pub_path).unwrap();

        assert!(generate_ed25519_keypair(&key_path, Some(&pub_path), false).is_err());
        let _ = generate_ed25519_keypair(&key_path, Some(&pub_path), true).unwrap();

        let psk_path = dir.join("node.psk");
        let hex = generate_psk(&psk_path, false).unwrap();
        assert_eq!(hex.len(), 64);
        let _hk_psk = HostAuthKey::load(AuthAlgorithm::HmacSha256, &psk_path).unwrap();
        assert!(generate_psk(&psk_path, false).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn self_signed_multi_san_with_ip_and_ecdsa_p256_completes_tls13_handshake() {
        let dir = temp_dir("multi-san-ip");
        let cert_path = dir.join("node.crt");
        let key_path = dir.join("node.key");
        let generated = generate_self_signed_cert_multi(
            &[
                "node.lan".to_owned(),
                "127.0.0.1".to_owned(),
                "10.144.0.5".to_owned(),
            ],
            &cert_path,
            &key_path,
            30,
            KeyAlgorithm::EcdsaP256,
            false,
        )
        .unwrap();
        assert_eq!(generated.sans.len(), 3);
        assert_eq!(
            fingerprint_cert_file(&cert_path).unwrap(),
            generated.spki_sha256_hex
        );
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
        let pin = decode_sha256_hex(&generated.spki_sha256_hex).unwrap();
        let client_cfg = build_tls13_client_config(Some(pin), None, None, vec![]).unwrap();
        let connector = TlsConnector::from(client_cfg);

        let (server_io, client_io) = tokio::io::duplex(64 * 1024);
        let srv = tokio::spawn(async move {
            let (mut s, _) = acceptor.accept(box_stream(server_io)).await.unwrap();
            let mut buf = [0u8; 4];
            s.read_exact(&mut buf).await.unwrap();
            s.write_all(&buf).await.unwrap();
        });
        let ip_sn = ServerName::try_from("127.0.0.1").unwrap();
        let mut cli = connector.connect(ip_sn, client_io).await.unwrap();
        cli.write_all(b"ping").await.unwrap();
        let mut reply = [0u8; 4];
        cli.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ping");
        srv.await.unwrap();

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn private_ca_signs_server_and_client_certs_for_mtls_verify_ca_handshake() {
        let dir = temp_dir("private-ca-mtls");
        let ca_cert = dir.join("ca.crt");
        let ca_key = dir.join("ca.key");
        let srv_cert = dir.join("server.crt");
        let srv_key = dir.join("server.key");
        let cli_cert = dir.join("client.crt");
        let cli_key = dir.join("client.key");

        let ca_res = generate_ca_cert(
            "Reach Private CA",
            &ca_cert,
            &ca_key,
            365,
            KeyAlgorithm::EcdsaP256,
            false,
        )
        .unwrap();
        assert_eq!(ca_res.cn, "Reach Private CA");

        sign_leaf_cert(
            &ca_cert,
            &ca_key,
            &["10.144.0.9".to_owned(), "host.easytier.local".to_owned()],
            &srv_cert,
            &srv_key,
            90,
            KeyAlgorithm::EcdsaP256,
            false,
            false,
        )
        .unwrap();

        sign_leaf_cert(
            &ca_cert,
            &ca_key,
            &["agent-client.local".to_owned()],
            &cli_cert,
            &cli_key,
            90,
            KeyAlgorithm::Ed25519,
            true,
            false,
        )
        .unwrap();

        // Server enforces mTLS verified strictly against our private CA!
        let acceptor = TlsStreamAcceptor::new(TlsServerConfig {
            cert_path: srv_cert,
            key_path: srv_key,
            mtls: MtlsConfig {
                mode: MtlsMode::Required,
                client_ca_path: Some(ca_cert.clone()),
                pinned_spki_sha256: vec![],
            },
            reload_poll_secs: 60,
            alpn_protocols: vec![],
        })
        .unwrap();

        // Client trusts our private CA (no SPKI pin!) and presents our CA-signed client cert,
        // verifying server IP SAN `10.144.0.9`!
        let client_auth = load_certs_and_key(&cli_cert, &cli_key).unwrap();
        let client_cfg =
            build_tls13_client_config(None, Some(&ca_cert), Some(client_auth), vec![]).unwrap();
        let connector = TlsConnector::from(client_cfg);

        let (server_io, client_io) = tokio::io::duplex(64 * 1024);
        let srv = tokio::spawn(async move {
            let (mut s, peer) = acceptor.accept(box_stream(server_io)).await.unwrap();
            assert!(peer.client_spki_sha256.is_some());
            let mut buf = [0u8; 4];
            s.read_exact(&mut buf).await.unwrap();
            s.write_all(&buf).await.unwrap();
        });
        let sn = ServerName::try_from("10.144.0.9").unwrap();
        let mut cli = connector.connect(sn, client_io).await.unwrap();
        cli.write_all(b"mtls").await.unwrap();
        let mut reply = [0u8; 4];
        cli.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"mtls");
        srv.await.unwrap();

        // Refuses signing with a non-CA leaf certificate!
        let bad_out_cert = dir.join("bad-leaf.crt");
        let bad_out_key = dir.join("bad-leaf.key");
        let err = sign_leaf_cert(
            &cli_cert,
            &cli_key,
            &["evil.local".to_owned()],
            &bad_out_cert,
            &bad_out_key,
            30,
            KeyAlgorithm::Ed25519,
            false,
            false,
        )
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("BasicConstraints")
                || format!("{err:#}").contains("non-CA"),
            "unexpected error: {err:#}"
        );

        // External-style CA with custom 20-byte SKI + multi-byte first OID arc (2.999.1) preserves exact Issuer DN & AKI == SKI!
        let ext_ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ext_ca_params = CertificateParams::default();
        let mut ext_dn = DistinguishedName::new();
        ext_dn.push(DnType::CountryName, "HK");
        ext_dn.push(DnType::OrganizationName, "Reach Lab");
        ext_dn.push(DnType::CustomDnType(vec![2, 999, 1]), "multibyte-arc");
        ext_dn.push(DnType::CommonName, "External Custom SKI CA");
        ext_ca_params.distinguished_name = ext_dn;
        let custom_ski = vec![0x42u8; 20];
        ext_ca_params.key_identifier_method = KeyIdMethod::PreSpecified(custom_ski.clone());
        ext_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ext_ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ext_ca_cert_obj = ext_ca_params.self_signed(&ext_ca_key).unwrap();
        let ext_ca_cert_path = dir.join("ext-ca.crt");
        let ext_ca_key_path = dir.join("ext-ca.key");
        fs::write(&ext_ca_cert_path, ext_ca_cert_obj.pem()).unwrap();
        fs::write(&ext_ca_key_path, ext_ca_key.serialize_pem()).unwrap();

        let ext_leaf_cert = dir.join("ext-leaf.crt");
        let ext_leaf_key = dir.join("ext-leaf.key");
        sign_leaf_cert(
            &ext_ca_cert_path,
            &ext_ca_key_path,
            &["ext.reach.internal".to_owned()],
            &ext_leaf_cert,
            &ext_leaf_key,
            30,
            KeyAlgorithm::Ed25519,
            false,
            true,
        )
        .unwrap();
        let (leaf_certs, _) = load_certs_and_key(&ext_leaf_cert, &ext_leaf_key).unwrap();
        let expected_aki_field = [vec![0x80u8, 20u8], custom_ski].concat();
        assert!(
            leaf_certs[0]
                .as_ref()
                .windows(expected_aki_field.len())
                .any(|w| w == expected_aki_field.as_slice()),
            "signed leaf AKI must match external CA's custom SKI"
        );
        // Verify rustls-webpki validates the signed leaf against the custom-OID CA!
        let ext_client_cfg =
            build_tls13_client_config(None, Some(&ext_ca_cert_path), None, vec![]).unwrap();
        let ext_acceptor =
            TlsStreamAcceptor::new(TlsServerConfig::new(&ext_leaf_cert, &ext_leaf_key)).unwrap();
        let (s_io, c_io) = tokio::io::duplex(64 * 1024);
        let s_task = tokio::spawn(async move {
            let (mut s, _) = ext_acceptor.accept(box_stream(s_io)).await.unwrap();
            let mut b = [0u8; 2];
            s.read_exact(&mut b).await.unwrap();
            s.write_all(&b).await.unwrap();
        });
        let mut c_tls = TlsConnector::from(ext_client_cfg)
            .connect(ServerName::try_from("ext.reach.internal").unwrap(), c_io)
            .await
            .unwrap();
        c_tls.write_all(b"ok").await.unwrap();
        let mut r = [0u8; 2];
        c_tls.read_exact(&mut r).await.unwrap();
        assert_eq!(&r, b"ok");
        s_task.await.unwrap();

        // External minimal v3 CA without SubjectKeyIdentifier must NOT get a mismatched synthesized AKI on signed leaves!
        let noski_ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut noski_ca_params = CertificateParams::default();
        noski_ca_params.use_authority_key_identifier_extension = false;
        let mut noski_dn = DistinguishedName::new();
        noski_dn.push(DnType::CommonName, "Minimal No-SKI External CA");
        noski_ca_params.distinguished_name = noski_dn;
        noski_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        noski_ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let raw_ca_der = noski_ca_params
            .self_signed(&noski_ca_key)
            .unwrap()
            .der()
            .to_vec();
        // Verify helper test builder: strip SKI by building a v3 CA without SKI if rcgen emitted one,
        // or check `verify_cert_is_ca_and_extract_ski` when SKI is absent.
        let noski_der = strip_ski_extension_for_test(&raw_ca_der, &noski_ca_key);
        assert_eq!(
            verify_cert_is_ca_and_extract_ski(&noski_der).unwrap(),
            None,
            "test CA must have BasicConstraints(cA=true) and no SKI"
        );
        let noski_ca_pem = pem_encode_cert_for_test(&noski_der);
        let noski_ca_cert_path = dir.join("noski-ca.crt");
        let noski_ca_key_path = dir.join("noski-ca.key");
        fs::write(&noski_ca_cert_path, noski_ca_pem).unwrap();
        fs::write(&noski_ca_key_path, noski_ca_key.serialize_pem()).unwrap();

        let noski_leaf_cert = dir.join("noski-leaf.crt");
        let noski_leaf_key = dir.join("noski-leaf.key");
        sign_leaf_cert(
            &noski_ca_cert_path,
            &noski_ca_key_path,
            &["noski.reach.internal".to_owned()],
            &noski_leaf_cert,
            &noski_leaf_key,
            30,
            KeyAlgorithm::Ed25519,
            false,
            true,
        )
        .unwrap();
        let (noski_leaf_ders, _) = load_certs_and_key(&noski_leaf_cert, &noski_leaf_key).unwrap();
        // OID 2.5.29.35 (AuthorityKeyIdentifier) = 06 03 55 1d 23 must be absent when CA had no SKI!
        assert!(
            !noski_leaf_ders[0]
                .as_ref()
                .windows(5)
                .any(|w| w == [0x06, 0x03, 0x55, 0x1D, 0x23]),
            "leaf signed by SKI-less CA must omit AKI extension rather than synthesizing a mismatched AKI"
        );
        let noski_cli_cfg =
            build_tls13_client_config(None, Some(&noski_ca_cert_path), None, vec![]).unwrap();
        let noski_acc =
            TlsStreamAcceptor::new(TlsServerConfig::new(&noski_leaf_cert, &noski_leaf_key))
                .unwrap();
        let (ns_io, nc_io) = tokio::io::duplex(64 * 1024);
        let ns_task = tokio::spawn(async move {
            let (mut s, _) = noski_acc.accept(box_stream(ns_io)).await.unwrap();
            let mut b = [0u8; 2];
            s.read_exact(&mut b).await.unwrap();
            s.write_all(&b).await.unwrap();
        });
        let mut nc_tls = TlsConnector::from(noski_cli_cfg)
            .connect(ServerName::try_from("noski.reach.internal").unwrap(), nc_io)
            .await
            .unwrap();
        nc_tls.write_all(b"hi").await.unwrap();
        let mut nr = [0u8; 2];
        nc_tls.read_exact(&mut nr).await.unwrap();
        assert_eq!(&nr, b"hi");
        ns_task.await.unwrap();

        let _ = fs::remove_dir_all(&dir);
    }

    fn der_wrap(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = body.len();
        if len < 128 {
            out.push(len as u8);
        } else if len <= 0xFF {
            out.extend_from_slice(&[0x81, len as u8]);
        } else {
            out.extend_from_slice(&[0x82, (len >> 8) as u8, (len & 0xFF) as u8]);
        }
        out.extend_from_slice(body);
        out
    }

    fn strip_ski_extension_for_test(ca_der: &[u8], ca_key: &KeyPair) -> Vec<u8> {
        use ring::{
            rand::SystemRandom, signature::ECDSA_P256_SHA256_ASN1_SIGNING, signature::EcdsaKeyPair,
        };
        let (_, cert_body, _) = read_der_tlv(ca_der).unwrap();
        let (_, tbs_body, after_tbs) = read_der_tlv(cert_body).unwrap();
        let (alg_tag, alg_body, _) = read_der_tlv(after_tbs).unwrap();
        let alg_tlv = der_wrap(alg_tag, alg_body);

        let mut rest = tbs_body;
        let mut new_tbs_fields = Vec::new();
        while !rest.is_empty() {
            let (ftag, fbody, after) = read_der_tlv(rest).unwrap();
            rest = after;
            if ftag == 0xA3 {
                let (_, mut exts_seq, _) = read_der_tlv(fbody).unwrap();
                let mut kept_exts = Vec::new();
                while !exts_seq.is_empty() {
                    let (etag, ebody, eafter) = read_der_tlv(exts_seq).unwrap();
                    exts_seq = eafter;
                    let (_, oid, _) = read_der_tlv(ebody).unwrap();
                    if oid != [0x55, 0x1D, 0x0E] {
                        kept_exts.extend_from_slice(&der_wrap(etag, ebody));
                    }
                }
                let seq = der_wrap(0x30, &kept_exts);
                new_tbs_fields.extend_from_slice(&der_wrap(0xA3, &seq));
            } else {
                new_tbs_fields.extend_from_slice(&der_wrap(ftag, fbody));
            }
        }
        let new_tbs = der_wrap(0x30, &new_tbs_fields);
        let pkcs8 = ca_key.serialize_der();
        let rng = SystemRandom::new();
        let ring_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &pkcs8, &rng).unwrap();
        let sig = ring_kp.sign(&rng, &new_tbs).unwrap();
        let mut bit_str = vec![0x00];
        bit_str.extend_from_slice(sig.as_ref());
        let sig_tlv = der_wrap(0x03, &bit_str);
        let mut full_cert = new_tbs;
        full_cert.extend_from_slice(&alg_tlv);
        full_cert.extend_from_slice(&sig_tlv);
        der_wrap(0x30, &full_cert)
    }

    fn pem_encode_cert_for_test(der: &[u8]) -> String {
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD.encode(der);
        let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(chunk).unwrap());
            out.push('\n');
        }
        out.push_str("-----END CERTIFICATE-----\n");
        out
    }

    #[test]
    fn ca_der_parser_enforces_canonical_boolean_and_pair_writer_rolls_back_on_key_error() {
        let dir = temp_dir("der-and-rollback");
        let ca_cert = dir.join("ca.crt");
        let ca_key = dir.join("ca.key");
        generate_ca_cert(
            "Test Strict CA",
            &ca_cert,
            &ca_key,
            30,
            KeyAlgorithm::Ed25519,
            false,
        )
        .unwrap();
        let pem_bytes = fs::read(&ca_cert).unwrap();
        let certs = parse_pem_certs(&pem_bytes).unwrap();
        let valid_der = certs[0].as_ref().to_vec();
        assert!(verify_cert_is_ca_and_extract_ski(&valid_der).is_ok());

        // 1. Trailing byte after outer Certificate SEQUENCE must be rejected.
        let mut trailing = valid_der.clone();
        trailing.push(0x00);
        assert!(verify_cert_is_ca_and_extract_ski(&trailing).is_err());

        // 2. Non-canonical DER BOOLEAN (0x01 instead of 0xFF inside BasicConstraints 30 06 01 01 FF ...)
        // must be rejected per ITU-T X.690 §11.1.
        if let Some(pos) = valid_der
            .windows(4)
            .position(|w| w == [0x01, 0x01, 0xFF, 0x02])
        {
            let mut non_canon = valid_der.clone();
            non_canon[pos + 2] = 0x01;
            let err = verify_cert_is_ca_and_extract_ski(&non_canon).unwrap_err();
            assert!(
                format!("{err:#}").contains("non-canonical DER BOOLEAN"),
                "unexpected err: {err:#}"
            );
        }

        // 3. write_cert_and_key_pair with force=true must restore previous cert if key write fails!
        let existing_cert = dir.join("existing.crt");
        let bad_key_dir = dir.join("key_is_a_dir");
        fs::write(&existing_cert, b"ORIGINAL_CERT_PEM").unwrap();
        fs::create_dir_all(&bad_key_dir).unwrap();
        let res = write_cert_and_key_pair(
            &existing_cert,
            b"NEW_CERT_PEM",
            &bad_key_dir,
            b"NEW_KEY_PEM",
            true,
        );
        assert!(res.is_err());
        assert_eq!(fs::read(&existing_cert).unwrap(), b"ORIGINAL_CERT_PEM");

        let _ = fs::remove_dir_all(&dir);
    }
}

//! Zero-downtime TLS certificate hot reloading with content-hash change detection
//! and atomic `CertifiedKey` validation.

use crate::sync_util::{lock_or_recover, rwlock_read_or_recover, rwlock_write_or_recover};
use anyhow::{Context, Result, anyhow, ensure};
use rustls::sign::CertifiedKey;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
};

/// Default periodic certificate reload polling interval (seconds).
pub const DEFAULT_RELOAD_POLL_SECS: u64 = 60;

/// Minimum permitted periodic certificate reload polling interval (seconds).
pub const MIN_RELOAD_POLL_SECS: u64 = 5;

/// Short retry backoff schedule (seconds) when ACME/certbot writes are mid-flight
/// or temporarily mismatched.
pub const RELOAD_RETRY_BACKOFF_SECS: &[u64] = &[2, 5, 15];

/// Hard upper bound on a single PEM certificate, key, or CA bundle file (4 MiB)
/// to prevent OOM or blocking reads on misconfigured device/FIFO paths.
const MAX_PEM_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Content-addressed identity for a PEM file resolved through symlinks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileFingerprint {
    pub canonical_path: PathBuf,
    pub sha256: [u8; 32],
}

/// Content-addressed identity for a `(fullchain.pem, privkey.pem)` pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertFingerprint {
    pub canonical_cert_path: PathBuf,
    pub canonical_key_path: PathBuf,
    pub cert_sha256: [u8; 32],
    pub key_sha256: [u8; 32],
}

/// Outcome of a conditional certificate reload check.
#[derive(Debug, Clone)]
pub enum CertReloadOutcome {
    Unchanged,
    Reloaded(Arc<CertifiedKey>),
}

/// Validated certificate pair staged for compare-and-swap commit into `CertStore`.
#[derive(Debug, Clone)]
pub struct StagedCert {
    key: Arc<CertifiedKey>,
    next_fp: CertFingerprint,
    expected_prev_fp: CertFingerprint,
}

impl StagedCert {
    pub fn key(&self) -> &Arc<CertifiedKey> {
        &self.key
    }

    pub fn next_fingerprint(&self) -> &CertFingerprint {
        &self.next_fp
    }

    pub fn expected_prev_fingerprint(&self) -> &CertFingerprint {
        &self.expected_prev_fp
    }
}

/// Read a regular file after resolving symlinks (`certbot` `live/` -> `archive/`),
/// enforcing a bounded size cap and returning both raw bytes and content-addressed fingerprint.
pub fn read_canonical_file(path: &Path) -> Result<(Vec<u8>, FileFingerprint)> {
    let canonical_path = std::fs::canonicalize(path)
        .with_context(|| format!("failed to canonicalize {}", path.display()))?;
    let (bytes, _meta) = crate::fs_util::read_regular_file_bounded(
        &canonical_path,
        false,
        MAX_PEM_FILE_BYTES,
        "PEM file",
    )?;
    let sha256 = crate::crypto::sha256(&bytes);
    Ok((
        bytes,
        FileFingerprint {
            canonical_path,
            sha256,
        },
    ))
}

/// Parse one or more X.509 certificates from PEM bytes using `rustls_pki_types::pem::PemObject`.
pub fn parse_pem_certs(pem_bytes: &[u8]) -> Result<Vec<CertificateDer<'static>>> {
    let mut certs = Vec::new();
    for item in CertificateDer::pem_slice_iter(pem_bytes) {
        let cert = item.map_err(|err| anyhow!("failed to parse PEM certificate: {err}"))?;
        certs.push(cert);
    }
    ensure!(
        !certs.is_empty(),
        "PEM certificate file contains no certificates"
    );
    Ok(certs)
}

/// Parse a private key from PEM bytes using `rustls_pki_types::pem::PemObject`.
pub fn parse_pem_private_key(pem_bytes: &[u8]) -> Result<PrivateKeyDer<'static>> {
    PrivateKeyDer::from_pem_slice(pem_bytes)
        .map_err(|err| anyhow!("failed to parse PEM private key: {err}"))
}

/// Load, parse, and validate a `(fullchain.pem, privkey.pem)` pair into a `CertifiedKey`.
///
/// Explicitly validates `CertifiedKey::keys_match()` using the frozen `ring_crypto_provider()`.
pub fn load_certified_key_from_paths(
    cert_path: &Path,
    key_path: &Path,
) -> Result<(Arc<CertifiedKey>, CertFingerprint)> {
    let (cert_bytes, cert_fp) = read_canonical_file(cert_path)?;
    let (key_bytes, key_fp) = read_canonical_file(key_path)?;
    let fingerprint = CertFingerprint {
        canonical_cert_path: cert_fp.canonical_path,
        canonical_key_path: key_fp.canonical_path,
        cert_sha256: cert_fp.sha256,
        key_sha256: key_fp.sha256,
    };
    let key = build_validated_certified_key(&cert_bytes, &key_bytes)?;
    Ok((key, fingerprint))
}

fn build_validated_certified_key(cert_bytes: &[u8], key_bytes: &[u8]) -> Result<Arc<CertifiedKey>> {
    let certs = parse_pem_certs(cert_bytes)?;
    let key = parse_pem_private_key(key_bytes)?;
    let provider = crate::tls::ring_crypto_provider();
    let certified = CertifiedKey::from_der(certs, key, provider.as_ref())
        .map_err(|err| anyhow!("failed to construct CertifiedKey: {err}"))?;
    certified
        .keys_match()
        .map_err(|err| anyhow!("certificate public key does not match private key: {err}"))?;
    Ok(Arc::new(certified))
}

/// Atomic, lock-poison-resistant store holding the active server `CertifiedKey`
/// and its last-known valid content fingerprint.
#[derive(Debug)]
pub struct CertStore {
    cert_path: PathBuf,
    key_path: PathBuf,
    current: RwLock<Arc<CertifiedKey>>,
    fingerprint: Mutex<CertFingerprint>,
}

impl CertStore {
    /// Load and validate the initial certificate chain and private key.
    pub fn load(cert_path: impl Into<PathBuf>, key_path: impl Into<PathBuf>) -> Result<Self> {
        let cert_path = cert_path.into();
        let key_path = key_path.into();
        let (key, fingerprint) = load_certified_key_from_paths(&cert_path, &key_path)?;
        Ok(Self {
            cert_path,
            key_path,
            current: RwLock::new(key),
            fingerprint: Mutex::new(fingerprint),
        })
    }

    /// Return a clone of the currently active validated `CertifiedKey`.
    pub fn current_key(&self) -> Arc<CertifiedKey> {
        rwlock_read_or_recover(&self.current).clone()
    }

    /// Return a clone of the currently active certificate pair fingerprint.
    pub fn current_fingerprint(&self) -> CertFingerprint {
        lock_or_recover(&self.fingerprint).clone()
    }

    /// Atomically snapshot both the active `CertifiedKey` and its matching `CertFingerprint`.
    pub fn current_snapshot(&self) -> (Arc<CertifiedKey>, CertFingerprint) {
        let fp_guard = lock_or_recover(&self.fingerprint);
        let key = rwlock_read_or_recover(&self.current).clone();
        (key, fp_guard.clone())
    }

    /// Inspect disk files and validate a new `CertifiedKey` if content or symlink targets changed,
    /// without mutating the active store yet.
    ///
    /// Captures the baseline fingerprint before reading disk so a concurrent newer commit
    /// causes `commit_staged` CAS to reject stale staged certificates.
    pub fn stage_reload_if_changed(&self) -> Result<Option<StagedCert>> {
        let expected_prev_fp = self.current_fingerprint();
        let (cert_bytes, cert_fp) = read_canonical_file(&self.cert_path)?;
        let (key_bytes, key_fp) = read_canonical_file(&self.key_path)?;
        let next_fp = CertFingerprint {
            canonical_cert_path: cert_fp.canonical_path,
            canonical_key_path: key_fp.canonical_path,
            cert_sha256: cert_fp.sha256,
            key_sha256: key_fp.sha256,
        };
        if next_fp == expected_prev_fp {
            return Ok(None);
        }
        let next_key = build_validated_certified_key(&cert_bytes, &key_bytes)?;
        Ok(Some(StagedCert {
            key: next_key,
            next_fp,
            expected_prev_fp,
        }))
    }

    /// Atomically commit a previously staged certificate via compare-and-swap on the baseline
    /// fingerprint captured during `stage_reload_if_changed`.
    ///
    /// Returns `true` if committed, or `false` if another caller updated the store concurrently.
    pub fn commit_staged(&self, staged: StagedCert) -> bool {
        let mut fp_guard = lock_or_recover(&self.fingerprint);
        if *fp_guard != staged.expected_prev_fp {
            // A newer certificate was already committed concurrently; do not overwrite it.
            return false;
        }
        *rwlock_write_or_recover(&self.current) = staged.key;
        *fp_guard = staged.next_fp;
        true
    }

    /// Check disk files via canonical path and SHA-256 content hashes and atomically commit on change.
    ///
    /// Executes disk reads, SHA-256 hashing, PEM parsing, and keypair validation outside locks,
    /// acquiring brief locks only for compare-and-swap commit; on error, preserves the previously
    /// active `CertifiedKey` and fingerprint untouched.
    pub fn reload_if_changed(&self) -> Result<CertReloadOutcome> {
        for _ in 0..2 {
            let Some(staged) = self.stage_reload_if_changed()? else {
                return Ok(CertReloadOutcome::Unchanged);
            };
            let next_key = Arc::clone(&staged.key);
            let target_fp = staged.next_fp.clone();
            if self.commit_staged(staged) {
                return Ok(CertReloadOutcome::Reloaded(next_key));
            }
            if self.current_fingerprint() == target_fp {
                return Ok(CertReloadOutcome::Unchanged);
            }
        }
        Ok(CertReloadOutcome::Unchanged)
    }
}

/// Minimal DER walker extracting X.509 `TBSCertificate.validity.(notBefore, notAfter)` as Unix seconds.
pub fn parse_cert_validity_unix(der: &[u8]) -> Option<(i64, i64)> {
    let (cert_body, _) = der_read_tlv(der, 0x30)?;
    let (tbs_body, _) = der_read_tlv(cert_body, 0x30)?;
    let mut cur = tbs_body;
    if cur.first() == Some(&0xA0) {
        let (_, rest) = der_read_tlv(cur, 0xA0)?;
        cur = rest;
    }
    let (_, cur) = der_read_tlv(cur, 0x02)?;
    let (_, cur) = der_read_tlv(cur, 0x30)?;
    let (_, cur) = der_read_tlv(cur, 0x30)?;
    let (validity, _) = der_read_tlv(cur, 0x30)?;
    let (not_before_bytes, rest) = der_read_time_tlv(validity)?;
    let (not_after_bytes, _) = der_read_time_tlv(rest)?;
    let not_before = parse_asn1_time_to_unix(not_before_bytes)?;
    let not_after = parse_asn1_time_to_unix(not_after_bytes)?;
    Some((not_before, not_after))
}

/// Convenience helper returning `TBSCertificate.validity.notAfter` as Unix seconds.
pub fn parse_cert_not_after_unix(der: &[u8]) -> Option<i64> {
    parse_cert_validity_unix(der).map(|(_, after)| after)
}

/// Read the leaf certificate's `notAfter` Unix timestamp from a PEM file path.
pub fn cert_file_not_after_unix(cert_path: &Path) -> Option<u64> {
    let (bytes, _) = read_canonical_file(cert_path).ok()?;
    let certs = parse_pem_certs(&bytes).ok()?;
    let leaf = certs.first()?;
    let ts = parse_cert_not_after_unix(leaf.as_ref())?;
    u64::try_from(ts).ok()
}

fn der_read_tlv(input: &[u8], expected_tag: u8) -> Option<(&[u8], &[u8])> {
    if *input.first()? != expected_tag {
        return None;
    }
    let b1 = *input.get(1)?;
    let (len, hdr_len) = if (b1 & 0x80) == 0 {
        (usize::from(b1), 2usize)
    } else {
        let n_octets = usize::from(b1 & 0x7F);
        if n_octets == 0 || n_octets > 4 || input.len() < 2 + n_octets || input[2] == 0 {
            return None;
        }
        let mut len = 0usize;
        for &b in &input[2..2 + n_octets] {
            len = (len << 8) | usize::from(b);
        }
        if len < 128 {
            return None;
        }
        (len, 2 + n_octets)
    };
    let end = hdr_len.checked_add(len)?;
    if input.len() < end {
        return None;
    }
    Some((&input[hdr_len..end], &input[end..]))
}

fn der_read_time_tlv(input: &[u8]) -> Option<(&[u8], &[u8])> {
    let tag = *input.first()?;
    if tag != 0x17 && tag != 0x18 {
        return None;
    }
    der_read_tlv(input, tag)
}

fn parse_asn1_time_to_unix(bytes: &[u8]) -> Option<i64> {
    if !bytes.ends_with(b"Z")
        || (bytes.len() != 13 && bytes.len() != 15)
        || !bytes[..bytes.len() - 1].iter().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let s = std::str::from_utf8(bytes).ok()?;
    let (year, rest) = if s.len() == 13 {
        let yy: i64 = s.get(0..2)?.parse().ok()?;
        let y = if yy >= 50 { 1900 + yy } else { 2000 + yy };
        (y, s.get(2..12)?)
    } else {
        (s.get(0..4)?.parse().ok()?, s.get(4..14)?)
    };
    let month: i64 = rest.get(0..2)?.parse().ok()?;
    let day: i64 = rest.get(2..4)?.parse().ok()?;
    let hour: i64 = rest.get(4..6)?.parse().ok()?;
    let min: i64 = rest.get(6..8)?.parse().ok()?;
    let sec: i64 = rest.get(8..10)?.parse().ok()?;
    if !(0..=23).contains(&hour) || !(0..=59).contains(&min) || !(0..=59).contains(&sec) {
        return None;
    }
    let days = days_from_civil(year, month, day)?;
    Some(days * 86_400 + hour * 3_600 + min * 60 + sec)
}

fn days_from_civil(year: i64, month: i64, day: i64) -> Option<i64> {
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap {
                29
            } else {
                28
            }
        }
        _ => return None,
    };
    if !(1..=max_day).contains(&day) {
        return None;
    }
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

/// Compute the retry delay for a given consecutive reload failure count (`1`-indexed),
/// following the `2s -> 5s -> 15s` schedule capped by `poll_interval`.
pub fn retry_delay_for_failure(
    consecutive_failures: usize,
    poll_interval: std::time::Duration,
) -> std::time::Duration {
    let idx = consecutive_failures
        .saturating_sub(1)
        .min(RELOAD_RETRY_BACKOFF_SECS.len() - 1);
    std::time::Duration::from_secs(RELOAD_RETRY_BACKOFF_SECS[idx]).min(poll_interval)
}

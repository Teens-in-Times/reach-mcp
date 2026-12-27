//! Zero-downtime TLS certificate hot reloading with content-hash change detection
//! and atomic `CertifiedKey` validation.

use anyhow::{Context, Result, anyhow, ensure};
use rustls::sign::CertifiedKey;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use std::{
    io::Read,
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
    let (file, meta) = crate::fs_util::open_regular_file_read(&canonical_path, false, "PEM file")?;
    ensure!(
        meta.len() <= MAX_PEM_FILE_BYTES,
        "PEM file {} exceeds {MAX_PEM_FILE_BYTES}-byte safety limit",
        canonical_path.display()
    );
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(MAX_PEM_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("failed to read {}", canonical_path.display()))?;
    ensure!(
        (bytes.len() as u64) <= MAX_PEM_FILE_BYTES,
        "PEM file {} grew beyond {MAX_PEM_FILE_BYTES}-byte safety limit during read",
        canonical_path.display()
    );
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
        self.current
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Return a clone of the currently active certificate pair fingerprint.
    pub fn current_fingerprint(&self) -> CertFingerprint {
        self.fingerprint
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Atomically snapshot both the active `CertifiedKey` and its matching `CertFingerprint`.
    pub fn current_snapshot(&self) -> (Arc<CertifiedKey>, CertFingerprint) {
        let fp_guard = self.fingerprint.lock().unwrap_or_else(|e| e.into_inner());
        let key = self
            .current
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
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
        let mut fp_guard = self.fingerprint.lock().unwrap_or_else(|e| e.into_inner());
        if *fp_guard != staged.expected_prev_fp {
            // A newer certificate was already committed concurrently; do not overwrite it.
            return false;
        }
        *self.current.write().unwrap_or_else(|e| e.into_inner()) = staged.key;
        *fp_guard = staged.next_fp;
        true
    }

    /// Check disk files via canonical path and SHA-256 content hashes and atomically commit on change.
    ///
    /// Serialized across concurrent callers; on error, preserves the previously active
    /// `CertifiedKey` and fingerprint untouched.
    pub fn reload_if_changed(&self) -> Result<CertReloadOutcome> {
        let mut fp_guard = self.fingerprint.lock().unwrap_or_else(|e| e.into_inner());
        let (cert_bytes, cert_fp) = read_canonical_file(&self.cert_path)?;
        let (key_bytes, key_fp) = read_canonical_file(&self.key_path)?;
        let next_fp = CertFingerprint {
            canonical_cert_path: cert_fp.canonical_path,
            canonical_key_path: key_fp.canonical_path,
            cert_sha256: cert_fp.sha256,
            key_sha256: key_fp.sha256,
        };
        if next_fp == *fp_guard {
            return Ok(CertReloadOutcome::Unchanged);
        }
        let next_key = build_validated_certified_key(&cert_bytes, &key_bytes)?;
        *self.current.write().unwrap_or_else(|e| e.into_inner()) = Arc::clone(&next_key);
        *fp_guard = next_fp;
        Ok(CertReloadOutcome::Reloaded(next_key))
    }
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

//! SHA-256 streaming digest, `SHA256SUMS.txt` verification, managed-file constants, and release input validation.

use anyhow::{Context, Result, bail, ensure};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, fs::File, io::Read, path::Path};

/// Managed payload relative paths recognized inside a Reach release archive.
pub(crate) const MANAGED_FILES: &[&str] = &[
    "reach.exe",
    "reach",
    "reach-connect.exe",
    "reach-connect",
    "reach-relay.exe",
    "reach-relay",
    "conpty.dll",
    "x64/OpenConsole.exe",
];

pub(crate) fn primary_bin_rel() -> &'static str {
    if cfg!(windows) { "reach.exe" } else { "reach" }
}

pub(crate) fn connect_bin_rel() -> &'static str {
    if cfg!(windows) {
        "reach-connect.exe"
    } else {
        "reach-connect"
    }
}

#[cfg(unix)]
pub(crate) fn is_managed_binary(rel: &str) -> bool {
    matches!(
        rel,
        "reach"
            | "reach.exe"
            | "reach-connect"
            | "reach-connect.exe"
            | "reach-relay"
            | "reach-relay.exe"
    )
}

/// Compute lowercase hex SHA-256 of a file using streaming pure-Rust `sha2`.
pub(crate) fn sha256_file_hex(path: &Path) -> Result<String> {
    let mut file = File::open(path)
        .with_context(|| format!("Failed to open {} for SHA-256", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

/// Parse standard `SHA256SUMS.txt` (`<64-hex>  <path>` or `<64-hex> *<path>`).
/// Fails closed if the same filename appears with conflicting digests.
pub(crate) fn parse_sha256sums(content: &str) -> Result<HashMap<String, String>> {
    let mut map: HashMap<String, String> = HashMap::new();
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(2, char::is_whitespace);
        let Some(hash_raw) = parts.next() else {
            continue;
        };
        let Some(name_raw) = parts.next() else {
            continue;
        };
        let hash = hash_raw.trim().to_ascii_lowercase();
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let name = name_raw
            .trim()
            .trim_start_matches('*')
            .trim_start_matches("./")
            .replace('\\', "/");
        if !name.is_empty() {
            if let Some(prev) = map.get(&name) {
                ensure!(
                    prev == &hash,
                    "Conflicting SHA-256 digests in SHA256SUMS.txt for '{name}'"
                );
            } else {
                map.insert(name, hash);
            }
        }
    }
    Ok(map)
}

/// Look up `asset_name` in parsed `SHA256SUMS.txt` (exact match or basename match).
pub(crate) fn lookup_sha256_for_asset(
    sums: &HashMap<String, String>,
    asset_name: &str,
) -> Option<String> {
    let norm = asset_name.replace('\\', "/");
    if let Some(h) = sums.get(&norm) {
        return Some(h.clone());
    }
    let leaf = Path::new(&norm).file_name()?.to_str()?;
    sums.get(leaf).cloned()
}

/// Verify a file's SHA-256 matches `expected_hex` (fail closed).
pub(crate) fn verify_file_sha256(path: &Path, expected_hex: &str) -> Result<()> {
    let expected = expected_hex.trim().to_ascii_lowercase();
    ensure!(
        expected.len() == 64 && expected.bytes().all(|b| b.is_ascii_hexdigit()),
        "Invalid expected SHA-256 digest: '{expected_hex}'"
    );
    let actual = sha256_file_hex(path)?;
    ensure!(
        actual == expected,
        "SHA-256 mismatch for {}: expected {expected}, got {actual}",
        path.display()
    );
    Ok(())
}

pub(crate) fn validate_github_repo(repo: &str) -> Result<()> {
    let Some((owner, name)) = repo.split_once('/') else {
        bail!("Invalid GitHub repo '{repo}': expected 'owner/repo'");
    };
    let valid_seg = |seg: &str| {
        !seg.is_empty()
            && seg.len() <= 100
            && !seg.starts_with('-')
            && !seg.contains("..")
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    };
    ensure!(
        !name.contains('/') && valid_seg(owner) && valid_seg(name),
        "Invalid GitHub repo '{repo}': expected 'owner/repo'"
    );
    Ok(())
}

pub(crate) fn validate_release_tag(tag: &str) -> Result<()> {
    ensure!(
        !tag.is_empty()
            && tag.len() <= 64
            && !tag.starts_with('-')
            && !tag.contains("..")
            && tag
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphanumeric())
            && tag
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+')),
        "Invalid release version/tag '{tag}'"
    );
    Ok(())
}

pub(crate) fn validate_https_download_url(url: &str) -> Result<()> {
    ensure!(
        url.starts_with("https://")
            && url.len() > "https://".len()
            && !url
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace()),
        "Refusing non-HTTPS or malformed download URL: '{url}'"
    );
    Ok(())
}

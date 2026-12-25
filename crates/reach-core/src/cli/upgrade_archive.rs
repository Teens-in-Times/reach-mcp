//! Archive extraction (ZIP + tar.gz), SHA-256 verification, and `curl`-based GitHub release fetch.
use anyhow::{Context, Result, bail, ensure};
use flate2::read::GzDecoder;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs::{self, File},
    io::{self, Read, Write},
    path::{Component, Path, PathBuf},
    process::Command,
};

pub(crate) const MAX_ARCHIVE_FILES: usize = 128;
pub(crate) const MAX_ARCHIVE_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
const MAX_SINGLE_FILE_BYTES: u64 = 192 * 1024 * 1024;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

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
pub(crate) fn parse_sha256sums(content: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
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
            map.insert(name, hash);
        }
    }
    map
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

/// Validate a relative archive entry path and reject zip-slip / traversal / absolute paths.
pub(crate) fn sanitize_archive_rel_path(raw: &str) -> Result<PathBuf> {
    ensure!(!raw.is_empty(), "Archive contains empty entry path");
    ensure!(!raw.contains('\0'), "Archive entry path contains NUL byte");
    let normalized = raw.replace('\\', "/");
    ensure!(
        !normalized.starts_with('/'),
        "Archive entry path must be relative: '{raw}'"
    );
    let bytes = normalized.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        bail!("Archive entry path contains drive prefix: '{raw}'");
    }
    let mut clean = PathBuf::new();
    for comp in Path::new(&normalized).components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                ensure!(
                    !s.is_empty() && s != "." && s != "..",
                    "Unsafe archive path segment in '{raw}'"
                );
                clean.push(seg);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                bail!("Archive path traversal rejected: '{raw}'");
            }
        }
    }
    ensure!(
        !clean.as_os_str().is_empty(),
        "Archive entry resolves to empty path: '{raw}'"
    );
    Ok(clean)
}

/// Extract a `.zip` or `.tar.gz` release archive safely into `staging_dir`.
pub(crate) fn extract_release_archive(archive_path: &Path, staging_dir: &Path) -> Result<()> {
    let name_lower = archive_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if name_lower.ends_with(".tar.gz") || name_lower.ends_with(".tgz") {
        extract_tar_gz(archive_path, staging_dir)
    } else {
        extract_zip(archive_path, staging_dir)
    }
}

fn extract_zip(archive_path: &Path, staging_dir: &Path) -> Result<()> {
    let file = File::open(archive_path)
        .with_context(|| format!("Failed to open zip archive {}", archive_path.display()))?;
    let mut archive = zip::ZipArchive::new(file)
        .with_context(|| format!("Invalid zip archive {}", archive_path.display()))?;
    ensure!(
        archive.len() <= MAX_ARCHIVE_FILES,
        "Archive contains {} entries (limit {MAX_ARCHIVE_FILES})",
        archive.len()
    );

    let mut total_bytes = 0u64;
    for idx in 0..archive.len() {
        let mut entry = archive.by_index(idx)?;
        let raw_name = entry.name()?.into_owned();
        if entry.is_symlink() {
            bail!("Archive symlink entry rejected: '{raw_name}'");
        }
        let rel = sanitize_archive_rel_path(&raw_name)?;
        let out_path = staging_dir.join(&rel);
        if entry.is_dir() || raw_name.ends_with('/') || raw_name.ends_with('\\') {
            fs::create_dir_all(&out_path)?;
            continue;
        }
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut out_file = File::create(&out_path)?;
        let mut limited = (&mut entry).take(MAX_SINGLE_FILE_BYTES + 1);
        let written = io::copy(&mut limited, &mut out_file)?;
        ensure!(
            written <= MAX_SINGLE_FILE_BYTES,
            "Archive entry '{raw_name}' exceeds single-file size budget"
        );
        total_bytes = total_bytes
            .checked_add(written)
            .context("Archive size overflow")?;
        ensure!(
            total_bytes <= MAX_ARCHIVE_TOTAL_BYTES,
            "Archive exceeds total extracted size budget ({MAX_ARCHIVE_TOTAL_BYTES} bytes)"
        );
    }
    Ok(())
}

/// Pure-Rust POSIX ustar `.tar.gz` extractor enforcing identical traversal & size budgets.
fn extract_tar_gz(archive_path: &Path, staging_dir: &Path) -> Result<()> {
    let file = File::open(archive_path)
        .with_context(|| format!("Failed to open tar.gz archive {}", archive_path.display()))?;
    let mut reader = GzDecoder::new(file);
    let mut header = [0u8; 512];
    let mut file_count = 0usize;
    let mut total_bytes = 0u64;

    loop {
        let mut read_n = 0usize;
        while read_n < 512 {
            let n = reader.read(&mut header[read_n..])?;
            if n == 0 {
                break;
            }
            read_n += n;
        }
        if read_n == 0 || header.iter().all(|&b| b == 0) {
            break;
        }
        ensure!(read_n == 512, "Truncated tar header in archive");
        file_count += 1;
        ensure!(
            file_count <= MAX_ARCHIVE_FILES,
            "Archive exceeds entry limit ({MAX_ARCHIVE_FILES})"
        );

        let name = tar_cstr(&header[0..100]);
        let prefix = tar_cstr(&header[345..500]);
        let full_raw = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        let size = parse_tar_octal(&header[124..136])?;
        let typeflag = header[156];
        ensure!(
            size <= MAX_SINGLE_FILE_BYTES,
            "Archive entry '{full_raw}' exceeds single-file size budget"
        );

        if typeflag == b'2' || typeflag == b'1' {
            bail!("Archive link entry rejected: '{full_raw}'");
        }
        let rel = sanitize_archive_rel_path(&full_raw)?;
        let out_path = staging_dir.join(&rel);
        if typeflag == b'5' {
            fs::create_dir_all(&out_path)?;
        } else if typeflag == 0 || typeflag == b'0' {
            total_bytes = total_bytes
                .checked_add(size)
                .context("Archive size overflow")?;
            ensure!(
                total_bytes <= MAX_ARCHIVE_TOTAL_BYTES,
                "Archive exceeds total extracted size budget ({MAX_ARCHIVE_TOTAL_BYTES} bytes)"
            );
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut out_file = File::create(&out_path)?;
            let mut limited = (&mut reader).take(size);
            let copied = io::copy(&mut limited, &mut out_file)?;
            ensure!(
                copied == size,
                "Truncated tar entry payload for '{full_raw}'"
            );
        } else {
            // Skip PAX/extended header payloads cleanly.
            let mut limited = (&mut reader).take(size);
            let _ = io::copy(&mut limited, &mut io::sink())?;
        }
        let rem = (size % 512) as usize;
        if rem != 0 {
            let mut pad = [0u8; 512];
            reader.read_exact(&mut pad[..512 - rem])?;
        }
    }
    Ok(())
}

fn tar_cstr(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn parse_tar_octal(bytes: &[u8]) -> Result<u64> {
    let s = tar_cstr(bytes);
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(trimmed, 8)
        .with_context(|| format!("Invalid octal size '{trimmed}' in tar header"))
}

/// Locate the root inside `staging_dir` containing managed files (handles flat or single-dir archives).
pub(crate) fn locate_staged_payload_root(staging_dir: &Path) -> Result<(PathBuf, Vec<String>)> {
    let found = find_managed_in(staging_dir);
    if found.iter().any(|f| f == primary_bin_rel()) {
        return Ok((staging_dir.to_path_buf(), found));
    }
    let mut subdirs = Vec::new();
    for entry in fs::read_dir(staging_dir)?.flatten() {
        if entry.path().is_dir() {
            subdirs.push(entry.path());
        }
    }
    if subdirs.len() == 1 {
        let nested = &subdirs[0];
        let nested_found = find_managed_in(nested);
        if nested_found.iter().any(|f| f == primary_bin_rel()) {
            return Ok((nested.clone(), nested_found));
        }
    }
    bail!(
        "Staged archive does not contain required binary '{}'",
        primary_bin_rel()
    );
}

fn find_managed_in(root: &Path) -> Vec<String> {
    let mut found = Vec::new();
    for &rel in MANAGED_FILES {
        if root.join(rel).is_file() {
            found.push(rel.to_owned());
        }
    }
    found
}

fn curl_cmd() -> Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let mut cmd = Command::new("curl.exe");
        cmd.creation_flags(CREATE_NO_WINDOW);
        cmd
    }
    #[cfg(not(windows))]
    {
        Command::new("curl")
    }
}

#[derive(Deserialize)]
struct GithubAsset {
    name: String,
    browser_download_url: String,
}

#[derive(Deserialize)]
struct GithubRelease {
    tag_name: String,
    #[serde(default)]
    assets: Vec<GithubAsset>,
}

pub(crate) struct DownloadedRelease {
    pub(crate) tag: String,
    pub(crate) archive_path: PathBuf,
}

fn expected_asset_name(tag: &str) -> Result<String> {
    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;
    match (os, arch) {
        ("windows", "x86_64") => Ok(format!("reach-{tag}-windows-x86_64.zip")),
        ("linux", "x86_64") => Ok(format!("reach-{tag}-linux-x86_64.tar.gz")),
        _ => bail!("No prebuilt release asset naming rule for {os}/{arch}; use `--file <archive>`"),
    }
}

/// Query GitHub Releases API via system `curl`, download asset + `SHA256SUMS.txt`, and verify SHA-256.
pub(crate) fn download_and_verify_github_release(
    repo: &str,
    version: Option<&str>,
    download_dir: &Path,
) -> Result<DownloadedRelease> {
    let api_url = match version {
        Some(v) => {
            let tag = if v.starts_with('v') {
                v.to_owned()
            } else {
                format!("v{v}")
            };
            format!("https://api.github.com/repos/{repo}/releases/tags/{tag}")
        }
        None => format!("https://api.github.com/repos/{repo}/releases/latest"),
    };

    let meta_out = curl_cmd()
        .args([
            "-fsSL",
            "-H",
            "Accept: application/vnd.github+json",
            "-H",
            "User-Agent: reach-self-upgrade",
            &api_url,
        ])
        .output()
        .context("Failed to execute curl to query GitHub Releases")?;
    ensure!(
        meta_out.status.success(),
        "GitHub Releases API query failed ({}): {}",
        api_url,
        String::from_utf8_lossy(&meta_out.stderr).trim()
    );
    let release: GithubRelease = serde_json::from_slice(&meta_out.stdout)
        .context("Invalid JSON from GitHub Releases API")?;

    let asset_name = expected_asset_name(&release.tag_name)?;
    let asset = release
        .assets
        .iter()
        .find(|a| a.name == asset_name)
        .with_context(|| {
            format!(
                "Release {} does not contain expected asset '{asset_name}'",
                release.tag_name
            )
        })?;
    let sums_asset = release
        .assets
        .iter()
        .find(|a| a.name == "SHA256SUMS.txt")
        .with_context(|| {
            format!(
                "Release {} is missing mandatory SHA256SUMS.txt (refusing unverified upgrade)",
                release.tag_name
            )
        })?;

    let archive_path = download_dir.join(&asset.name);
    let sums_path = download_dir.join("SHA256SUMS.txt");
    curl_download_to(&sums_asset.browser_download_url, &sums_path)?;
    curl_download_to(&asset.browser_download_url, &archive_path)?;

    let sums_text = fs::read_to_string(&sums_path)?;
    let sums = parse_sha256sums(&sums_text);
    let expected_sha = lookup_sha256_for_asset(&sums, &asset.name).with_context(|| {
        format!(
            "SHA256SUMS.txt in {} does not contain checksum for '{}' (refusing unverified upgrade)",
            release.tag_name, asset.name
        )
    })?;
    verify_file_sha256(&archive_path, &expected_sha)?;

    Ok(DownloadedRelease {
        tag: release.tag_name,
        archive_path,
    })
}

fn curl_download_to(url: &str, dest: &Path) -> Result<()> {
    let out = curl_cmd()
        .args(["-fsSL", "-H", "User-Agent: reach-self-upgrade", "-o"])
        .arg(dest)
        .arg(url)
        .output()
        .with_context(|| format!("Failed to execute curl for {url}"))?;
    ensure!(
        out.status.success(),
        "Download failed for {url}: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    );
    // Ensure downloaded file is non-empty.
    let len = fs::metadata(dest).map(|m| m.len()).unwrap_or(0);
    ensure!(len > 0, "Downloaded empty file from {url}");
    let _ = Write::flush(&mut io::stdout());
    Ok(())
}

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

const MAX_TAR_META_BYTES: u64 = 64 * 1024;

/// Parse a POSIX PAX extended header payload (`<len> <key>=<value>\n`) and extract `path=...` if present.
fn parse_pax_path(payload: &[u8]) -> Option<String> {
    let mut pos = 0usize;
    while pos < payload.len() {
        let rest = &payload[pos..];
        let sp = rest.iter().position(|&b| b == b' ')?;
        let rec_len: usize = std::str::from_utf8(&rest[..sp]).ok()?.parse().ok()?;
        if rec_len == 0 || pos + rec_len > payload.len() || sp + 1 >= rec_len {
            break;
        }
        let body = &rest[sp + 1..rec_len];
        let trimmed = body.strip_suffix(b"\n").unwrap_or(body);
        if let Some(val) = trimmed.strip_prefix(b"path=") {
            return Some(String::from_utf8_lossy(val).into_owned());
        }
        pos += rec_len;
    }
    None
}

/// Pure-Rust POSIX ustar/PAX/GNU-LongName `.tar.gz` extractor enforcing traversal & size budgets.
fn extract_tar_gz(archive_path: &Path, staging_dir: &Path) -> Result<()> {
    let file = File::open(archive_path)
        .with_context(|| format!("Failed to open tar.gz archive {}", archive_path.display()))?;
    let mut reader = GzDecoder::new(file);
    let mut header = [0u8; 512];
    let mut file_count = 0usize;
    let mut total_bytes = 0u64;
    let mut next_path_override: Option<String> = None;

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
        let ustar_raw = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        let size = parse_tar_octal(&header[124..136])?;
        let typeflag = header[156];
        ensure!(
            size <= MAX_SINGLE_FILE_BYTES,
            "Archive entry '{ustar_raw}' exceeds single-file size budget"
        );

        match typeflag {
            b'x' => {
                ensure!(size <= MAX_TAR_META_BYTES, "PAX header exceeds size budget");
                let mut meta = vec![0u8; size as usize];
                reader.read_exact(&mut meta)?;
                if let Some(p) = parse_pax_path(&meta) {
                    next_path_override = Some(p);
                }
            }
            b'L' => {
                ensure!(
                    size <= MAX_TAR_META_BYTES,
                    "GNU LongName exceeds size budget"
                );
                let mut meta = vec![0u8; size as usize];
                reader.read_exact(&mut meta)?;
                next_path_override = Some(tar_cstr(&meta));
            }
            b'g' => {
                let mut limited = (&mut reader).take(size);
                let _ = io::copy(&mut limited, &mut io::sink())?;
            }
            b'1' | b'2' => {
                bail!("Archive link entry rejected: '{ustar_raw}'");
            }
            b'3' | b'4' | b'6' => {
                bail!("Archive special device/FIFO entry rejected: '{ustar_raw}'");
            }
            b'5' | 0 | b'0' => {
                let full_raw = next_path_override.take().unwrap_or(ustar_raw);
                let rel = sanitize_archive_rel_path(&full_raw)?;
                let out_path = staging_dir.join(&rel);
                if typeflag == b'5' {
                    fs::create_dir_all(&out_path)?;
                } else {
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
                }
            }
            other => {
                bail!("Unsupported tar entry type 0x{other:02x} for '{ustar_raw}'");
            }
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
    if bytes.first().is_some_and(|&b| (b & 0x80) != 0) {
        let mut val = 0u64;
        for &b in &bytes[1..] {
            val = val.checked_shl(8).context("Tar base-256 size overflow")? | u64::from(b);
        }
        return Ok(val);
    }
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

const MAX_META_DOWNLOAD_BYTES: &str = "2097152";
const MAX_ASSET_DOWNLOAD_BYTES: &str = "268435456";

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

/// Query GitHub Releases API via system `curl`, download asset + `SHA256SUMS.txt`, and verify SHA-256.
pub(crate) fn download_and_verify_github_release(
    repo: &str,
    version: Option<&str>,
    download_dir: &Path,
) -> Result<DownloadedRelease> {
    validate_github_repo(repo)?;
    let api_url = match version {
        Some(v) => {
            validate_release_tag(v)?;
            let tag = if v.starts_with('v') {
                v.to_owned()
            } else {
                format!("v{v}")
            };
            format!("https://api.github.com/repos/{repo}/releases/tags/{tag}")
        }
        None => format!("https://api.github.com/repos/{repo}/releases/latest"),
    };
    validate_https_download_url(&api_url)?;

    let meta_out = curl_cmd()
        .args([
            "-fsSL",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--connect-timeout",
            "15",
            "--max-time",
            "60",
            "--max-filesize",
            MAX_META_DOWNLOAD_BYTES,
            "-H",
            "Accept: application/vnd.github+json",
            "-H",
            "User-Agent: reach-self-upgrade",
            "--",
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
    validate_release_tag(&release.tag_name)?;

    let asset_name = expected_asset_name(&release.tag_name)?;
    let safe_asset_rel = sanitize_archive_rel_path(&asset_name)?;
    ensure!(
        safe_asset_rel.components().count() == 1,
        "Expected single filename for release asset, got '{asset_name}'"
    );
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

    let archive_path = download_dir.join(&safe_asset_rel);
    let sums_path = download_dir.join("SHA256SUMS.txt");
    curl_download_to(
        &sums_asset.browser_download_url,
        &sums_path,
        MAX_META_DOWNLOAD_BYTES,
    )?;
    curl_download_to(
        &asset.browser_download_url,
        &archive_path,
        MAX_ASSET_DOWNLOAD_BYTES,
    )?;

    let sums_text = fs::read_to_string(&sums_path)?;
    let sums = parse_sha256sums(&sums_text)?;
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

fn curl_download_to(url: &str, dest: &Path, max_filesize: &str) -> Result<()> {
    validate_https_download_url(url)?;
    let out = curl_cmd()
        .args([
            "-fsSL",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--connect-timeout",
            "15",
            "--max-time",
            "300",
            "--max-filesize",
            max_filesize,
            "-H",
            "User-Agent: reach-self-upgrade",
            "-o",
        ])
        .arg(dest)
        .arg("--")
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

//! GitHub Releases API query and asset download via system `curl`, enforcing HTTPS and SHA-256 checks.

use super::{
    checksum::{
        lookup_sha256_for_asset, parse_sha256sums, validate_github_repo,
        validate_https_download_url, validate_release_tag, verify_file_sha256,
    },
    extract::sanitize_archive_rel_path,
};
use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    process::Command,
};

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const MAX_META_DOWNLOAD_BYTES: &str = "2097152";
const MAX_ASSET_DOWNLOAD_BYTES: &str = "268435456";

#[cfg(windows)]
fn windows_system32_curl() -> PathBuf {
    std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
        .join("System32")
        .join("curl.exe")
}

fn curl_cmd() -> Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let mut cmd = Command::new(windows_system32_curl());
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

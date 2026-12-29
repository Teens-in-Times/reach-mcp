//! Safe ZIP and POSIX ustar/PAX/GNU-LongName `.tar.gz` archive extraction with traversal and size budgets.

use super::checksum::{MANAGED_FILES, primary_bin_rel};
use anyhow::{Context, Result, bail, ensure};
use flate2::read::GzDecoder;
use std::{
    fs::{self, File},
    io::{self, Read},
    path::{Component, Path, PathBuf},
};

pub(crate) const MAX_ARCHIVE_FILES: usize = 128;
pub(crate) const MAX_ARCHIVE_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
const MAX_SINGLE_FILE_BYTES: u64 = 192 * 1024 * 1024;
const MAX_TAR_META_BYTES: u64 = 64 * 1024;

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

/// Pure-Rust POSIX ustar/PAX/GNU-LongName `.tar.gz` extractor enforcing traversal & size budgets.
fn extract_tar_gz(archive_path: &Path, staging_dir: &Path) -> Result<()> {
    let file = File::open(archive_path)
        .with_context(|| format!("Failed to open tar.gz archive {}", archive_path.display()))?;
    let reader = GzDecoder::new(file).take(MAX_ARCHIVE_TOTAL_BYTES + 1024 * 1024);
    let mut archive = tar::Archive::new(reader);
    let mut file_count = 0usize;
    let mut total_bytes = 0u64;

    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        file_count += 1;
        ensure!(
            file_count <= MAX_ARCHIVE_FILES,
            "Archive exceeds entry limit ({MAX_ARCHIVE_FILES})"
        );

        let raw_name = String::from_utf8_lossy(&entry.path_bytes()).into_owned();
        let size = entry.size();
        ensure!(
            size <= MAX_SINGLE_FILE_BYTES,
            "Archive entry '{raw_name}' exceeds single-file size budget"
        );

        match entry.header().entry_type() {
            tar::EntryType::XGlobalHeader => {
                ensure!(
                    size <= MAX_TAR_META_BYTES,
                    "PAX global header exceeds size budget"
                );
                total_bytes = total_bytes
                    .checked_add(size)
                    .context("Archive size overflow")?;
                ensure!(
                    total_bytes <= MAX_ARCHIVE_TOTAL_BYTES,
                    "Archive exceeds total extracted size budget ({MAX_ARCHIVE_TOTAL_BYTES} bytes)"
                );
            }
            tar::EntryType::Link | tar::EntryType::Symlink => {
                bail!("Archive link entry rejected: '{raw_name}'");
            }
            tar::EntryType::Char | tar::EntryType::Block | tar::EntryType::Fifo => {
                bail!("Archive special device/FIFO entry rejected: '{raw_name}'");
            }
            tar::EntryType::Directory => {
                let rel = sanitize_archive_rel_path(&raw_name)?;
                fs::create_dir_all(staging_dir.join(rel))?;
            }
            tar::EntryType::Regular | tar::EntryType::Continuous => {
                let rel = sanitize_archive_rel_path(&raw_name)?;
                total_bytes = total_bytes
                    .checked_add(size)
                    .context("Archive size overflow")?;
                ensure!(
                    total_bytes <= MAX_ARCHIVE_TOTAL_BYTES,
                    "Archive exceeds total extracted size budget ({MAX_ARCHIVE_TOTAL_BYTES} bytes)"
                );
                let out_path = staging_dir.join(rel);
                if let Some(parent) = out_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                let mut out_file = File::create(&out_path)?;
                let copied = io::copy(&mut entry, &mut out_file)?;
                ensure!(
                    copied == size,
                    "Truncated tar entry payload for '{raw_name}'"
                );
            }
            other => {
                bail!(
                    "Unsupported tar entry type 0x{:02x} for '{raw_name}'",
                    other.as_byte()
                );
            }
        }
    }
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::GzEncoder};

    fn build_tar_gz_with_pax_global(size: usize) -> Vec<u8> {
        let mut header = tar::Header::new_ustar();
        header.set_entry_type(tar::EntryType::XGlobalHeader);
        header.set_size(size as u64);
        let mut builder = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
        builder
            .append_data(
                &mut header,
                "pax_global_header",
                io::repeat(b'a').take(size as u64),
            )
            .expect("append pax global");
        builder
            .into_inner()
            .expect("finish tar")
            .finish()
            .expect("finish gzip")
    }

    #[test]
    fn extract_tar_gz_rejects_oversized_pax_global_and_accepts_64b() {
        let tmp = tempfile::tempdir().expect("tempdir");

        let ok_archive = tmp.path().join("ok.tar.gz");
        fs::write(&ok_archive, build_tar_gz_with_pax_global(64)).expect("write ok");
        let ok_dir = tmp.path().join("ok_out");
        fs::create_dir_all(&ok_dir).expect("mkdir ok");
        assert!(extract_tar_gz(&ok_archive, &ok_dir).is_ok());

        let bad_archive = tmp.path().join("bad.tar.gz");
        let oversized = (MAX_TAR_META_BYTES as usize) + 1;
        fs::write(&bad_archive, build_tar_gz_with_pax_global(oversized)).expect("write bad");
        let bad_dir = tmp.path().join("bad_out");
        fs::create_dir_all(&bad_dir).expect("mkdir bad");
        let err = extract_tar_gz(&bad_archive, &bad_dir).expect_err("must reject oversized b'g'");
        assert!(
            err.to_string().contains("PAX global header exceeds"),
            "unexpected err: {err}"
        );
    }
}

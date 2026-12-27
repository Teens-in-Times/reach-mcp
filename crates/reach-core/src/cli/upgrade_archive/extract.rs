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

/// Parse a POSIX PAX extended header payload (`<len> <key>=<value>\n`) and extract `path=...` if present.
fn parse_pax_path(payload: &[u8]) -> Option<String> {
    let mut pos = 0usize;
    while pos < payload.len() {
        let rest = &payload[pos..];
        let sp = rest.iter().position(|&b| b == b' ')?;
        let rec_len: usize = std::str::from_utf8(&rest[..sp]).ok()?.parse().ok()?;
        if rec_len == 0 || rec_len > rest.len() || sp + 1 >= rec_len {
            break;
        }
        let body = &rest[sp + 1..rec_len];
        let trimmed = body.strip_suffix(b"\n").unwrap_or(body);
        if let Some(val) = trimmed.strip_prefix(b"path=") {
            return Some(String::from_utf8_lossy(val).into_owned());
        }
        pos = pos.checked_add(rec_len)?;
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
            if (val >> 56) != 0 {
                bail!("Tar base-256 size overflow");
            }
            val = (val << 8) | u64::from(b);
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

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::GzEncoder};
    use std::io::Write;

    fn build_tar_gz_with_pax_global(size: usize) -> Vec<u8> {
        let mut tar = Vec::new();
        let mut hdr = [0u8; 512];
        let name = b"pax_global_header";
        hdr[..name.len()].copy_from_slice(name);
        let size_octal = format!("{size:011o}\0");
        hdr[124..136].copy_from_slice(size_octal.as_bytes());
        hdr[156] = b'g';
        tar.extend_from_slice(&hdr);
        tar.resize(tar.len() + size, b'a');
        let rem = size % 512;
        if rem != 0 {
            tar.resize(tar.len() + (512 - rem), 0);
        }
        // Two zero blocks end-of-archive.
        tar.resize(tar.len() + 1024, 0);

        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(&tar).expect("gzip write");
        enc.finish().expect("gzip finish")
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

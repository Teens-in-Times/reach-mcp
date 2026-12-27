//! Archive extraction (ZIP + tar.gz), SHA-256 verification, and `curl`-based GitHub release fetch.
//!
//! Submodule layout:
//! - `checksum`: SHA-256 hashing/verification, `SHA256SUMS` parsing, and URL/repo/tag validation.
//! - `extract`: safe ZIP / tar.gz extraction with zip-slip protection and payload root detection.
//! - `github`: GitHub release metadata lookup and `curl` asset download with checksum verification.

mod checksum;
mod extract;
mod github;

#[cfg(unix)]
pub(crate) use checksum::is_managed_binary;
#[cfg_attr(not(test), allow(unused_imports))]
pub(crate) use checksum::{
    connect_bin_rel, is_connect_asset, lookup_sha256_for_asset, parse_sha256sums, primary_bin_rel,
    sha256_file_hex, validate_github_repo, validate_https_download_url, validate_release_tag,
    verify_file_sha256,
};
#[cfg_attr(not(test), allow(unused_imports))]
pub(crate) use extract::{
    extract_release_archive, locate_staged_payload_root, sanitize_archive_rel_path,
};
#[cfg_attr(not(test), allow(unused_imports))]
pub(crate) use github::download_and_verify_github_release;

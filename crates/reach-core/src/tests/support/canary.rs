//! Secret-canary verification helpers enforcing Reach's `!can_read` write-only security gate
//! (`AGENTS.md` §7: `scrub_write_only_error` / `scrub_write_only_receipt`).
//!
//! Ensures `!can_read` errors and mutation receipts never leak sensitive file snippets,
//! recovery contexts, symbol diagnostics, line counts (`N lines`, `total_lines`, `line_delta`),
//! `matched_by`, `edit_spans`, `seam_preview`, `diff`, or existing SHA-256 / SHA8 / SHA16 prefixes.

use crate::results::Reply;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::panic::Location;

const FORBIDDEN_WRITE_ONLY_MARKERS: &[&str] = &[
    "current v=",
    "Match L",
    "Closest context",
    "symbols indexed",
    "Multiple symbols matched",
    "Ambiguous symbol",
    "Available symbols",
    "available symbols:",
    "Matches:",
];

/// Tracks a secret marker embedded inside a target file alongside its full raw bytes, line count,
/// and SHA-256 digest so `!can_read` responses can be verified against all leak channels at once.
#[derive(Clone, Debug)]
pub(crate) struct SecretCanary {
    marker: String,
    bytes: Vec<u8>,
    sha256: String,
    line_count: usize,
}

impl SecretCanary {
    pub(crate) fn new(marker: impl Into<String>, full_content: impl AsRef<[u8]>) -> Self {
        let marker = marker.into();
        let bytes = full_content.as_ref().to_vec();
        let sha256 = format!("{:x}", Sha256::digest(&bytes));
        // Match production `files::edit::fs_ops` line counting exactly (preserving blank lines).
        let line_count = bytes.iter().filter(|&&b| b == b'\n').count()
            + usize::from(!bytes.is_empty() && !bytes.ends_with(b"\n"));
        Self {
            marker,
            bytes,
            sha256,
            line_count,
        }
    }

    pub(crate) fn marker(&self) -> &str {
        &self.marker
    }

    pub(crate) fn file_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub(crate) fn sha256(&self) -> &str {
        &self.sha256
    }

    pub(crate) fn sha8(&self) -> &str {
        &self.sha256[..8]
    }

    pub(crate) fn sha16(&self) -> &str {
        &self.sha256[..16]
    }

    pub(crate) fn line_count(&self) -> usize {
        self.line_count
    }
}

/// Verify that an arbitrary serialized string from a `!can_read` operation contains zero secret
/// markers, zero case-insensitive SHA8/SHA16/full digests, zero recovery/symbol diagnostic markers,
/// and zero `<N> lines` disclosures.
#[track_caller]
pub(crate) fn assert_write_only_str_scrubbed(text: &str, canaries: &[&SecretCanary]) {
    let caller = Location::caller();
    for forbidden in FORBIDDEN_WRITE_ONLY_MARKERS {
        assert!(
            !text.contains(forbidden),
            "write-only output leaked metadata marker {forbidden:?} at {caller}: {text}"
        );
    }
    let text_lower = text.to_ascii_lowercase();
    for c in canaries {
        assert!(
            !text.contains(c.marker()),
            "write-only output leaked secret canary {:?} at {caller}: {text}",
            c.marker()
        );
        let sha8_lower = c.sha8().to_ascii_lowercase();
        assert!(
            !text_lower.contains(&sha8_lower),
            "write-only output leaked SHA8 {:?} at {caller}: {text}",
            c.sha8()
        );
        if c.line_count() > 0 {
            let line_phrase = format!("{} lines", c.line_count());
            assert!(
                !text.contains(&line_phrase),
                "write-only output leaked line count {line_phrase:?} at {caller}: {text}"
            );
        }
    }
}

/// Verify that a JSON value returned to a `!can_read` principal scrubs all file metadata fields
/// (`sha256`, `before_sha256`, `matched_by`, `total_lines`, `line_delta`, `edit_spans`,
/// `seam_preview`, `diff`) as well as every canary string / SHA8 / line count.
#[track_caller]
pub(crate) fn assert_write_only_json_scrubbed(val: &Value, canaries: &[&SecretCanary]) {
    let caller = Location::caller();
    let dumped = serde_json::to_string(val).expect("stringify Value");
    assert_write_only_str_scrubbed(&dumped, canaries);

    if let Some(diff) = val.get("diff").and_then(Value::as_str) {
        assert!(
            diff.is_empty(),
            "write-only JSON leaked top-level diff at {caller}: {val}"
        );
    }
    if let Some(files) = val.get("files").and_then(Value::as_array) {
        for f in files {
            for field in [
                "sha256",
                "before_sha256",
                "matched_by",
                "total_lines",
                "line_delta",
                "edit_spans",
                "seam_preview",
            ] {
                assert!(
                    f.get(field).is_none() || f[field].is_null(),
                    "write-only receipt leaked `files[].{field}` at {caller}: {f}"
                );
            }
            if let Some(d) = f.get("diff").and_then(Value::as_str) {
                assert!(
                    d.is_empty(),
                    "write-only receipt leaked non-empty `files[].diff` at {caller}: {f}"
                );
            }
        }
    }
}

/// Assert that a successful or failed `Reply` returned to a `!can_read` principal is completely scrubbed.
#[track_caller]
pub(crate) fn assert_write_only_receipt_scrubbed(reply: &Reply, canaries: &[&SecretCanary]) {
    let val = serde_json::to_value(reply).expect("serialize Reply");
    assert_write_only_json_scrubbed(&val, canaries);
}

/// Assert that a failed `Hand::execute_for` result (`Err(Failure)` or `Ok(failed_reply)`) returned
/// to a `!can_read` principal actually failed AND is completely scrubbed.
#[track_caller]
pub(crate) fn assert_write_only_failure_scrubbed(
    res: &crate::error::Result<Reply>,
    canaries: &[&SecretCanary],
) {
    let caller = Location::caller();
    match res {
        Err(err) => {
            let val = serde_json::to_value(err).expect("serialize Failure");
            assert_write_only_json_scrubbed(&val, canaries);
        }
        Ok(reply) => {
            assert!(
                reply.execution_failed(),
                "expected write-only failure at {caller}, got successful reply: {:?}",
                serde_json::to_string(reply)
            );
            assert_write_only_receipt_scrubbed(reply, canaries);
        }
    }
}

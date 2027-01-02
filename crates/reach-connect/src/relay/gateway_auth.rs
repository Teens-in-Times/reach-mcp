//! Gateway authentication, peer governance policy, and backend Bearer token brokering.
//!
//! Security invariants:
//! - Gateway client Bearer tokens are stored only as SHA-256 digests and verified in constant time.
//! - Token files are loaded with bounded regular-file reads (refusing symlinks and oversized files)
//!   and validated to contain no HTTP header-breaking control characters or internal whitespace.
//! - Backend broker tokens are redacted in `Debug` output so credentials never leak into logs.

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{fmt, path::Path};

use crate::{
    crypto::{ct_eq, sha256},
    fs_util::read_regular_file_bounded,
};

const MAX_TOKEN_FILE_BYTES: u64 = 16 * 1024;

/// Governance policy for a logical L3 Gateway Node.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NodePolicy {
    /// Normal read/write/exec access using the peer's primary token (or passthrough auth).
    #[default]
    Full,
    /// Read-only access using the peer's dedicated `read_only_token_file`.
    ReadOnly,
    /// Node is administratively paused; gateway rejects all forwarded requests with `503`.
    Paused,
}

impl NodePolicy {
    pub fn is_full(&self) -> bool {
        *self == Self::Full
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::ReadOnly => "read_only",
            Self::Paused => "paused",
        }
    }
}

/// Validate that a raw Bearer token value is non-empty and safe to place in an HTTP header.
pub fn validate_bearer_token(raw: &str, label: &str) -> Result<String> {
    let trimmed = raw.trim();
    ensure!(!trimmed.is_empty(), "{label} must not be empty");
    ensure!(
        trimmed
            .bytes()
            .all(|b| b > 0x20 && b != 0x7f && b.is_ascii()),
        "{label} must contain only printable ASCII characters without whitespace or control bytes"
    );
    Ok(trimmed.to_owned())
}

/// Read and validate a Bearer token from a regular (non-symlink) file.
pub fn load_token_file(path: &Path, label: &str) -> Result<String> {
    let (bytes, _) = read_regular_file_bounded(path, true, MAX_TOKEN_FILE_BYTES, label)
        .with_context(|| format!("failed to read {label} '{}'", path.display()))?;
    let text = std::str::from_utf8(&bytes)
        .with_context(|| format!("{label} '{}' is not valid UTF-8", path.display()))?;
    validate_bearer_token(text, label)
}

/// Constant-time Bearer token verifier for incoming gateway requests.
#[derive(Clone)]
pub struct GatewayAuth {
    expected_sha256: [u8; 32],
}

impl fmt::Debug for GatewayAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GatewayAuth(<redacted>)")
    }
}

impl GatewayAuth {
    pub fn from_file(path: &Path) -> Result<Self> {
        let token = load_token_file(path, "gateway auth_token_file")?;
        Self::from_raw(&token)
    }

    pub fn from_raw(token: &str) -> Result<Self> {
        let clean = validate_bearer_token(token, "gateway auth token")?;
        Ok(Self {
            expected_sha256: sha256(clean.as_bytes()),
        })
    }

    /// Verify an incoming `Authorization` header value (`Bearer <token>`, RFC 7235 case-insensitive).
    pub fn verify_header(&self, header_value: Option<&str>) -> bool {
        let Some(raw) = header_value else {
            return false;
        };
        let Some(candidate) = extract_bearer_token(raw) else {
            return false;
        };
        let digest = sha256(candidate.as_bytes());
        ct_eq(&digest, &self.expected_sha256)
    }
}

/// Extract the `<token>` part of an RFC 7235 `Bearer <token>` header value.
pub fn extract_bearer_token(value: &str) -> Option<&str> {
    let (scheme, rest) = value.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = rest.trim();
    if token.is_empty() || token.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return None;
    }
    Some(token)
}

/// Redacted backend Bearer token injected by the Gateway Token Broker.
#[derive(Clone)]
pub struct BrokerToken {
    header_line: String,
}

impl fmt::Debug for BrokerToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BrokerToken(<redacted>)")
    }
}

impl BrokerToken {
    pub fn from_file(path: &Path, label: &str) -> Result<Self> {
        let token = load_token_file(path, label)?;
        Self::from_raw(&token, label)
    }

    pub fn from_raw(token: &str, label: &str) -> Result<Self> {
        let clean = validate_bearer_token(token, label)?;
        Ok(Self {
            header_line: format!("Authorization: Bearer {clean}\r\n"),
        })
    }

    pub fn header_line(&self) -> &str {
        &self.header_line
    }
}

/// Resolve the active backend broker token (if any) for a peer based on its `NodePolicy`.
pub fn load_peer_broker_token(
    peer_name: &str,
    policy: NodePolicy,
    token_file: Option<&Path>,
    read_only_token_file: Option<&Path>,
    gateway_auth_enabled: bool,
) -> Result<Option<BrokerToken>> {
    match policy {
        NodePolicy::Paused => Ok(None),
        NodePolicy::ReadOnly => {
            let Some(ro_path) = read_only_token_file else {
                bail!(
                    "gateway peer '{peer_name}' has policy 'read_only' without read_only_token_file"
                );
            };
            ensure!(
                gateway_auth_enabled,
                "gateway peer '{peer_name}' cannot use 'read_only' policy without gateway auth_token_file enabled"
            );
            let label = format!("gateway peer '{peer_name}' read_only_token_file");
            Ok(Some(BrokerToken::from_file(ro_path, &label)?))
        }
        NodePolicy::Full => {
            if let Some(tok_path) = token_file {
                ensure!(
                    gateway_auth_enabled,
                    "gateway peer '{peer_name}' cannot broker token_file without gateway auth_token_file enabled"
                );
                let label = format!("gateway peer '{peer_name}' token_file");
                return Ok(Some(BrokerToken::from_file(tok_path, &label)?));
            }
            if gateway_auth_enabled {
                bail!(
                    "gateway peer '{peer_name}' must configure token_file when gateway auth_token_file is enabled"
                );
            }
            Ok(None)
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn load_peer_broker_token_fails_closed_for_unbrokered_read_only() {
        let _tmp_guard_1 = tempfile::tempdir().unwrap();
        let dir = _tmp_guard_1.path().to_path_buf();
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ro_path = dir.join("ro.token");
        std::fs::write(&ro_path, "ro-secret-token\n").unwrap();

        // ReadOnly without read_only_token_file MUST fail even when gateway auth is disabled.
        assert!(load_peer_broker_token("desk", NodePolicy::ReadOnly, None, None, false).is_err());
        // ReadOnly with read_only_token_file MUST also fail if gateway auth is disabled.
        assert!(
            load_peer_broker_token("desk", NodePolicy::ReadOnly, None, Some(&ro_path), false)
                .is_err()
        );
        // ReadOnly succeeds only when both read_only_token_file and gateway auth are enabled.
        let tok = load_peer_broker_token("desk", NodePolicy::ReadOnly, None, Some(&ro_path), true)
            .unwrap()
            .expect("broker token");
        assert_eq!(
            tok.header_line(),
            "Authorization: Bearer ro-secret-token\r\n"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
    use super::*;

    #[test]
    fn gateway_auth_verifies_case_insensitive_bearer_and_rejects_bad_tokens() {
        let auth = GatewayAuth::from_raw("gw-secret-token-123").unwrap();
        assert!(auth.verify_header(Some("Bearer gw-secret-token-123")));
        assert!(auth.verify_header(Some("bearer   gw-secret-token-123  ")));
        assert!(auth.verify_header(Some("BEARER gw-secret-token-123")));
        assert!(!auth.verify_header(None));
        assert!(!auth.verify_header(Some("Basic gw-secret-token-123")));
        assert!(!auth.verify_header(Some("Bearer wrong-token")));
        assert!(!auth.verify_header(Some("Bearer gw-secret-token-123 extra")));
    }

    #[test]
    fn validate_bearer_token_rejects_crlf_and_empty() {
        assert!(validate_bearer_token("   \r\n", "tok").is_err());
        assert!(validate_bearer_token("abc\r\nX-Evil: 1", "tok").is_err());
        assert!(validate_bearer_token("abc def", "tok").is_err());
        assert_eq!(
            validate_bearer_token("  tok_123 \r\n", "tok").unwrap(),
            "tok_123"
        );
    }

    #[test]
    fn debug_impls_redact_secret_values() {
        let auth = GatewayAuth::from_raw("super-secret-gw").unwrap();
        let broker = BrokerToken::from_raw("super-secret-peer", "tok").unwrap();
        assert!(!format!("{auth:?}").contains("super-secret"));
        assert!(!format!("{broker:?}").contains("super-secret"));
    }

    #[test]
    fn load_token_file_loads_regular_file_and_rejects_oversized() {
        let _tmp_guard_2 = tempfile::tempdir().unwrap();
        let dir = _tmp_guard_2.path().to_path_buf();
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ok_path = dir.join("ok.token");
        std::fs::write(&ok_path, "  valid-secret-token-42 \n").unwrap();
        assert_eq!(
            load_token_file(&ok_path, "test token").unwrap(),
            "valid-secret-token-42"
        );

        let big_path = dir.join("big.token");
        std::fs::write(&big_path, "a".repeat((MAX_TOKEN_FILE_BYTES as usize) + 1)).unwrap();
        assert!(load_token_file(&big_path, "test token").is_err());

        #[cfg(unix)]
        {
            let link_path = dir.join("symlink.token");
            std::os::unix::fs::symlink(&ok_path, &link_path).unwrap();
            let err = load_token_file(&link_path, "test token").unwrap_err();
            assert!(
                format!("{err:#}").contains("symlink"),
                "load_token_file must refuse symlinks, got: {err:#}"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}

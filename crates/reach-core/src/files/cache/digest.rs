//! Compact stack-allocated SHA-256 digest representation (`Sha256Bytes` / `DigestKey`).

/// Compact 32-byte stack `Copy` representation of a SHA-256 digest.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(super) struct Sha256Bytes(pub(super) [u8; 32]);

impl Sha256Bytes {
    /// Decode a 64-character ASCII hex digest (case-insensitive) into 32 bytes.
    pub(super) fn from_hex(s: &str) -> Option<Self> {
        let mut out = [0u8; 32];
        hex::decode_to_slice(s, &mut out).ok().map(|()| Self(out))
    }

    /// Encode this digest as a lowercase 64-character hex `String`.
    pub(super) fn to_hex(self) -> String {
        hex::encode(self.0)
    }

    /// Return `true` if this digest starts with `lower_hex_prefix` (even or odd length).
    pub(super) fn matches_hex_prefix(self, lower_hex_prefix: &str) -> bool {
        let p = lower_hex_prefix.as_bytes();
        if p.len() > 64 {
            return false;
        }
        let mut buf = [0u8; 64];
        hex::encode_to_slice(self.0, &mut buf).is_ok() && buf[..p.len()].eq_ignore_ascii_case(p)
    }
}

/// Internal digest key storing 64-hex SHA-256 digests inline with zero heap allocation,
/// with a `Raw` fallback for any non-64-hex strings passed by callers/tests.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub(super) enum DigestKey {
    Sha256(Sha256Bytes),
    Raw(String),
}

impl DigestKey {
    pub(super) fn from_digest_str(s: &str) -> Self {
        if let Some(b) = Sha256Bytes::from_hex(s) {
            Self::Sha256(b)
        } else {
            Self::Raw(s.to_owned())
        }
    }

    pub(super) fn to_hex_string(&self) -> String {
        match self {
            Self::Sha256(b) => b.to_hex(),
            Self::Raw(s) => s.clone(),
        }
    }

    pub(super) fn matches_hex_prefix(&self, lower_hex_prefix: &str) -> bool {
        match self {
            Self::Sha256(b) => b.matches_hex_prefix(lower_hex_prefix),
            Self::Raw(s) => s.starts_with(lower_hex_prefix),
        }
    }

    #[cfg(test)]
    pub(super) fn matches_str(&self, s: &str) -> bool {
        match self {
            Self::Sha256(b) => Sha256Bytes::from_hex(s) == Some(*b),
            Self::Raw(raw) => raw == s,
        }
    }
}

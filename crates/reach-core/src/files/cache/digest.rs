//! Compact stack-allocated SHA-256 digest representation (`Sha256Bytes` / `DigestKey`).

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Compact 32-byte stack `Copy` representation of a SHA-256 digest.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(super) struct Sha256Bytes(pub(super) [u8; 32]);

impl Sha256Bytes {
    /// Decode a 64-character ASCII hex digest (case-insensitive) into 32 bytes.
    pub(super) fn from_hex(s: &str) -> Option<Self> {
        let bytes = s.as_bytes();
        if bytes.len() != 64 {
            return None;
        }
        let mut out = [0u8; 32];
        for (i, slot) in out.iter_mut().enumerate() {
            let hi = hex_val(bytes[i * 2])?;
            let lo = hex_val(bytes[i * 2 + 1])?;
            *slot = (hi << 4) | lo;
        }
        Some(Self(out))
    }

    /// Encode this digest as a lowercase 64-character hex `String`.
    pub(super) fn to_hex(self) -> String {
        let mut out = String::with_capacity(64);
        for b in self.0 {
            out.push(HEX_LOWER[(b >> 4) as usize] as char);
            out.push(HEX_LOWER[(b & 0x0f) as usize] as char);
        }
        out
    }

    /// Return `true` if this digest starts with `lower_hex_prefix` (even or odd length).
    pub(super) fn matches_hex_prefix(self, lower_hex_prefix: &str) -> bool {
        let p = lower_hex_prefix.as_bytes();
        if p.len() > 64 {
            return false;
        }
        let full_bytes = p.len() / 2;
        for i in 0..full_bytes {
            let (Some(hi), Some(lo)) = (hex_val(p[i * 2]), hex_val(p[i * 2 + 1])) else {
                return false;
            };
            if self.0[i] != ((hi << 4) | lo) {
                return false;
            }
        }
        if p.len() % 2 == 1 {
            let Some(hi) = hex_val(p[p.len() - 1]) else {
                return false;
            };
            if (self.0[full_bytes] >> 4) != hi {
                return false;
            }
        }
        true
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

    pub(super) fn matches_str(&self, s: &str) -> bool {
        match self {
            Self::Sha256(b) => Sha256Bytes::from_hex(s) == Some(*b),
            Self::Raw(raw) => raw == s,
        }
    }
}

#[inline]
fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

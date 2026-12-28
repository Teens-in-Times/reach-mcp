//! Shared `ring`-only cryptographic primitives for `reach-connect` and `reach-relay`.
//!
//! Uses `ring` (SHA-256, legacy SHA-1 for RFC 6455 WebSocket accept, HMAC-SHA256, Ed25519,
//! `SystemRandom`) and `subtle::ConstantTimeEq` so default builds pull zero extra crypto crates.

use anyhow::{Result, anyhow, bail, ensure};
use base64::Engine as _;
use ring::{
    digest, hmac,
    rand::{SecureRandom, SystemRandom},
    signature::{ED25519, Ed25519KeyPair, KeyPair as _, UnparsedPublicKey},
};
use subtle::ConstantTimeEq;

/// RFC 6455 §1.3 WebSocket handshake magic GUID.
const WEBSOCKET_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Domain separation prefix for `reach-relay` control-plane authentication transcripts.
pub const RELAY_AUTH_DOMAIN: &[u8] = b"reach-relay-v1";

/// Known small-order Ed25519 public key encodings (order 1, 2, 4, 8) rejected at key registration.
const ED25519_SMALL_ORDER_POINTS: &[[u8; 32]] = &[
    // Identity (0, 1)
    [
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ],
    // Order 2: (0, -1)
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    // Order 4 (positive / negative)
    [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ],
    [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x80,
    ],
    // Order 8 (4 encodings)
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0x7a,
    ],
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0xfa,
    ],
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x05,
    ],
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x85,
    ],
];

/// Compute SHA-256 over `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let d = digest::digest(&digest::SHA256, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// Compute the RFC 6455 `Sec-WebSocket-Accept` header value from a client `Sec-WebSocket-Key`.
pub fn websocket_accept_key(sec_websocket_key: &str) -> String {
    let mut ctx = digest::Context::new(&digest::SHA1_FOR_LEGACY_USE_ONLY);
    ctx.update(sec_websocket_key.trim().as_bytes());
    ctx.update(WEBSOCKET_GUID.as_bytes());
    let digest = ctx.finish();
    base64::engine::general_purpose::STANDARD.encode(digest.as_ref())
}

/// Fill `dest` with cryptographically secure random bytes.
pub fn fill_random(dest: &mut [u8]) -> Result<()> {
    let rng = SystemRandom::new();
    rng.fill(dest)
        .map_err(|_| anyhow!("system CSPRNG failed to generate random bytes"))
}

/// Return a fixed-size array of cryptographically secure random bytes.
pub fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    fill_random(&mut buf)?;
    Ok(buf)
}

/// Constant-time equality comparison using `subtle::ConstantTimeEq`.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// Lowercase hex encoding without extra dependencies.
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decode a fixed-length hex string into `N` bytes (case-insensitive, rejects whitespace/prefixes).
pub fn hex_decode_fixed<const N: usize>(hex: &str) -> Result<[u8; N]> {
    ensure!(
        hex.len() == N * 2,
        "expected {} hex chars, got {}",
        N * 2,
        hex.len()
    );
    let bytes = hex.as_bytes();
    let mut out = [0u8; N];
    for i in 0..N {
        let hi = decode_nibble(bytes[i * 2])?;
        let lo = decode_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn decode_nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => bail!("invalid hex character"),
    }
}

/// Parse a 64-character SHA-256 hex digest (e.g., SPKI pin).
pub fn decode_sha256_hex(hex: &str) -> Result<[u8; 32]> {
    hex_decode_fixed::<32>(hex)
}

/// Compute an HMAC-SHA256 authentication tag.
pub fn hmac_sha256_sign(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&k, msg);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

/// Verify an HMAC-SHA256 tag in constant time.
pub fn hmac_sha256_verify(key: &[u8], msg: &[u8], tag: &[u8]) -> bool {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    hmac::verify(&k, msg, tag).is_ok()
}

/// Parse a PKCS#8 Ed25519 signing keypair.
///
/// Prefers strict `Ed25519KeyPair::from_pkcs8` (PKCS#8 v2 with embedded public-key consistency
/// verification), falling back to `Ed25519KeyPair::from_pkcs8_maybe_unchecked` ONLY when the
/// input is a PKCS#8 v1 key without an embedded public key (`VersionNotSupported` /
/// `PublicKeyIsMissing`), and validates the derived public key against small-order points.
pub fn ed25519_keypair_from_pkcs8(pkcs8: &[u8]) -> Result<Ed25519KeyPair> {
    let kp = match Ed25519KeyPair::from_pkcs8(pkcs8) {
        Ok(pair) => pair,
        Err(err) => {
            let reason = err.to_string();
            if reason == "VersionNotSupported" || reason == "PublicKeyIsMissing" {
                Ed25519KeyPair::from_pkcs8_maybe_unchecked(pkcs8)
                    .map_err(|_| anyhow!("invalid PKCS#8 v1 Ed25519 private key"))?
            } else {
                return Err(anyhow!("invalid PKCS#8 Ed25519 private key"));
            }
        }
    };
    let _ = ed25519_validate_public_key(kp.public_key().as_ref())?;
    Ok(kp)
}

/// Sign `msg` using an Ed25519 keypair, returning the 64-byte signature.
pub fn ed25519_sign(keypair: &Ed25519KeyPair, msg: &[u8]) -> [u8; 64] {
    let sig = keypair.sign(msg);
    let mut out = [0u8; 64];
    out.copy_from_slice(sig.as_ref());
    out
}

/// Validate a 32-byte raw Ed25519 public key, rejecting small-order/identity points.
pub fn ed25519_validate_public_key(raw: &[u8]) -> Result<[u8; 32]> {
    ensure!(
        raw.len() == 32,
        "Ed25519 public key must be 32 bytes (got {})",
        raw.len()
    );
    let mut key = [0u8; 32];
    key.copy_from_slice(raw);
    ensure!(
        !ED25519_SMALL_ORDER_POINTS.contains(&key),
        "Ed25519 public key is a disallowed small-order point"
    );
    Ok(key)
}

/// Verify a 64-byte Ed25519 signature over `msg` against a validated 32-byte public key.
pub fn ed25519_verify(pub_key: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(validated) = ed25519_validate_public_key(pub_key) else {
        return false;
    };
    if sig.len() != 64 {
        return false;
    }
    UnparsedPublicKey::new(&ED25519, validated)
        .verify(msg, sig)
        .is_ok()
}

/// Build the domain-separated signing transcript for `reach-relay` control-plane authentication.
///
/// Format:
/// `"reach-relay-v1" || 0x00 || control_sni || 0x00 || node_id || 0x00 || sni_label || 0x00
///  || next_epoch.to_be_bytes() || server_nonce || client_nonce`
///
/// Rejects embedded NUL bytes in all string components and binds `control_sni` to prevent
/// cross-relay replay.
pub fn build_relay_auth_transcript(
    control_sni: &str,
    node_id: &str,
    sni_label: &str,
    next_epoch: u64,
    server_nonce: &[u8; 32],
    client_nonce: &[u8; 32],
) -> Result<Vec<u8>> {
    for (field, value) in [
        ("control_sni", control_sni),
        ("node_id", node_id),
        ("sni_label", sni_label),
    ] {
        ensure!(!value.is_empty(), "{field} must be non-empty");
        ensure!(
            !value.as_bytes().contains(&0),
            "{field} must not contain NUL bytes"
        );
    }
    let cap = RELAY_AUTH_DOMAIN.len()
        + 1
        + control_sni.len()
        + 1
        + node_id.len()
        + 1
        + sni_label.len()
        + 1
        + 8
        + 32
        + 32;
    let mut out = Vec::with_capacity(cap);
    out.extend_from_slice(RELAY_AUTH_DOMAIN);
    out.push(0);
    out.extend_from_slice(control_sni.as_bytes());
    out.push(0);
    out.extend_from_slice(node_id.as_bytes());
    out.push(0);
    out.extend_from_slice(sni_label.as_bytes());
    out.push(0);
    out.extend_from_slice(&next_epoch.to_be_bytes());
    out.extend_from_slice(server_nonce);
    out.extend_from_slice(client_nonce);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn websocket_accept_matches_rfc6455_test_vector() {
        // RFC 6455 Section 1.3 canonical test vector
        assert_eq!(
            websocket_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn sha256_hex_and_ct_eq_roundtrip() {
        let digest = sha256(b"reach-connect");
        let hex = hex_encode(&digest);
        assert_eq!(hex.len(), 64);
        assert_eq!(decode_sha256_hex(&hex).unwrap(), digest);
        assert_eq!(
            decode_sha256_hex(&hex.to_ascii_uppercase()).unwrap(),
            digest
        );
        assert!(ct_eq(&digest, &digest));
        assert!(!ct_eq(&digest, &[0u8; 32]));
        assert!(decode_sha256_hex("zz").is_err());
    }

    #[test]
    fn hmac_and_ed25519_sign_verify_and_reject_small_order_keys() {
        let key = b"super-secret-psk";
        let msg = b"transcript";
        let tag = hmac_sha256_sign(key, msg);
        assert!(hmac_sha256_verify(key, msg, &tag));
        assert!(!hmac_sha256_verify(key, b"tampered", &tag));

        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = ed25519_keypair_from_pkcs8(pkcs8.as_ref()).unwrap();
        let sig = ed25519_sign(&kp, msg);
        assert!(ed25519_verify(kp.public_key().as_ref(), msg, &sig));
        assert!(!ed25519_verify(kp.public_key().as_ref(), b"tampered", &sig));

        // Corrupting the embedded PKCS#8 v2 public key must be rejected immediately by `from_pkcs8`
        // without falling back.
        let mut tampered_v2 = pkcs8.as_ref().to_vec();
        let last = tampered_v2.len() - 1;
        tampered_v2[last] ^= 0x01;
        assert!(ed25519_keypair_from_pkcs8(&tampered_v2).is_err());

        // RFC 8410 §7 PKCS#8 v1 Ed25519 private key (OpenSSL style, no embedded public key):
        // SEQUENCE (46) { INTEGER 0, SEQUENCE { OID 1.3.101.112 }, OCTET STRING (34) { OCTET STRING (32) seed } }
        let mut pkcs8_v1 = vec![
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        pkcs8_v1.extend_from_slice(&[0x42u8; 32]);
        let kp_v1 = ed25519_keypair_from_pkcs8(&pkcs8_v1).expect("PKCS#8 v1 fallback must succeed");
        let sig_v1 = ed25519_sign(&kp_v1, msg);
        assert!(ed25519_verify(kp_v1.public_key().as_ref(), msg, &sig_v1));

        for bad in ED25519_SMALL_ORDER_POINTS {
            assert!(ed25519_validate_public_key(bad).is_err());
            assert!(!ed25519_verify(bad, msg, &sig));
        }
    }

    #[test]
    fn relay_auth_transcript_binds_control_sni_and_rejects_nul() {
        let sn = [0x11u8; 32];
        let cn = [0x22u8; 32];
        let t1 = build_relay_auth_transcript(
            "ctrl-a.example.com",
            "node1",
            "n1.example.com",
            1,
            &sn,
            &cn,
        )
        .unwrap();
        let t2 = build_relay_auth_transcript(
            "ctrl-b.example.com",
            "node1",
            "n1.example.com",
            1,
            &sn,
            &cn,
        )
        .unwrap();
        assert_ne!(t1, t2, "control_sni must prevent cross-relay replay");
        assert!(
            build_relay_auth_transcript(
                "ctrl.example.com",
                "bad\0node",
                "n1.example.com",
                1,
                &sn,
                &cn
            )
            .is_err()
        );
        assert!(
            build_relay_auth_transcript("ctrl.example.com", "node1", "bad\0sni", 1, &sn, &cn)
                .is_err()
        );
    }
}

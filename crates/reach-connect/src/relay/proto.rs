//! Control-plane handshake protocol for `reach-relay` (`v1`).
//!
//! Frames are length-prefixed (`u32` BE) UTF-8 JSON payloads capped at 8 KiB.
//! Signatures bind `control_sni`, `node_id`, `sni_label`, `next_epoch`, `server_nonce`,
//! and `client_nonce` via `crate::crypto::build_relay_auth_transcript`.

use anyhow::{Context, Result, bail, ensure};
use ring::signature::Ed25519KeyPair;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::path::Path;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::crypto::{
    build_relay_auth_transcript, ed25519_keypair_from_pkcs8, ed25519_sign,
    ed25519_validate_public_key, ed25519_verify, hex_decode_fixed, hex_encode, hmac_sha256_sign,
    hmac_sha256_verify,
};

pub const PROTOCOL_VERSION: u8 = 1;
pub const MAX_CONTROL_FRAME_LEN: usize = 8 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChallengeFrame {
    pub v: u8,
    pub server_nonce: String,
    pub current_epoch: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthFrame {
    pub v: u8,
    pub node_id: String,
    pub sni_label: String,
    pub next_epoch: u64,
    pub client_nonce: String,
    pub sig: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum AuthResult {
    AuthOk {
        accepted_epoch: u64,
    },
    AuthErr {
        code: u16,
        message: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        current_epoch: Option<u64>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuthAlgorithm {
    Ed25519,
    HmacSha256,
}

/// Host-side signing credential loaded from a key file (never logged or passed on CLI).
pub enum HostAuthKey {
    Ed25519(Ed25519KeyPair),
    HmacSha256(Vec<u8>),
}

/// Server-side verification credential loaded from a key file.
#[derive(Clone)]
pub enum ServerAuthKey {
    Ed25519([u8; 32]),
    HmacSha256(Vec<u8>),
}

const MAX_KEY_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Read a bounded regular key file (capped at 4 MiB) using non-blocking open on Unix
/// to avoid FIFO blocking or OOM.
fn read_key_bytes(path: &Path) -> Result<Vec<u8>> {
    use std::io::Read as _;
    let (file, meta) = crate::fs_util::open_regular_file_read(path, false, "key file")?;
    ensure!(
        meta.len() <= MAX_KEY_FILE_BYTES,
        "key file '{}' exceeds {MAX_KEY_FILE_BYTES}-byte safety limit",
        path.display()
    );
    let mut raw = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(MAX_KEY_FILE_BYTES + 1)
        .read_to_end(&mut raw)
        .with_context(|| format!("failed to read key file '{}'", path.display()))?;
    ensure!(
        (raw.len() as u64) <= MAX_KEY_FILE_BYTES,
        "key file '{}' grew beyond {MAX_KEY_FILE_BYTES}-byte safety limit during read",
        path.display()
    );
    decode_key_bytes(&raw, &path.display().to_string())
}

/// Decode raw key bytes: trimmed hex if valid ASCII hex text, otherwise trimmed UTF-8/raw bytes.
fn decode_key_bytes(raw: &[u8], label: &str) -> Result<Vec<u8>> {
    ensure!(!raw.is_empty(), "key file '{label}' is empty");
    if let Ok(text) = std::str::from_utf8(raw) {
        let trimmed = text.trim();
        ensure!(
            !trimmed.is_empty(),
            "key file '{label}' contains only whitespace"
        );
        if trimmed.len().is_multiple_of(2) && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            let mut decoded = Vec::with_capacity(trimmed.len() / 2);
            let bytes = trimmed.as_bytes();
            for chunk in bytes.as_chunks::<2>().0 {
                let hi = hex_nibble(chunk[0])?;
                let lo = hex_nibble(chunk[1])?;
                decoded.push((hi << 4) | lo);
            }
            return Ok(decoded);
        }
        return Ok(trimmed.as_bytes().to_vec());
    }
    Ok(raw.to_vec())
}

fn hex_nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => bail!("invalid hex character in key file"),
    }
}

impl HostAuthKey {
    pub fn load(alg: AuthAlgorithm, path: &Path) -> Result<Self> {
        let bytes = read_key_bytes(path)?;
        match alg {
            AuthAlgorithm::Ed25519 => {
                let kp = ed25519_keypair_from_pkcs8(&bytes)?;
                Ok(Self::Ed25519(kp))
            }
            AuthAlgorithm::HmacSha256 => {
                ensure!(
                    bytes.len() >= 16,
                    "HMAC-SHA256 PSK in '{}' must be at least 16 bytes",
                    path.display()
                );
                Ok(Self::HmacSha256(bytes))
            }
        }
    }

    pub fn sign(&self, transcript: &[u8]) -> String {
        match self {
            Self::Ed25519(kp) => hex_encode(&ed25519_sign(kp, transcript)),
            Self::HmacSha256(key) => hex_encode(&hmac_sha256_sign(key, transcript)),
        }
    }
}

impl ServerAuthKey {
    pub fn from_bytes(alg: AuthAlgorithm, raw: &[u8]) -> Result<Self> {
        let bytes = decode_key_bytes(raw, "in-memory key")?;
        Self::from_decoded_bytes(alg, bytes, "in-memory key")
    }

    pub fn load(alg: AuthAlgorithm, path: &Path) -> Result<Self> {
        let bytes = read_key_bytes(path)?;
        Self::from_decoded_bytes(alg, bytes, &path.display().to_string())
    }

    fn from_decoded_bytes(alg: AuthAlgorithm, bytes: Vec<u8>, label: &str) -> Result<Self> {
        match alg {
            AuthAlgorithm::Ed25519 => {
                let key = ed25519_validate_public_key(&bytes)?;
                Ok(Self::Ed25519(key))
            }
            AuthAlgorithm::HmacSha256 => {
                ensure!(
                    bytes.len() >= 16,
                    "HMAC-SHA256 PSK in '{label}' must be at least 16 bytes"
                );
                Ok(Self::HmacSha256(bytes))
            }
        }
    }

    pub fn verify(&self, transcript: &[u8], sig_hex: &str) -> bool {
        match self {
            Self::Ed25519(pubkey) => {
                let Ok(sig) = hex_decode_fixed::<64>(sig_hex) else {
                    return false;
                };
                ed25519_verify(pubkey, transcript, &sig)
            }
            Self::HmacSha256(key) => {
                let Ok(tag) = hex_decode_fixed::<32>(sig_hex) else {
                    return false;
                };
                hmac_sha256_verify(key, transcript, &tag)
            }
        }
    }
}

pub fn build_auth_frame(
    control_sni: &str,
    node_id: &str,
    sni_label: &str,
    next_epoch: u64,
    server_nonce: &[u8; 32],
    client_nonce: &[u8; 32],
    key: &HostAuthKey,
) -> Result<AuthFrame> {
    let transcript = build_relay_auth_transcript(
        control_sni,
        node_id,
        sni_label,
        next_epoch,
        server_nonce,
        client_nonce,
    )?;
    let sig = key.sign(&transcript);
    Ok(AuthFrame {
        v: PROTOCOL_VERSION,
        node_id: node_id.to_owned(),
        sni_label: sni_label.to_owned(),
        next_epoch,
        client_nonce: hex_encode(client_nonce),
        sig,
    })
}

pub fn verify_auth_frame(
    control_sni: &str,
    server_nonce: &[u8; 32],
    frame: &AuthFrame,
    key: &ServerAuthKey,
) -> bool {
    if frame.v != PROTOCOL_VERSION {
        return false;
    }
    let Ok(client_nonce) = hex_decode_fixed::<32>(&frame.client_nonce) else {
        return false;
    };
    let Ok(transcript) = build_relay_auth_transcript(
        control_sni,
        &frame.node_id,
        &frame.sni_label,
        frame.next_epoch,
        server_nonce,
        &client_nonce,
    ) else {
        return false;
    };
    key.verify(&transcript, &frame.sig)
}

pub async fn write_frame<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    frame: &T,
) -> Result<()> {
    let payload = serde_json::to_vec(frame).context("failed to serialize control frame")?;
    ensure!(
        payload.len() <= MAX_CONTROL_FRAME_LEN,
        "control frame exceeds {MAX_CONTROL_FRAME_LEN} byte limit"
    );
    let len = u32::try_from(payload.len()).context("control frame length overflow")?;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(&payload).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_frame<R: AsyncRead + Unpin, T: DeserializeOwned>(reader: &mut R) -> Result<T> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = usize::try_from(u32::from_be_bytes(len_buf))
        .context("control frame length does not fit usize")?;
    ensure!(len > 0, "control frame must not be empty");
    ensure!(
        len <= MAX_CONTROL_FRAME_LEN,
        "control frame length {len} exceeds {MAX_CONTROL_FRAME_LEN} byte limit"
    );
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    let frame = serde_json::from_slice(&buf).context("failed to parse control frame JSON")?;
    Ok(frame)
}

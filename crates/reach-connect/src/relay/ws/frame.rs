//! RFC 6455 frame codec, direct-tail cursor buffer (`PERF-09`), batched CSPRNG client mask pool,
//! and SIMD-friendly XOR masking.

use std::io;
use tokio::io::ReadBuf;

use super::MAX_WS_FRAME_PAYLOAD;
use crate::crypto::{fill_random, random_bytes};

pub(super) const OP_CONT: u8 = 0x0;
pub(super) const OP_BINARY: u8 = 0x2;
pub(super) const OP_CLOSE: u8 = 0x8;
pub(super) const OP_PING: u8 = 0x9;
pub(super) const OP_PONG: u8 = 0xA;

pub(super) const COMPACT_THRESHOLD: usize = 64 * 1024;
pub(super) const SHRINK_IDLE_TO: usize = 64 * 1024;
pub(super) const READ_CHUNK_LEN: usize = 16 * 1024;
pub(super) const MAX_WS_RD_RAW: usize = MAX_WS_FRAME_PAYLOAD + 64 * 1024;
const CLIENT_MASK_POOL_BYTES: usize = 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Role {
    Client,
    Server,
}

/// Per-connection `1 KiB` batched CSPRNG mask pool for client WebSocket frames (`PERF-09`).
/// Calls the OS CSPRNG once per 256 frames, slicing a fresh 4-byte mask per frame and zeroing
/// consumed bytes immediately so no 4-byte mask is ever reused or retained in memory.
pub(super) struct ClientMaskPool {
    buf: [u8; CLIENT_MASK_POOL_BYTES],
    offset: usize,
}

impl ClientMaskPool {
    pub(super) fn new() -> Self {
        Self {
            buf: [0u8; CLIENT_MASK_POOL_BYTES],
            offset: CLIENT_MASK_POOL_BYTES,
        }
    }

    #[inline]
    pub(super) fn next_mask(&mut self) -> io::Result<[u8; 4]> {
        if self.offset + 4 > self.buf.len() {
            fill_random(&mut self.buf).map_err(io::Error::other)?;
            self.offset = 0;
        }
        let mask = [
            self.buf[self.offset],
            self.buf[self.offset + 1],
            self.buf[self.offset + 2],
            self.buf[self.offset + 3],
        ];
        self.buf[self.offset..self.offset + 4].fill(0);
        self.offset += 4;
        Ok(mask)
    }
}

/// Cursor-indexed linear buffer avoiding per-frame `Vec::drain` `memmove`s and intermediate
/// stack-buffer copies on `poll_read` (`0 <= pos <= end <= buf.len()`).
pub(super) struct CursorBuf {
    buf: Vec<u8>,
    pos: usize,
    end: usize,
}

impl CursorBuf {
    pub(super) fn from_vec(buf: Vec<u8>) -> Self {
        let end = buf.len();
        Self { buf, pos: 0, end }
    }

    pub(super) fn new() -> Self {
        Self {
            buf: Vec::new(),
            pos: 0,
            end: 0,
        }
    }

    #[inline]
    pub(super) fn is_empty(&self) -> bool {
        self.pos >= self.end
    }

    #[inline]
    pub(super) fn as_slice(&self) -> &[u8] {
        &self.buf[self.pos..self.end]
    }

    #[inline]
    pub(super) fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.buf[self.pos..self.end]
    }

    #[inline]
    pub(super) fn extend_from_slice(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        if let Some(next_end) = self.end.checked_add(data.len())
            && next_end <= self.buf.len()
        {
            self.buf[self.end..next_end].copy_from_slice(data);
            self.end = next_end;
        } else {
            self.buf.truncate(self.end);
            self.buf.extend_from_slice(data);
            self.end = self.buf.len();
        }
    }

    #[inline]
    pub(super) fn with_vec_mut<R>(&mut self, f: impl FnOnce(&mut Vec<u8>) -> R) -> R {
        if self.pos > 0 {
            let unread = self.end.saturating_sub(self.pos);
            self.buf.copy_within(self.pos..self.end, 0);
            self.pos = 0;
            self.end = unread;
        }
        self.buf.truncate(self.end);
        let out = f(&mut self.buf);
        self.end = self.buf.len();
        out
    }

    /// Expose a contiguous initialized writable tail slice for direct transport `poll_read`,
    /// bounded strictly by `max_unread` unread bytes (`100%` safe Rust, zero stack staging buffer).
    #[inline]
    pub(super) fn prepare_read_tail(
        &mut self,
        min_chunk: usize,
        max_unread: usize,
    ) -> io::Result<&mut [u8]> {
        let unread = self.end - self.pos;
        if unread >= max_unread {
            return Err(invalid_data("WebSocket raw read buffer exceeded cap"));
        }
        let max_add = max_unread - unread;
        let want = min_chunk.min(max_add);
        if self.buf.len().saturating_sub(self.end) < want && self.pos > 0 {
            self.buf.copy_within(self.pos..self.end, 0);
            self.pos = 0;
            self.end = unread;
        }
        if self.buf.len().saturating_sub(self.end) < want {
            let target_len = (self.end + want)
                .max(READ_CHUNK_LEN)
                .min(self.pos + max_unread);
            if self.buf.len() < target_len {
                self.buf.resize(target_len, 0);
            }
        }
        let avail = (self.buf.len() - self.end).min(max_add);
        Ok(&mut self.buf[self.end..self.end + avail])
    }

    #[inline]
    pub(super) fn commit_read(&mut self, n: usize) {
        self.end += n;
    }

    /// Advance the read cursor in `O(1)`, compacting only when the consumed prefix
    /// is at least 64 KiB and at least half of the live region.
    #[inline]
    pub(super) fn advance(&mut self, n: usize) {
        self.pos += n;
        if self.pos >= self.end {
            self.pos = 0;
            self.end = 0;
            if self.buf.capacity() > SHRINK_IDLE_TO * 2 {
                self.buf.truncate(SHRINK_IDLE_TO);
                self.buf.shrink_to(SHRINK_IDLE_TO);
            }
        } else if self.pos >= COMPACT_THRESHOLD && self.pos >= self.end / 2 {
            let rem = self.end - self.pos;
            self.buf.copy_within(self.pos..self.end, 0);
            self.pos = 0;
            self.end = rem;
        }
    }

    /// Copy as many contiguous bytes as fit into `dst` in a single `memcpy`.
    #[inline]
    pub(super) fn drain_into(&mut self, dst: &mut ReadBuf<'_>) -> usize {
        let avail = &self.buf[self.pos..self.end];
        let n = avail.len().min(dst.remaining());
        if n > 0 {
            dst.put_slice(&avail[..n]);
            self.advance(n);
        }
        n
    }

    #[cfg(test)]
    pub(super) fn capacity(&self) -> usize {
        self.buf.capacity()
    }
}

pub(super) struct ParsedHeader {
    pub(super) fin: bool,
    pub(super) opcode: u8,
    pub(super) hdr_len: usize,
    pub(super) total_len: usize,
    pub(super) mask: Option<[u8; 4]>,
}

pub(super) fn invalid_data(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

/// Inspect the leading bytes of `raw` for a complete RFC 6455 frame header + payload.
/// Returns `Ok(None)` when more bytes must be read from the underlying transport.
pub(super) fn parse_frame_header(raw: &[u8], role: Role) -> io::Result<Option<ParsedHeader>> {
    if raw.len() < 2 {
        return Ok(None);
    }
    let b0 = raw[0];
    let b1 = raw[1];
    if (b0 & 0x70) != 0 {
        return Err(invalid_data("WebSocket RSV bits must be 0"));
    }
    let fin = (b0 & 0x80) != 0;
    let opcode = b0 & 0x0F;
    let masked = (b1 & 0x80) != 0;
    if masked != (role == Role::Server) {
        return Err(invalid_data("WebSocket masking rule violated"));
    }

    let mut hdr_len = 2usize;
    let payload_len = match b1 & 0x7F {
        n @ 0..=125 => usize::from(n),
        126 => {
            if raw.len() < 4 {
                return Ok(None);
            }
            hdr_len = 4;
            let n = usize::from(u16::from_be_bytes([raw[2], raw[3]]));
            if n < 126 {
                return Err(invalid_data("non-minimal WebSocket 16-bit length"));
            }
            n
        }
        127 => {
            if raw.len() < 10 {
                return Ok(None);
            }
            hdr_len = 10;
            let n = u64::from_be_bytes([
                raw[2], raw[3], raw[4], raw[5], raw[6], raw[7], raw[8], raw[9],
            ]);
            if n <= u16::MAX as u64 || n > MAX_WS_FRAME_PAYLOAD as u64 {
                return Err(invalid_data("invalid or oversized WebSocket 64-bit length"));
            }
            usize::try_from(n).map_err(|_| invalid_data("WebSocket length overflow"))?
        }
        _ => return Err(invalid_data("invalid WebSocket payload length")),
    };

    if opcode >= 0x8 && (!fin || payload_len > 125) {
        return Err(invalid_data("invalid WebSocket control frame"));
    }

    let mask_start = hdr_len;
    if masked {
        hdr_len += 4;
    }
    let total_len = hdr_len
        .checked_add(payload_len)
        .ok_or_else(|| invalid_data("WebSocket frame length overflow"))?;
    if raw.len() < total_len {
        return Ok(None);
    }

    let mask = if masked {
        Some([
            raw[mask_start],
            raw[mask_start + 1],
            raw[mask_start + 2],
            raw[mask_start + 3],
        ])
    } else {
        None
    };

    Ok(Some(ParsedHeader {
        fin,
        opcode,
        hdr_len,
        total_len,
        mask,
    }))
}

/// Mask or unmask `data` in place using 32-byte blocks (4 × `u64` unrolled for
/// AVX2/NEON auto-vectorization), followed by 8-byte chunks and 0..7 tail bytes.
pub(crate) fn xor_mask_in_place(data: &mut [u8], mask: [u8; 4]) {
    xor_mask_in_place_offset(data, mask, 0);
}

/// Mask or unmask `data` in place starting at byte `offset` within the 4-byte mask cycle.
pub(crate) fn xor_mask_in_place_offset(data: &mut [u8], mut mask: [u8; 4], offset: usize) {
    let rot = offset & 3;
    if rot != 0 {
        mask.rotate_left(rot);
    }
    let mask64 = u64::from_ne_bytes([
        mask[0], mask[1], mask[2], mask[3], mask[0], mask[1], mask[2], mask[3],
    ]);

    let (chunks32, rem32) = data.as_chunks_mut::<32>();
    for block in chunks32 {
        let (lanes, _) = block.as_chunks_mut::<8>();
        let v0 = u64::from_ne_bytes(lanes[0]) ^ mask64;
        let v1 = u64::from_ne_bytes(lanes[1]) ^ mask64;
        let v2 = u64::from_ne_bytes(lanes[2]) ^ mask64;
        let v3 = u64::from_ne_bytes(lanes[3]) ^ mask64;
        lanes[0] = v0.to_ne_bytes();
        lanes[1] = v1.to_ne_bytes();
        lanes[2] = v2.to_ne_bytes();
        lanes[3] = v3.to_ne_bytes();
    }

    let (chunks8, tail) = rem32.as_chunks_mut::<8>();
    for chunk in chunks8 {
        *chunk = (u64::from_ne_bytes(*chunk) ^ mask64).to_ne_bytes();
    }
    for (i, b) in tail.iter_mut().enumerate() {
        *b ^= mask[i & 3];
    }
}

#[cfg(test)]
pub(super) fn encode_frame(
    role: Role,
    opcode: u8,
    payload: &[u8],
    out: &mut Vec<u8>,
) -> io::Result<()> {
    encode_frame_with_fin(role, true, opcode, payload, out)
}

#[cfg(test)]
pub(super) fn encode_frame_with_fin(
    role: Role,
    fin: bool,
    opcode: u8,
    payload: &[u8],
    out: &mut Vec<u8>,
) -> io::Result<()> {
    encode_frame_with_pool(role, fin, opcode, payload, None, out)
}

pub(super) fn encode_frame_with_pool(
    role: Role,
    fin: bool,
    opcode: u8,
    payload: &[u8],
    mask_pool: Option<&mut ClientMaskPool>,
    out: &mut Vec<u8>,
) -> io::Result<()> {
    let ext_len = if payload.len() <= 125 {
        0
    } else if payload.len() <= u16::MAX as usize {
        2
    } else {
        8
    };
    let mask_len = if role == Role::Client { 4 } else { 0 };
    out.reserve((2usize + ext_len + mask_len).saturating_add(payload.len()));

    let fin_bit = if fin { 0x80 } else { 0x00 };
    out.push(fin_bit | opcode);
    let mask_bit = if role == Role::Client { 0x80 } else { 0x00 };
    if payload.len() <= 125 {
        out.push(mask_bit | (payload.len() as u8));
    } else if payload.len() <= u16::MAX as usize {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    if role == Role::Client {
        let mask = match mask_pool {
            Some(pool) => pool.next_mask()?,
            None => random_bytes::<4>().map_err(io::Error::other)?,
        };
        out.extend_from_slice(&mask);
        let start = out.len();
        out.extend_from_slice(payload);
        xor_mask_in_place(&mut out[start..], mask);
    } else {
        out.extend_from_slice(payload);
    }
    Ok(())
}

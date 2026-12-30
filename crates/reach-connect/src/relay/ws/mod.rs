//! Minimal RFC 6455 WebSocket byte-stream adapter (client + server) for `yamux`.
//!
//! Submodule layout:
//! - [`frame`]: RFC 6455 frame header parsing/encoding, `CursorBuf` linear buffer, and XOR masking.
//! - [`handshake`]: HTTP/1.1 Upgrade client and server handshakes.
//! - [`stream`]: [`WsStream`], [`WsKeepaliveState`], and `AsyncRead` / `AsyncWrite` adapters.
//! - `tests`: unit and full-duplex stress tests (compiled under `#[cfg(test)]`).

mod frame;
mod handshake;
mod stream;

#[cfg(test)]
mod tests;

use std::time::Duration;

pub use handshake::{client_handshake, server_handshake};
pub(crate) use stream::now_ms;
pub use stream::{WsKeepaliveState, WsStream};

pub const MAX_WS_HEADER_BYTES: usize = 8 * 1024;
pub const MAX_WS_FRAME_PAYLOAD: usize = 1024 * 1024;
pub const WS_PING_INTERVAL: Duration = Duration::from_secs(25);
pub const WS_PONG_TIMEOUT: Duration = Duration::from_secs(75);
pub const DEFAULT_WS_PATH: &str = "/reach-relay-v1";

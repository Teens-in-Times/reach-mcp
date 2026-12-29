//! File and directory reader (`read(path, opts?)`).
//!
//! Module responsibility map:
//! - [`dispatch`]: Entry points (`read_one`, `read_one_with_cache`), policy/cache orchestration, and error enrichment.
//! - [`path_spec`]: Path-spec parsing (`:line:col`, `:-N`, `#Symbol`, `#L10-L20`), request option types, validation, and wire projection.
//! - [`formatter`]: Encapsulated single-buffer line formatter (`LineBufferFormatter`), arena-backed tail ring (`TailLineRing`), and borrowed tail formatter.
//! - [`snapshot_read`]: O(returned lines) slicing, diffing, and passive symbol hints over cached snapshots and files `<= 1 MiB`.
//! - [`large_stream`]: Streaming single-pass scan and magic-byte peeking for files `> 1 MiB`, plus `read_file_streaming`.
//! - [`views`]: Image/UTF-8 probing, budgeted image loading, cached diffs, and view facade.
//! - [`views_outline`]: AST / fallback declaration file outlines and `#Symbol` reads.
//! - [`views_multi_range`]: Single-read UTF-8 and non-UTF-8 multi-range slicing/streaming.
//! - [`dir`]: Directory listing and gitignore-respecting aggregate AST directory outlines.
//! - [`media`]: Audio, inline resource blob, chunked base64 reads, and RFC 8089 `file://` URI encoding.

mod dir;
mod dispatch;
mod formatter;
mod large_stream;
pub(crate) mod media;
mod path_spec;
mod snapshot_read;
mod views;
mod views_multi_range;
mod views_outline;

#[cfg(test)]
pub use dispatch::read_one;
pub use dispatch::read_one_with_cache;

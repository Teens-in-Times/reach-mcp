# Changelog

All notable changes to Reach are documented in this file.

## [0.4.3] - 2026-12-27

### Added
- **Host-adaptive output token envelope**: Automatically derives conservative default output token caps from MCP `initialize` `clientInfo.name` (`antigravity`/`agy` -> `2,200` tokens, `claude-code`/`claude` -> `6,000` tokens, others/non-HTTP -> `10,000` tokens) while preserving strict fail-closed precedence for server config, credential caps, HTTP headers/query overrides, and per-call `max_output_tokens`.
- **Native Rust `load(key, opts?)` spill querying (`spill_query.rs`)**: Supports `{ section?, grep?, fixed_strings?, case_insensitive?, context?, offset?, limit? }` directly in Rust without copying large spilled payloads into V8, with 256 KiB output cap, 2 MiB regex cap, literal fallback on invalid regex, available-section hints, and pagination footers.
- **V8 sandbox ergonomics & micro-stdlib**: Positional + `opts` overloads across all primitives (`shell`, `glob`, `grep`, `delete`, `write`, `edit`, `proc_open`, `proc_read`, `proc_send`); non-enumerable `read().raw_text` / `read().json()` and `shell().ok` / `shell().output`; frozen global `TextEncoder` / `TextDecoder`, zeroed `Buffer.alloc` / `Buffer.allocUnsafe`, and global `info()` shortcut.
- **`grep -> edit` zero-read OCC & `edit` self-healing**: `Context::grep` seeds `SnapshotCache` with canonical SHA-256 hashes; `write` conflict errors surface `current v=<sha8>` and line count (scrubbed on `!can_read`); `AmbiguousMatch` includes inline ±2-line contexts for 2–5 hits; adaptive `ClosestSegment` up to 2,400 B; optional single-file post-edit `seam_preview` (<= 240 B, scrubbed on `!can_read`); automatic full-read for medium files (`<= 400` lines and `<= 16 KiB`).
- **Idempotent `Wait` & parameter aliases**: `wait_cell` falls back to `recent_closed` (owner-checked) returning `already_finished: true`; added `timeout_ms`/`wait_ms`/`wait_seconds` on `Shell`, `file_glob`/`file_pattern`/`literal` on `Grep`, and `timeout_ms` alias on `Exec.yield_ms` (`path` is a native `Glob` field, not an alias).

### Changed
- **Decoupled text & media return emission**: `text()` / `console.log()` no longer suppress automatic emission of returned `Image`/`Audio`/`Blob` values; `MAX_AUTO_MEDIA_DEPTH` increased from `2` to `4`.
- **Hardened `sections.rs` parsing**: Subsequent `=== key ===` headers require a preceding blank line (`\n\n` / `\r\n\r\n`), key length `<= 80` B, and no embedded `===`; manifest hints point to `load("_out_N", {section, grep})`.
- **Outer prompt slimming**: Tightened outer MCP prompt budgets to `Unified <= 6,800 B` and `Split <= 7,800 B` and removed outdated `no Buffer` wording.

## [0.4.2] - 2026-12-26

### Deterministic AI Ergonomics
- **Three-Layer Auto Output Engine**: Automatic Lean section rendering (`=== <key> ===`) for plain-object returns containing native tool results or >160-char multiline strings; section-aware fair-share water-filling budgeting with 1-line Manifest TOC + `load("_out_N")` spill hint; per-credential & per-request `max_output_tokens` 3-tier override (`X-Reach-Max-Output-Tokens`, `?max_output_tokens=`, CLI, Admin API, Web Console).
- **Zero-Rework Edit & Persistent OCC**: Principal-scoped persistent OCC read-hash cache (`<state_dir>/read-cache.json`, max 512/owner, 24h TTL, zero file content); 5-minute TTL multi-hunk `edit` draft staging (`draft_id` + map/array `patch` resume with live disk SHA-256 re-verification); post-edit coordinate drift calibration (`total_lines`, `line_delta`, `edit_spans`); binary-safe `delete` + `recover` round-trip.
- **Spatial & Passive Intelligence**: Flat cell-local `cd(dir)` alongside `Exec({ cwd })`/`inDir(dir)`; passive AST roadmaps (`next_symbols` on partial `read`, `enclosing_symbol` with span on `grep` <= 20 matches, no-op under `--no-default-features`); `glob` newest-first mtime default + size & UTC/relative timestamps (<= 50 matches) + enhanced Windows ADS `:` hint; `grep` deterministic literal fallback on invalid regex syntax; `read({ raw: true })` full 512 KiB budget + forgiving numeric `tail: N`.
- **Process Resilience & V8 DX**: Activity-aware `shell` timeout `idle_ms` diagnostics; pure-JS `Buffer` shim (`from`, `toString`, `byteLength`, `isBuffer`, `concat`, 64 MiB guard); ±2-line numbered V8 `SyntaxError` source frames with caret pointer.

## [0.4.1] - 2026-12-26

> **Version note**: Reset pre-1.0 crate and release numbering from `4.0.0` to the `0.4.x` series until formal `1.0.0` GA.

### Security & Hardening
- **`reach-core`**:
  - Neutralized `git blame` textconv/command execution via `--no-textconv`, `diff.*.textconv`, and `diff.*.command` overrides.
  - Made `filter_disable_args` fail-closed.
  - Expanded sensitive-path protection for `.git` and `.ssh` trees.
  - Added `PUT` parent-symlink TOCTOU re-validation and `O_NOFOLLOW` enforcement.
  - Hardened `reach upgrade` rollback safety.
  - Fixed Unix process-group termination ordering and narrowed `stop_daemon_process` ownership matching.
  - Switched `git_status` parsing to raw-byte handling.
- **`reach-connect` & `reach-relay`**:
  - Added IPv6 `/64` rate-limit bucketing with LRU eviction.
  - Replaced detached tasks with `JoinSet` graceful drain on shutdown.
  - Added pre-auth handshake cap and Mode B concurrency semaphore with graceful drain.
  - Added `TlsAlpn` `session_stop` cancellation propagation.
  - Hardened Unix background detach, `SIGTERM`/`SIGKILL` stop handling, and PGID reuse safety.
  - Added symlink/TOCTOU hardening across key/cert/state file handling.
  - Bounded SSH stderr reader and sanitized log tails.
  - Fixed `OP_CLOSE` pending flush handling, backoff reset ordering, and `DIAL_TIMEOUT` connected threshold.

### `reach-connect` & `reach-relay` Evolutions
- Zero-downtime TLS certificate and `nodes.json` hot reload via `SIGHUP` or `relay.reload.req`.
- `nodes.json` dual-key grace period for zero-downtime key rotation.
- Multi-SPKI zero-downtime pinning support (`relay_spki_sha256` and `pinned_spki_sha256` accept single string or array).
- Structured `AuthErr.current_epoch` fast recovery on monotonic-epoch mismatch.
- `yamux_window_bytes` BDP tuning and stream cap alignment.
- `TlsConnector` session-resumption caching.
- WebSocket bulk/word-XOR hot-path optimization.
- `--ws-path` symmetry on `reach-relay`.
- In-process rotating `connect.log`.
- Native Win32 `QueryFullProcessImageNameW` process ownership verification.
- New `reach-connect doctor [--json]` diagnostic subcommand.

### Web Console
- Redesigned local console with **Obsidian Indigo** theme (sidebar navigation, live link topology map, SVG gauges & charts, terminal-style structured log viewer, custom confirm dialog, and instant dark/light toggle).
- Added multi-SPKI pin editor support in `web/js/connect_editor.js` (comma-separated display, single-string/array round-trip, empty omission).

## [4.0.0]

- Decoupled workspace into zero-mutual-dependency `reach-core` (`reach`) and `reach-connect` (`reach-connect`, `reach-relay`).
- Introduced 4-tier `REACH_HOME` discovery, Portable mode, v4 `Core + advanced` config, unified CLI (`up`/`down`/`restart`/`status`/`diag`/`logs`/`ui`/`service`/`tray`/`upgrade`/`rollback`), native Win32 system tray, and transactional self-upgrade with single-slot `.rollback/`.

# Changelog

All notable changes to Reach are documented in this file.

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

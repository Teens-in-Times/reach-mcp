# Changelog

All notable changes to Reach are documented in this file.

## [0.4.5] - 2026-12-27

### Concurrency, Zero-Copy/SIMD Performance, Thin-Facade Modularity & Fuzz Testing
- **Sharded `SnapshotCache`, zero-allocation streaming `read`, SIMD `edit` & single-pass `grep`**:
  - Replaced the single `SnapshotCache` mutex with 16 path-sharded LRUs (`ShardedSnapshotStore`, clock-hand `8 MiB` global cap preserving multi-version diff baselines up to `1 MiB` per file), an `RwLock`-backed `LatestStore` with stack `Copy` `[u8; 32]` digests (`Sha256Bytes`), and lock-free `PersistCoordinator` disk flushes.
  - Added `util::truncate_chars_cow` and `LineBufferFormatter` / `TailLineRing` single-buffer streaming line assembly in `files/read`, eliminating per-line `String` allocations.
  - Added SIMD `memchr::memmem` `ExactMatcher` (zero `Vec<LineSpan>` allocation on Tier-1 matches and ambiguity diagnostics) and selective `AnchorWindowScanner` for sublinear `ClosestSegment` recovery on `> 64 KiB` files; unified post-`grep` hashing and AST outline parsing into a single disk read (`MatchedFileLoader`).
- **V8 `HELPERS_JS` bytecode `CodeCache`, sharded `StoreRegistry` & modular sandbox JS**:
  - Added process-wide `OnceLock` V8 `ScriptCompiler::CachedData` bytecode caching for `HELPERS_JS` (`code_cache.rs`, auto-bypassed under `REACH_V8_JITLESS=1` with graceful rejection fallback) and two-level per-credential bucket locking in `code_mode/store`.
  - Split sandbox JS into 14 cohesive modules (`<= 440` lines each) and added a 2,000-program `js_wrap_tail` × real V8 compiler differential fuzzer + 300-case `SyntaxError` 0-offset line-mapping suite (`wrap_fuzz.rs`).
- **Lock-free `Jobs` / `Terminals` identity headers & `OwnerIndex`**:
  - Hoisted immutable identity metadata (`Arc<str>`) and atomic `reverted` flags onto `Task` and `Session`, added `OwnerIndex` (`by_owner`) to eliminate `O(N)` scans and disk `stat` syscalls inside `Jobs.registry`, and upgraded `Terminals` registries to `RwLock`.
- **Zero-copy `CursorBuf` & 32-byte SIMD WebSocket masking in `reach-connect`**:
  - Replaced per-frame `to_vec()`, `Vec::drain` `memmove`s, and `VecDeque<u8>` double-copying in `WsStream` with `CursorBuf` (`O(1)` reset + bounded idle shrink), upgraded `xor_mask_in_place` to 32-byte (`4 × u64` unrolled) blocks for AVX2/NEON auto-vectorization, and upgraded `RelayRouter` SNI lookups to `RwLock`.
- **Thin-facade monolith decomposition & deterministic property/stateful test suites**:
  - Decomposed 20+ large modules across `reach-core` and `reach-connect` into `< 150`-line thin `mod.rs` facades and cohesive `< 440`-line domain leaf modules (repo-wide max prod `.rs` reduced from `692` to `576` lines), de-slept async test suites via condition polling, and added `perf_files_proptest.rs`, `stateful_journal_fuzz.rs` (500 seeds × 12 steps), and a 2 MiB duplex `WsStream` chunk fuzzer.

## [0.4.4] - 2026-12-27

### AI Ergonomics, Short IDs & Deterministic Recovery
- **Global `6-hex` short IDs & owner-scoped prefix matching (WS-1)**:
  - Shortened `cell_id` (`c_<6hex>`), `draft_id` (`ed_<6hex>`), and wire `proc_id` (`p_<6hex>`) with pool-level collision probing; internal terminal UUIDs remain 128-bit on disk while `proc_read`, `proc_send`, `Wait`, `Cancel`, `info`, and Admin API accept `p_<4..32hex>` prefixes strictly scoped to `owner == principal.id` (cross-tenant uniformly returns `NotFound`).
  - `tools.edit({ patch })` auto-binds when `draft_id` is omitted or `"last"` and the principal owns exactly one active draft.
  - `recover({ id })` accepts `6..=32` hex prefixes scoped to the caller's own recoverable commits.
- **Multi-statement REPL tail-expression implicit `return` (WS-2)**:
  - Extended `code_mode` lexical wrapper (`js_wrap_tail.rs`) so multi-statement scripts ending in a bare expression automatically return its value without shifting syntax-error line/column mappings.
- **Zero-error 1:1 tool aliases, non-enumerable getters & V8 micro-stdlib (WS-3)**:
  - Unambiguous 1:1 `TOOL_ALIASES` (e.g. `read_file`/`cat`, `bash`/`exec`, `rg`/`search`, `find`, `mv`, `rm`, `patch`) transparently forward to enabled tools.
  - Added non-enumerable `FileEntry.content`/`.lines`, `ShellRes.exitCode`/`.code`/`.json()`, and `.ok` across tool results.
  - Added frozen V8 micro-stdlib (`06_stdlib.js`): `path`, `sleep(ms)`, `URL`, `URLSearchParams`, read-only `process`, and soft-landing `require(id)`.
- **Generic `camelCase -> snake_case` & cross-framework parameter normalization (WS-4)**:
  - Fixed `Glob` `dir`/`directory`/`root` -> `path`; added top-level & nested `camelCase -> snake_case` normalization, `Grep` `ignore_case`/`context_lines`/`type` language shorthands, `Edit` `target`/`search`/`replacement`/`replace`, and `Read` `num_lines`/`count`.
- **Shell JSON passthrough, pure stdout spill, OCC seeding & PowerShell/port diagnostics (WS-5)**:
  - Pure `stdout` spill when `stderr <= 64 KiB`; up to `512 KiB` valid JSON `stdout` inline passthrough; `error_context` auto-seeds `SnapshotCache` OCC for readable files.
  - PowerShell strips unambiguous leading POSIX `VAR=val` prefixes into `env` (explicit `env` wins) and diagnoses `ParserError` quoting traps; `EADDRINUSE` lists active owned `p_<6hex>` processes.
- **Edit line-number self-healing, >400-line symbol map & Grep `def` hoisting (WS-6)**:
  - Tier-4 `line_number_stripped` unique match within `±50` lines when `old_string` copies `N: ` prefixes from `read()`; first-read `next_symbols` expanded to up to 24 entries (`<= 800 B`) for `>400`-line files; passive Grep enclosing symbols mark `def <kind> ...` and stable-hoist definitions first.
- **Activity-driven `+15s` sync grace & outer `Wait({ wait_for })` (WS-7)**:
  - Default-yield cells with active `LiveTail` (`idle_ms < 2000`) on keepalive-safe requests receive a single `+15s` sync grace (15s -> 30s); outer `Wait` forwards `wait_for` for `p_*`.
- **Cell-grouped Journal rollback & Control Center one-click Undo (WS-8)**:
  - Associated `cell_id` with file-mutation tasks so `recover({ last: true, restore: true })` atomically rolls back all commits in the latest cell in reverse order with strict OCC drift checks.
  - Added loopback Admin API (`GET /api/journal/recent`, `POST /api/journal/rollback`) and Control Center Runtime tab card ("最近文件变更 / 一键回退").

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

# Reach (`v0.4.15`) Architecture

Reach is a standalone, AI-native Rust MCP execution plane split into two strictly
decoupled workspace crates (Layout A) with zero mutual dependencies, zero
embedded LLM/agent loop, and zero external Python or Node.js runtime dependency.

- **`crates/reach-core`** (lib `reach_core`, bin `reach`): local MCP execution
  plane — `REACH_HOME` discovery, v4 `Core + advanced` config, isolated
  `reach __v8-worker` async JavaScript sandbox, `WorkspaceCache`, loopback
  5-tab Control Center, native Win32 `reach tray`, OS user services, and
  transactional `upgrade`/`rollback`.
- **`crates/reach-connect`** (lib `reach_connect`, bins `reach-connect` &
  `reach-relay`): standalone reverse-tunnel connector and single-port
  blind-forwarding relay — `ring`-only `rustls 0.23` + `tokio-rustls 0.26` +
  `yamux 0.14`, `OutboundDialer` (`Direct`, RFC 1928–1929 `SOCKS5`,
  `HTTP CONNECT`, `__dial`), supervised `ssh -R`, `tls-direct`, PQ-safe SNI
  peek + WSS/TLS-ALPN relay, and Mode B `proxy`.

The calling MCP client owns user approval. `reach` enforces authentication,
scopes, path policy, wire contracts, principal/credential isolation, optimistic
concurrency, before-image journaling, and process-tree teardown. Every HTTP
request independently validates credentials and ownership; no MCP session ID
supplies authority.

```mermaid
flowchart TB
    subgraph CORE["crates/reach-core (bin: reach · local MCP execution plane)"]
        C4["T4: http · admin · bin(main, cli)"]
        C3["T3: results -> format -> code_mode (V8 pool, _out_N spill, BM25) -> catalog -> normalize -> engine"]
        C2["T2: files (WorkspaceCache, OCC, Dedent) · patch -> context · journal -> jobs -> process · terminal_output -> terminal"]
        C1["T1: auth -> audit · config · policy -> changes · ops"]
        C0["T0: error · util · sleep -> types · image · media · transfer -> operation (SSOT) · outline · windows_pty"]
        C4 --> C3 --> C2 --> C1 --> C0
    end

    subgraph CONN["crates/reach-connect (bins: reach-connect, reach-relay · zero-dep transport)"]
        T4["T4: doctor · ssh · bins(main/runner, bin/reach_relay)"]
        T3["T3: config (ssh | tls | relay | proxy)"]
        T2["T2: daemon · keygen · relay (SNI peek, WSS/ALPN, yamux, Mode B proxy)"]
        T1["T1: status -> status_file · tls (hot-reload, mTLS/SPKI)"]
        T0["T0: crypto (ring-only) · dialer · forward · fs_util · home · sanitize"]
        T4 --> T3 --> T2 --> T1 --> T0
    end

    CONN -. "Loopback TCP -> 127.0.0.1:42373\nRead-only state/connect-status.json" .-> CORE
```

---

## 1. `REACH_HOME`, v4 Configuration & Fail-Closed Request Overrides

### 4-tier `REACH_HOME` discovery

All `reach` and `reach-connect` subcommands resolve `REACH_HOME` in strict
priority order (`config/home.rs` and `reach_connect::home`):

1. Explicit `--home` / `-H` or `--config <file>` (uses parent directory).
2. `REACH_HOME` environment variable.
3. Portable mode: `<exe_dir>/reach.portable` or `<exe_dir>/config.json` exists.
4. OS user config directory (`%LOCALAPPDATA%\reach` on Windows,
   `~/Library/Application Support/reach` on macOS,
   `$XDG_CONFIG_HOME/reach` or `~/.config/reach` on Linux).

Standard directory layout:

- `config.json` (+ `.bak`): v4 `Core + advanced` schema (`deny_unknown_fields`)
  with 9 core fields (`listen`, `admin_listen`, `default_cwd`, `shell`, `mode`,
  `tool_surface`, `host_label`, `allowed_hosts`, `protected_paths`) plus an
  optional `advanced` block (`durability`, `default_max_output_tokens`,
  `requests_per_minute`, `terminal_idle_s`, `exec_limits`,
  `connect_status_file`).
- `credentials.json` (+ `.lock`): principal/credential store.
- `connect.json` (+ `.bak`): optional multi-mode connector config.
- `reach.portable` (portable marker) and `<exe_dir>/.rollback/` (single-slot
  upgrade rollback).
- `state/`: `{core,connect}.{pid,lock,log,shutdown.req}`,
  `connect-status.json`, `read-cache.json`, `login-tickets.json`,
  `audit.jsonl`, `relay.reload.req`, `tray.log`, `tasks/`, `terminals/`.

### Fail-closed request routing & host profiles

Every authenticated `/mcp` request resolves four independent axes in
`src/http/overrides.rs` and `src/http/deadline.rs`, failing closed with HTTP
400 on duplicate headers/query parameters, empty values, NUL bytes, or invalid
tokens:

1. **`PromptMode`**: `X-Reach-Mode` / `?mode=` > credential > `config.json`
   (`code` or `remote`; `auto` inherits).
2. **`ToolSurface`**: `X-Reach-Surface` / `?surface=` > credential >
   `config.json` (`split` 4-tool approval surface or `unified` 3-tool YOLO
   surface; read-only credentials in `unified` mode automatically execute in a
   read-only sandbox).
3. **`default_cwd`**: `X-Reach-Cwd` / `?cwd=` (UTF-8 percent-decoded) >
   credential > `config.json`, validated against `BasePolicy::resolve_default_cwd`
   before executing any operation.
4. **`max_output_tokens`**: per-call (capped by credential) > request
   header/query (capped by credential) > credential > explicit
   `advanced.default_max_output_tokens` > MCP `clientInfo.name` host profile
   (`antigravity`/`agy` `2,200`, `claude` `6,000`, default `10,000`).
5. **Host deadline yield clamp**: for clients with hard RPC cutoffs (e.g.
   Antigravity `180 s`), `http/deadline.rs` clamps `Explore`/`Exec`/`Wait`
   wait budgets to `limit_ms - 5,000 ms` (`175 s` default, configurable via
   `REACH_ANTIGRAVITY_CALL_LIMIT_MS`, `0` to disable) and returns a
   non-destructive `NOT FINISHED` yield notice instead of letting the host
   abort the RPC and drop output. `code_mode/twin.rs` also emits a same-principal
   twin-cell notice if a caller accidentally re-submits an already-running cell.

---

## 2. One Contract, One Executor & Outer / Inner Surfaces

`src/operation/` (`mod.rs`, `args.rs`) is the single source of truth (SSOT) for
`OperationKind` (**11 hot + 5 cold** primitives), canonical names (plus the
transparent `sh` alias for `shell`), parameter/result types, scopes, and
annotations. `code_mode/js/03_tools.js` receives `wrapTools(mutatingOrExecTools)`
from Rust SSOT — never a hardcoded mutating tool set in JS.

- **Typed replies & lean wire**: `results.rs` → `format/` → `code_mode/` →
  `catalog.rs` → `normalize/` → `engine/dispatch.rs`.
- **Static outer MCP schemas (`catalog.rs`)**: flat 0-`$defs` / 0-`$ref` /
  0-nullable JSON Schemas tagged with `_meta["anthropic/alwaysLoad"] = true`,
  kept static across turns to preserve client prefix caches (Reach never claims
  server-controlled prompt caching).
  - **`unified` (3 tools: `Exec`, `Wait`, `Cancel`)**: total schema + guide
    budget **`<= 6,800 B`**.
  - **`split` (4 tools: `Explore`, `Exec`, `Wait`, `Cancel`)**: total schema +
    guide budget **`<= 7,800 B`**.
  - `Explore` / `Exec` accept `cwd` override, dual-form `inputs` (array or map),
    and in-cell `cd(dir)`.
  - **Unified `6-hex` short IDs**: `c_<6hex>` (yielded cells), `p_<6hex>`
    (persistent processes), `ed_<6hex>` (edit drafts), with unambiguous 4–11
    hex prefix resolution. `Wait({})` defaults to active `c_*`/`p_*` only
    (`include_closed: true` for history) and `Wait({ id, wait_for? })` is
    idempotent.

### Inner JS `tools.*` primitives (11 hot + 5 cold)

All `tools.*` helpers support positional + `opts` overloads, 1:1 tool/camelCase
aliases, and non-enumerable `.ok` / `.content` / `.lines` / `.exitCode` /
`.json()` shims.

- **11 hot primitives**:
  - `read`: line ranges (`path:L1-L2`, `path:-N`, multi-range `path:L1-L2,L3-L4`),
    auto-full for `<= 400` lines / `<= 16 KiB`, `#Symbol`, `diff: true`,
    file & directory AST `outline: true` (with Markdown suppression + `match`),
    `next_symbols` (`<= 800 B`), `ENOENT` sibling suggestions, auto image/audio
    media blocks, `raw` (512 KiB), `tail: bool|N`, base64 chunks,
    `download_ticket`, lossless non-UTF-8 decode (`UTF-16` / `CP1252` / Windows
    16-codepage + `REACH_FALLBACK_ENCODING`), graceful `eof`; cold
    `metadata_only` omitted from hot `ReadOpts` to protect prompt budget.
  - `glob`: backed by `WorkspaceCache`, mtime-newest ordering, size + mtime
    metadata (`<= 50` entries), `dir` alias.
  - `grep`: `WorkspaceCache` hot path + non-UTF-8 lossy decode fallback, seeds
    `SnapshotCache` auto-OCC, definition-first hoisting, `type` language alias,
    AST `kind` filter, `enclosing_symbol` (`<= 20` matches), literal fallback
    on invalid regex.
  - `write`: auto-mkdir, 24h per-principal `read-cache.json` OCC with
    `current v=<sha8>` conflict diagnostics, Win32 transient share-lock backoff.
  - `edit`: lossless non-UTF-8 roundtrip & BOM preservation, Tier-3 brace-language
    Dedent + line-number prefix self-heal, atomic multi-file `files[]`
    (`1..=25`) with multi-error diagnostics, 5-min `ed_<6hex>` `draft_id`
    auto-bind + `patch`, inline `AmbiguousMatch` contexts (`2..=5`), adaptive
    `2,400 B` `ClosestSegment`, `total_lines`/`line_delta`/`edit_spans`/
    `seam_preview`.
  - `delete`: binary-safe journaled file delete (`if_exists`) or empty-dir
    delete (`empty_dir`).
  - `rename`: lossless non-UTF-8 move/rename (refuses overwriting existing target).
  - `shell` (`sh` alias): `.ok`/`.output`/`.json()`, `timeout_ms`, Windows
    unified IOCP `150 ms` orphan-pipe cutoff, strict Node `.cmd` shim direct
    exec, cold PowerShell `[ScriptBlock]::Create` (no CLIXML), `cmd.exe`
    CWD-hijack guard, 512 KiB valid-JSON passthrough, pure-stdout spill,
    `error_context` auto-OCC seeding, PS↔Bash dialect hints + rate-limited
    replaceable hints, non-error `exit 1` for single `rg`/`grep`/`diff`,
    `EADDRINUSE` owned-`p_*` correlation, ANSI/OSC/`\r` clean, Head+Tail,
    `quiet`, `compact: "auto"` (exact-read skip + zero-count/CJK/linter warning
    guards), `LiveTail`, timeout `idle_ms`.
  - `proc_open(pty?)`: persistent piped (`pty: false`) or ConPTY (`pty: true`)
    processes (`p_<6hex>`), `100 ms LINE_GRACE` pipe line-tearing prevention,
    Windows overlapped named-pipe `stdin_desynced` circuit breaker.
  - `proc_read(view?: "screen"|"stream"|"both", wait_ms?, wait_for?)`:
    read-only incremental stream / VT screen observation.
  - `proc_send(wait_ms?, wait_for?, close?)`: text, key/modifier, EOF, PTY
    resize, process-tree close; `wait_for` supports `port:<N>`, `@exit`,
    `/regex/flags`, and substring predicates.
- **5 cold primitives**:
  - `recover`: inspect or restore journaled file commits (cell-grouped
    `last: true` reverse-order rollback).
  - `apply_patch`: preview/apply `*** Begin Patch` or Unified Diff with per-file OCC.
  - `info`: capabilities, granted scopes, effective `default_cwd`, terminal backend diagnostics.
  - `transfer`: streaming `/files` & `/transfer/{ticket}` download tickets.
  - `git`: read-only repository status, log, branches, and diffs.

---

## 3. Code Mode Runtime (V8), Adaptive Output & Spill-to-Store

### Isolated V8 worker pool (`code_mode/worker/`, `code_mode/runtime/`)

- Executes JavaScript inside isolated `reach __v8-worker` child processes
  communicating over length-prefixed IPC frames (`24 MiB` cap, `128 MiB` V8
  heap cap, `64 MiB` fixed `ArrayBuffer` cap, `import` / `Atomics` /
  `SharedArrayBuffer` / `WebAssembly` disabled, Windows Job Objects with
  `KILL_ON_JOB_CLOSE`, `ActiveProcessLimit = 1`, `384 MiB` memory limit).
- Warm worker reuse is strictly scoped per `credential_id`
  (`WORKER_IDLE_TTL = 120 s`, `MAX_WORKER_REUSE_AGE = 300 s`, bounded warm
  spawns).
- REPL ergonomics: multi-statement top-level tail-expression implicit `return`
  (`common/js_wrap_tail/`), Sync-Yield `+2,000 ms` adaptive grace window,
  caret `SyntaxError` code frames, global `info()`, and a pure-JS sandbox
  stdlib (`Buffer`, `TextEncoder`/`TextDecoder`, `path`/`path.posix`, `sleep`,
  `URL`/`URLSearchParams`, safe `process.{platform,cwd}`,
  `require("path"|"buffer"|"url")` + guided traps).
- Decoupled from `engine` via the `CodeModeHost` trait (`engine/mod.rs`
  implements it for `Hand`).

### Adaptive output pipeline & `_out_N` Spill-to-Store (`code_mode/output/`, `code_mode/store/`)

- **Sectioned Lean Rendering**: Plain-Object returns render as `=== key ===`
  Lean sections with 3-tier failure-priority water-filling, passing overflow
  deduplication, a 1-line Manifest TOC, CommonMark fence-balanced Head+Tail
  truncation, and `9,200 B` JSON-escaped wire-cap convergence
  (`ANTIGRAVITY_MAX_WIRE_BYTES = 9_200`, `ANTIGRAVITY_CONSERVATIVE_RAW_BYTES = 8_800`).
  Top-level returned images/audio emit as decoupled MCP media blocks (`depth <= 4`).
- **Isolated 4-slot `_out_N` Spill Ring (`store/bucket.rs`, `store/registry.rs`)**:
  per-credential FIFO ring (`MAX_SPILL_SLOTS = 4`, `MAX_SPILL_BYTES = 1 MiB`,
  `SPILL_TTL = 600 s`) isolated from manual `store()`/`load()` keys (which
  reject `_out_*`). Same-cell spill injection lets `load("_out_N", opts)`
  read freshly spilled output immediately without re-running.
- **7-`DocKind` Semantic Distillation & Native Rust `load()` (`output/digest/`, `output/spill_query.rs`)**:
  oversized output is classified into 7 `DocKind` profiles for structural
  distillation; `load(key, { query?, section?, grep?, fixed_strings?, case_insensitive?, context?, tail?, offset?, limit? })`
  executes entirely in Rust (pure-Rust identifier/CJK BM25 ranking +
  `settle_fence_bounds`, regex/literal filtering with literal fallback,
  section extraction, and tail/offset pagination capped at `256 KiB` per query)
  without copying the raw megabyte payload into V8.

---

## 4. `WorkspaceCache`, AST Pipeline, OCC & Durable Execution

- **`WorkspaceCache` (`files/cache/workspace/`)**: instance-scoped `64 MiB`
  16-shard cache-line-aligned Saturating-CLOCK content cache
  (`MAX_SINGLE_CACHED_FILE_BYTES = 512 KiB`, negative binary sentinels,
  `MAX_CACHED_TREES = 24`, `MAX_CACHED_TREE_ENTRIES = 250_000`,
  `MAX_WATCHED_ROOTS = 8`), Singleflight cold tree walks (`5 s` wait cap), and
  Win32 `ReadDirectoryChangesW` (`DirectoryId` + `5 ms` `Ping` barrier) or Unix
  metadata validation (disable with `REACH_NO_WORKSPACE_CACHE=1`).
- **AST Outline Pipeline (`outline/`)**: default `ast` feature integrates
  `tree-sitter` for Rust, Python, TypeScript/TSX, and JavaScript/JSX alongside
  zero-dependency Markdown/TOML extractors (`MAX_EXTRACTED_SYMBOLS = 4096`,
  `MAX_AST_DEPTH = 64`, `PARSE_TIMEOUT = 1500 ms`). `--no-default-features`
  builds pure V8 without `tree-sitter` while retaining Markdown/TOML outlines.
- **OCC & Before-Image Journaling (`files/cache/`, `changes/`, `journal/`)**:
  24h per-principal `state/read-cache.json` SHA-256 `SnapshotCache`, non-sharing
  Windows handles during commit, binary-safe before-image journaling, and
  cell-grouped `recover(last: true)` reverse-order rollback (also exposed as
  1-click rollback via `/api/journal/{recent,rollback}`).
- **Persistent Terminals (`terminal/`, `terminal_output.rs`, `windows_pty/`)**:
  piped and ConPTY (`scripts/prepare-windows-runtime.ps1` staging Microsoft's
  signed `conpty.dll` + `OpenConsole.exe`) sessions with kill-on-close Job
  Objects, a `1 MiB` raw byte ring, zero-Base64 `copy_raw_range` polling,
  lock-free regex evaluation, stream-mode VT screen snapshot skipping, and
  `expected_screen` optimistic checks.
- **Durable Jobs (`jobs/`)**: explicit task phases, caller `operation_id`
  idempotency ledger, bounded global/per-principal active concurrency, and
  continuous stream draining.

---

## 5. Independent Transport Layer (`reach-connect` & `reach-relay`)

`reach` binds strictly to loopback addresses. All remote transport, proxy
dialing, TLS termination, and relay multiplexing live in the zero-mutual-dep
`crates/reach-connect` crate (`ring`-backed TLS; zero `reach-core`, `v8`,
`tree-sitter*`, `portable-pty`, `vt100`, `rmcp`, `aws-lc-*`, `native-tls`, or `rustls-pemfile`):

- **Five unified modes (`connect.json`)**: concurrent `ssh` (supervised
  `ssh -R` with process-tree isolation), `tls` (`tls-direct` TLS 1.3 with
  hot-reloading certs/CA and mTLS / multi-SPKI pinning), `relay` (WSS or
  TLS-ALPN tunnel with `ka-v1` keepalive, `EpochStore`, and `yamux 0.14` BDP
  window tuning), Mode B `proxy`, and loopback multi-peer HTTP/SSE `gateway`
  (`/peers/<name>/*`).
- **Outbound dialing (`dialer/`)**: `Direct`, RFC 1928–1929 `SOCKS5`,
  `HTTP CONNECT`, plus `reach-connect __dial` helper for OpenSSH `ProxyCommand`.
- **Single-port blind relay (`bin/reach_relay.rs`, `relay/server/`)**: PQ-safe
  SNI peeking, WSS (`--ws-path`) / TLS-ALPN transport, `SIGHUP` and
  `relay.reload.req` zero-downtime certificate and `nodes.json` hot-reload
  (dual-key grace rotation), Ed25519 / HMAC-SHA256 authentication with
  monotonic-epoch CAS routing (`AuthErr.current_epoch` fast recovery), and
  per-IP / pre-SNI admission limits.
- **Zero-`openssl` tooling**: `reach-connect keygen` (X.509 self-signed,
  Ed25519, PSK), `reach-connect fingerprint` (SPKI SHA-256), and
  `reach-connect doctor [--json]`. Runtime status is atomically published to
  `<REACH_HOME>/state/connect-status.json` for read-only display by the Control
  Center and system tray.

---

## 6. Control Center, Telemetry, Win32 Tray & Transactional Upgrade

- **Obsidian Prism 5-Tab Control Center (`web/`, `src/admin/`)**: separate
  loopback listener, one-use login tickets, `HttpOnly` `SameSite=Strict`
  cookies, CSRF headers, strict CSP (`style-src 'self'`), Zero-Build ESM
  (`web/index.html`, `web/js/*.js`, `web/css/*.css`, zero HTML sinks), live
  topology view, credential & multi-SPKI policy editors, journal rollback UI,
  and log viewer. Agent Bearer tokens never authorize admin endpoints.
- **Zero-privacy in-memory telemetry (`audit/telemetry.rs`)**: strictly
  excludes paths, contents, commands, stdio, inputs, and credentials. Exposes
  `outer_tools`, `inner_ops`, `code_mode` (10 atomic counters), `ergonomics`
  (15 atomic counters covering alias rewrites, bound clamps, OCC hits/misses,
  shell/sandbox hints, dedent hits, edit misses, audio emits, transfer
  downloads, git calls, shell compact bytes saved, proc cursor gaps, progress
  notifications, policy hook denials), derived summary rates, and a bounded
  `recent_friction` ring (`RECENT_FRICTION_CAP = 100`) at `GET /api/metrics`
  and `POST /api/metrics/reset`.
- **Lifecycle, OS Services & Win32 Tray (`cli/`)**: `reach up`/`down`/`restart`
  coordinates Core + Connect; `reach service` registers user-level autostart
  without UAC/root; `reach tray` provides a pure `windows-sys` native tray with
  single-instance `REACH_HOME` mutex and `TaskbarCreated` recovery; `reach
  upgrade` / `rollback` verifies `SHA256SUMS.txt` and Zip-Slip boundaries,
  atomically swaps into a single `.rollback/` slot, and auto-rolls back if
  post-upgrade `/health` or version parity checks fail.

---

## 7. Security Boundaries, Module DAGs & Architecture Fitness Gates

### Security boundaries

- **Credentials**: 256-bit OS-random Bearer tokens (`reach_<32hex>.<64hex>`)
  stored as SHA-256 digests and compared in constant time; revocation and path
  policy edits take immediate effect on every request and nested tool call.
- **Write-only (`!can_read`) scrubbing**: `edit`/`write` errors and receipts
  without `read` scope never leak file snippets, recovery lines, line counts,
  `seam_preview`, or existing SHA-256 (`scrub_write_only_error` /
  `scrub_write_only_receipt`).
- **Isolation & non-OS-sandbox boundary**: tasks, terminals, drafts, and OCC
  read caches are isolated per `principal`; Code Mode stores, spill rings,
  `c_*` cells, and warm V8 workers are isolated per `credential_id`. Loopback
  `Host` allowlists, `Origin` rejection, and rate limits protect `/mcp`.
  Filesystem and shell execution run as the OS user — path policies are API
  boundaries, not an OS sandbox.

### Acyclic top-level module DAGs

Enforced statically via `syn` AST inspection in
`crates/reach-core/tests/arch_fitness.rs` (modules import strictly downward/leftward):

- **`reach-core`** (`crates/reach-core/src/lib.rs`):
  - **T0**: `error`, `util`, `sleep` → `types`, `image`, `media`, `transfer` →
    `operation`, `outline`, `windows_pty` (forbidden: `engine`, `code_mode`,
    `jobs`, `http`)
  - **T1**: `auth` → `audit`, `config`, `policy` → `changes`, `ops`
  - **T2**: `files`, `patch` → `context`, `journal` → `jobs` → `process`,
    `terminal_output` → `terminal`
  - **T3**: `results` → `format` → `code_mode` → `catalog` → `normalize` → `engine`
  - **T4**: `http`, `admin` → bin-only `main` + `cli`
- **`reach-connect`** (`crates/reach-connect/src/lib.rs`):
  - **T0**: `crypto`, `forward`, `fs_util`, `home`, `net_util`, `sanitize`,
    `sync_util` → `dialer`, `log_util`
  - **T1**: `status` → `status_file`, `tls`
  - **T2**: `daemon`, `keygen`, `relay`
  - **T3**: `config`
  - **T4**: `doctor`, `ssh` → bins `main` + `runner` (`reach-connect`) &
    `bin/reach_relay` (`reach-relay`)

### Automated fitness & CI gates

- **`crates/reach-core/tests/arch_fitness.rs`**:
  - `PROD_LINE_BUDGET = 1600` (`LEGACY_LINE_WHITELIST = &[]`) for every
    production `.rs` file in both crates (before top-level `#[cfg(test)] mod`)
    and every `crates/reach-core/src/code_mode/js/*.js`, `web/js/*.js`, and
    `web/css/*.css` file.
  - Zero production `.unwrap()`, `.unwrap_unchecked(`, `panic!`, `panic_any(`,
    `todo!`, or `unimplemented!` across both crates.
  - Monotonic `PROD_EXPECT_RATCHET`: `crates/reach-core/src == 0`,
    `crates/reach-connect/src == 0`.
  - Acyclic module DAGs, clean `windows_pty` boundary, strict crate decoupling
    and `reach-connect` `ring`-only dependency bans (`axum`, `aws-lc-*`,
    `native-tls`, `rustls-pemfile`, `ed25519-dalek`, `hmac`, `sha2`, `sha1`),
    integration test binary budget (`<= 6`), zero raw `std::env::temp_dir()`
    in tests, and JS SSOT injection check on `03_tools.js`.
- **Contract & behavioral suites**: `code_mode/wire_ts_contract_tests.rs`,
  `catalog::tests`, `tests/arch_fitness.rs`, `tests/core_integration/`,
  `tests/cli_e2e/`, `tests/code_mode_worker.rs` (including
  `REACH_V8_JITLESS=1`), `tests/w2_terminal_encoding.rs`,
  `crates/reach-connect/tests/connect_integration/`, `src/http_tests/`,
  `src/admin_tests/`, `src/chaos_tests/`, plus
  `node --test scripts/test-ui-logic.mjs scripts/test-helpers.mjs scripts/test-helpers-chaos.mjs`.
- **Workflows**: `.github/workflows/ci.yml` (`Format & JS Tests`, Linux + V8
  with default & `--no-default-features` + `reach-connect` `ring`-only tree
  purity check, Windows + ConPTY + V8) and `.github/workflows/release.yml`
  (Windows & Linux release archives bundling `docs/architecture.md` +
  `SHA256SUMS.txt`).

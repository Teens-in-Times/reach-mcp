# Reach (`v0.4.10`)

Standalone Rust MCP execution plane (Layout A) split into two strictly decoupled crates (zero mutual deps, zero embedded LLM/agent loop, zero Python/Node dependency):

- `crates/reach-core` (lib `reach_core`, bin `reach`): local MCP execution core (`REACH_HOME`, v4 `Core + advanced` config, isolated `reach __v8-worker` Async JS sandbox, loopback Control Center, Win32 `reach tray`, transactional `upgrade`/`rollback`).
- `crates/reach-connect` (lib `reach_connect`, bins `reach-connect` & `reach-relay`): reverse-tunnel connector and single-port blind-forwarding relay (`ring`-only `rustls 0.23` + `tokio-rustls 0.26` + `yamux 0.14`; `OutboundDialer` `Direct`/RFC 1928–1929 `SOCKS5`/`HTTP CONNECT`, `__dial`, supervised `ssh -R`, `tls-direct` TLS 1.3 + hot-reload cert/CA + mTLS/multi-SPKI pins, PQ-safe SNI peek + WSS/TLS-ALPN + `nodes.json` hot-reload + Ed25519/HMAC-SHA256 monotonic-epoch CAS routing + Mode B `proxy`).

## Hard Architecture, Prompt & Security Gates

Enforced by `crates/reach-core/tests/arch_fitness.rs`, `catalog::tests`, and `code_mode/wire_ts_contract_tests.rs`:

1. **1,200-Line Budget (`PROD_LINE_BUDGET = 1200`, `LEGACY_LINE_WHITELIST = &[]`)**: applies to every production `.rs` file in both crates (before top-level `#[cfg(test)] mod`) **and** every `crates/reach-core/src/code_mode/js/*.js` (and `web/{js,css}/*`) file (all lines including comments).
2. **Zero Production `.unwrap()`**: `.unwrap()` and `.unwrap_unchecked(` are forbidden in all non-test `.rs` items across both crates.
3. **Crate Decoupling & Dependency Bans**: `reach-core` never depends on `reach-connect`. `reach-connect` never depends on `reach-core`, `reach-mcp`, `v8`, `tree-sitter*`, `portable-pty`, `vt100`, `axum`, `rmcp`, `aws-lc-rs`, `aws-lc-sys`, `native-tls`, `rustls-pemfile`, `ed25519-dalek`, `hmac`, `sha2`, or `sha1`.
4. **Acyclic Top-Level Module DAGs** (strictly ordered low → high; never import rightward/upward):
   - `reach-core` (`lib.rs`):
     - **T0**: `error`, `util`, `sleep` → `types`, `image`, `media`, `transfer` → `operation` (`OperationKind` SSOT), `outline`, `windows_pty` (forbidden: `engine`, `code_mode`, `jobs`, `http`)
     - **T1**: `auth` → `audit`, `config`, `policy` → `changes`, `ops`
     - **T2**: `files`, `patch` → `context`, `journal` → `jobs` → `process`, `terminal_output` → `terminal`
     - **T3**: `results` → `format` → `code_mode` → `catalog` → `normalize` → `engine`
     - **T4**: `http`, `admin` → bin-only `main` + `cli` (`mod cli;` in `src/main.rs`, imports `reach_core::*`)
   - `reach-connect` (`lib.rs`):
     - **T0**: `crypto`, `forward`, `fs_util`, `home`, `net_util`, `sanitize`, `sync_util` → `dialer`, `log_util` → **T1**: `status` → `status_file`, `tls` → **T2**: `daemon`, `keygen`, `relay` → **T3**: `config` → **T4**: `doctor`, `ssh` → **Bin**: `main` + `runner` (`reach-connect`) & `bin/reach_relay` (`reach-relay`).
5. **JS SSOT Injection**: `code_mode/js/03_tools.js` must receive `wrapTools(mutatingOrExecTools)` from Rust `OperationKind` SSOT; never hardcode a mutating tool `Set` in JS.
6. **Prompt Budgets & Wire↔TS Contract**:
   - Outer schema + guide caps (`catalog.rs`): **`Unified (*) <= 6,800 B`**, **`Split (*) <= 7,800 B`**; hot `ReadOpts` omits `max_image_dim`, `original_image`, `metadata_only`.
   - Any change to serialized Rust wire fields or `code_mode/schema/ts_render.rs` **must** update `code_mode/wire_ts_contract_tests.rs`.
   - Keep outer tool JSON Schemas static across turns to preserve client prefix caches (never claim server-controlled prompt caching).
7. **Security & Isolation**:
   - Calling client owns user approval; `reach` enforces auth, scopes, path policy, contracts, and principal ownership (tasks/terminals/drafts/read-cache). Filesystem runs as OS user (not an OS sandbox).
   - **Write-only (`!can_read`) scrubbing**: `edit`/`write` errors and receipts without `read` scope must never leak file snippets, recovery lines, line counts, `seam_preview`, or existing SHA-256 (`scrub_write_only_error` / `scrub_write_only_receipt`).
   - Auth, scope, policy, or ownership changes **require HTTP integration tests** (`http_tests/` or `admin_tests/`), not only helper tests.

## `REACH_HOME` & Overrides

- **4-tier discovery**: `--home`/`-H` or `--config` (parent dir) → `REACH_HOME` env → Portable (`<exe_dir>/reach.portable` or `<exe_dir>/config.json`) → OS config (`%LOCALAPPDATA%\reach`, `~/Library/Application Support/reach`, `$XDG_CONFIG_HOME/reach` or `~/.config/reach`).
- **Layout**: `config.json` (+ `.bak`: `listen`, `admin_listen`, `default_cwd`, `shell`, `mode`, `tool_surface`, `host_label`, `allowed_hosts`, `protected_paths`, optional `advanced`), `credentials.json` (+ `.lock`), optional `connect.json` (+ `.bak`), `reach.portable`, `<exe_dir>/.rollback/`, and `state/` (`core.{pid,lock,log,shutdown.req}`, `connect.{pid,lock,log,shutdown.req}`, `connect-status.json`, `read-cache.json`, `login-tickets.json`, `audit.jsonl`, `relay.reload.req`, `tray.log`, `tasks/`, `terminals/`).
- **Request & host overrides** (fail-closed): `X-Reach-{Mode,Surface,Cwd}` / `?{mode,surface,cwd}=` > credential > `config.json`; `max_output_tokens`: per-call (capped by credential) > request header/query (capped by credential) > credential > explicit `advanced.default_max_output_tokens` > MCP `clientInfo.name` host profile (`antigravity`/`agy` `2,200`, `claude` `6,000`, default `10,000`).

## Surfaces, Primitives & CLIs

- **Outer MCP**: `split` (`Explore`, `Exec`, `Wait`, `Cancel`) and `unified` (`Exec`, `Wait`, `Cancel`) with `_meta["anthropic/alwaysLoad"]=true` + flat 0-`$defs`/0-`$ref`/0-nullable outer schemas; Antigravity non-destructive `175 s` (`180 s - 5 s`, `REACH_ANTIGRAVITY_CALL_LIMIT_MS`) host-deadline yield clamp + same-principal twin-cell notice; `Exec({ cwd })` + cell `cd(dir)`, unified `6-hex` short IDs (`c_<6hex>`, `p_<6hex>`, `ed_<6hex>` + unambiguous 4–11 hex prefix resolution), multi-statement REPL top-level tail-expression implicit `return`, Sync-Yield `+2,000 ms` adaptive grace window, dual-form `inputs`, active-only `Wait({})` (`include_closed` opt) + idempotent `Wait({ id, wait_for? })`, Plain-Object `=== key ===` Lean sections + 3-tier failure-priority water-filling + passing overflow dedup + 1-line TOC + CommonMark fence-balanced Head+Tail + `9,200 B` JSON-escaped wire-cap convergence + `_out_N` spill with 7-`DocKind` semantic distillation + native Rust `load(key, { query?, section?, grep?, offset?, limit? })` (pure-Rust identifier/CJK BM25 + `settle_fence_bounds`), decoupled text/media return emission (`depth <= 4`), pure-JS sandbox stdlib (`Buffer`, `TextEncoder`/`TextDecoder`, `path`/`path.posix`, `sleep`, `URL`/`URLSearchParams`, safe `process.{platform,cwd}`, `require("path"|"buffer"|"url")` + guided traps) + global `info()`, caret `SyntaxError` frames.
- **Inner JS `tools.*`** (positional + `opts` overloads, 1:1 tool/camelCase arg aliases, non-enumerable `.ok`/`.content`/`.lines`/`.exitCode`/`.json()` shims): **11 hot** (`read` [`path:L1-L2/-N` & multi-range `path:L1-L2,L3-L4`, auto-full `<=400` lines / `<=16 KiB`, `.raw_text`/`.json()`, `eof`, `diff`, `outline` (file & directory AST with Markdown suppression + `match`), `next_symbols` `<=800 B`, `ENOENT` sibling suggestions, auto media blocks, 512 KiB `raw`, `tail: bool|N`, base64 chunks, `download_ticket`, lossless non-UTF-8 decode (`UTF-16`/`CP1252`/Windows 16-codepage + `REACH_FALLBACK_ENCODING`); cold `metadata_only`], `glob` [64 MiB 16-shard Saturating-CLOCK `WorkspaceCache` + Win32 `ReadDirectoryChangesW`/`Ping` barrier + Singleflight tree cache (`REACH_NO_WORKSPACE_CACHE=1`), mtime-newest + meta `<=50`, `dir` alias], `grep` [`WorkspaceCache` hot-path + non-UTF-8 `lossy_decode` fallback, seeds `SnapshotCache` auto-OCC, definition-first hoist, `type` lang alias, AST `kind`, `enclosing_symbol` `<=20`, literal fallback], `write` [auto-mkdir + 24h principal OCC `read-cache.json` + `current v=<sha8>` conflict + Win32 transient lock backoff], `edit` [pre-edit lossless non-UTF-8 roundtrip & BOM preservation, Tier-3 Dedent + line-number prefix self-heal, multi-error `files[]`, 5-min `ed_<6hex>` `draft_id` auto-bind + `patch`, inline `AmbiguousMatch` contexts `2..=5`, adaptive `2,400 B` `ClosestSegment`, `total_lines`/`line_delta`/`edit_spans`/`seam_preview`], `delete` [binary-safe journaled + `if_exists`], `rename` [lossless non-UTF-8 preservation], `shell`/`sh` [`.ok`/`.output`/`.json()`, `timeout_ms`, Windows unified IOCP `150 ms` orphan-pipe cutoff + strict Node `.cmd` shim direct exec + cold PS `[ScriptBlock]::Create` no-CLIXML + `cmd.exe` CWD-hijack guard, 512 KiB valid-JSON passthrough, pure-stdout spill, `error_context` auto-OCC seeding, PS↔Bash dialect hints + 10-min rate-limited replaceable hints + non-error `exit 1` for single `rg`/`grep`/`diff`, `EADDRINUSE` owned-`p_*` correlation, Head+Tail, ANSI/`\r` clean, `quiet`, `compact: "auto"` with exact-read skip + zero-count/CJK/linter warning guards, `LiveTail`, timeout `idle_ms`], `proc_open(pty?)` [`100 ms LINE_GRACE` pipe line-tearing prevention + Windows overlapped named-pipe `stdin_desynced` circuit breaker], `proc_read(view?: "screen"|"stream"|"both", wait_ms?, wait_for?)`, `proc_send(wait_ms?, wait_for?, close?)` [`wait_for`: `port:<N>`, `@exit`, `/regex/flags`, substring]) + **5 cold** (`recover` [cell-grouped `last: true` reverse-order rollback], `apply_patch`, `info`, `transfer`, read-only `git`).
- **CLIs & UI**: `reach` (`init`, `up`, `down`, `restart`, `status`, `diag`, `logs`, `ui`, `service`, `tray`, `upgrade`, `rollback`, `token`, `check`, `catalog`, `serve`, `stop`); `reach-connect` (`init`, `serve`, `stop`, `status`, `check`, `doctor`, `keygen`, `fingerprint`, `ssh`, `proxy`, `__dial`); `reach-relay` (`--config <relay.json>` or `--listen`/`--control-sni`/`--cert`/`--key`/`--nodes`/`--transport`/`--ws-path`); `web/` Zero-Build ESM 5-tab Control Center (**Obsidian Prism** light/dark theme, zero HTML sinks, `/api/journal/{recent,rollback}` 1-click cell rollback).

## Verification & Hygiene

Windows primary target: stage ConPTY (`conpty.dll`, `OpenConsole.exe`) beside `target/debug/deps` via `scripts/prepare-windows-runtime.ps1` before full PTY tests (pipe stdin != PTY). Never mutate a running deployment during tests (use temp `REACH_HOME` + ephemeral ports); keep secrets, private config, logs, state, and binaries out of Git.

- `cargo fmt --check`
- `cargo clippy --workspace --locked --all-targets -- -D warnings`
- `cargo clippy -p reach-core --locked --no-default-features --all-targets -- -D warnings`
- `cargo test --workspace --locked`
- `cargo test -p reach-core --locked --no-default-features --lib --test arch_fitness --test code_mode_worker`
- `REACH_V8_JITLESS=1 cargo test -p reach-core --locked --test code_mode_worker`
- `node --test scripts/test-ui-logic.mjs scripts/test-helpers.mjs scripts/test-helpers-chaos.mjs`

# Reach (v2.2.3)

Standalone Rust MCP server workspace (Layout A) split into two strictly decoupled crates with zero mutual dependencies:
- `crates/reach-core` (lib `reach_core`, bin `reach`): pure-local MCP execution core (no embedded SSH/tunnel code; supports `allowed_hosts` for reverse proxies and per-credential/per-request `mode: remote`).
- `crates/reach-connect` (lib `reach_connect`, bin `reach-connect`): standalone lightweight reverse-tunnel connector (zero dependency on `reach-core`, `v8`, `tree-sitter`, `portable-pty`, `vt100`, `axum`, or `rmcp`) with pure-Tokio `OutboundDialer` (`Direct`, RFC 1928/1929 `SOCKS5` with remote DNS, `HTTP CONNECT` compatible with `mihomo`), hidden `__dial` OpenSSH `ProxyCommand` helper, and supervised SSH `-R` backend with independent OS process containment.

Do not depend on another executor, agent, or Python runtime.

The calling client owns user approval. `reach` validates authentication, authorization, argument contracts and task ownership, then executes accepted operations.

Conceptual layers (`crates/reach-core/tests/arch_fitness.rs` enforces acyclic top-level module DAGs across both crates, `PROD_LINE_BUDGET = 700`, `LEGACY_LINE_WHITELIST = &[]`, 0 production `.unwrap()`, `windows_pty` boundary, and `arch_workspace_crates_decoupled`):
- `crates/reach-core`: **L0** `types`/`util`/`config`/`error` → **L1** `policy`/`auth`/`audit`/`changes`/`files`/`jobs`/`terminal`/`process` (plus `context`/`image`/`journal`/`outline`/`patch`/`terminal_output`/`windows_pty`) → **L2** `operation`/`results`/`normalize`/`format` → **L3** `code_mode`/`engine`/`catalog` → **L4** `http`/`admin`/`cli`/`main`.
- `crates/reach-connect`: **L0** `sanitize`/`forward` → **L1** `status`/`dialer` → **L2** `config`/`ssh` → **L3** `lib`/`main`.

Outer MCP surfaces: `split` (**4-tool**: `Explore`, `Exec`, `Wait`, `Cancel`) and `unified` (**3-tool** YOLO: `Exec`, `Wait`, `Cancel`), with unified `c_*` (yielded cell) / `p_*` (persistent process) IDs, dual-form `inputs` (array or object map), active-only default `Wait({})` (`include_closed: true` optional), and `Wait({ id: "p_*" })`. Inner JS primitives: **11 hot** (`read` with `path:L1-L2/-N`/`eof`/`diff`/`outline`/auto-rendered images (plus cold/extended `metadata_only` via `tools.help("read")`, omitted from hot `ReadOpts` to save prompt budget), `glob`, `grep`, `write` implicit OCC, `edit` with brace-language Tier-3 Dedent & atomic `files[]` (auto-merging sequential same-path entries), `delete`, `rename`, `shell`/`sh` alias with Head+Tail/ANSI+`\r` cleaning/`quiet`/`LiveTail`, `proc_open(pty?)`, `proc_read` plaintext read-only, `proc_send(wait_ms?, wait_for?, close?)`) + **3 cold** (`apply_patch`, streamlined `recover`, `info`).

Key modules (`crates/reach-core/src`): `auth` owns credential identity and revocation; `audit/` (`mod`, `telemetry`) owns metadata-only rotating audit logs and zero-privacy in-memory telemetry (`RECENT_FRICTION_CAP = 100`); `operation` is the `OperationKind` SSOT; `results` hosts `Reply`; `normalize/` decodes `Operation`; `format/` emits Lean Wire Format with workspace-relative short POSIX paths; `catalog` derives discovery and initialization guides; `outline/` owns tree-sitter AST + Markdown/TOML extraction; `code_mode` runs Async JS in isolated `reach __v8-worker` V8 subprocesses via `CodeModeHost`; `context/` provides bounded piggyback error snippets and conflict diffs; `engine/` owns typed handlers and `impl CodeModeHost for Hand`; `cli/` owns CLI subcommands; `http/` (`middleware`, `mod`) owns Streamable HTTP, `allowed_hosts` Host-header validation, auth/rate limits, fail-closed 3-tier routing (`X-Reach-Mode`/`?mode=`, `X-Reach-Surface`/`?surface=`, `X-Reach-Cwd`/`?cwd=`), and HTTP/1.1 `Connection: close` for remote `/mcp`; `admin/` owns the loopback-only management API (`/api/state`, `/api/credentials*`, `/api/metrics*`, `/api/tasks/{id}/cancel`, `/api/terminals/{id}/close`); `jobs/` owns durable task phases and bounded logs; `process/` (`mod`, `pwsh_pool`, `sh/{live_tail,mod,unix,windows}`) owns shell execution; `files/` and `patch/` plan changes; `changes` owns exclusive commits; `journal` owns durable before-images and guarded recovery; `terminal/`, `terminal_output`, and `windows_pty/{conpty,mod,piped}` own persistent piped/ConPTY processes. The modular admin UI lives under `web/` (`index.html`, `js/01..06.js <= 300` lines each, `css/01..04.css <= 350` lines each, zero HTML sinks).

Tests & gates: `crates/reach-core/tests/v2_core_contract.rs` (v2.0 contracts), `crates/reach-core/tests/arch_fitness.rs` (workspace-wide fitness & decoupling), `crates/reach-core/src/chaos_tests.rs`, `crates/reach-connect/src/dialer/tests.rs`, `scripts/test-helpers.mjs`, `scripts/test-helpers-chaos.mjs`, and `scripts/test-ui-logic.mjs`. Run:
- `cargo fmt --check`
- `cargo clippy --workspace --locked --all-targets -- -D warnings`
- `cargo clippy -p reach-core --locked --no-default-features --all-targets -- -D warnings`
- `cargo test --workspace --locked`
- `cargo test -p reach-core --locked --no-default-features --lib --test arch_fitness --test code_mode_worker`
- `REACH_V8_JITLESS=1 cargo test -p reach-core --locked --test code_mode_worker`
- `node --test scripts/test-ui-logic.mjs scripts/test-helpers.mjs scripts/test-helpers-chaos.mjs`

Auth/ownership changes require HTTP tests, not only helper tests. Keep secrets, private config, task logs, generated binaries and state out of Git and release archives. Never mutate a running deployment while testing; use a separate listener and private state.

Windows is the primary execution target. Prepare Microsoft's pinned ConPTY runtime with `scripts/prepare-windows-runtime.ps1` beside test executables (`target/debug/deps`) before the full PTY suite. Pipe stdin is not a PTY. Filesystem access uses the current OS account; task ownership is not an OS sandbox. Do not claim model prompt caching is controlled by this server.

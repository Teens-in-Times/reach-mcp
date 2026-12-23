# Reach v2.1.4 Architecture

Reach is a standalone Rust MCP server with independent HTTP, file mutation, AST
analysis, command execution, persistent process/PTY, token-throttling, and
zero-privacy telemetry subsystems. The calling MCP host owns user approval.
Every HTTP request independently reloads credentials and checks principal
ownership; no MCP session ID supplies authority.

## One contract and one executor

`src/operation.rs` is the single source of truth (SSOT) for `OperationKind`
(14 primitives: **11 hot** + **3 cold**), operation names (including the
transparent `sh` alias for `shell`), Rust parameter/result types, permissions,
annotations, and descriptions. Typed `Reply` lives in `src/results.rs`,
decoding lives in `src/normalize/`, lean wire formatting lives in
`src/format/`, and `Mutation::plan` / `Operation::dispatch` live in
`src/engine/dispatch.rs`.

- **11 hot primitives**: `read` (line ranges, `#Symbol`, `diff: true`, file/dir
  AST `outline: true`, images (auto-rendered on top-level `return` + early unsupported media/binary detection), `path:-N` tail shorthand, graceful out-of-bounds `eof`, directory listings; plus cold/extended
  `metadata_only: true` visible via `tools.help("read")` and omitted from the
  hot `ReadOpts` signature to save prompt budget),
  `glob`, `grep` (with `include_symbols: true`), `write` (implicit OCC without
  `WriteMode`), `edit` (single-file `old_string`/lines/`symbol`/`edits[]` or
  atomic `files[]` 1..=25 entries with automatic sequential same-path merging, plus brace-language Tier-3 Dedent fallback),
  `delete`, `rename`, `shell` (`sh` alias; awaits exit with ANSI/SGR + `\r`
  cleaning, Head+Tail 64 KiB cap, `quiet`/auto-spill, `LiveTail` on yield, and
  cell-cancel process-tree kill), `proc_open(pty?)`, `proc_read` (`read` scope,
  plaintext default), and `proc_send(wait_ms?, wait_for?, close?)` (in-cell process-tree termination; default `yield_ms = 15_000`; finished yielded cells release their JS runtime/worker immediately and retain results for 15 minutes in a bounded cache).
- **3 cold primitives**: `apply_patch`, streamlined `recover` (defaults to
  latest commit when `last: true` or `id` omitted), and `info`.

Serde decodes the same types Schemars inspects. Bounded `Number<MIN, MAX>` and
`Sequence<T, MIN, MAX>` types share constants between decoding and schema
generation. `error::Failure` carries a stable code, message, and recovery
guidance. Reach cannot control host prompt assembly, provider prompt caching,
or whether a host uses initialization instructions.

## 3-tier dynamic routing (`PromptMode`, `ToolSurface`, `default_cwd`) & unified IDs

Every authenticated MCP HTTP request resolves three independent routing axes in
`src/http/` and `src/config.rs`, failing closed with HTTP 400 on duplicate
headers/query parameters, empty values, null bytes, or invalid tokens:

1. **Prompt mode (`PromptMode`)**:
   - Precedence: `X-Reach-Mode` / `?mode=` > `Credential.mode` > `Config.mode` (`auto` resolves to `remote` when `config.ssh` is configured, else `code`).
   - Accepted values: `auto`, `code` (alias `local`), `remote`.
2. **Tool surface (`ToolSurface`)**:
   - Precedence: `X-Reach-Surface` / `?surface=` > `Credential.surface` > `Config.tool_surface`.
   - Accepted values: `auto`, `inherit`, `split` (**4-tool** approval surface: `Explore`, `Exec`, `Wait`, `Cancel`), `unified` (**3-tool** YOLO single-entry surface: `Exec`, `Wait`, `Cancel`). The legacy outer `Tasks` tool was removed in v2.0.
   - Read-only credentials in `unified` mode automatically execute in a read-only sandbox.
   - `Explore` / `Exec` accept dual-form `inputs` (array `[{ key, value }]` or object map `{ key: "value" }`).
   - Unified ID space: `c_<12hex>` identifies yielded Code Mode cells; `p_<uuid>` identifies persistent processes (`proc_open`). `Wait({})` defaults to active `c_*`/`p_*` only (`include_closed: true` for history); `Wait({ id })` resumes `c_*` or observes `p_*`; `Cancel({ id })` cancels `c_*` or closes `p_*`.
3. **Default working directory (`default_cwd`)**:
   - Precedence: `X-Reach-Cwd` / `?cwd=` > `Credential.default_cwd` > `Config.default_cwd`.
   - Accepted values: absolute path, `auto`, or `inherit`. `?cwd=` is UTF-8 percent-decoded (`percent_decode_utf8`) before validation.
   - `request_default_cwd` is validated against `BasePolicy::resolve_default_cwd` inside `call_tool` before executing any operation (fail-closed if disallowed or non-existent).

## Token throttling, Spill-to-Store & transport stability

- **Two-layer Lean Wire Format**: `src/format/` and `src/code_mode/output.rs` emit compact wire payloads using workspace-relative short POSIX paths to minimize token footprint.
- **Isolated 4-slot `_out_N` Spill-to-Store (`src/code_mode/store.rs`)**: Oversized tool/cell outputs and `shell(quiet: true)` streams spill into a per-credential FIFO ring (`MAX_SPILL_SLOTS = 4`, `MAX_SPILL_BYTES = 1 MiB`, `SPILL_TTL = 600s`) isolated from user `store()`/`load()` keys (which reject `_out_*`). `RuntimeCommand::InjectSpill` pushes freshly spilled `_out_N` entries into the currently executing cell so `load("_out_N")` works immediately in the same cell or later cells without re-running.
- **SSH keep-alive & HTTP/1.1 `Connection: close`**: `src/process/tunnel.rs` runs OpenSSH `-R` tunnels with `TCPKeepAlive=yes`, `ServerAliveInterval=10`, `ServerAliveCountMax=4`, `ConnectTimeout=8`, `ExitOnForwardFailure=yes`, and `Compression=no`. In `src/http/middleware.rs`, remote `/mcp` responses over HTTP/1.1 (`config.ssh.is_some()` or effective mode `remote`) set `Connection: close` (never on HTTP/2 per RFC 9113) to prevent stale idle socket reuse after multi-minute thinking pauses.

## AST pipeline & brace-language Dedent editing

When built with the default `ast` feature, `src/outline/` (`ast.rs`, `mod.rs`)
integrates `tree-sitter` parsers for Rust (`.rs`), Python (`.py`, `.pyi`),
TypeScript/TSX (`.ts`, `.mts`, `.cts`, `.tsx`), and JavaScript/JSX (`.js`,
`.mjs`, `.cjs`, `.jsx`), alongside zero-dependency extractors for Markdown and
TOML (`MAX_EXTRACTED_SYMBOLS = 4096`, `MAX_AST_DEPTH = 64`,
`PARSE_TIMEOUT = 1500ms`).

- **`read`**: `outline: true` (single file or directory), `symbol: "..."`, `path#SymbolName`, `diff: true`, and `metadata_only: true`.
- **`edit`**: `symbol` (single and `edits[]` batch), atomic multi-file `files[]` (`1..=25`), and Tier-3 Dedent unique matching (`src/files/edit/matching/`) restricted to brace-delimited languages (never indentation-sensitive languages like Python/YAML).
- **`grep`**: `include_symbols: true` annotates each match with `enclosing_symbol` (capped at `MAX_SYMBOL_FILE_BYTES = 512 KiB`).

## Zero-privacy in-memory telemetry

`src/audit/telemetry.rs` tracks in-memory operational diagnostics without ever
storing file paths, file contents, command text, stdout/stderr, inputs, or
credentials/tokens:

- **Counters**: `outer_tools` (`calls`, `errors`, `total_duration_ms`, `max_duration_ms`), `inner_ops` (same plus `error_codes`), `code_mode` (`cells_total`, `cells_completed`, `cells_failed`, `cells_yielded`, `cells_cancelled`, `inner_ops_total`, `output_truncated_cells`, `output_bytes_total`, `spill_to_store_count`, `spill_reads_count`), and `ergonomics` (`alias_rewrites`, `bound_clamps`, `occ_cache_hits`, `occ_cache_misses`, `shell_hints_emitted`, `sandbox_tips_emitted`, `dedent_edit_hits`, `edit_not_found_count`).
- **Top-level derived & summary fields in `TelemetrySnapshot`**: `avg_ops_per_cell`, `output_bytes_total`, `avg_output_bytes_per_cell`, `spill_to_store_count`, `spill_reads_count`, `dedent_edit_hits`, `edit_not_found_count`, `overall_success_rate`, `occ_hit_rate`, `top_error_codes`.
- **Bounded friction ring**: `recent_friction` (`VecDeque<FrictionEvent>`, capacity `RECENT_FRICTION_CAP = 100`), exposing only `{ ts_ms, principal, tool, code, duration_ms }`.
- **Admin API**: `GET /api/metrics` returns the snapshot; `POST /api/metrics/reset` clears all counters/events and records a `metrics.reset` audit event.

## Layered module architecture

`tests/arch_fitness.rs` enforces an acyclic top-level module DAG (plus the
`windows_pty` boundary); conceptually, modules are grouped into L0–L4 layers:

- **L0 — Foundations**: `types`, `util`, `config`, `error`
- **L1 — Subsystems**: `policy`, `auth`, `audit`, `changes`, `files`, `jobs`, `terminal`, `process` (plus `context`, `image`, `journal`, `outline`, `patch`, `terminal_output`, `windows_pty`)
- **L2 — Contracts & normalization**: `operation`, `results`, `normalize`, `format`
- **L3 — Execution & discovery**: `code_mode` (decoupled from `engine` via `CodeModeHost`), `engine` (implements `CodeModeHost` for `Hand`), `catalog`
- **L4 — Entrypoints & transports**: `http`, `admin`, `cli`, `main`

Module layout:

- `src/admin/`: `mod.rs` (router, ticket/cookie/CSRF/CSP middleware, `/api/state`, `/api/tasks/{id}/cancel`, `/api/terminals/{id}/close` accepting `p_*` or UUID), `credentials/{mod,policy}.rs`, `metrics.rs`, `rate_limit.rs`
- `src/audit/`: `mod.rs`, `telemetry.rs`
- `src/cli/`: `args.rs`, `mod.rs`, `serve.rs`, `status.rs`, `token.rs`
- `src/code_mode/`: `actor/{delivery,events,mod,payload}`, `backend`, `common`, `finished`, `host_bridge`, `js.rs` + `js/{01_guards,02_inputs,03_format,03_tools,04_async,05_base64}.js`, `mod`, `nested_call`, `output`, `quickjs_runtime/{convert,globals,mod}`, `runtime/{globals,mod,values}`, `schema/{mod,ts_render}`, `store`, `types`, `v8_init`, `wire_ts_contract_tests`, `worker/{child,mod,pool/{mod,spawn,transport},protocol}`, `tests/*`
- `src/context/`: `conflict`, `mod`
- `src/engine/`: `dispatch`, `files/{delete_dir,mod}`, `info`, `mod`, `recover`, `schedule`, `shell`
- `src/files/`: `cache/{lru,mod}`, `edit/{batch,matching/{mod,recovery},mod}`, `mod`, `read/{dir,mod,stream,views}`, `search/{grep/{mod,post,scan},mod}`, `tests/*`
- `src/format/`: `files`, `mod`, `tasks`
- `src/http/`: `middleware`, `mod`
- `src/jobs/`: `mod`, `output`, `record`, `registry`, `store`, `streams`, `tests`
- `src/normalize/`: `aliases`, `errors`, `mod`, `paths`, `tests`
- `src/outline/`: `ast`, `mod`
- `src/patch/`: `apply`, `hunk`, `mod`, `parse`, `unified`
- `src/policy/`: `mod`, `windows`, `tests`
- `src/process/`: `mod`, `pwsh_pool`, `sh/{live_tail,mod,unix,windows}`, `tunnel`
- `src/terminal/`: `mod`, `protocol`, `queue`, `record`, `session/{io,mod,ops/{mod,read,send,wait},setup}`
- `src/windows_pty/`: `conpty`, `mod`, `piped`
- `web/`: `index.html`, `js/{01_state,02_api,03_credentials,04_metrics,05_operations,06_bootstrap}.js`, `css/{01_tokens,02_layout,03_components,04_metrics}.css`

## Code Mode runtimes (`js-quickjs` vs `js-v8`)

- **QuickJS-NG (`js-quickjs`, default)**: in-process dedicated OS thread, 64 MiB heap limit, 512 KiB stack limit, `import` disabled, sub-millisecond cold start.
- **V8 (`js-v8`, optional)**: isolated `reach __v8-worker` subprocess pool (24 MiB IPC frame limit), 128 MiB heap + 64 MiB fixed `ArrayBuffer` cap, `import`/`Atomics`/`SharedArrayBuffer`/`WebAssembly` disabled, Windows Job Object limits (`KILL_ON_JOB_CLOSE`, `ActiveProcessLimit=1`, 384 MiB memory cap).

## Durable tasks, file commits & persistent processes

- `jobs` owns explicit task phases, caller-generated `operation_id` idempotency fingerprints (10,000-entry ledger), 4 workers, 32 active/queued global limit (8 per principal), and continuous output draining.
- `files`/`patch`/`changes`/`journal` enforce SHA-256 optimistic concurrency (plus per-principal implicit `SnapshotCache` OCC in `src/files/cache/`), non-sharing Windows handles during commit, before-image journaling, and explicit guarded `recover`.
- `terminal`/`terminal_output`/`windows_pty` manage persistent processes (`p_<uuid>`) in both piped (`pty: false`) and ConPTY (`pty: true`) modes via Microsoft's pinned ConPTY runtime (`scripts/prepare-windows-runtime.ps1`), kill-on-close Job Objects, a 1 MiB byte ring, and VT screen snapshots with `expected_screen` conflict checks.

## Authentication and deployment boundaries

256-bit OS-random Bearer tokens (`reach_<32hex>.<64hex>`) are stored as SHA-256
digests and compared in constant time. Loopback `Host` checks, `Origin`
rejection, and per-credential / unauthenticated rate limits protect `/mcp`. The
admin listener uses a separate loopback port, one-use tickets, `HttpOnly`
`SameSite=Strict` cookies, CSRF headers, and CSP. Agent tokens never authorize
admin endpoints. Path policies and resource ownership are API boundaries, not an
OS sandbox; untrusted execution requires separate OS users, containers, or VMs.

## CI & architecture fitness gates

- `tests/arch_fitness.rs`: enforces acyclic top-level module DAG, production line budgets (`PROD_LINE_BUDGET = 850` for `.rs` and `src/code_mode/js/*.js`, `LEGACY_LINE_WHITELIST = &[]`, 0 production `.unwrap()` / `.unwrap_unchecked(` including `src/windows_pty`), no hardcoded `MUTATING_OR_EXEC_TOOLS` in `src/code_mode/js/03_tools.js`, and clean `src/windows_pty` dependency boundaries.
- `tests/v2_core_contract.rs`: verifies v2.0 static prompt byte budgets, 3/4-tool outer surfaces, `c_*`/`p_*` ID validation, dual-form `inputs`, Write OCC, Edit Dedent & atomic `files[]`, Read `diff`/`outline`/`metadata_only`, `shell`/`sh` alias, same-cell `_out_N` spill, and `proc_*` contracts.
- `src/chaos_tests.rs` (`src/chaos_tests/*_tests.rs`): deterministic Rust chaos/property tests.
- `scripts/test-helpers.mjs` & `scripts/test-helpers-chaos.mjs`: unit and chaos tests for `src/code_mode/js/*.js`.
- `scripts/test-ui-logic.mjs`: unit tests and static hygiene gates (`web/js/*.js <= 300` lines, `web/css/*.css <= 350` lines, zero HTML sinks) for the modular admin UI.
- `.github/workflows/{ci,release}.yml`: automated CI checks and release packaging.
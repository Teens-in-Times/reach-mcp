# Reach v1.4.0 Architecture

Reach is a standalone Rust MCP server with independent HTTP, file mutation, AST
analysis, command-task, PTY, and zero-privacy telemetry subsystems. The calling
MCP host owns user approval. Every HTTP request independently reloads credentials
and checks principal ownership; no MCP session ID supplies authority.

## One contract and one executor

`src/operation.rs` is the single source of truth (SSOT) for `OperationKind`,
operation names, Rust parameter/result types, permissions, annotations, and
descriptions. Typed `Reply` lives in `src/results.rs`, decoding lives in
`src/normalize.rs`, and `Mutation::plan` / `Operation::dispatch` live in
`src/engine/dispatch.rs`.

Serde decodes the same types Schemars inspects. Tagged sums distinguish create,
replace, and append with different required fields. Bounded `Number<MIN, MAX>`
and `Sequence<T, MIN, MAX>` types share constants between decoding and schema
generation.

`error::Failure` carries a stable code, message, and recovery guidance. Invalid
or unauthorized calls return a rejected tool result. Accepted asynchronous
operations return durable task states, including typed execution errors and
optional partial outcomes. Reach cannot control host prompt assembly, provider
prompt caching, or whether a host uses initialization instructions.

## 3-tier dynamic routing (`PromptMode`, `ToolSurface`, `default_cwd`)

Every authenticated MCP HTTP request resolves three independent routing axes in
`src/http/` and `src/config.rs`, failing closed with HTTP 400 on duplicate
headers/query parameters, empty values, null bytes, or invalid tokens:

1. **Prompt mode (`PromptMode`)**:
   - Precedence: `X-Reach-Mode` / `?mode=` > `Credential.mode` > `Config.mode` (`auto` resolves to `remote` when `config.ssh` is configured, else `code`).
   - Accepted values: `auto`, `code` (alias `local`), `remote`.
2. **Tool surface (`ToolSurface`)**:
   - Precedence: `X-Reach-Surface` / `?surface=` > `Credential.surface` > `Config.tool_surface`.
   - Accepted values: `auto`, `inherit`, `split` (5-tool approval surface: `Explore`, `Exec`, `Wait`, `Tasks`, `Cancel`), `unified` (4-tool YOLO single-entry surface: `Exec`, `Wait`, `Tasks`, `Cancel`).
   - Read-only credentials in `unified` mode automatically execute in a read-only sandbox.
3. **Default working directory (`default_cwd`)**:
   - Precedence: `X-Reach-Cwd` / `?cwd=` > `Credential.default_cwd` > `Config.default_cwd`.
   - Accepted values: absolute path, `auto`, or `inherit`. `?cwd=` is UTF-8 percent-decoded (`percent_decode_utf8`) before validation.
   - `request_default_cwd` is validated against `BasePolicy::resolve_default_cwd` inside `call_tool` before executing any operation (fail-closed if disallowed or non-existent).

## AST pipeline (`outline`, `edit(symbol)`, `grep(include_symbols)`)

When built with the default `ast` feature, `src/outline.rs` integrates
`tree-sitter` parsers for:

- Rust (`.rs`)
- Python (`.py`, `.pyi`)
- TypeScript (`.ts`, `.mts`, `.cts`) and TSX (`.tsx`)
- JavaScript (`.js`, `.mjs`, `.cjs`) and JSX (`.jsx`)

Zero-dependency extractors always handle Markdown (`.md`, `.markdown`) and TOML
(`.toml`). Extraction is bounded by `MAX_EXTRACTED_SYMBOLS = 4096`,
`MAX_AST_DEPTH = 64`, and `PARSE_TIMEOUT = 1500ms`.

Three tools consume `outline`:
- **`Read`**: `outline: true`, `symbol: "..."`, or `path#SymbolName` shorthand.
- **`Edit`**: `EditArgs.symbol` (single) and `EditOp.symbol` inside `edits` (`1..=50` batch ops) resolve a named symbol's 1-based line range (including leading doc comments) and commit under SHA-256 / implicit OCC guards.
- **`Grep`**: `include_symbols: true` annotates each `SearchMatch` with `enclosing_symbol` (files capped at `MAX_SYMBOL_FILE_BYTES = 512 KiB`).

## Zero-privacy in-memory telemetry

`src/audit/telemetry.rs` tracks in-memory operational diagnostics without ever
storing file paths, file contents, command text, stdout/stderr, inputs, or
credentials/tokens:

- **Counters**: `outer_tools` (`calls`, `errors`, `total_duration_ms`, `max_duration_ms`), `inner_ops` (same plus `error_codes`), `code_mode` (`cells_total`, `cells_completed`, `cells_failed`, `cells_yielded`, `cells_cancelled`, `inner_ops_total`, `output_truncated_cells`), and `ergonomics` (`alias_rewrites`, `bound_clamps`, `occ_cache_hits`, `occ_cache_misses`, `shell_hints_emitted`, `sandbox_tips_emitted`, `read_many_budget_overflows`).
- **Derived metrics**: `avg_ops_per_cell`, `overall_success_rate`, `occ_hit_rate`, `top_error_codes`.
- **Bounded friction ring**: `recent_friction` (`VecDeque<FrictionEvent>`, capacity `RECENT_FRICTION_CAP = 100`), exposing only `{ ts_ms, principal, tool, code, duration_ms }`.
- **Admin API**: `GET /api/metrics` returns the snapshot; `POST /api/metrics/reset` clears all counters/events and records a `metrics.reset` audit event.

## Layered module architecture

Dependencies flow strictly downward along an acyclic layered DAG enforced by
`tests/arch_fitness.rs`:

- **L0 — Foundations**: `types`, `util`, `config`, `error`
- **L1 — Subsystems**: `policy`, `auth`, `audit`, `changes`, `files`, `jobs`, `terminal`, `process` (plus `context`, `image`, `journal`, `outline`, `patch`, `terminal_output`, `windows_pty`)
- **L2 — Contracts & normalization**: `operation`, `results`, `normalize`
- **L3 — Execution & discovery**: `code_mode` (decoupled from `engine` via `CodeModeHost`), `engine` (implements `CodeModeHost` for `Hand`), `catalog`
- **L4 — Entrypoints & transports**: `http`, `admin`, `cli`, `main`

Module layout:

- `src/admin/`: `mod.rs` (router, ticket/cookie/CSRF/CSP middleware, `/api/state`, `/api/tasks/{id}/cancel`, `/api/terminals/{id}/close`), `credentials.rs` (`/api/credentials`, `/rotate`, `/roots`, `/revoke`), `metrics.rs` (`/api/metrics`, `/api/metrics/reset`)
- `src/audit/`: `mod.rs` (metadata-only rotating audit log), `telemetry.rs` (zero-privacy in-memory metrics and friction ring)
- `src/cli/`: `args.rs`, `mod.rs`, `serve.rs`, `status.rs`, `token.rs`
- `src/code_mode/`: `actor`, `common`, `host_bridge`, `js.rs` + `js/{01_guards,02_inputs,03_tools,04_async,05_base64}.js`, `mod`, `nested_call`, `output`, `quickjs_runtime`, `runtime`, `schema`, `store`, `types`, `v8_init`, `worker/{child,mod,pool,protocol}`, `tests/{harness,helpers_b64,lifecycle,mod,parity,security,store}`
- `src/engine/`: `dispatch`, `files`, `info`, `mod`, `recover`, `schedule`, `shell`
- `src/files/`: `edit`, `mod`, `search`, `tests`, `read/{dir,mod,stream,views}`
- `src/jobs/`: `mod`, `output`, `record`, `registry`, `store`, `streams`, `tests`
- `src/outline.rs`: AST & structural symbol extraction
- `src/terminal/`: `mod`, `protocol`, `queue`, `record`, `session`
- `web/` (Session 3 modular admin UI):
  - `web/index.html`
  - `web/js/{01_state,02_api,03_credentials,04_metrics,05_operations,06_bootstrap}.js`
  - `web/css/{01_tokens,02_layout,03_components,04_metrics}.css`

## Code Mode runtimes (`js-quickjs` vs `js-v8`)

- **QuickJS-NG (`js-quickjs`, default)**: in-process dedicated OS thread, 64 MiB heap limit, 512 KiB stack limit, `import` disabled, sub-millisecond cold start.
- **V8 (`js-v8`, optional)**: isolated `reach __v8-worker` subprocess pool (24 MiB IPC frame limit), 128 MiB heap + 64 MiB fixed `ArrayBuffer` cap, `import`/`Atomics`/`SharedArrayBuffer`/`WebAssembly` disabled, Windows Job Object limits (`KILL_ON_JOB_CLOSE`, `ActiveProcessLimit=1`, 384 MiB memory cap).

## Durable tasks, file commits & persistent terminals

- `jobs` owns explicit terminal phases (`queued`, `running`, `completed`, `failed`, `cancelled`, `timed_out`, `interrupted`, `unknown`, `expired`), caller-generated `operation_id` idempotency fingerprints (10,000-entry ledger), 4 workers, 32 active/queued global limit (8 per principal), and continuous output draining.
- `files`/`patch`/`changes`/`journal` enforce SHA-256 optimistic concurrency (plus per-principal implicit `SnapshotCache` OCC), non-sharing Windows handles during commit, before-image journaling, and explicit guarded `Recover`.
- `terminal`/`terminal_output`/`windows_pty` manage persistent PTYs via Microsoft's pinned ConPTY runtime (`scripts/prepare-windows-runtime.ps1`), kill-on-close Job Objects, a 1 MiB byte ring, and VT screen snapshots with `expected_screen` conflict checks.

## Authentication and deployment boundaries

256-bit OS-random Bearer tokens (`reach_<32hex>.<64hex>`) are stored as SHA-256
digests and compared in constant time. Loopback `Host` checks, `Origin`
rejection, and per-credential / unauthenticated rate limits protect `/mcp`. The
admin listener uses a separate loopback port, one-use tickets, `HttpOnly`
`SameSite=Strict` cookies, CSRF headers, and CSP. Agent tokens never authorize
admin endpoints. Path policies and resource ownership are API boundaries, not an
OS sandbox; untrusted execution requires separate OS users, containers, or VMs.

## CI & architecture fitness gates

- `tests/arch_fitness.rs`: enforces acyclic top-level module DAG, production line budgets (`PROD_LINE_BUDGET = 1350`, with legacy `process.rs` whitelisted at `1399`), no hardcoded `MUTATING_OR_EXEC_TOOLS` in `src/code_mode/js/03_tools.js`, and clean `src/windows_pty` dependency boundaries.
- `scripts/test-helpers.mjs`: unit tests for `src/code_mode/js/*.js`.
- `scripts/test-ui-logic.mjs`: unit tests for the modular `web/js/*.js` admin UI logic.
- `.github/workflows/{ci,release}.yml`: automated CI checks and release packaging.
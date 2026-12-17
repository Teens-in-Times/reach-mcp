# Reach `local` Mode Architecture Design

> Status: **Design Specification (Approved, Not Yet Implemented)**
> Target: Give local AI Agents without built-in Code Mode (Cursor, Claude Desktop, Claude Code, Windsurf, Cline, Roo Code, Zed, OpenCode, local Antigravity, etc.) an instant, ultra-low-memory, zero-SSH **Code-Mode MCP** powered by Reach.

---

## 1. Motivation & Design Goals

Reach's primary `serve` mode is designed for **remote cloud agents bridging back to a local PC over SSH + loopback Streamable HTTP**. That model intentionally requires explicit setup (`reach init`, `credentials.json`, Bearer tokens, loopback HTTP ports, Admin Web UI, and SSH reverse tunnel).

Local agents running directly on the user's machine have fundamentally different ergonomics and constraints:

1. **Zero ceremony**: A local user should be able to enable Reach Code Mode with **one JSON block** in their MCP client config—no `reach init`, no Bearer tokens, no ports, no SSH, no `config.json`.
2. **Stdio-first lifecycle**: Local MCP hosts spawn one stdio server child process per IDE window/session and terminate it by closing `stdin` (EOF).
3. **Multi-window memory discipline**: Opening 4–6 local IDE windows must **not** multiply background worker pools or `conhost.exe` instances. Total memory per standalone `reach local` process should stay around **~10–20 MB** (QuickJS-NG default) or **~15–35 MB** (V8 lazy mode).
4. **Pure, trustworthy boundaries**: Keep Reach strictly as a high-speed local hand + Code Mode sandbox. **Explicitly out of scope**: proxying/aggregating arbitrary third-party MCP servers (whose `readOnlyHint` annotations are untrusted and would blur Reach's clean `Explore` vs `Exec` approval boundary).

---

## 2. CLI Surface & One-Line Client Integration

### 2.1 Minimal Client Config (Cursor / Claude Desktop / Cline / Antigravity)

```json
{
  "mcpServers": {
    "reach": {
      "command": "reach",
      "args": ["local", "--profile", "code"]
    }
  }
}
```

### 2.2 Proposed CLI Flags (`Command::Local`)

```text
reach local [OPTIONS]

Options:
  --root <DIR>              Explicit workspace root(s), repeatable.
                            If omitted: uses MCP `roots/list` negotiation, falling back to inherited CWD.
  --cwd <DIR>               Default working directory (defaults to first root or inherited CWD).
  --profile <PROFILE>       Tool profile: `code` (default: Explore/Exec/Wait), `code_only` (Exec/Wait), `native`.
  --scopes <SCOPES>         Comma-separated scopes (default: `read,write,exec,tasks`).
  --read-only               Shorthand for `--scopes read` (exposes only `Explore` + `Wait`).
  --no-shell                Shorthand for `--scopes read,write,tasks` (ideal when IDE already provides a terminal).
  --js-engine <ENGINE>      Code Mode JS runtime: `quickjs` (default) or `v8`.
  --shell <SHELL>           Shell override: `auto` (default), `pwsh`, `powershell`, `cmd`, `bash`.
  --shared                  Attach to / auto-start a single per-user shared local Hub over Named Pipe / UDS.
  --state-dir <DIR>         Persist tasks & recovery journal to an explicit directory instead of ephemeral temp state.
  --allow-sensitive         Disable built-in sensitive path denylist (`~/.ssh`, `~/.aws`, etc.).
```

---

## 3. Transport & Protocol Layer (`stdio`)

- Enable `rmcp` feature `transport-io` alongside existing `transport-streamable-http-server`.
- Bind `Hand` (already implementing `rmcp::ServerHandler`) directly to `rmcp::transport::io::stdio()` with a synthetic local `Principal` injected into `LocalServerHandler` (no HTTP middleware, no Bearer hashing, no rate-limit lock).
- **Strict stdout purity**:
  - `stdout` is exclusively owned by MCP JSON-RPC frames.
  - All Reach diagnostics, audit error notices, panic hooks, and child stderr fallbacks write strictly to `stderr`.
  - No `println!` anywhere on the `local` code path.
- **Dynamic MCP `roots/list` integration**:
  - During `initialize`, inspect `ClientCapabilities.roots`.
  - If the client advertises `roots` capability, issue `roots/list` on connect and handle `notifications/roots/list_changed` to hot-update the session's `Principal.roots` (converting `file://` URIs safely for Windows drive letters `file:///D:/...` and UNC paths).
  - If `--root` flags were explicitly passed on CLI, CLI roots take precedence as a hard allowlist ceiling.
- **Clean EOF shutdown**:
  - When `stdin` closes (client exits or reloads MCP), cancel `CancellationToken`, terminate active JS cells / Shell jobs / PTYs, remove ephemeral temp state directory, and exit cleanly within `< 100 ms`.

---

## 4. Two-Tier Execution Topology

```text
  [Local MCP Client: Cursor / Claude Code / Cline / Antigravity]
                           │  MCP over stdio (JSON-RPC)
                           ▼
             ┌──────────────────────────────┐
             │         reach local          │
             └──────┬────────────────┬──────┘
                    │                │
       Default: Tier L1              Optional (--shared): Tier L2
       Standalone Process            Thin Stdio ↔ IPC Proxy (~2 MB)
                    │                │
                    │                │ Windows: \\.\pipe\reach-local-<user-sid>
                    │                │   (SDDL: D:(A;;GA;;;OW) + PIPE_REJECT_REMOTE_CLIENTS)
                    │                │ Unix: $XDG_RUNTIME_DIR/reach-local.sock (0600)
                    ▼                ▼
       In-process `Hand`         ┌───────────────────────────────────────┐
       · QuickJS-NG (~0.3ms,     │    Single Per-User Reach Local Hub    │
         ~10–15 MB RAM, 0 pool)  │  · Shared SnapshotCache & AST Cache   │
       · Or lazy V8 (0 idle at   │  · Shared lazy JS / Pwsh pools        │
         boot, 1 warm on demand) │  · Strict per-connection Principal,   │
       · Ephemeral temp state    │    roots, scopes & store() isolation  │
         cleaned on EOF          │  · Ref-counted: exits 5 min after     │
                                 │    last client disconnects            │
                                 └───────────────────────────────────────┘
```

### Tier L1: Standalone Single-Process (Phase 1 — Default)

- **Best for**: 1–3 local windows, simplest deployment, zero background daemon state.
- **Engine defaults**:
  - `--js-engine quickjs` (default): in-process QuickJS-NG with hard `64 MiB` allocator cap and interrupt handler. **1 OS process, 0 worker subprocesses, 0 `conhost.exe`, ~10–15 MB RAM, < 10 ms MCP startup.**
  - `--js-engine v8`: lazy `WorkerPool` starting with `min_idle = 0` (spawns 1 `DETACHED_PROCESS` worker only upon first `Explore`/`Exec`, evicts back to `0` after 90s idle).
- **Shell pool**: `PwshPool` strictly lazy (`0` at startup, evicted after 60–90s idle).
- **State**: Ephemeral directory `%TEMP%\reach-local-<pid>-<rand>` (or in-memory ring for short-lived tasks), deleted on clean shutdown; optional `--state-dir` enables persistent recovery across restarts.

### Tier L2: Shared Per-User Local Hub (Phase 2 — `--shared`)

- **Best for**: Heavy multi-window IDE users (5–10 concurrent Cursor / VS Code / CLI agents) who want shared file/AST caches and warm pools without N× memory multiplication.
- **IPC security**:
  - **Windows**: Named Pipe `\\.\pipe\reach-local-<user-sid>` created with `PIPE_REJECT_REMOTE_CLIENTS` and explicit SDDL restricting access exclusively to the current user (`D:(A;;GA;;;OW)`). No loopback TCP ports, no Windows Firewall prompt, no browser/cross-user port probing.
  - **Unix/macOS**: Domain socket at `$XDG_RUNTIME_DIR/reach-local.sock` with mode `0600`.
- **Isolation**: Every connecting `reach local --shared` proxy negotiates a unique session `principal = "local-<uuid>"` with its own `roots`, `scopes`, `profile`, `store()` bucket, and task ownership.
- **Lifecycle**: Auto-spawned lazily by the first `--shared` client (using `DETACHED_PROCESS` + exclusive instance lock); tracks active client count and cleanly self-terminates after 5 minutes with 0 connected clients.

---

## 5. Security Boundaries (Zero-Config Yet Defense-in-Depth)

Even with zero configuration files, `reach local` enforces:

1. **Zero network exposure**: No TCP listener, no HTTP server, no Admin Web UI, no SSH process.
2. **Built-in sensitive `protected_paths`** (unless `--allow-sensitive` is explicitly passed):
   - `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.config/gcloud`, `~/.docker/config.json`
   - Current `reach` executable directory (`conpty.dll`, `OpenConsole.exe`, sibling private configs)
   - Any configured/detected `Reach\private` directory
3. **Read/Write Approval Split**: Default `--profile code` exposes `Explore` (`readOnlyHint: true`, safe for MCP client auto-approval) separately from `Exec` (`destructiveHint: true`).
4. **OS process-tree ownership**: Retains Windows Job Objects (`KILL_ON_JOB_CLOSE`, `ActiveProcessLimit`, optional `max_memory_mb` / `restricted_token`) for every `Shell` and `Terminal` child process.

---

## 6. Phased Implementation Checklist

- **Phase 1 (L1 Standalone `reach local`)**:
  1. Add `transport-io` feature to `rmcp` in `Cargo.toml`.
  2. Extract transport-agnostic `ServerHandler` helper from `src/http.rs` (currently reads `Principal` from `axum::http::request::Parts`) so both HTTP (`Principal` per-request from Bearer auth) and stdio (`Principal` per-session with `RwLock<Vec<PathBuf>>` for live MCP `roots/list` updates) share one `call_tool` / `list_tools` / `initialize` implementation.
  3. Add `Command::Local` in `src/main.rs` with zero-config `Config` builder, ephemeral state dir RAII cleanup, built-in sensitive `protected_paths`, and strict `stderr`-only diagnostics.
  4. Add end-to-end stdio integration tests spawning `reach local` over piped stdin/stdout and verifying `initialize`, `roots/list`, `Explore`, `Exec`, sensitive-path rejection, and clean EOF exit.
- **Phase 2 (L2 `--shared` Hub)**:
  1. Add Named Pipe / Unix domain socket server + thin stdio frame forwarder.
  2. Add reference-counted idle shutdown timer and multi-client isolation tests.

# Microsoft ConPTY redistributable

Windows portable packages include `conpty.dll` and `x64/OpenConsole.exe` from
Microsoft.Windows.Console.ConPTY 1.25.260930003, published by Microsoft.Terminal:
https://www.nuget.org/packages/Microsoft.Windows.Console.ConPTY/1.25.260930003

Copyright (c) Microsoft Corporation.

MIT License

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

# V8 & ICU Data

Reach embeds the V8 JavaScript engine via the `v8` crate (`denoland/rusty_v8`, MIT;
upstream V8 by Google Inc., BSD-3-Clause) and `deno_core_icudata` (MIT / Unicode License).

# Design Attribution & Adapted Components

Reach's Code Mode runtime architecture (fresh per-cell V8 isolates,
`tools.*` async dispatch, `store()`/`load()` session state,
`yield_control()`/`Wait` cell lifecycle, `as_settled`/`stream_settled`, and
TypeScript tool declaration rendering) is inspired by and incorporates
algorithms adapted from `openai/codex` (`codex-rs/code-mode*`, Copyright 2025
OpenAI, Apache-2.0): https://github.com/openai/codex

Specifically, the following modules adapt patterns from `openai/codex` under
Apache-2.0 (see `NOTICE` and file headers):
- `src/code_mode/output/{mod.rs,collection.rs,render.rs}`: Open -> HeadTail 4 KiB
  chunked rolling text retention, positioned `OutputGap` notices with >4
  auto-merge, and zero-copy image placeholder rendering (fused with Reach's
  `_out_N` Spill-to-Store ring).
- `src/code_mode/v8_init.rs`: process-wide V8 platform initialization and
  optional `--jitless` mode.
- `src/code_mode/schema/ts_render.rs`: bounded `$ref` expansion, literal work
  budgeting, and percent-decoded JSON Pointer fragment resolution.
- `src/windows_pty/job.rs`: Windows Job Object kill-on-close process-tree
  containment pattern.
- `src/auth/owner_file.rs`: Windows native protected DACL (`CreateDirectoryW` /
  `SetSecurityInfo`) and transient AV sharing-violation retry patterns.
- `src/sleep.rs`: Windows `PowerCreateRequest` / `PowerSetRequest`
  reference-counted active-task sleep inhibition pattern.
- `src/patch/hunk.rs`: safe 3-tier descending patch matching (exact ->
  trailing ASCII whitespace -> Unicode punctuation) pattern.

## `QwinkleTee/fastsh` (MIT License)

Reach also adapts patterns from `QwinkleTee/fastsh`
(https://github.com/QwinkleTee/fastsh), Copyright (c) 2026 fastsh contributors,
licensed under the MIT License:

```
MIT License

Copyright (c) 2026 fastsh contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

Specifically, the following Wave 1 modules adapt patterns from `QwinkleTee/fastsh`:
- `src/code_mode/output/{wire_fence.rs,render.rs,sections.rs}`: JSON-escaped wire-cap
  accounting, CommonMark fenced code block balancing during truncation, failure-priority
  section budgeting, and overflow passing-section deduplication.
- `src/http/{deadline.rs,outer_op.rs,mcp_handler.rs}`, `src/code_mode/twin.rs`, and
  `src/operation/mod.rs`: outer `_meta["anthropic/alwaysLoad"]` + flat 0-`$defs` schema
  cleaning, non-destructive host call-deadline yield clamping, and same-principal twin-cell
  duplication notices.
- `src/windows_pty/{iocp.rs,iocp_win.rs}`: unified Windows IOCP + Job Object 150 ms
  orphan-pipe drain grace and completion state-machine pattern.
- `src/windows_pty/node_shim.rs`: strict line-by-line npm/Node `.cmd` shim template
  matching for direct `node.exe` execution.
- `src/process/mod.rs`: cold PowerShell `[ScriptBlock]::Create(...)` bootstrap
  (eliminating CLIXML stderr wrapping) and `cmd.exe` current-directory hijack guard.
- `src/changes/{io.rs,locked.rs}`: bounded exponential backoff for transient Win32
  sharing/lock violations (`os error 32/33`, and non-readonly `os error 5`).
- `src/process/sh/compact.rs`: exact-read compaction bypass, zero-count/CJK error
  signal guard, and linter warning preservation.
- `src/engine/shell_hints.rs`: PowerShell <-> Bash dialect mismatch recovery hints
  and rate-limited native-tool substitution hints.

Specifically, the following Wave 2 modules adapt patterns from `QwinkleTee/fastsh`:
- `src/files/cache/workspace/{mod.rs,clock_lru.rs,tree.rs,paths.rs,watcher_win.rs,watcher_unix.rs,win_fs.rs}`:
  64 MiB 16-shard Saturating-CLOCK content cache, negative binary sentinels,
  Singleflight directory tree cache with epoch-stamped commits, and Win32
  `ReadDirectoryChangesW` + `DirectoryId` + `Ping` barrier / Unix kqueue/inotify
  workspace invalidation (`W2-A`).
- `src/code_mode/output/digest/{mod.rs,profile.rs,chunks.rs,renderers.rs,bm25.rs}`,
  `src/code_mode/output/{spill_query.rs,render.rs}`, and
  `src/files/read/{path_spec.rs,dir.rs,views.rs}`: 7-class (`DocKind`) spill semantic
  distillation, pure-Rust identifier/CJK BM25 `load(key, { query })` with
  `settle_fence_bounds` CommonMark fence balancing, multi-range `read`
  (`path:L1-L2,L3-L4`), and directory AST `outline` Markdown suppression + `match`
  filtering (`W2-C`).
- `src/util/encoding/{mod.rs,codepage.rs}`,
  `src/terminal/session/{state.rs,io/stdin_io.rs,ops/wait_pred.rs}`, and
  `src/windows_pty/{iocp_win.rs,piped.rs}`: 16-codepage Windows/UTF-16/CP1252
  lossless encoding engine with pre-edit roundtrip gate and `REACH_FALLBACK_ENCODING`,
  terminal `wait_for` (`port:<N>`, `@exit`, `/regex/flags`), `100 ms` `LINE_GRACE`
  pipe line-tearing prevention, and Windows overlapped named-pipe `stdin_desynced`
  circuit breaker (`W2-D`).

# Transport & Cryptography (`reach-connect` / `reach-relay`)

The decoupled connector (`reach-connect`) and single-port blind-forwarding relay
(`reach-relay`) use `ring` (Apache-2.0 AND ISC), `rustls` / `tokio-rustls` /
`rustls-pki-types` / `rustls-webpki` (Apache-2.0 / MIT / ISC), `subtle`
(BSD-3-Clause), `socket2` (MIT OR Apache-2.0), and `yamux` (Apache-2.0 OR MIT).

# Other Dependencies

Rust dependencies retain their respective licenses as declared by Cargo.lock
and their published crate metadata. The bundled runtime is separate from the
Reach Rust executable; Reach does not require Python or Node at runtime.

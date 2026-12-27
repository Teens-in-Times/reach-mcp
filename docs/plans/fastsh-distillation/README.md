# Reach MCP × `fastsh` 特性蒸馏总计划（Wave 1–3 + Shell 小糖果）

> **目标**：在不破坏 Reach MCP 核心护城河（V8 Async JS Code Mode、零信任远程隧道 `reach-connect`/`reach-relay`、多 Principal 权限与 Write-Only 脱敏、Journal 事务回滚、Tier-3 Dedent `edit`、真 ConPTY、`tree-sitter` AST）的前提下，通过 3 个 Wave 系统吞并 [`QwinkleTee/fastsh`](https://github.com/QwinkleTee/fastsh) (`v2.0.3`, MIT) 最具含金量的工程特性，并针对**无限 Token、单会话上限 10 个独立子 Agent**的云端编排模式做了零冲突拆包。

---

## 1. 目录索引

| 文档 | 内容 | 适用阶段 |
| --- | --- | --- |
| [README.md](./README.md) | 总路线图、小糖果清单、10-Agent 四阶段施工协议、合规与合并顺序 | 全局总览 |
| [wave1-session-a-output-wire.md](./wave1-session-a-output-wire.md) | **Wave 1 / 会话 A**：Wire Cap 9,200B 收敛 + Code-Fence 保护 + 失败优先 Water-Filling + 批内去重（8 Agents） | 立即开工（可并行） |
| [wave1-session-b-mcp-deadline.md](./wave1-session-b-mcp-deadline.md) | **Wave 1 / 会话 B**：`_meta["anthropic/alwaysLoad"]` + 0-`$defs` 拍平 + Antigravity 175s 无缝让出 + 双生任务提示（8 Agents） | 立即开工（可并行） |
| [wave1-session-c-win-runtime-sweeteners.md](./wave1-session-c-win-runtime-sweeteners.md) | **Wave 1 / 会话 C**：Windows IOCP 150ms 孤儿管道 + Node `.cmd` 直调 + 无 CLIXML PS 引导 + Win32 锁退避 + Shell 三颗小糖果 + MIT 致谢（9 Agents） | 立即开工（可并行） |
| [wave2-and-wave3-blueprint.md](./wave2-and-wave3-blueprint.md) | **Wave 2（P1-1~P1-7）与 Wave 3（P2-1~P2-4）** 详细架构蓝图与会话拆分预告 | Wave 1 合并后展开 |

---

## 2. 云端多 Agent 四阶段施工协议（单会话 <= 10 个独立子 Agent）

每个云端会话均采用**四阶段接力、严禁复用同一子 Agent 跨阶段自审自修**的高置信质量闭环：

```mermaid
flowchart LR
    P1["Phase 1: 并行施工<br/>2~3 名独立 Builder<br/>（严格按文件归属零重叠）"]
    P2["Phase 2: 独立一审<br/>2 名全新 Reviewer<br/>（架构安全门禁 + 边界正确性）"]
    P3["Phase 3: 独立修复<br/>2 名全新 Fixer<br/>（只修 Review 项 + 补回归测试）"]
    P4["Phase 4: 全量二审<br/>2 名全新 Final Auditor<br/>（全量 Diff + 全套验证矩阵）"]
    P1 --> P2 --> P3 --> P4
```

### 独立子 Agent 额度分配铁律（单会话硬上限 = 10）

| 会话模板 | Phase 1 施工 | Phase 2 一审 | Phase 3 修复 | Phase 4 全量二审 | 合计独立 Agent | 预留应急槽位 |
| --- | :---: | :---: | :---: | :---: | :---: | :---: |
| **2-Builder 模式**（W1-A, W1-B） | 2 | 2 | 2 | 2 | **8** | **2**（若二审发现阻断项可派第 9 位 Fixer + 第 10 位 Re-Auditor） |
| **3-Builder 模式**（W1-C） | 3 | 2 | 2 | 2 | **9** | **1**（若二审发现微小修补可派第 10 位 Hotfix-Verifier） |

### 所有云端会话的通用硬门禁（任何 Phase 4 Auditor 必须 100% 跑通）

1. **700 行红线**：所有新增/修改的生产 `.rs` 文件（`#[cfg(test)] mod` 之前）及 `code_mode/js/*.js` 严格 `<= 700` 行（优先抽新子模块，严禁把旧文件塞胖）。
2. **零生产 `.unwrap()`**：所有非测试 `.rs` 代码禁用 `.unwrap()` / `.unwrap_unchecked(`。
3. **严格 DAG 与依赖禁令**：
   - `reach-core` 模块单向 DAG：`T0` (`error`/`util`/`sleep` → `types`/`image`/`media`/`transfer` → `operation`/`outline`/`windows_pty`) → `T1` (`auth` → `audit`/`config`/`policy` → `changes`/`ops`) → `T2` (`files`/`patch` → `context`/`journal` → `jobs` → `process`/`terminal_output` → `terminal`) → `T3` (`results` → `format` → `code_mode` → `catalog` → `normalize` → `engine`) → `T4` (`http`/`admin`) → `main`/`cli`。
   - `windows_pty` 严禁引用 `engine`/`code_mode`/`jobs`/`http`。
   - `reach-connect` 零改动、严禁新增任何禁止依赖。
4. **Prompt 预算红线**：`Unified (*) <= 6,800 B`、`Split (*) <= 7,800 B`；外层 Tool JSON Schema 跨轮保持静态。
5. **契约与集成测试**：修改任何序列化 wire 字段或 `ts_render` 必须同步更新 `code_mode/wire_ts_contract_tests.rs`；修改 `http`/`auth`/`policy`/所有权必须包含 `http_tests/` 或 `admin_tests/` 集成测试。
6. **全量验证命令**（Windows 跑 PTY 前先执行 `scripts/prepare-windows-runtime.ps1`）：
   ```powershell
   cargo fmt --check
   cargo clippy --workspace --locked --all-targets -- -D warnings
   cargo clippy -p reach-core --locked --no-default-features --all-targets -- -D warnings
   cargo test --workspace --locked
   cargo test -p reach-core --locked --no-default-features --lib --test arch_fitness --test code_mode_worker
   REACH_V8_JITLESS=1 cargo test -p reach-core --locked --test code_mode_worker
   node --test scripts/test-ui-logic.mjs scripts/test-helpers.mjs scripts/test-helpers-chaos.mjs
   ```

---

## 3. 全量 Wave 1–3 与“小糖果”路线图总览

### Wave 1：零 Schema 膨胀的硬核稳定、提速与 Shell 小糖果（3 个可并行会话）

| 会话 | 编号 | 特性 | 目标模块 | 独立 Agent 数 |
| --- | --- | --- | --- | :---: |
| **W1-A** | `P0-1` | Antigravity JSON-Escaped Wire Cap (`<= 9,200 B`) 收敛 + 共享 Spill + Markdown Code-Fence 平衡截断 | `code_mode/output/{wire_fence.rs, render.rs}`, `actor/payload.rs` | 8 |
| **W1-A** | `P0-6` | Plain-Object `=== key ===` **失败段优先加权 Water-Filling** + 批内同内容去重 `[same as <key>]` | `code_mode/output/sections.rs` | (同上) |
| **W1-B** | `P0-2` | 外层工具 `_meta["anthropic/alwaysLoad"]=true` + 0-`$defs`/0-`anyOf` 拍平 + 严格 Budget Client 识别 | `operation/mod.rs`, `catalog.rs`, `http/overrides.rs` | 8 |
| **W1-B** | `P0-3` | Antigravity 175s 宿主时限无缝 Yield 兜底 + 同 Principal 双生任务告警 | `http/mcp_handler.rs`, `code_mode/{control.rs, mod.rs}` | (同上) |
| **W1-C** | `P0-4` | Windows `sh` 统一 IOCP + Job Object **150ms 孤儿管道截断** + `PYTHONUNBUFFERED=1` + 忽略 `conhost`/`openconsole` | `windows_pty/{iocp.rs, piped.rs, mod.rs}`, `process/sh/windows.rs`, `Cargo.toml` | 9 |
| **W1-C** | `P0-5` | Node `.cmd` Shim 安全直调 `node.exe` + 冷 PowerShell `[ScriptBlock]::Create` 去 CLIXML + `cmd.exe` 防当前目录劫持 | `windows_pty/node_shim.rs`, `process/mod.rs` | (同上) |
| **W1-C** | `P0-7` | Win32 瞬时共享锁指数退避 (`[10,25,50,100,150]ms`)，不绕过只读与重解析点拒绝 | `changes/{io.rs, locked.rs}` | (同上) |
| **W1-C** | `S1` | 🍬 小糖果 1：`compact: "auto"` 精确读防误伤（`cat`/`diff`/`git diff`/`rg` 跳过 stdout 折叠）+ 零计数/CJK/主流 Linter 错误保底 | `process/sh/compact.rs` | (同上) |
| **W1-C** | `S2` | 🍬 小糖果 2：PowerShell ↔ Bash 方言误写检测与精准自愈提示（如 Bash 写 `Get-ChildItem`、PS 5.1 写 `&&`） | `engine/shell_hints.rs`, `engine/shell.rs` | (同上) |
| **W1-C** | `S3` | 🍬 小糖果 3：10 分钟限频精准可替代命令活体脚标提示 + `rg`/`grep`/`diff` `exit 1` 无 stderr 非失败语义 | `engine/shell_hints.rs`, `engine/shell.rs`, `engine/shell_helpers.rs` | (同上) |
| **W1-C** | `MIT` | 合规致谢：`NOTICE` & `THIRD_PARTY_NOTICES.md` 新增 `QwinkleTee/fastsh` (MIT) 条目 | `NOTICE`, `THIRD_PARTY_NOTICES.md` | (同上) |

### Wave 2：大仓毫秒级搜索、语义蒸馏、流控与非 UTF-8 工程（4 个会话，详见 [wave2-and-wave3-blueprint.md](./wave2-and-wave3-blueprint.md)）
- **W2-A**：`P1-1`（64 MB 16-分片 Saturating-CLOCK 缓存 + `ReadDirectoryChangesW` `DirectoryId`/APC `Ping` + Singleflight）
- **W2-B**：`P1-2`（磁盘持久化零假阴性 Regex-to-Trigram 倒排索引 `REACH_HOME/state/index/` + `line_count` 缓存）
- **W2-C**：`P1-3`（7 类 `DocKind` 结构化摘要 + 纯 Rust 标识符/CJK BM25 `load(key, { query })`）+ `P1-5`（`read` 单文件多区间 `a.rs:1-5,20-40` + 目录级 AST `outline --match`）
- **W2-D**：`P1-4`（`proc_read`/`proc_send` `port:<N>`/`@exit`/正则 + 100ms 行对齐合并 + `stdin_desynced` 断路器）+ `P1-6`（Windows 非 UTF-8 代码页自动检测 + `edit` 无损往返校验）

### Wave 3：产品化增长飞轮与可选冷能力（3 个会话，详见 [wave2-and-wave3-blueprint.md](./wave2-and-wave3-blueprint.md)）
- **W3-A**：`P2-1`（持久化隐私账本 `state/metrics.jsonl` + 6 类行为告警 + Obsidian Prism 省 Token/省钱/省步数面板）+ `P2-4`（`MemoryWatch` 进程内 OOM 看门狗）
- **W3-B**：`P2-2`（`reach install [--client ...] [--with-rules] [--dry-run]` 声明式多客户端配置器 + 显式 opt-in 本地 Hook + `reach diag --bench` 1 秒基准器）
- **W3-C（可选）**：`P2-3`（冷工具 `tools.fetch`，严格需显式授予 `net` scope，0 热 Prompt 字节成本，SSRF `LoopbackOnly`/`Strict` + 1h 缓存 + BM25 钻取）

---

## 4. Wave 1 零文件冲突校验与合并策略

Wave 1 三个会话（**W1-A / W1-B / W1-C**）的生产与测试文件归属**100% 互斥**：

| 共享风险点 | 唯一归属会话 | 说明 |
| --- | --- | --- |
| `crates/reach-core/Cargo.toml` | 仅 **W1-C** | 仅向现有 `windows-sys` 追加 `"Win32_System_IO"` |
| `NOTICE` / `THIRD_PARTY_NOTICES.md` | 仅 **W1-C** | 集中写入 `QwinkleTee/fastsh` (MIT) 声明，避免三方冲突 |
| `code_mode/output/*` + `actor/payload.rs` | 仅 **W1-A** | 输出渲染与预算管线完全独立 |
| `operation/mod.rs` + `catalog.rs` + `http/*` + `code_mode/control.rs` | 仅 **W1-B** | MCP 外层契约与宿主超时管线完全独立 |
| `windows_pty/*` + `process/*` + `engine/shell*` + `changes/*` | 仅 **W1-C** | Windows 执行引擎、文件锁与 Shell 小糖果完全独立 |

**推荐合入顺序**：三路可同时基于同一 `main` 分支拉出 `feat/w1-a-output-wire`、`feat/w1-b-mcp-deadline`、`feat/w1-c-win-runtime` **完全并行施工**；合入时按 `W1-A → W1-B → W1-C` 顺序 rebase/merge（预期零代码冲突，仅在最终合入后于 `main` 跑一次全量回归即可，并检查 W1-A 的 `wire_cap` 与 W1-B 的 `is_antigravity` 宿主识别是否需要 5 行联动接线）。

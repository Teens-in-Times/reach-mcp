# Reach MCP × `fastsh` 特性蒸馏总计划（Wave 1–3 + Shell 小糖果）

> **目标**：在不破坏 Reach MCP 核心护城河（V8 Async JS Code Mode、零信任远程隧道 `reach-connect`/`reach-relay`、多 Principal 权限与 Write-Only 脱敏、Journal 事务回滚、Tier-3 Dedent `edit`、真 ConPTY、`tree-sitter` AST）的前提下，通过 3 个 Wave 系统蒸馏 [`QwinkleTee/fastsh`](https://github.com/QwinkleTee/fastsh)（`v2.0.3`，MIT）最具含金量的底层工程实现，将**真实源码级算法、精确常量、数据结构、Win32 FFI 细节与边界陷阱**全部固化在仓库规格文档中，避免云端施工代理“闭门从头造轮子”。

---

## 1. 目录索引与进度

| 文档 | 内容 | 状态 |
| --- | --- | --- |
| [README.md](./README.md) | 总路线图、施工协作协议（Carbon 主会话编码 + 轻量多子 Agent 专项只读 Review）、硬门禁与合并顺序 | 最新 |
| [wave1-session-a-output-wire.md](./wave1-session-a-output-wire.md) | **Wave 1 / W1-A**：Wire Cap `9,200 B` 收敛 + Code-Fence 保护 + 失败优先 Water-Filling + 批内去重 | ✅ 已合入 `main` (`eaac91d`) |
| [wave1-session-b-mcp-deadline.md](./wave1-session-b-mcp-deadline.md) | **Wave 1 / W1-B**：`_meta["anthropic/alwaysLoad"]` + 0-`$defs` 拍平 + Antigravity 175s 无缝让出 + 双生任务提示 | ✅ 已合入 `main` (`eaac91d`) |
| [wave1-session-c-win-runtime-sweeteners.md](./wave1-session-c-win-runtime-sweeteners.md) | **Wave 1 / W1-C**：Windows IOCP 150ms 孤儿管道 + Node `.cmd` 直调 + 无 CLIXML PS 引导 + Win32 锁退避 + Shell 三颗小糖果 + MIT 致谢 | ✅ 已合入 `main` (`eaac91d`) |
| [wave2-and-wave3-blueprint.md](./wave2-and-wave3-blueprint.md) | **Wave 2 & Wave 3 总蓝图**：完整 `fastsh → Reach` 机制对照表、文件互斥边界与发射顺序 | 🔥 Wave 2 施工中 |
| [wave2-session-a-workspace-cache.md](./wave2-session-a-workspace-cache.md) | **Wave 2 / W2-A (`P1-1`) 深度实现规格**：64 MiB 16-分片 Saturating-CLOCK + `ReadDirectoryChangesW` `DirectoryId`/APC `Ping` + Singleflight（源自 `workspace_cache.rs`） | 🔥 Batch 1（并行） |
| [wave2-session-b-trigram-index.md](./wave2-session-b-trigram-index.md) | **Wave 2 / W2-B (`P1-2`) 深度实现规格**：零假阴性 Regex-to-Trigram 编译器 + delta-LEB128 倒排 + `.ridx` 磁盘持久化与增量复用（源自 `trigram_index.rs`） | ⏳ Batch 2（W2-A 合入后） |
| [wave2-session-c-digest-bm25-read.md](./wave2-session-c-digest-bm25-read.md) | **Wave 2 / W2-C (`P1-3` + `P1-5`) 深度实现规格**：7 类 `DocKind` 单遍分类 + 稀疏 BM25 + `settle_fence_bounds` + 多区间 `read` 与目录 AST 大纲（源自 `digest.rs` + `builtins_code.rs`） | 🔥 Batch 1（并行） |
| [wave2-session-d-terminal-encoding.md](./wave2-session-d-terminal-encoding.md) | **Wave 2 / W2-D (`P1-4` + `P1-6`) 深度实现规格**：`port:<N>`/`@exit`/多行正则窗口 + `100ms LINE_GRACE` + Win32 重叠 stdin 断路器 + 非 UTF-8 无损编码往返（源自 `session.rs` + `runner_win.rs` + `encoding.rs`） | 🔥 Batch 1（并行） |
| [wave3-detailed-specs.md](./wave3-detailed-specs.md) | **Wave 3 (`W3-A` / `W3-B` / `W3-C`) 深度实现规格**：`metrics.jsonl` 隐私账本 + 6 类告警 + `MODEL_PRICES` 省钱估算 + `MemoryWatch` + 声明式多客户端 JSONC/TOML 无损安装器 + 1s `diag --bench` + SSRF/HTML 蒸馏 `tools.fetch`（源自 `metrics.rs` / `memory.rs` / `agents.rs` / `install.rs` / `session.rs` / `web.rs`） | 📋 Wave 3 待发 |

---

## 2. 云端多 Agent 四阶段施工协议（Wave 2 & Wave 3 升级版）

因云端主会话可稳定使用最强主力模型（Carbon），而子 Agent 可能分配较轻量模型，Wave 2 及后续统一采用 **“主会话亲自编码/甄别/修复 + 并发全新子 Agent 专项只读 Review”** 的四阶段闭环（单会话硬上限 `<= 10` 个不同子 Agent，**严禁跨轮复用、严禁子 Agent 改写任何代码文件**）：

```mermaid
flowchart LR
    P1["Phase 1: 主会话亲自施工<br/>（读规格 + 设计 + 全量编码与初测<br/>0 Builder 子 Agent）"]
    P2["Phase 2: 第 1 轮并行只读 Review<br/>4 名全新专项 Reviewer<br/>（窄维度清单 + file:line 证据）"]
    P3["Phase 3: 主会话甄别与亲自修复<br/>（剔除轻量模型误报<br/>全量修真问题 + 补回归测试）"]
    P4["Phase 4: 第 2 轮全新全量终审<br/>4 名全新 Final Auditor<br/>（修复闭环 + 全量 Diff + 7 门禁）"]
    P1 --> P2 --> P3 --> P4
```

| 阶段 | 执行者 | 独立子 Agent 数 | 职责与铁律 |
| --- | --- | :---: | --- |
| **Phase 1** | 主会话（Carbon） | `0` | 读规格文档与目标源码，亲自完成全部架构、生产代码、单测/集成测试编写与自检 |
| **Phase 2** | `Reviewer-1 ~ 4`（只读） | `4` | 4 个互斥窄领域清单（架构门禁 / 核心算法与平台 FFI / 安全与对抗边界 / 测试缺口），每条发现必带 `Severity | file:line | 复现路径` |
| **Phase 3** | 主会话（Carbon） | `0` | 逐条验证 4 份报告（过滤误报并写明理由），亲自修复所有真问题并补齐回归测试 |
| **Phase 4** | `Final-Auditor-1 ~ 4`（只读） | `4` | **绝不复用 Phase 2**；核对修复闭环、全量 `git diff`、二次对抗边界、独立跑完 7 条门禁命令 |
| **应急预留** | `Auditor-5 ~ 6`（仅阻塞时） | `0..=2` | 若 Phase 4 发现 P0/P1，主会话修复后再派全新子 Agent 复验；总计严格 `<= 10` |

---

## 3. 所有会话通用硬门禁（以 `origin/main` 最新 `AGENTS.md` / `arch_fitness.rs` 为准）

1. **1,200 行红线（`PROD_LINE_BUDGET = 1200`）**：所有生产 `.rs` 文件（`#[cfg(test)] mod` 之前）及 `code_mode/js/*.js` 严格 `<= 1,200` 行（建议单文件保持 400–900 行，结构清晰、不过度碎拆）。
2. **零生产 `.unwrap()`**：所有非测试 `.rs` 代码禁用 `.unwrap()` / `.unwrap_unchecked(`。
3. **严格 DAG 与依赖禁令**：
   - `reach-core` 单向 DAG：`T0` (`error`/`util`/`sleep` → `types`/`image`/`media`/`transfer` → `operation`/`outline`/`windows_pty`) → `T1` (`auth` → `audit`/`config`/`policy` → `changes`/`ops`) → `T2` (`files`/`patch` → `context`/`journal` → `jobs` → `process`/`terminal_output` → `terminal`) → `T3` (`results` → `format` → `code_mode` → `catalog` → `normalize` → `engine`) → `T4` (`http`/`admin`) → `main`/`cli`。
   - **关键红线**：T1 `changes` 绝不可反向依赖 T2 `files`；`reach-connect` 严禁被污染。
4. **Prompt 预算红线**：`Unified (*) <= 6,800 B`、`Split (*) <= 7,800 B`；外层 Tool JSON Schema 跨轮保持静态。
5. **合规致谢防冲突**：并行会话仅在借鉴了 `fastsh` 实现的新建/核心源码文件顶部写 `// Adapted in part from QwinkleTee/fastsh (MIT License)`，**不在并行分支里修改 `THIRD_PARTY_NOTICES.md` 或 `AGENTS.md`**，待合并阶段统一汇总。
6. **强制 7 项验证命令**（Windows 跑完整 PTY 前先执行 `scripts/prepare-windows-runtime.ps1`）：
   ```powershell
   cargo fmt --check
   cargo clippy --workspace --locked --all-targets -- -D warnings
   cargo clippy -p reach-core --locked --no-default-features --all-targets -- -D warnings
   cargo test --workspace --locked
   cargo test -p reach-core --locked --no-default-features --lib --test arch_fitness --test code_mode_worker
   REACH_V8_JITLESS=1 cargo test -p reach-core --locked --test code_mode_worker
   node --test scripts/test-ui-logic.mjs scripts/test-helpers.mjs scripts/test-helpers-chaos.mjs
   ```

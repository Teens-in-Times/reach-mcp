# Wave 2 & Wave 3 工程总蓝图（`fastsh v2.0.3` 源码级蒸馏对照）

> 本文档汇总 **Wave 2（`P1-1` ~ `P1-6`）** 与 **Wave 3（`P2-1` ~ `P2-4`）** 的全局拆包、零文件冲突矩阵与 `fastsh` 源码级实现对照索引。**每个会话的完整数据结构、精确常量、状态机、二进制格式、Win32 FFI 序列、算法公式与边界守卫均已拆入对应的深度实现规格文档**，云端施工会话可直接照图落地，无需凭空重造轮子。

---

## 一、Wave 2：大仓毫秒级搜索、语义蒸馏、流控与非 UTF-8 工程（4 个云端会话）

### 1.1 会话拆分与发射顺序

| 批次 | 会话 | 目标特性 | `fastsh` 参考源码 | Reach 深度实现规格 |
| --- | --- | --- | --- | --- |
| **Batch 1（立刻并行）** | **W2-A** | `P1-1` 64 MiB 16-分片 Saturating-CLOCK 缓存 + `ReadDirectoryChangesW` + Singleflight | `src/workspace_cache.rs` | [wave2-session-a-workspace-cache.md](./wave2-session-a-workspace-cache.md) |
| **Batch 1（立刻并行）** | **W2-C** | `P1-3` 7 类 `DocKind` 单遍蒸馏 + 纯 Rust BM25 `load(query)` + `P1-5` 多区间 `read` 与目录 AST 大纲 | `src/digest.rs`, `src/builtins_code.rs` | [wave2-session-c-digest-bm25-read.md](./wave2-session-c-digest-bm25-read.md) |
| **Batch 1（立刻并行）** | **W2-D** | `P1-4` 终端 `wait_for`(`port:`/`@exit`/`/regex/`) + `100ms LINE_GRACE` + Win32 重叠 stdin 断路器 + `P1-6` 非 UTF-8 无损编码 | `src/session.rs`, `src/runner_win.rs`, `src/encoding.rs` | [wave2-session-d-terminal-encoding.md](./wave2-session-d-terminal-encoding.md) |
| **Batch 2（W2-A 合入后）** | **W2-B** | `P1-2` 磁盘持久化零假阴性 Regex-to-Trigram 倒排索引 + 增量复用 | `src/trigram_index.rs`, `src/workspace_cache.rs` | [wave2-session-b-trigram-index.md](./wave2-session-b-trigram-index.md) |

### 1.2 Wave 2 Batch 1 零文件冲突所有权矩阵

Batch 1 三路（**W2-A / W2-C / W2-D**）在同一 `main` 基线上**文件归属 100% 互斥**：

| 目录 / 文件域 | W2-A（缓存+监听） | W2-C（蒸馏+BM25+多区间读） | W2-D（终端+编码） |
| --- | --- | --- | --- |
| `crates/reach-core/Cargo.toml` & `Cargo.lock` | 禁改（`windows-sys` 特性已全） | 禁改（纯 Rust 零新依赖） | 优先零新依赖；仅必要时改 `reach-core` |
| `src/util.rs`, `src/util/encoding.rs` (NEW) | 禁改 | 禁改 | **独占** |
| `src/operation/args.rs` | 禁改 | **独占** | 禁改 |
| `src/files/cache/**` | **独占**（新建 `workspace/**`） | 禁改 | 禁改 |
| `src/files/read/{path_spec,views,dir,dispatch,formatter}.rs` | 禁改 | **独占** | 禁改 |
| `src/files/read/{snapshot_read,large_stream}.rs` | 禁改 | 禁改 | **独占**（保持原公共签名兼容） |
| `src/files/edit/**` | 禁改 | 禁改 | **独占** |
| `src/files/search/{mod.rs, grep/engine.rs, grep/visit.rs}` | **独占** | 禁改 | 禁改 |
| `src/files/search/grep/scan.rs` | 禁改 | 禁改 | **独占** |
| `src/terminal/**` | 禁改 | 禁改 | **独占** |
| `src/code_mode/**` | 禁改 | **独占**（新建 `output/digest/**`） | 禁改 |
| `src/engine/**` | **独占**（`Hand.workspace_cache` + 失效钩子） | 禁改 | 禁改 |
| `src/changes/**` | **全员禁改**（T1 不可依赖 T2） | **全员禁改** | **全员禁改** |
| `crates/reach-core/tests/w2_*.rs` | `w2_workspace_cache.rs` | `w2_digest_read_tests.rs` | `w2_terminal_encoding.rs` |
| `THIRD_PARTY_NOTICES.md` / `AGENTS.md` | 合并时统一更新 | 合并时统一更新 | 合并时统一更新 |

### 1.3 Wave 2 四路核心技术精要（速查）

- **W2-A（`P1-1`，详见 [wave2-session-a-workspace-cache.md](./wave2-session-a-workspace-cache.md)）**：
  - `16` 个 `#[repr(align(64))]` 分片、`64 MiB` 总预算、`512 KiB` 单文件上限、`MAX_CLOCK_REF = 3` Saturating-CLOCK、`256 B` 二进制 Sentinel、`FNV-1a mixed` 分片哈希。
  - `DirectoryId(VolumeSerialNumber, u128)`（`GetFileInformationByHandleEx(FileIdInfo)`）防目录改名/Junction 偷换；**APC `Ping` 屏障**（5ms 上限 + `rearming` 双检查括号 + 2 次 `WaitForSingleObject(io_event, 0)` 给内核 APC 调度窗口）；`OverlappedIoGuard`（`CancelIoEx` + 同步 `GetOverlappedResult(..., TRUE)` 防 UAF）+ `WatcherExitGuard`；过滤 NTFS 良性目录 `mtime` flush；检测 `.gitignore`/`.ignore`/`.git/info/exclude` 与 `outside_ignore_sigs`；检测 `nNumberOfLinks > 1` 硬链接与 `FILE_CS_FLAG_CASE_SENSITIVE_DIR` 大小写敏感目录。
  - Reach 适配要点：**严禁进程级全局可变缓存**——`WorkspaceCache` 挂在 `Hand`（`engine/mod.rs`）上，T3 `engine/files/*` 与 `engine/recover.rs` 在 `changes::execute` 完成后触发失效（死守 T1→T2 DAG）。

- **W2-B（`P1-2`，详见 [wave2-session-b-trigram-index.md](./wave2-session-b-trigram-index.md)）**：
  - 复用 `16,384` 槽开放寻址 `TrigramScratch`（`u16` 代际戳 O(1) 重置 + 黄金比例乘哈希 `(tri * 0x9E37_79B1) >> 18`），不跨 `\r`/`\n` 提取 ASCII-lowercased trigrams。
  - **零假阴性守卫**：二进制、UTF-16 BOM、非 UTF-8、`> 512 KiB`、`> 8,192` distinct trigrams、含 Rust regex 折叠陷阱 `U+017F`（`0xC5 0xBF`）或 `U+212A`（`0xE2 0x84 0xAA`）、大小写冲突路径全部归入 `always_scan`。
  - Sound Regex-to-Trigram 编译器（`ExprVal::{ExactLit, Query, Wildcard}`）：`X+`/`X{m,n}`（`m>=1`）首尾保邻接技巧、叠加量词 `z{2}{0}`、`(?i)` 跨 `|` 继承、smart-case regex 保守 `ci=true`、`(?x)` 立即 fail-open、`[:name:]` POSIX vs 嵌套 `[.`/`[=` 精准区分。
  - Delta-LEB128 倒排表 + 256 桶 `prefix_offsets[257]` + 按 `doc_freq` 升序原地求交；`REACH_HOME/state/index/<sha256_32>.ridx`（112B 头 + SHA-256 + 并行 posting 全量语义校验 + `64 MiB` 单库 / `256 MiB → 192 MiB` LRU GC + 1:1 零重建快速复用 + `SharedDirMetaCache` `(ChangeTime, FileId)` 批量读取）。

- **W2-C（`P1-3` + `P1-5`，详见 [wave2-session-c-digest-bm25-read.md](./wave2-session-c-digest-bm25-read.md)）**：
  - 单遍 `DocProfile::analyze` 分类 7 类 `DocKind`（`Json | Table | BuildLog | Markdown | Code | Diff | Flat`），内置 `is_source_comment_line` 防代码注释误判为 BuildLog、8 个 Markdown 样板节压制、`CachedStructure::applies_to` 字节与字符边界防 panic 校验。
  - 纯 Rust 稀疏 query-only BM25（`k1 = 1.2`, `b = 0.75`, `idf.max(0.1)`，面包屑 `tf += 2.5`，精确短语 `+2.0`，样板节 `* 0.65`，`camelCase`/`snake_case`/数字拆词 + CJK 1/2-gram + 30 停用词），`centered_snippet_with_bounds`（`+3`/`+5`/±3 行滑窗 + 段落扩展）+ `settle_fence_bounds`（`FENCE_CLOSE_SLACK = 1_500 B`，绝不截断未闭合围栏）。
  - `read` 多区间解析 `parse_slice_spec`（`rfind(':')` 兼容 Windows `C:\...` 盘符、逗号多段排序合并、单次读盘 + 写入 `SnapshotCache` 供后续 `edit` OCC）+ 目录级真 Tree-sitter AST `outline --match`（代码目录自动压制 Markdown 标题噪音，无 `ast` 特性优雅降级）。

- **W2-D（`P1-4` + `P1-6`，详见 [wave2-session-d-terminal-encoding.md](./wave2-session-d-terminal-encoding.md)）**：
  - `wait_for` 复用现有字符串参数：`port:<1..=65535>`（启动前端口占用预检 + 双栈 `127.0.0.1`/`[::1]` 10ms 探测 + 25ms 轮询 + 探测前退出检查防 `EADDRINUSE` 误命中）、`@exit`（全进程与双管 EOF）、`/regex/`（`multi_line(true)` + `crlf(true)` + `line_terminator(None)` + 2 MiB DFA 限制 + 2 KiB 单行 / 16 KiB 多行重叠窗 + `\r\n` 不劈裂 + `prev_byte` `^` 守卫 + `strip_ansi_with_offset` + `regex_matches_with_min_pos` 精确排除写前旧输出）。
  - 非 PTY `100ms LINE_GRACE` 行完整性对齐状态机（`open_line` + `held` 64 KiB 溢出阀 + 末尾不完整 UTF-8 标量扣留 `drainable_len`）；Windows 8 KiB 分块重叠 stdin 写（`10s STDIN_STALL_MS` + `CancelIoEx` + 必跑 `GetOverlappedResult(..., TRUE)` 防 UAF + `stdin_desynced` 断路器绝不关句柄发 EOF）。
  - 非 UTF-8 无损编码引擎：UTF-8 零拷贝快路径、UTF-16LE/BE BOM（含空体与无 NUL 汉字体精确判定）、Windows 16 种代码页映射 + `GetConsoleOutputCP → GetOEMCP → CJK GetACP` 优先级、`FALLBACK_PROBE_BYTES = 64 KiB`、`verify_lossless_source_roundtrip`（`edit` 写前字节级无损往返校验 + 原编码原 BOM 回写 + `!can_read` 脱敏）、`grep/scan.rs` 编码回落与 lossy 告警。

---

## 二、Wave 3：产品化增长飞轮与可选冷能力（3 个云端会话）

> **Wave 3 全部 3 个会话的源码级详细数据结构、阈值表、JSONC/TOML 无损修补器、SSRF 全段 IPv4/IPv6 黑名单与 HTML 蒸馏器规格均完整写入 [wave3-detailed-specs.md](./wave3-detailed-specs.md)**。

| 会话 | 目标特性 | `fastsh` 参考源码 | Reach 目标落点 |
| --- | --- | --- | --- |
| **W3-A** | `P2-1` 持久化隐私账本 `state/metrics.jsonl` + 6 类行为诊断告警 + `MODEL_PRICES` 透明省钱面板 + `P2-4` `MemoryWatch` 进程内 OOM 看门狗 | `src/metrics.rs`, `src/memory.rs`, `src/ui.rs` | T0 `util/memory.rs`、T1 `audit/{telemetry.rs, ledger.rs}`、T4 `admin/metrics.rs`、`web/` Control Center |
| **W3-B** | `P2-2` `reach install` 声明式多客户端无损配置器（JSONC/TOML 保注释 + `.reach.bak` + `--dry-run` + opt-in Hook）+ `reach diag --bench [--json]` 1s 基准器 | `src/agents.rs`, `src/install.rs`, `src/session.rs` (`run_doctor`) | Bin `cli/client_install/**`、`cli/status.rs`（Reach 写入 Streamable HTTP URL + Bearer Token，Hook 默认关闭） |
| **W3-C（可选）** | `P2-3` 冷工具 `tools.fetch`（独立 `net` scope + 可选 `web-fetch` feature + 0 热 Prompt 增量 + 路由优先 SSRF 防护 + 1h 双层缓存 + `ETag 304` + BM25 钻取） | `src/web.rs`, `src/digest.rs` | T2/T3 `net_fetch/**`（复用 W2-C `DocProfile` + `BM25` + `CachedStructure`，绝不污染 `reach-connect`） |

# Wave 2 & Wave 3 工程蓝图（Wave 1 合并后展开施工）

> 本文档固化 **Wave 2（P1-1 ~ P1-7 核心性能/语义/流控/编码跃升）** 与 **Wave 3（P2-1 ~ P2-4 产品化飞轮与可选冷能力）** 的架构设计、目标模块、硬门禁要求与云端会话拆包方案。待 Wave 1 三路 PR 合入 `main` 后，可按本蓝图直接生成与 Wave 1 同格式的独立会话 Spec 开工。

---

## Wave 2：大仓毫秒级搜索、语义蒸馏、流控与非 UTF-8 工程（4 个云端会话）

### 会话 W2-A（`P1-1`）：64 MB 16-分片 Saturating-CLOCK 缓存 + `ReadDirectoryChangesW` 监听 + Singleflight
- **目标**：解决 Reach 当前每次 `tools.glob` / `tools.grep` 都重新遍历磁盘与反复 `open()` 文件的性能短板（现有 `files/cache/sharded.rs` 仅 8 MB / 64 条目用于 OCC）。
- **核心架构**（T2 新建 `crates/reach-core/src/files/cache/workspace/`，严守单文件 `<= 700` 行）：
  - `clock_lru.rs`：16 个 `#[repr(align(64))]` 分片，总上限 64 MB，单文件上限 512 KiB，Saturating-CLOCK（`ref_count: 0..=3` 抗全仓冷扫击穿），二进制文件 256 B Sentinel 占位。
  - `tree.rs`：工作区目录树缓存 + `TreeBuildGuard` Singleflight（同一目录并发 `glob`/`grep` 只走树一次）。
  - `watcher_win.rs` & `watcher_unix.rs`：
    - Windows 采用重叠 `ReadDirectoryChangesW` + `DirectoryId(VolumeSerialNumber, 128-bit FileId)` 防目录改名/Junction 偷换 + **APC `Ping` 屏障**（最多 5ms 确认内核变更全部失效完毕再信零系统调用命中）；
    - 非 Windows 平台先采用 mtime+size 验证回退（或轻量 `mtime` 校验）保证跨平台编译通过。
  - **失效闭环**：`changes::execute` 所有写/删/改/回滚操作自动触发对应路径失效；支持 `REACH_NO_WORKSPACE_CACHE=1` 紧急开关。
- **规划 Agent 分配**：8 名独立 Agent（2 Builder + 2 Reviewer + 2 Fixer + 2 Final Auditor）。

### 会话 W2-B（`P1-2`）：磁盘持久化零假阴性 Regex-to-Trigram 倒排索引
- **依赖**：在 **W2-A** 合入后启动（挂在 `TreeRecord` 之上）。
- **核心架构**（T2 新建 `crates/reach-core/src/files/search/trigram/`）：
  - `extract.rs`：复用开放寻址 `TrigramScratch`（代际戳 O(1) 重置）；精准提取 `line_count`、`is_binary`、`mtime_ns`、`file_id`；**零假阴性红线**——二进制、UTF-16 BOM、非 UTF-8、超 512 KiB、超 8,192 trigrams、含 Rust regex 折叠陷阱 `U+017F` / `U+212A` 的文件统一标记 `ALWAYS_SCAN`。
  - `query.rs`：Sound Regex-to-Trigram 布尔编译器（支持字面量、`|`、`(...)`、`X+`、`X{m,n}`、`(?i)` 编译为 `TrigramQuery::{All, Trigrams, And, Or}`）。
  - `disk.rs`：持久化至 `REACH_HOME/state/index/*.ridx`（单库 `<= 64 MB`，总目录 `<= 256 MB` 自动 GC，加载时全量校验 posting 偏移与长度防损坏崩溃）。
  - 接入 `files/search/grep/visit.rs` 与目录级 `outline` 候选集剪枝。
- **规划 Agent 分配**：8 名独立 Agent（重点由独立 Reviewer 对抗测试“零假阴性”——随机 regex 与普通全量 `grep` 逐文件比对 100% 一致）。

### 会话 W2-C（`P1-3` + `P1-5`）：Spill 智能语义蒸馏 + 纯 Rust BM25 + 多区间读与目录大纲
- **可与 W2-A 并行启动！**（模块基本互斥）
- **核心架构**：
  1. **`P1-3` 智能摘要 + BM25（T3 新建 `code_mode/output/digest/` + 扩展 `spill_query.rs`）**：
     - `profile.rs`：单遍分类 7 类 `DocKind`（`Json | Table | BuildLog | Markdown | Code | Diff | Flat`），对超大非 sectioned 输出生成带 `L行号` 结构地图（Markdown 抑制 `Trait Implementations`/`References`/`See Also` 样板节）。
     - `bm25.rs`：纯 Rust 标识符感知（`camelCase`/`snake_case` 拆词）+ CJK 1/2-gram BM25 检索引擎 + 段落居中 + `settle_fence_bounds` 围栏完整窗口。
     - 扩展 `load(key, opts)` 支持 `query?: string`（同步更新 `code_mode/runtime/load_opts.rs` 与 `wire_ts_contract_tests.rs`，严守外层 Prompt 预算）。
  2. **`P1-5` `read` 多区间与目录级 AST `outline`（T2 `files/read/{path_spec.rs, views.rs}`）**：
     - `path_spec.rs` 支持 `file.rs:1-20,80-120,200-220`（自动排序合并重叠区间，单次文件读取完成）；
     - `tools.read("src", { outline: true, match?: "fn run_" })` 支持对目录树运行 Reach 真 Tree-sitter AST 大纲过滤（代码目录自动压制 Markdown 标题噪音，显式传入 `.md` 或纯文档目录仍大纲化 Markdown）。
- **规划 Agent 分配**：8 名独立 Agent（2 Builder + 2 Reviewer + 2 Fixer + 2 Final Auditor）。

### 会话 W2-D（`P1-4` + `P1-6`）：终端流控强化 + Windows 非 UTF-8 无损编码引擎
- **可与 W2-A / W2-C 并行启动！**（触碰 `terminal/` + `util/encoding.rs` + `files/{read,edit}`）
- **核心架构**：
  1. **`P1-4` 终端/会话流控（T2 `terminal/session/`）**：
     - `ops/wait.rs`：`wait_for` 支持 `port:<N>`（TCP `127.0.0.1` / `[::1]` 就绪探测）、`@exit`（全进程树退出）以及正则等待（`wait_regex: true` 或 `/pattern/`，16 KiB 多行重叠扫描窗口 + 预写旧标记排除）；
     - `session/state.rs`：非 PTY 管道流合并加入 `100ms LINE_GRACE` 行完整性对齐（防 stdout/stderr 串行污染）；
     - `ops/send.rs`：Windows 重叠非阻塞写 stdin + 10s 卡死超时 + `stdin_desynced` 断路器（绝不发 EOF 误执行半截命令，明示已确认字节数）。
  2. **`P1-6` Windows 非 UTF-8 编码引擎（T0 新建 `util/encoding.rs`，按需引入 `encoding_rs = "0.8"`）**：
     - UTF-8 零拷贝快路径；非 UTF-8 自动探测 UTF-16LE/BE BOM 及 Windows `GetConsoleOutputCP`/`GetOEMCP`/CJK `GetACP`（CP936/CP932/CP949/CP950/54936/IBM866）；
     - `files/edit` 修改非 UTF-8 文件前强制执行 `verify_lossless_source_roundtrip`，编辑后按原编码与原 BOM 无损回写，绝不静默毁损遗留 GBK/Shift-JIS/UTF-16 文件！
     - `files/search/grep` 在 UTF-8 探测失败时可选回落编码解码，并报告 lossy 替换告警。
- **规划 Agent 分配**：8 名独立 Agent（含 ConPTY / 编码往返 / 契约测试全检）。

---

## Wave 3：产品化增长飞轮与可选冷能力（3 个云端会话）

### 会话 W3-A（`P2-1` + `P2-4`）：持久化行为账本、6 类诊断告警、省钱面板与 OOM 看门狗
- **范围**：
  - `audit/telemetry.rs` + `audit/ledger.rs`（NEW, T1）：隐私安全落盘 `REACH_HOME/state/metrics.jsonl`（8 MB 自动轮转保留 2,000 行，绝不存路径/参数/原始内容，仅存 FNV-1a `op_sig`、客户端、计数与耗时）。
  - 6 类自动诊断告警：`failure_loop`（5m 内同 `op_sig` >= 3 次失败）、`host_deadline_risk`（180s 风险）、`host_spill_risk`（Antigravity > 10KB）、`output_cut`（高频截断）、`external_drag`（可替代开壳拖累）、`configured_idle`。
  - **省 Token / 省步数 / 省钱透明估算器**：利用 Reach 独有的 `steps_saved = inner_ops_total - cells_total` + `bytes_saved`，公开 `MODEL_PRICES` 计算公式接入 `admin/metrics.rs` 与 `web/` Obsidian Prism Control Center。
  - `util/memory.rs`（NEW, T0）：`MemoryWatch`（Windows `K32GetProcessMemoryInfo` + `GlobalMemoryStatusEx`，每 32 MiB 采样一次），保护大正则/大缓存/大 Spill 查询不 OOM 拖垮常驻服务。

### 会话 W3-B（`P2-2`）：`reach install` 多客户端一键配置器 + `reach diag --bench`
- **范围**：
  - `cli/client_install/`（NEW, Bin）：声明式客户端注册表（Antigravity Dual 路径、Claude Code、Claude Desktop、Cursor、Windsurf、Codex CLI TOML、OpenCode JSONC、Copilot CLI 等），支持：
    - `--dry-run` 预览、`--only <id,...>`、`--with-rules`、`--uninstall`；
    - 保留 JSONC 注释与无关字段、自动生成 `.reach.bak` 备份；
    - 自动写入 Streamable HTTP URL + Bearer Token（或提示生成短期/长期 Token）；
    - **产品决策遵循**：强拦截 `PreToolUse` Hook **默认关闭**，仅作为本地 Code Mode 的显式 `--with-hooks` opt-in，绝不误伤 Remote Mode 用户。
  - `cli/status.rs` 扩展 `reach diag --bench [--json]`：1 秒内自测 V8 Worker 冷/热延迟、暖 `PwshPool` vs 冷 `powershell.exe` 延迟、工作区缓存搜索延迟与磁盘卷类型。

### 会话 W3-C（`P2-3`，可选独立决策项）：冷工具 `tools.fetch`（智能网页蒸馏）
- **定位**：严格**冷工具** + 独立 **`net` scope**（默认不授予、不占热 Prompt 预算 1 字节！），且严禁污染 `reach-connect` 依赖。
- **架构要点**：
  - 仅在 `reach-core` 增加独立可选 feature（如 `web-fetch`），使用纯 Rust TLS（保持 `rustls` + `ring`，不引入 `native-tls`）；
  - 复用 `W2-C` 已建好的 `DocProfile` + `BM25` 蒸馏引擎，提供 1 小时 `REACH_HOME/state/web-cache/` 磁盘缓存 + `ETag 304` + `--query`/`--section`/`--find`/`--lines` 二段钻取；
  - 严格 `LoopbackOnly`（直连）vs `Strict`（跨源重定向禁止 loopback + IMDS `169.254.169.254`/RFC1918/CGNAT/link-local/fail-closed DNS）SSRF 防护 + 显式 `REACH_SSRF_ALLOW_CIDRS` 与 WinINET 代理支持；
  - 必须配备完整 HTTP/SSRF 集成测试。

# Wave 3 深度实现规格（`W3-A` 账本/省钱/OOM · `W3-B` 客户端配置器/基准器 · `W3-C` 可选 `tools.fetch`）

> **源码出处**：蒸馏自 `QwinkleTee/fastsh` (`v2.0.3`, MIT) `src/metrics.rs`（7,334 行）、`src/memory.rs`（96 行）、`src/agents.rs`（1,801 行）、`src/install.rs`（12,066 行）、`src/session.rs`（`run_doctor`）与 `src/web.rs`（6,620 行）。
> 本文档将 `fastsh` 经过长期实战沉淀下来的**数据模型、精确阈值、算法细节、安全防御与解析状态机**完整落盘，供 Wave 3 三个云端会话直接对照 Reach 架构落地。

---

## 一、会话 W3-A（`P2-1` 持久化隐私账本 + 6 类诊断告警 + 省钱面板 + `P2-4` OOM 看门狗）

### 1.1 `P2-1` 持久化隐私账本（T1 `audit/ledger.rs` + `audit/telemetry.rs`，源自 `fastsh/src/metrics.rs`）

#### 精确常量与并发落盘
```rust
const SCHEMA_VERSION: u8 = 1;
const MAX_LEDGER_BYTES: u64 = 8 * 1024 * 1024;    // 8 MiB 自动轮转阈值
const ROTATE_KEEP_LINES: usize = 2_000;           // 轮转后保留最新 2,000 行
const METRICS_QUEUE_CAPACITY: usize = 256;        // 内存有界队列（满时丢弃，绝不阻塞热路径）
const METRICS_FLUSH_BATCH_LIMIT: usize = 64;      // 每次批量合并写盘上限 64 条
const LEDGER_LOCK_TIMEOUT_MS: u64 = 200;          // 跨进程文件锁超时（2→4→8→10ms 退避）
const ROTATE_CHECK_STRIDE: u64 = 64;              // 每跨 64 条事件检查一次文件体积（crosses_rotate_boundary）
```
- **落盘路径**：`REACH_HOME/state/metrics.jsonl`（锁文件 `metrics.jsonl.lock`）。
- **跨进程排他锁**：Windows 使用 `LockFileEx(LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY)`（`Drop` 时 `UnlockFileEx`），指数退避 `2ms → 4ms → 8ms → 10ms` 直到 200ms 超时；非 Windows 使用 `flock` 或原子追加。
- **隐私红线（绝不存路径、参数、代码、输出正文）**：
  - `project` 仅存工作目录基名或脱敏短标签；
  - `ops` 仅存白名单工具/动词名（如 `read`, `grep`, `edit`, `shell`, `cargo`, `git`）；
  - `op_sig` 存规范化操作序列的 FNV-1a 短哈希（仅用于重试死循环聚合）；
  - `ext.repl: BTreeMap<String, u32>` 仅存白名单 `"<外部命令>:<Reach内置替代>"`（例如 `"curl:fetch"`、`"where:which"`、`"rg:tools.grep"`），绝不存参数或 URL。
- **Reach 独有核心字段**（在 `fastsh` `MetricEvent` 基础上增强）：
  - `v: u8`, `ts: u64` (Unix ms), `client: String` (规范化自 MCP `clientInfo.name`), `project: String`, `tool: String` (`Exec`/`Explore`/`Wait`/`Cancel`), `ops: Vec<String>`, `op_sig: String`；
  - **`inner_ops: u32`**（1 次 `Exec` Cell 内实际执行的 `tools.*` 次数 → **`steps_saved = inner_ops.saturating_sub(1)`**，比 `fastsh` 的 batch 计数更贴合 Reach Code Mode！）；
  - `builtin_ops: u32`, `shell_ops: u32`, `failed: u32`, `timed_out: u32`, `cancelled: bool`, `effective_raw_b: u64`, `sent_b: u64`, `spilled: bool`, `host_spill_risk: bool`, `ms: u64`, `slowest_ms: u64`, `slowest_op: Option<String>`, `ext: Option<ExternalSummary>`。

#### 6 类自动诊断告警精确规则（`detect_alerts`）
| # | `kind` | 级别 | 触发阈值（直接来自 `fastsh/src/metrics.rs`） | 核心细节 |
| --- | --- | :---: | --- | --- |
| 1 | `failure_loop` | `error` | 同一 `op_sig` 在 **`5 分钟 (300,000 ms)`** 内连续失败 **`>= 3 次`** | 按最新时间排序，最多展示 **Top 5** 条，附 `streak`, `total`, `verbs`, `sig[..6]` |
| 2 | `time_limit` | `error` | `timed_out > 0` **或** Antigravity 呼叫耗时 `>= 179,000 ms`（3 分钟宿主丢弃线） | 按 `(client, is_host_limit)` 分组，区分宿主硬限 vs 工具超时，提示改用 `proc_open`/异步 Cell + `Wait` |
| 3 | `host_spill_risk` | `warn` | Antigravity `sent_b > 10,000 B`；其他客户端 `sent_b > 16,384 B` | 统计 `count`, `recent`(最近 1 小时), `max_bytes`, Top 3 触发 `ops` |
| 4 | `output_cut` | `warn` | 某客户端 `spilled` 次数 **`>= 20`** 且占该客户端总调用 **`>= 20%`** | Antigravity 若已触发 `host_spill_risk` 则合并展示不重复刷屏 |
| 5 | `external_drag` | `info`/`warn` | 记录时归类 `ext.repl` 可替代开壳次数 **`>= 10`** 且占比 **`>= 3%`**（**`>= 10%`** 升为 `warn`） | 仅统计明确有 Reach 内置替代的命令（`cargo`/`git`/`python` 等永不误报）；单一客户端/项目占比 `>= 60%` 时点名标注 |
| 6 | `configured_idle` | `info` | 无筛选条件且未清告警时，已配置客户端在全历史中调用数 `== 0` | 提示重启或重载该 MCP 客户端 |

#### 透明省 Token / 省步数 / 省钱估算器（`MODEL_PRICES` + 整数美分防舍入误差）
```rust
pub struct ModelPrice {
    pub id: &'static str,
    pub input_per_m: f64,   // USD / 1M input tokens
    pub cached_per_m: f64,  // USD / 1M cached input tokens
    pub step_tokens: u64,   // 平均每多跑 1 步重读的对话上下文 tokens
}
pub const BYTES_PER_TOKEN: u64 = 4;
pub const MODEL_PRICES: [ModelPrice; 3] = [
    ModelPrice { id: "gemini",  input_per_m: 2.82, cached_per_m: 0.141, step_tokens: 250_000 },
    ModelPrice { id: "claude",  input_per_m: 3.23, cached_per_m: 0.162, step_tokens: 217_000 },
    ModelPrice { id: "chatgpt", input_per_m: 8.00, cached_per_m: 0.400, step_tokens: 114_000 },
];
```
- **精确计算公式**（全程用美分整数累加，确保各客户端之和与总计 100% 严丝合缝）：
  - 未知模型族取 `MODEL_PRICES` 按 `input_per_m` 排序的中位数（标 `price_known: false`）；
  - `output_cents = ((bytes_saved / 4.0) * input_per_m / 10_000.0).round() as u64`；
  - `steps_cents  = ((steps_saved * step_tokens) * cached_per_m / 10_000.0).round() as u64`；
  - 剔除 CLI 本地自测流量（只算真实 Agent 会话）；所有因子完整暴露给 `admin/metrics.rs` 与 `web/` Obsidian Prism 面板，方便用户手算验真！
- 附带时间轴与热点视图：`TimeWindow::{H24, D7, All}` + `DateRange(YYYY-MM-DD)`（Howard Hinnant 无依赖民用日期算法）、`ActivityLanes`（48/56 槽按客户端堆叠 `calls/failed/stuck`）、`Timeline`（144 槽）、`Moments`（10 分钟窗口高峰 `rush >= 10` calls）、`Catches`（单次拦截 `>= 10,000 B` 的 Top 10 省流战绩）。

### 1.2 `P2-4` 进程内 OOM 看门狗（T0 `util/memory.rs`，源自 `fastsh/src/memory.rs`）
仅 ~95 行却极其关键——防止超大正则、大缓存、大 JSON/Spill 查询 OOM 拖垮整个 `reach` 常驻进程：
```rust
const MOST_FOR_ONE_VALUE: usize = 256 << 20; // 单次分配硬顶 256 MiB
const MOST_FOR_ONE_OP: u64     = 2 << 30;    // 单次操作进程增量硬顶 2 GiB
const LOOK_EVERY: usize        = 32 << 20;   // 每累计申请 32 MiB 才查一次 OS（避免热路径系统调用）
```
- `MemoryWatch::default()`：`room = available().map_or(2 GiB, |free| free / 2)`，`limit = used().saturating_add(room.min(2 GiB))`。
- `allows(&self, bytes: usize) -> bool`：超 `256 MiB` 立即 `false`；`unseen += bytes < 32 MiB` 立即 `true`；达到 `32 MiB` 时清零 `unseen` 并实测 `used() + bytes <= limit`。
- Windows：`K32GetProcessMemoryInfo(GetCurrentProcess(), ...).PagefileUsage` + `GlobalMemoryStatusEx(...).ullAvailPageFile`（需 `Win32_System_ProcessStatus` + `Win32_System_SystemInformation`）；Linux 读 `/proc/self/statm` 与 `/proc/meminfo`（`MemAvailable`），macOS 用 `mach_task_basic_info` 或退化静态上限。

---

## 二、会话 W3-B（`P2-2` 声明式多客户端一键配置器 `reach install` + 1s `reach diag --bench`）

### 2.1 声明式客户端注册表（Bin `cli/client_install/registry.rs`，源自 `fastsh/src/agents.rs`）
**Reach 相对 `fastsh` 的核心产品差异**：
- `fastsh` 是本地 stdio MCP（写 `command` + `args`），而 **Reach MCP 是 Streamable HTTP（`http://127.0.0.1:<port>/mcp` + `Authorization: Bearer <token>`）**！
- 注册表沿用 `fastsh` 的高度声明式 `AgentSpec` 结构（含 `HomeBase`、`DetectMode`、`preferred_alt_file_name` 如 `opencode.jsonc`、`legacy_file_name`、`RuleFormat`、`AgentHookSpec`），但把 Server Entry 形状适配为各客户端真实的 **Streamable HTTP / Remote URL** 形态（支持 `url` + `headers: { "Authorization": "Bearer ..." }`、`serverUrl`、`httpUrl`、`type: "http"` / `"streamable-http"`、Codex TOML `[mcp_servers.reach]` `url` + `http_headers` 等）。
- **首批核心客户端**（排序严格，防止前缀误匹配）：
  1. `antigravity`（`DetectMode::AntigravityDual`：主目标 `~/.gemini/config/mcp_config.json`，检测到 `~/.gemini/antigravity` / `antigravity-cli` / `antigravity-ide` 即命中，若存在旧 `~/.gemini/antigravity/mcp_config.json` 同步更新；**清除 `"disabled": true`**；规则落 `~/.gemini/config/rules/reach.md` + Skill 落 `~/.gemini/config/skills/reach/SKILL.md`）
  2. `claude-code`（`CLAUDE_CONFIG_DIR` 或 `~/.claude.json`，规则落 `rules/reach.md`）
  3. `claude-desktop`（`%APPDATA%\Claude\claude_desktop_config.json`）
  4. `cursor`（`~/.cursor/mcp.json`）
  5. `windsurf`（`~/.codeium/windsurf/mcp_config.json`）
  6. `codex`（`CODEX_HOME` 或 `~/.codex/config.toml` + `AGENTS.md` MarkedBlock）
  7. `opencode`（`XDG_CONFIG_HOME/opencode/opencode.jsonc` 优先于 `opencode.json`）
  8. `copilot`（`COPILOT_HOME` 或 `~/.copilot/mcp-config.json`）
  9. 可扩展支持 `devin`, `zcode`, `hermes`, `pi`, `oh-my-pi`, `openclaw` 等。
- **产品铁律**：强拦截 `PreToolUse` Hook **默认关闭**，仅当用户显式传 `--with-hooks`（且本地模式确认）时才写入，绝不误伤 Remote Mode 用户！

### 2.2 真正无损的 JSONC / TOML 修补引擎（源自 `fastsh/src/install.rs`）
**绝对不要用 `serde_json::to_string_pretty` 重写用户的配置文件**（会摧毁所有 `//`/`/* */` 注释与缩进格式）！直接借鉴 `fastsh` 的两个实战级修补器：
1. **无损 JSONC Span 修补器（`jsonc.rs`）**：
   - `parse_jsonc_root(src) -> Option<JsoncNode>`：记录每个 `Object` 的 `{`/`}` 偏移与每个 `JsoncMember` 的 `key_start`, `value.(start, end)`, `trailing_comma` 字节偏移（深度上限 64）；
   - `patch_jsonc_upsert(raw, json_path, reach_val)`：沿路径定位父对象，保留原有 `\r\n`/`\n` 换行风格与同级缩进 `jsonc_indent_of`，存在 `"reach"` 则仅替换 `value.start..value.end`，不存在则在末尾成员后按原尾逗号风格精准插入；
   - `patch_jsonc_remove(raw, json_path)`：删除 `"reach"` 成员时若其为最后一个成员则自动清除前一个兄弟的尾逗号（保持严格 JSON 与 JSONC 双兼容），且仅当空嵌套父对象内**不含用户注释**（`!has_jsonc_comments`）时才裁剪空父对象；
   - `strip_jsonc` 把 `/* ... */` 按字节替换为空格但保留 `\n`/`\r`，从而在 JSON 语法错误时给出**精确到原文件行号**的诊断提示 + `missing_json_closers` 括号补全建议！
2. **保注释 TOML 扫描修补器（`toml_patch.rs`）**：
   - 维护 `TomlScanState { multiline: None | BasicTriple | LiteralTriple, bracket_depth }`（正确处理三引号多行字符串内的 `"""`/`'''` 与额外 1–2 个连续引号）；
   - 识别 `[mcp_servers]`、`[mcp_servers.reach]`、`[mcp_servers.reach.*]` 子表与内联表 `mcp_servers = {}`，增删改时原封不动保留文件其余所有注释与段落。
3. **`--dry-run` 零分叉预览 + `.reach.bak` 原子备份**：
   - 借鉴 `fastsh` 的 `thread_local! PREVIEW_ONLY`：跑完全相同的解析/校验/修补路径，仅在 `atomic_write_text` 处短路不落盘，保证 `--dry-run` 报出的错误与真实执行 100% 一致；
   - 首次修改已有文件前写原子持久化备份 `<file>.reach.bak`；支持 `--only <id,...>`、`--with-rules`、`--with-hooks`、`--uninstall`。

### 2.3 1 秒自测基准器 `reach diag --bench [--json]`（Bin `cli/status.rs`，源自 `session::run_doctor`）
- **隔离临时 Fixture（`DoctorTempFixture`）**：所有文件/搜索探针都在一次性 temp 目录中运行，**绝不在用户当前大仓 CWD 上盲目跑 `rg`/`glob`**，外部子进程测试用 `std::env::temp_dir()` 防锁住 temp fixture 导致 Windows 无法删除！
- 1 秒内采集并输出（`--json` 不含个人路径）：
  1. **磁盘卷与 Dev Drive 检测**（Windows `GetVolumeInformationW` 识别 `ReFS` Dev Drive vs `NTFS`，给出 Defender 排除/Dev Drive 建议）；
  2. **V8 Worker 延迟**：冷启动 vs 5 次热 `Exec("1+1")` 中位数；
  3. **Shell 对比**：暖 `PwshPool` vs 原生 `cmd /c exit 0`（5 次中位）vs 冷 `powershell -NoProfile -NonInteractive -Command exit 0`（倍率对比）；
  4. **工作区缓存搜索延迟**：6x 并发 `grep` 冷 vs 热缓存对比 + `WorkspaceCache::stats_summary()`。

---

## 三、会话 W3-C（可选独立决策项：`P2-3` 冷工具 `tools.fetch` 智能网页蒸馏）

> **定位铁律**：严格**冷工具**（不进热 Prompt，0 字节热 Prompt 成本）+ 独立 **`net` scope**（默认不授予，必须显式配置授权）+ `crates/reach-core` 独立可选 feature（如 `web-fetch`，使用 `rustls` + `ring` 纯 Rust TLS，**严禁 `native-tls`**，**严禁污染 `reach-connect`**）。

### 3.1 路由优先的纵深 SSRF 防护（源自 `fastsh/src/web.rs`）
```rust
enum SsrfPolicy { Strict, LoopbackOnly } // 直连首跳可按策略选，跨源重定向强制降级为 Strict！
```
1. **同步守卫（先于缓存与 DNS 执行）**：
   - 仅允许 `http://` 与 `https://`；
   - 拒绝空主机、`.local`、`.internal`、`metadata`、`metadata.*`；`Strict` 策略额外拒绝 `localhost` / `*.localhost`。
2. **完整 IPv4 / IPv6 封禁表（`is_ip_allowed_with_allowlist`）**：
   - **云凭据 IMDS 硬保护**：`169.254.169.254`、`169.254.170.2`、`fd00:ec2::254`——即使 `REACH_SSRF_ALLOW_CIDRS` 配置了宽网段也不放行，**只有单地址精确 `/32` 或 `/128` 才允许例外**！
   - **IPv4 封禁**：`0.0.0.0/8`、`10.0.0.0/8`、CGNAT `100.64.0.0/10`、Link-local `169.254.0.0/16`、`172.16.0.0/12`、`192.0.0.0/24`、TEST-NET `192.0.2.0/24` / `198.51.100.0/24` / `203.0.113.0/24`、`192.88.99.0/24`、`192.168.0.0/16`、Benchmarking/Fake-IP `198.18.0.0/15`、`224.0.0.0/4`+`240.0.0.0/4`（组播/保留/广播）；`127.0.0.0/8` 仅 `LoopbackOnly` 放行。
   - **IPv6 封禁**：`::`、`::1`（仅 `LoopbackOnly`）、组播、IPv4-mapped `::ffff:0:0/96`、IPv4-compat `::/96`、IPv4-translated `::ffff:0:0:0/96`、NAT64 `64:ff9b::/96` & `64:ff9b:1::/48`、`100::/64`、Teredo `2001::/32`、Benchmarking `2001:2::/48`、ORCHID `2001:10::/28` & `2001:20::/28`、Doc `2001:db8::/32` & `3fff::/20`、6to4 `2002::/16`、ULA `fc00::/7`、Link-local `fe80::/10`、Site-local `fec0::/10`。
   - **Fake-IP 友好提示**：命中 `198.18.0.0/15` 或 `fc00::/18`（Clash/Mihomo TUN）时在报错中提示设置 `HTTP_PROXY`/`HTTPS_PROXY` 或 `REACH_SSRF_ALLOW_CIDRS`。
3. **DNS Rebinding 防御（`SsrfSafeResolver`）**：
   - 将 SSRF 校验直接注入 HTTP 客户端自定义 DNS Resolver，在真正建连的同一解析结果上校验全部返回的 `SocketAddr`（拒绝任意一个非法 IP，DNS 失败 fail-closed）。
4. **重定向与代理安全**：
   - 禁用客户端自动重定向，手工逐跳跟踪（最多 **5 跳**）；跨源跳转强制切 `SsrfPolicy::Strict`（同源且源为 loopback 才维持 `LoopbackOnly`）；
   - Windows 读取 `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`（`ProxyEnable`/`ProxyServer`/`ProxyOverride`，支持 `<local>` / 通配 / CIDR / `:port`）；
   - **命令级代理防绕过（`check_command_proxy`）**：非服务端配置而由单次请求环境注入的代理地址，代理主机本身不得为内网地址且目标主机同样受查；
   - **`hide_logins(text)`**：所有错误、提示与缓存路径脱敏 `scheme://user:pass@host -> scheme://***@host`，且带凭据的页面**绝不落盘缓存**！

### 3.2 两级缓存、`ETag 304`、Sidecar 完整性校验与防风暴 GC
- **缓存上限**：内存 LRU `64 条 / 32 MiB`，磁盘目录 `REACH_HOME/state/web-cache/`（TTL `3,600s`），单文本流截断 `2 MiB`，二进制落盘上限 `50 MiB`。
- **4 文件组合 + 128 位 FNV-1a 校验**（`<fnv128_32hex>`）：
  - `<key>.txt`（规范化 Markdown/正文）+ `<key>.meta.json`（含 `etag`, `final_url`, `is_link_hub`, `SidecarMeta`）；
  - `<key>.display.txt`（去链接展示版）+ `<key>.struct.json`（直接复用 **W2-C** 的 `CachedStructure`，预存 `DocKind` + `chunks` + `sub_chunks` + `find_chunks`！）；
  - 写入顺序：**先原子写 sidecar，再原子写 `.meta.json`**；加载时强校验 `display_src_hash == fnv128(body)`、`struct_hash`、`version` 以及 `CachedStructure::applies_to(&display)`，任何不一致自动降级重算零 panic！
- **`ETag 304` 续期**：缓存过期时首跳携带 `If-None-Match`，收到 `304` 仅刷新 `.meta.json` 时间戳并保留 sidecar。
- **防风暴跨进程 GC**：通过 `.gc-stamp` 限制每 `300s` 或进程内每 `32` 次写最多扫一次目录（上限 4,096 项），清理 `> 24h` 过期项、孤儿文件及超 `64 MiB` 的最旧条目。

### 3.3 HTML 蒸馏与边界体验（复刻 `fastsh` 高质量提取）
- **迭代式先序 DOM 遍历（`walk_dom_preorder`，`MAX_DOM_DEPTH = 64`）**：绝不递归防恶意深嵌套栈溢出，单次遍历同时收集 `<title>`、`<meta description>`、JSON-LD `articleBody`/`headline`、`<main>`/`role="main"`/`<article>`、SPA 标记与深度超限标志。
- **HTML→Markdown 噪声清洗**：跳过 `script, style, nav, header, footer, aside, svg, noscript, iframe, template`，`SkipHiddenAndChromeHandler` 过滤 `hidden`、`aria-hidden="true"` 及 `role` 为 `navigation|banner|contentinfo|complementary|dialog|alertdialog` 的元素；`SearchableHeading` 修复 HTML 转义导致的标识符 `foo\_bar -> foo_bar`（保留可搜索性）。
- **SPA / Bot-Wall 检测 + 精准 HTTP 提示**：提取正文 `< 80` 字符且命中 SPA/反爬特征时直接提示使用真实浏览器；解析 `429`/`503` 的 `Retry-After`（秒数与 IMF-fixdate）；遇到 `arxiv.org/pdf/<id>` 二进制响应时主动提示改抓 `https://arxiv.org/html/<id>`！
- **二段钻取**：支持 `query`（复用 W2-C BM25）、`section`、`find`（带面包屑）、`lines`、`raw`、`fresh`、`keep_links`，命中本地缓存 `< 1ms` 返回且标 `untrusted web` 元信息。

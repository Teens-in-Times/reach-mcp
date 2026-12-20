<div align="center">

# Reach 1.4

独立、AI-Native 的 Rust MCP 执行服务：支持 `split`（5 工具审批面）与 `unified`（4 工具 YOLO 单入口）双工具面、三级 `default_cwd` 路由、AST 符号级编辑/搜索、零隐私遥测诊断与 Code Mode，为本地或远程 AI Agent 提供本机文件、Shell、恢复与 ConPTY 终端能力。

[![Version](https://img.shields.io/badge/Version-1.4.0-24684f?style=flat-square)](Cargo.toml)
[![Release](https://img.shields.io/github/v/release/Teens-in-Times/reach-mcp?style=flat-square&color=24684f)](https://github.com/Teens-in-Times/reach-mcp/releases)
[![Rust](https://img.shields.io/badge/Rust-2024%20Edition-24684f?style=flat-square&logo=rust)](Cargo.toml)
[![Runtime](https://img.shields.io/badge/Code%20Mode-QuickJS--NG%20%7C%20V8-24684f?style=flat-square)](src/code_mode/mod.rs)
[![Platform](https://img.shields.io/badge/Primary-Windows%20x86__64-24684f?style=flat-square)](THIRD_PARTY_NOTICES.md)
[![License](https://img.shields.io/badge/License-MIT-4e5b54?style=flat-square)](LICENSE)

</div>

---

Reach 不嵌套第二个 Agent，也不依赖外部 Python 或 Node.js 运行时。**调用方客户端负责用户审批；Reach 负责鉴权、路径策略、确定性入参归一化、隐式乐观锁、持久化恢复与进程树清理。**

默认内嵌进程内 **QuickJS-NG**（亚毫秒级冷启动、无子进程开销），并支持按需编译启用 **V8** 隔离工作进程池；传输层采用 **Streamable HTTP**（本地回环或内置 SSH 反向隧道），Windows 为首要执行目标。

---

## 面向 AI 的一句话部署指令

直接把下面对应版本的一句话发给你的 AI Agent（Antigravity、Claude Code、Codex、Cursor 等），即可全自动完成部署与自检：

### 1. 本地部署版（本机 Code Mode 加速）

> **复制发送给 AI：**
>
> 请帮我部署 `https://github.com/Teens-in-Times/reach-mcp`（v1.4.0）到本地回环服务：优先从 GitHub Releases 下载最新 `reach-*-windows-x86_64.zip`（或在本机用 `cargo build --release --locked` 构建并运行 `./scripts/prepare-windows-runtime.ps1` 放置 ConPTY），放到独立目录（例如 `C:\Reach\bin`），执行 `reach init --directory C:\Reach\private --cwd <我的默认工作目录>`，签发一把默认 YOLO 全权限 + 全目录放行且定位为本机 Code Mode 的密钥（`reach --config C:\Reach\private\config.json token issue --principal local --label "Local Agent" --scopes "*" --path-mode all --mode code --surface unified --default-cwd <我的默认工作目录> --ttl-hours 8760 --token-file C:\Reach\private\local.token`），使用 `serve --background` 后台启动服务，将 `http://127.0.0.1:42373/mcp`（含 `Authorization: Bearer ...` 与 `"X-Reach-Mode": "code"`、`"X-Reach-Surface": "unified"`，按需加 `"X-Reach-Cwd"`）写入我当前 MCP 客户端配置文件（Antigravity 为 `~/.gemini/config/mcp_config.json`），最后运行 `reach status` 并调用一次 `/health` 验证全部绿灯（不要把任何密钥或私有目录提交到 Git）。

### 2. 远程部署版（SSH 反向隧道 · 远程主机操作 + Code Mode）

> **复制发送给 AI：**
>
> 请帮我把 `https://github.com/Teens-in-Times/reach-mcp`（v1.4.0）部署为远程受控端并接入我的远端 Agent：先在本机准备 `reach.exe` 与 ConPTY（下载 Release 或 `cargo build --release --locked`），执行 `reach init --directory C:\Reach\private --cwd <本机默认目录>`，确保本机 `~/.ssh/config` 已配置可免密登录目标服务器的别名且已写入 `known_hosts`，在 `C:\Reach\private\config.json` 中配置 `ssh` 段（`host`、`hostname`、`host_key_alias`、`remote_port`，`mode` 保持 `"auto"` 或显式设为 `"remote"`，按需设置 `tool_surface`、`host_label` 并将私有目录与 `.ssh` 加入 `protected_paths`），签发一把 YOLO 全权限 + 全目录放行（或按需 `--path-mode allow/deny`）的远程密钥（`reach --config C:\Reach\private\config.json token issue --principal remote-agent --label "Remote Agent" --scopes "*" --path-mode all --mode remote --surface unified --ttl-hours 8760 --token-file C:\Reach\private\remote.token`），用 `serve --background` 启动守护进程与自动重连的 `-R 127.0.0.1:<remote_port>:127.0.0.1:42373` 反向隧道，再把 `http://127.0.0.1:<remote_port>/mcp` 与 `Authorization: Bearer ...`（若需外网域名转发则配合 Caddy/Nginx 覆盖 `Host` 头为 `127.0.0.1:<remote_port>` 并关闭缓冲）写入远端 Agent 的 MCP 配置，最后通过 `reach status` 和远端对 `/mcp` 的 `initialize` 握手确认隧道在线且提示词正确进入 `remote` 模式。

---

## Reach 1.4 核心亮点

- **双工具面（`split` 5-tool 审批面 vs `unified` 4-tool YOLO 单入口）与三级覆盖**：默认 `split` 暴露 `Explore` / `Exec` / `Wait` / `Tasks` / `Cancel`；面向 YOLO/全自动 Agent 可切换为 `unified` 隐藏 `Explore`，暴露自包含 4-tool 单入口（`Exec` / `Wait` / `Tasks` / `Cancel`），消除 `Explore` 误调与重复工具壳。按 **`X-Reach-Surface` / `?surface=` > `Credential.surface` > `Config.tool_surface`** 三级优先级实时路由（支持 `auto`/`inherit`/`split`/`unified`，重复头/参数或非法值 fail-closed 返回 HTTP 400）；只读凭证在 `unified` 下强制只读沙箱。
- **三级 `default_cwd` 工作目录路由（Fail-Closed）**：按 **`X-Reach-Cwd` / `?cwd=` > `Credential.default_cwd` > `Config.default_cwd`** 实时解析默认工作目录。`?cwd=` 支持完整 UTF-8 percent-decoding（兼容含空格与中文路径）；支持 `auto` 与 `inherit` 占位符回退到下一级；重复头/参数、空值、含 `\0` 或非绝对路径立即返回 HTTP 400，且在工具调用前通过 `Policy` 强校验目标目录是否存在且被策略允许（拒绝即 fail-closed）。
- **单进程多客户端动态提示词路由（`code` / `remote`）**：同一个 `reach serve` 进程可同时服务本机与远端客户端，按 **`X-Reach-Mode` / `?mode=` > `Credential.mode` > `Config.mode`** 三级优先级实时路由（`initialize.instructions` 与 `tools/list` 同步切换；支持 `auto`/`code`/`local`/`remote`）。
- **AST 符号级编辑与搜索（`ast` 特性默认开启）**：基于 `tree-sitter` 支持 **Rust**（`.rs`）、**Python**（`.py`/`.pyi`）、**TypeScript/TSX**（`.ts`/`.mts`/`.cts`/`.tsx`）与 **JavaScript/JSX**（`.js`/`.mjs`/`.cjs`/`.jsx`），另内置零依赖 **Markdown**（`.md`/`.markdown`）与 **TOML**（`.toml`）大纲提取：
  - **`Read(outline: true)` / `Read(symbol: "...")` / `path#Symbol`**：提取紧凑结构大纲或精准读取目标符号（含前导连续文档注释）；
  - **`Edit(symbol)` 单次与批量**：`Edit` 顶层与 `edits` 数组（`1..=50` 项）内的每个 `EditOp` 均支持 `symbol` 参数直接按 AST 行范围替换，并受 `expected_sha256` / 隐式 OCC 保护；
  - **`Grep(include_symbols: true)`**：自动为每个命中行标注所属最内层符号名 `enclosing_symbol`（单文件 AST 解析上限 512 KiB）。
- **内置零隐私 AI 诊断遥测（`/api/metrics`）**：内存中维护聚合计数器与有界摩擦事件环（容量 `RECENT_FRICTION_CAP = 100`），**严格排除文件路径、文件内容、命令文本、stdout/stderr、入参及密钥/令牌**。记录 `outer_tools`、`inner_ops`、`code_mode`（`cells_total`/`cells_completed`/`cells_failed`/`cells_yielded`/`cells_cancelled`/`inner_ops_total`/`output_truncated_cells`）、`ergonomics`（`alias_rewrites`/`bound_clamps`/`occ_cache_hits`/`occ_cache_misses`/`shell_hints_emitted`/`sandbox_tips_emitted`/`read_many_budget_overflows`）、派生指标（`avg_ops_per_cell`/`overall_success_rate`/`occ_hit_rate`/`top_error_codes`）及仅含 `{ ts_ms, principal, tool, code, duration_ms }` 的摩擦事件，通过管理台 `GET /api/metrics` 与 `POST /api/metrics/reset` 查看/重置。
- **默认 YOLO + 三态 CWD 目录策略（`all` / `allow` / `deny`）**：
  - **`all`（新签默认）**：全目录放行（OS 账户权限内），**始终强制保留 Reach 自身保护**（`auth_file`、`state_dir`、`tickets_file`、`.lock`、可执行文件与 ConPTY DLL、`protected_paths`）；
  - **`allow`（白名单）**：仅允许访问 `roots` 列表；
  - **`deny`（黑名单）**：全盘放行但排除 `denied_paths`（`Read` / `Glob` / `Grep` 自动剪枝）。
  - 所有目录策略、凭证撤销、`mode`、`surface` 与 `default_cwd` 均支持 CLI / Web 管理台**免重启热更新**。
- **确定性宽容、隐式 OCC 与报错自愈**：原生 JS `return` 自动捕获、单参快捷调用、`inDir("sub")` 视图、高频字段别名归一化、只读上界自动 Clamp、基于 `principal` 隔离的隐式 SHA-256 乐观锁、跨 Shell 误用诊断 `hint` 与多语言 `error_context`。

---

## 架构概览（L0–L4 分层 DAG）

`tests/arch_fitness.rs` 强制校验无环单向依赖（L0 → L4）与生产文件行数预算：

```mermaid
flowchart TB
    subgraph L4["L4 — 入口与传输层"]
        HTTP["http (Streamable HTTP · 三级路由 · 限流)"]
        ADMIN["admin/{mod,credentials,metrics} (Web 管理台 · /api/metrics)"]
        CLI["cli/{args,mod,serve,status,token}"]
        MAIN["main"]
    end

    subgraph L3["L3 — 执行与发现层"]
        CM["code_mode (QuickJS-NG / 可选 V8 · js/01..05.js)"]
        ENG["engine/{dispatch,files,info,recover,schedule,shell}"]
        CAT["catalog (动态工具目录与引导提示)"]
    end

    subgraph L2["L2 — 契约与归一化层"]
        OP["operation (OperationKind SSOT)"]
        RES["results (Typed Reply)"]
        NORM["normalize (确定性入参归一化)"]
    end

    subgraph L1["L1 — 子系统层"]
        POL["policy / auth"]
        AUD["audit/{mod,telemetry} (零隐私遥测)"]
        FILES["files/{edit,search,read/*} / outline (AST) / patch / changes / journal"]
        JOBS["jobs/* / process"]
        PTY["terminal/* / terminal_output / windows_pty (ConPTY)"]
    end

    subgraph L0["L0 — 基础层"]
        FOUND["types / util / config / error"]
    end

    L4 --> L3 --> L2 --> L1 --> L0
```

---

## 安装与构建

### 预编译包（Windows x86_64 推荐）

从 [GitHub Releases](https://github.com/Teens-in-Times/reach-mcp/releases/latest) 下载 `reach-*-windows-x86_64.zip` 解压即可。请保持 `reach.exe`、`conpty.dll` 与 `x64/OpenConsole.exe` 的相对目录结构不变。

### 从源码构建

```powershell
# 默认构建（features: ast, js-quickjs — 体积小、零子进程开销、亚毫秒级冷启动）
cargo build --release --locked

# 启用可选 V8 引擎（需同时开启 js-v8；编译更慢、二进制更大，但重计算脚本享有完整 JIT 性能）
# cargo build --release --locked --features js-v8

# 仅保留 QuickJS-NG（移除 tree-sitter AST，仍保留 Markdown / TOML 大纲）
# cargo build --release --locked --no-default-features --features js-quickjs

# 放置微软签名 ConPTY 运行库到输出目录（使用持久终端时需要）
./scripts/prepare-windows-runtime.ps1 -Destination ./target/release
```

### QuickJS-NG vs V8 权衡

| 维度 | `quickjs`（默认，`js-quickjs`） | `v8`（可选，`--features js-v8`） |
| :--- | :--- | :--- |
| 运行方式 | 进程内独立 OS 线程 | 独立 `reach __v8-worker` 子进程池（24 MiB IPC 帧上限） |
| 冷启动与开销 | 亚毫秒级，零子进程/conhost 开销 | 需启动隔离工作进程，但支持复用 |
| 内存与沙箱限制 | 64 MiB 堆上限 / 512 KiB 栈上限 / 禁用 `import` | 128 MiB 堆 + 64 MiB 固定 `ArrayBuffer` / Windows Job 384 MiB 上限 / 禁用 `import`、`Atomics`、`SharedArrayBuffer`、`Wasm` |
| 适用场景 | 绝大多数文件编排、AST 查询与日常 Shell 自动化 | 超大 JSON 处理或计算密集型 JS 脚本 |

---

## 部署与配置方案

> **路径约定**：`reach init` 的 `--directory` 必须是**不存在的绝对路径**，`--cwd` 必须是**已存在的绝对路径**；`config.json` 中所有路径也必须为绝对路径，且启用了 `deny_unknown_fields`（不允许未知字段或 JSON 注释）。

### 方案一：本地轻量模式（无管理台，3 条命令开跑）

```powershell
# 1. 初始化私有目录（自动收紧当前用户 SID + SYSTEM 的 Windows ACL / Unix 0700）
reach init --directory C:\Reach\local --cwd C:\Workspace --no-admin

# 2. 签发本地密钥（默认 --scopes "*" 且 --path-mode all）
reach --config C:\Reach\local\config.json token issue `
  --principal local `
  --label "Local Agent" `
  --mode code `
  --surface unified `
  --default-cwd C:\Workspace `
  --ttl-hours 8760 `
  --token-file C:\Reach\local\local.token

# 3. 后台启动服务（默认监听 127.0.0.1:42373）
reach --config C:\Reach\local\config.json serve --background
```

在支持 Streamable HTTP 的 MCP 客户端中配置（Antigravity 全局路径 `~/.gemini/config/mcp_config.json`）：

```json
{
  "mcpServers": {
    "reach": {
      "type": "http",
      "url": "http://127.0.0.1:42373/mcp",
      "headers": {
        "Authorization": "Bearer reach_REPLACE_WITH_YOUR_KEY",
        "X-Reach-Mode": "code",
        "X-Reach-Surface": "unified"
      }
    }
  }
}
```

### 方案二：本地完整模式（含本机 Web 管理台与诊断面板）

去掉 `--no-admin` 即可同时启用仅本机可访问的 Web 管理台（默认 `127.0.0.1:42374`）：

```powershell
reach init --directory C:\Reach\private --cwd C:\Workspace
reach --config C:\Reach\private\config.json serve --background
reach --config C:\Reach\private\config.json ui
```

Web 管理台支持：
- 默认勾选 **YOLO 全权限 + 全目录放行** 一键发卡，可配置 `all` / `allow` / `deny` 三态目录策略、`auto` / `code` / `remote` 模式、`auto` / `split` / `unified` 工具面与凭证级 `default_cwd`；
- 点击「策略」热更新目录白/黑名单、模式、工具面与默认工作目录，或轮换/撤销密钥（即时生效，无需重启）；
- 实时查看运行状态、SSH 隧道健康、活跃终端、最近任务与 **零隐私 AI 诊断遥测面板**（`GET /api/metrics` / `POST /api/metrics/reset`）。

### 方案三：远程 Agent 接入（内置 SSH 反向隧道）

Reach 拒绝直接绑定 `0.0.0.0`。要让云端或远端 VPS 上的 Agent 操作本机，推荐使用内置 **SSH 反向隧道**：

1. **配置免密 SSH**：在 `~/.ssh/config` 配好 `BatchMode=yes` 可直连的别名并写入 `known_hosts`，先手动测试 `ssh -N -T reach-relay`。
2. **在 `config.json` 中启用 `ssh` 段**：

```json
{
  "listen": "127.0.0.1:42373",
  "auth_file": "C:\\Reach\\private\\credentials.json",
  "default_cwd": "C:\\Workspace",
  "state_dir": "C:\\Reach\\private\\state",
  "mode": "auto",
  "tool_surface": "split",
  "host_label": "Windows-Workstation",
  "ssh": {
    "host": "reach-relay",
    "hostname": "203.0.113.10",
    "host_key_alias": "reach-relay",
    "remote_port": 18080
  },
  "protected_paths": ["C:\\Reach\\private", "C:\\Users\\YOUR_USER\\.ssh"]
}
```

> `mode: "auto"` 在检测到 `ssh` 配置时自动解析为 `remote`。启动后 Reach 自动维护 `-R 127.0.0.1:18080:127.0.0.1:42373`（仅绑定远端回环，断线退避重连）；**Web 管理台 `42374` 永不自动转发**。

3. **同进程多客户端路由**：
   - 本机客户端：连 `http://127.0.0.1:42373/mcp`，请求头加 `"X-Reach-Mode": "code"`、`"X-Reach-Surface": "unified"`，可选 `"X-Reach-Cwd": "C:\\ProjectA"`；
   - 远端客户端：连 `http://127.0.0.1:18080/mcp?mode=remote&surface=split&cwd=C%3A%5CProjectB`（`?cwd=` 为 UTF-8 percent-encoded）；
   - 若远端需要通过外网域名 HTTPS 转发，反代（Caddy / Nginx）须将上游 `Host` 头覆盖为 `127.0.0.1:18080` 并关闭响应缓冲（`flush_interval -1` / `proxy_buffering off`）。

---

## 双工具暴露面与 AST Code Mode

外层 MCP 接口按凭证 `scopes` 与 `ToolSurface`（`split` 默认 5 工具 / `unified` 4 工具单入口）精确过滤：

| 外层工具 | 审批属性 | 说明 |
| :--- | :--- | :--- |
| **`Explore`** | `readOnlyHint: true` | 仅在 `split`（默认）模式暴露：只读 JS 编排沙箱（仅注入已授权只读 `tools.*`） |
| **`Exec`** | `readOnlyHint: false`（`unified` 只读凭证为 `true`） | JS 编排沙箱：`split` 下增量复用 `Explore` 声明；`unified` 下自包含暴露全部已授权 `tools.*` |
| **`Wait`** | `readOnlyHint: true` | 纯只读续读已让出的 `Explore` / `Exec` Cell 输出 |
| **`Tasks`** | `readOnlyHint: true` | 统一只读任务观测：无 `task_id` 列出近期任务；带 `task_id` 轮询状态、日志、`hint` 与 `error_context` |
| **`Cancel`** | `readOnlyHint: false` | 统一终止入口：传 `cell_id` 终止运行中的 JS Cell，或传 `task_id` 取消任务 |

### AST 符号级搜索与编辑示例

```js
// 1. 搜索时标注所属符号（Rust / Python / TS / TSX / JS / JSX / MD / TOML）
const hits = await tools.grep({
  path: "src",
  pattern: "resolve_tool_surface",
  include_symbols: true,
});

// 2. 单次按符号替换（也可使用 edits: [{ symbol: "foo", new_string: "..." }, ...] 批量编辑）
await tools.edit({
  path: "src/config.rs",
  symbol: "Config::resolve_tool_surface",
  new_string: INPUTS["replacement"],
  expected_sha256: hits.file_hashes["config.rs"],
});

return { matches: hits.matches.map((m) => ({ path: m.path, line: m.line, symbol: m.enclosing_symbol })) };
```

---

## `config.json` 配置参考

完整示例见 [config.example.json](config.example.json)。所有字段严格校验（`deny_unknown_fields`）：

| 字段 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `listen` | `127.0.0.1:42373` | MCP 监听地址（**必须为回环地址**） |
| `auth_file` | *必填* | 密钥存储文件绝对路径（仅存 SHA-256；启动时强校验） |
| `default_cwd` | *必填* | 默认工作目录（已存在的绝对路径） |
| `state_dir` | *必填* | 任务账本、日志、恢复记录与 PID 目录（绝对路径） |
| `mode` | `"auto"` | 服务端默认提示词模式：`auto`（有 `ssh` 为 `remote`，否则 `code`）、`code`（别名 `local`）、`remote` |
| `tool_surface` | `"split"` | 服务端默认工具面：`split`（5 工具审批面）或 `unified`（4 工具 YOLO 单入口） |
| `host_label` | `null`（回退 OS 主机名） | `remote` 模式下展示给客户端的主机名标识（1..=64 可打印字符，禁止反引号与控制字符） |
| `admin` | `null` | `{ listen, tickets_file }`；监听地址须为独立回环端口（`init` 默认 `127.0.0.1:42374`） |
| `ssh` | `null` | 可选反向隧道 `{ host, hostname, host_key_alias, remote_port }` |
| `shell` | `"auto"` | `auto`（Windows 依次 `pwsh` → `powershell` → `cmd`，其他平台 `bash`）或显式指定 |
| `js_engine` | `"quickjs"` | Code Mode 引擎：`quickjs`（默认）或 `v8`（需编译开启 `js-v8`；可用 `serve --js-engine` 覆盖） |
| `durability` | `"balanced"` | `balanced`（原子落盘跳过逐次 `fsync`）或 `strict`（每次落盘屏障 `sync_all`） |
| `default_max_output_tokens` | `null`（即 `10000`） | Code Mode 默认输出 token 预算（`128..=50000`，约 4 字节/token） |
| `requests_per_minute` | `240` | 单客户端每分钟请求上限（未鉴权失败请求使用独立限流桶） |
| `exec_limits` | `{ max_processes: 256, max_memory_mb: null, restricted_token: false }` | Windows Job Object 进程数/内存上限与降权令牌选项 |
| `protected_paths` | `[私有目录]` | 禁止所有文件工具访问的路径列表（所有三态目录模式下均强制生效） |

---

## 常用 CLI 命令

```powershell
# 服务管理
reach init --directory <NEW_ABS_DIR> --cwd <ABS_DIR> [--listen 127.0.0.1:42373] [--admin-listen 127.0.0.1:42374] [--no-admin]
reach --config <CONFIG> check                                # 校验配置、凭证文件与目录
reach --config <CONFIG> serve [--background] [--js-engine quickjs|v8]
reach --config <CONFIG> status                               # 查看运行状态、提示词模式与隧道状态（别名 doctor）
reach --config <CONFIG> ui [--no-open]                       # 打开或打印管理台一次性登录链接
reach --config <CONFIG> stop                                 # 校验 daemon.pid 并停止进程树
reach --config <CONFIG> catalog                              # 导出当前工具目录

# 密钥、三态目录策略、工具面与 default_cwd 管理（均热生效，无需重启）
reach --config <CONFIG> token issue --principal <P> [--label <L>] [--scopes "*"] [--ttl-hours 720] [--token-file <FILE>] [--path-mode all|allow|deny] [--root <DIR> ...] [--deny-path <PATH> ...] [--mode auto|code|remote] [--surface auto|inherit|split|unified] [--default-cwd <ABS_PATH|auto|clear>]
reach --config <CONFIG> token list
reach --config <CONFIG> token roots <CRED_ID> [--path-mode all|allow|deny] [--root <DIR> | --add <DIR> | --remove <DIR> | --deny-path <PATH>] [--mode auto|code|remote] [--surface auto|inherit|split|unified] [--default-cwd <ABS_PATH|auto|clear>]
reach --config <CONFIG> token revoke <CRED_ID>
```

> `token roots` 同时提供 `update` 别名；`--root` 与 `--add`/`--remove`/`--deny-path` 互斥，`--deny-path` 与 `--root`/`--add`/`--remove` 互斥。

---

## 安全边界与声明

- **身份与归属**：密钥格式 `reach_<32hex>.<64hex>`，服务端仅保存 SHA-256。`Tasks`、`Terminal` 与隐式 OCC `SnapshotCache` 按 `principal` 严格隔离；Code Mode `store()`、`Wait` 与 V8 复用按 `credential_id` 隔离；撤销与路径策略热更新在每次嵌套调用时即时重校验。
- **管理台与遥测**：Web 管理台仅监听独立本机回环地址，采用一次性票据、HttpOnly Cookie、CSRF 校验与严格 CSP；Agent Bearer 密钥永不能访问管理台。`/api/metrics` 仅保存聚合计数与不含内容/路径的摩擦元数据。
- **OS 边界声明**：路径策略（`all`/`allow`/`deny`）与 `protected_paths` 作用于文件工具与 CWD 校验；一旦授予 `exec`、`terminal` 或 `*`，命令运行在当前 OS 账户权限下。**任务归属与路径策略不是 OS 级沙箱**，处理不可信代码请结合独立系统账户、容器或虚拟机。
- **提示词缓存边界**：Reach 不控制调用方客户端的提示词拼装、供应商侧 prompt caching 或客户端是否使用初始化指令。

---

## 开发与验证

运行测试请使用独立监听端口与私有状态目录，不要改动正在运行的部署。

```powershell
# 准备测试所需的微软签名 ConPTY 运行库
./scripts/prepare-windows-runtime.ps1 -Destination ./target/debug/deps

# 格式、静态检查、Rust 与架构适应度测试
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked

# JS 运行时与管理台 UI 逻辑测试
node scripts/test-helpers.mjs
node scripts/test-ui-logic.mjs

# 打包 Windows 便携 Release ZIP 与校验文件
./scripts/build-windows-release.ps1 -Destination .\dist
```

## 文档与致谢

- [架构说明](docs/architecture.md) · [配置示例](config.example.json) · [第三方声明（ConPTY / V8 / Codex）](THIRD_PARTY_NOTICES.md)
- Code Mode 设计致敬 [openai/codex](https://github.com/openai/codex)（`codex-rs/code-mode*`，Apache-2.0）。
- 本项目基于 [MIT License](LICENSE) 开源。

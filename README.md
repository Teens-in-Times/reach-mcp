<div align="center">

# Reach 3.0

独立、AI-Native 的 Rust MCP 执行服务（Workspace 解耦双 crate 架构：`reach` 纯本地核心 + `reach-connect` / `reach-relay` 独立传输层）：支持 `split`（4 工具审批面）与 `unified`（3 工具 YOLO 单入口）双工具面、统一 `c_*`/`p_*` ID 空间、11 热 + 3 冷原语、Token 节流与 Spill-to-Store 引擎、AST 符号级编辑/搜索、零隐私遥测诊断、Code Mode，以及独立出站代理（Direct / SOCKS5 / HTTP CONNECT 兼容 `mihomo`）、SSH `-R`、双栈 IPv6 `tls-direct`（热重载 + mTLS/SPKI 钉扎）与单端口 443 盲转发中转 `reach-relay`（WSS/TLS-ALPN + `yamux 0.14` + Mode B SPKI 钉扎）。

[![Version](https://img.shields.io/badge/Version-3.0.0-24684f?style=flat-square)](Cargo.toml)
[![Release](https://img.shields.io/github/v/release/Teens-in-Times/reach-mcp?style=flat-square&color=24684f)](https://github.com/Teens-in-Times/reach-mcp/releases)
[![Rust](https://img.shields.io/badge/Rust-2024%20Edition-24684f?style=flat-square&logo=rust)](Cargo.toml)
[![Runtime](https://img.shields.io/badge/Code%20Mode-V8-24684f?style=flat-square)](crates/reach-core/src/code_mode/mod.rs)
[![Platform](https://img.shields.io/badge/Primary-Windows%20x86__64-24684f?style=flat-square)](THIRD_PARTY_NOTICES.md)
[![License](https://img.shields.io/badge/License-Apache--2.0-4e5b54?style=flat-square)](LICENSE)

</div>

---

Reach 不嵌套第二个 Agent，也不依赖外部 Python 或 Node.js 运行时。**调用方客户端负责用户审批；`reach`（`crates/reach-core`）专注本地鉴权、路径策略、确定性入参归一化、隐式乐观锁、持久化恢复与进程树清理；所有远程连接、代理拨号（`mihomo`）、TLS 终结与中转外包给零互依赖的 `reach-connect` / `reach-relay`（`crates/reach-connect`）。**

内置 **V8** 隔离工作进程池（`reach __v8-worker` 子进程隔离 + 复用）；传输层采用 **Streamable HTTP**，Windows 为首要执行目标。

---

## 面向 AI 的一句话部署指令

直接把下面对应版本的一句话发给你的 AI Agent（Antigravity、Claude Code、Codex、Cursor 等），即可全自动完成部署与自检：

### 1. 本地部署版（本机 Code Mode 加速）

> **复制发送给 AI：**
>
> 请帮我部署 `https://github.com/Teens-in-Times/reach-mcp`（v2.1.4）到本地回环服务：优先从 GitHub Releases 下载最新 `reach-*-windows-x86_64.zip`（或在本机用 `cargo build --release --locked` 构建并运行 `./scripts/prepare-windows-runtime.ps1 -Destination C:\Reach\bin` 放置 ConPTY），放到独立目录（例如 `C:\Reach\bin`），执行 `reach init --directory C:\Reach\private --cwd <我的默认工作目录>`，签发一把默认 YOLO 全权限 + 全目录放行且定位为本机 Code Mode 的密钥（`reach --config C:\Reach\private\config.json token issue --principal local --label "Local Agent" --scopes "*" --path-mode all --mode code --surface unified --default-cwd <我的默认工作目录> --ttl-hours 8760 --token-file C:\Reach\private\local.token`），使用 `serve --background` 后台启动服务，将 `http://127.0.0.1:42373/mcp`（含 `Authorization: Bearer ...` 与 `"X-Reach-Mode": "code"`、`"X-Reach-Surface": "unified"`，按需加 `"X-Reach-Cwd"`）写入我当前 MCP 客户端配置文件（Antigravity 为 `~/.gemini/config/mcp_config.json`），最后运行 `reach status` 并调用一次 `/health` 验证全部绿灯（不要把任何密钥或私有目录提交到 Git）。

### 2. 远程部署版（SSH 反向隧道 · 远程主机操作 + Code Mode）

> **复制发送给 AI：**
>
> 请帮我把 `https://github.com/Teens-in-Times/reach-mcp`（v2.1.4）部署为远程受控端并接入我的远端 Agent：先在本机准备 `reach.exe` 与 ConPTY（下载 Release 或 `cargo build --release --locked`），执行 `reach init --directory C:\Reach\private --cwd <本机默认目录>`，确保本机 `~/.ssh/config` 已配置可免密登录目标服务器的别名且已写入 `known_hosts`，在 `C:\Reach\private\config.json` 中配置 `ssh` 段（`host`、`hostname`、`host_key_alias`、`remote_port`，`mode` 保持 `"auto"` 或显式设为 `"remote"`，按需设置 `tool_surface`、`host_label` 并将私有目录与 `.ssh` 加入 `protected_paths`），签发一把 YOLO 全权限 + 全目录放行（或按需 `--path-mode allow/deny`）的远程密钥（`reach --config C:\Reach\private\config.json token issue --principal remote-agent --label "Remote Agent" --scopes "*" --path-mode all --mode remote --surface unified --ttl-hours 8760 --token-file C:\Reach\private\remote.token`），用 `serve --background` 启动守护进程与自动重连的 `-R 127.0.0.1:<remote_port>:127.0.0.1:42373` 反向隧道，再把 `http://127.0.0.1:<remote_port>/mcp` 与 `Authorization: Bearer ...`（若需外网域名转发则配合 Caddy/Nginx 覆盖 `Host` 头为 `127.0.0.1:<remote_port>` 并关闭缓冲）写入远端 Agent 的 MCP 配置，最后通过 `reach status` 和远端对 `/mcp` 的 `initialize` 握手确认隧道在线且提示词正确进入 `remote` 模式。

---

## Reach 2.0 核心亮点

- **极简外层工具面（`split` 4-tool 审批面 vs `unified` 3-tool YOLO 单入口）与统一 ID 空间**：移除冗余的 `Tasks` 外层工具，默认 `split` 仅暴露 `Explore` / `Exec` / `Wait` / `Cancel`，`unified` 进一步精简为 3-tool 单入口（`Exec` / `Wait` / `Cancel`）。所有异步与持久实体采用统一前缀 ID（让出 Cell 为 `c_<12hex>`，持久进程/终端为 `p_<uuid>`）；`Explore` / `Exec` 支持双形态 `inputs`（数组 `[{ key, value }]` 与对象 Map `{ key: "value" }`）；`Wait({})` 默认仅返回活跃 `c_*`/`p_*`（传 `include_closed: true` 可查历史），`Wait({ id: "p_*" })` 可直接观测持久进程状态与输出。
- **Token 节流引擎与传输层稳态**：
  - **双层 Lean Wire Format**：精简内外层 JSON 返回体并默认输出工作区相对短 POSIX 路径，显著压低工具回包 token 体积；
  - **独立 4 槽 `_out_N` Spill-to-Store**：超限输出或 `shell(quiet: true)` 结果自动落盘至凭证隔离的 4 槽 FIFO 环（单槽上限 1 MiB、10 分钟 TTL），并通过 `InjectSpill` 实时注入当前运行中的 Cell 视图——在同一 Cell 或后续 Cell 内均可直接 `load("_out_N")` 二次过滤，无需重跑命令；
  - **长连接防死链接**：内置 SSH 反向隧道启用 `TCPKeepAlive=yes`、`ServerAliveInterval=10`、`ServerAliveCountMax=4`、`ConnectTimeout=8`、`ExitOnForwardFailure=yes` 与 `Compression=no`；远端 `/mcp`（配置 `ssh` 或处于 `remote` 模式）在 HTTP/1.1 下自动返回 `Connection: close`（遵循 RFC 9113 不作用于 HTTP/2），避免 Agent 长时间思考后复用半开死连接。
- **三级动态路由（`PromptMode` / `ToolSurface` / `default_cwd`）**：单进程同时服务本机与远端客户端，按 **`X-Reach-*` / `?param=` > `Credential.*` > `Config.*`** 三级优先级实时路由（支持 `auto`/`inherit`，重复头/参数或非法值 fail-closed 返回 HTTP 400）；`?cwd=` 支持完整 UTF-8 percent-decoding，且在调用前由 `Policy` 强校验目标目录合法性。
- **AST 符号级编辑、括号语言 Dedent 自愈与多文件原子编辑**：基于 `tree-sitter`（`ast` 特性默认开启）支持 Rust / Python / TypeScript / TSX / JavaScript / JSX，并内置零依赖 Markdown / TOML 大纲提取：`read` 支持 `diff: true`、单文件与目录级 AST `outline: true` 及 `metadata_only: true`；`edit` 支持 `symbol` 单次/批量编辑、括号类语言 Tier-3 Dedent 缩进自愈，以及 `files[]`（`1..=25` 文件）多文件原子提交。
- **零隐私 Token 效率与编辑健康度遥测（`/api/metrics`）**：内存中维护聚合计数与有界摩擦事件环（`RECENT_FRICTION_CAP = 100`），**严格排除路径、正文、命令、stdout/stderr、入参与凭证**。`v2.0` 新增 `output_bytes_total`、`avg_output_bytes_per_cell`、`spill_to_store_count`、`spill_reads_count`、`dedent_edit_hits`、`edit_not_found_count`，在 Web 管理台实时展示 6 卡 KPI、Spill 落盘/回读与编辑健康度面板。
- **默认 YOLO + 三态 CWD 目录策略（`all` / `allow` / `deny`）**：新签默认 `all` 全目录放行（始终强制保护 Reach 自身凭证、状态目录、可执行文件、ConPTY DLL 与 `protected_paths`），支持 `allow` 白名单与 `deny` 黑名单；所有策略、凭证撤销、`mode`、`surface` 与 `default_cwd` 均支持 CLI / Web 管理台**免重启热更新**。

---

## 架构概览（L0–L4 分层 DAG）

`tests/arch_fitness.rs` 强制校验顶层模块无环 DAG（概念分层 L4 → L0）、`windows_pty` 边界、单文件 `<= 850` 生产行（零白名单）与零生产 `.unwrap()`：

```mermaid
flowchart TB
    subgraph L4["L4 — 入口与传输层"]
        HTTP["http/{mod,middleware} (Streamable HTTP · 三级路由 · H1 Connection:close)"]
        ADMIN["admin/{mod,credentials,metrics} (Web 管理台 · /api/metrics)"]
        CLI["cli/{args,mod,serve,status,token}"]
        MAIN["main"]
    end

    subgraph L3["L3 — 执行与发现层"]
        CM["code_mode (V8 Worker Pool · store/_out_N Spill · schema/ts_render · js/01..05.js)"]
        ENG["engine/{dispatch,files,info,recover,schedule,shell}"]
        CAT["catalog (11 热 + 3 冷原语目录与引导提示)"]
    end

    subgraph L2["L2 — 契约与归一化层"]
        OP["operation (OperationKind SSOT)"]
        RES["results (Typed Reply)"]
        NORM["normalize (确定性入参归一化)"]
        FMT["format/{files,mod,tasks} (Lean Wire Format)"]
    end

    subgraph L1["L1 — 子系统层"]
        POL["policy / auth"]
        AUD["audit/{mod,telemetry} (零隐私遥测)"]
        FILES["files/{cache,edit/*,read/*,search/*} / outline/{ast,mod} / patch / changes / journal"]
        JOBS["jobs/* / process/{mod,pwsh_pool,sh,tunnel}"]
        PTY["terminal/{mod,protocol,queue,record,session/*} / terminal_output / windows_pty"]
    end

    subgraph L0["L0 — 基础层"]
        FOUND["types / util / config / error"]
    end

    L4 --> L3 --> L2 --> L1 --> L0
```

---

## 外层接口与内层原语一览（v2.0）

### 外层 MCP 接口（`split` 4-tool / `unified` 3-tool）

| 外层工具 | 审批属性 | 说明 |
| :--- | :--- | :--- |
| **`Explore`** | `readOnlyHint: true` | 仅在 `split`（默认）模式暴露：只读 JS 编排沙箱（仅注入已授权只读 `tools.*`），支持数组或对象 Map 形态 `inputs` |
| **`Exec`** | `readOnlyHint: false`（`unified` 只读凭证为 `true`） | JS 编排沙箱：`split` 下增量复用 `Explore` 声明；`unified` 下自包含暴露全部已授权 `tools.*`；支持双形态 `inputs` |
| **`Wait`** | `readOnlyHint: true` | 统一只读观测与续读：无 `id` 默认仅列出活跃 `c_*`/`p_*`（`include_closed: true` 可含已结束项）；传 `id: "c_*"` 续读让出 Cell；传 `id: "p_*"` 观测持久进程状态与输出 |
| **`Cancel`** | `readOnlyHint: false` | 统一终止入口：传 `id: "c_*"` 终止运行中的 JS Cell（连带清理其 `shell` 进程树），或传 `id: "p_*"` 关闭持久进程/终端 |

### 内层 JS 原语（11 热原语 + 3 冷原语）

| 分类 | 原语 | 核心能力 |
| :--- | :--- | :--- |
| **热原语（11）** | `read` | 读取 UTF-8 文件（支持 `path:start-end`、`#Symbol`、`diff: true` 增量差异、`outline: true` 文件/目录级 AST 大纲；另有冷/扩展选项 `metadata_only: true`，通过 `tools.help("read")` 可见，热路径 `ReadOpts` 签名刻意省略以节省 prompt 预算）、图片或目录列表 |
| | `glob` | 按 ignore 规则返回排序后的工作区相对短 POSIX 路径 |
| | `grep` | 正则或字面量检索，支持上下文行与 `include_symbols: true`（标注 `enclosing_symbol`） |
| | `write` | 创建、覆写或追加 UTF-8 文件（自动建父目录；隐式 OCC，无需 `WriteMode`，修改已有文件须先读或提供 `expected_sha256`） |
| | `edit` | 单文件编辑（`old_string` / 行号 / `symbol` / `edits[]`）或 `files[]`（`1..=25` 文件）多文件原子编辑；含 OCC 保护与括号类语言 Tier-3 Dedent 缩进自愈 |
| | `delete` | 删除单个 UTF-8 文件（写前日志可恢复）或单个空目录（`empty_dir: true`） |
| | `rename` | 重命名/移动单个 UTF-8 文件（拒绝覆盖已存在目标；写前日志可恢复） |
| | `shell`（透明别名 `sh`） | 执行命令直至退出（字符串或 `argv[]`，默认 300s 超时）；自动清洗 ANSI SGR 与 `\r`、Head+Tail 截断（64 KiB 内联上限）、`quiet` / 超限自动 Spill 至 `_out_N`、让出时附带 `LiveTail`、Cell 取消即清理进程树 |
| | `proc_open` | 启动独立于 Cell 生命周期的持久进程：`pty: false` 为管道守护进程/构建任务，`pty: true` 为交互式 PTY；返回统一 `id: "p_<uuid>"` |
| | `proc_read` | 纯只读（`read` scope）读取 `p_<uuid>` 的增量输出（默认明文）、VT 屏幕或滚屏历史 |
| | `proc_send` | 向 `p_<uuid>` 发送文本、按键/修饰键、EOF 或 PTY `resize`，支持 `wait_ms` 单次往返等待响应 |
| **冷原语（3）** | `apply_patch` | 预览或应用多文件补丁（`*** Begin Patch` 或 Unified Diff），附带逐文件 OCC 校验 |
| | `recover` | 精简恢复原语：查看或还原已记账的文件提交（省略 `id` 或传 `last: true` 默认指向最新提交） |
| | `info` | 查询运行时能力、权限 scope、生效 `default_cwd` 与终端后端诊断信息 |

### AST 符号编辑与同 Cell Spill 过滤示例

```js
// 1. 搜索并标注所属符号（Rust / Python / TS / TSX / JS / JSX / MD / TOML）
const hits = await tools.grep({ path: "src", pattern: "resolve_tool_surface", include_symbols: true });

// 2. 静默执行构建：成功且 >5 行或超 64 KiB 时自动落入 _out_N 并即时注入当前 Cell，否则回退内联输出
const build = await tools.sh({ command: "cargo test --locked", quiet: true });
const raw = build.spill_key ? load(build.spill_key) : `${build.stdout || ""}\n${build.stderr || ""}`;
const failedLines = raw.split("\n").filter((l) => l.includes("FAILED")).slice(0, 20);

return { hits: hits.matches.length, exit_code: build.exit_code, failedLines };
```

---

## 安装与构建

### 预编译包（Windows x86_64 推荐）

从 [GitHub Releases](https://github.com/Teens-in-Times/reach-mcp/releases/latest) 下载 `reach-*-windows-x86_64.zip` 解压即可。请保持 `reach.exe`、`conpty.dll` 与 `x64/OpenConsole.exe` 的相对目录结构不变。

### 从源码构建

```powershell
# 默认构建（features: ast — 内置 V8 隔离工作进程池 + tree-sitter AST 大纲）
cargo build --release --locked

# 纯 V8 构建（移除 tree-sitter AST，仍保留 Markdown / TOML 大纲）
# cargo build --release --locked --no-default-features

# 放置微软签名 ConPTY 运行库到输出目录（使用持久 PTY 终端时需要）
./scripts/prepare-windows-runtime.ps1 -Destination ./target/release
```

### V8 隔离工作进程架构

- **运行方式**：独立 `reach __v8-worker` 子进程池（24 MiB IPC 帧上限），支持热进程复用与崩溃隔离。
- **内存与沙箱限制**：128 MiB 堆 + 64 MiB 固定 `ArrayBuffer` 上限；Windows Job Object 384 MiB 内存上限与 `ActiveProcessLimit=1`；禁用 `import`、`Atomics`、`SharedArrayBuffer`、`WebAssembly`。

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

### 方案二：本地完整模式（含本机 Web 管理台与 Token 效率面板）

去掉 `--no-admin` 即可同时启用仅本机可访问的 Web 管理台（默认 `127.0.0.1:42374`）：

```powershell
reach init --directory C:\Reach\private --cwd C:\Workspace
reach --config C:\Reach\private\config.json serve --background
reach --config C:\Reach\private\config.json ui
```

Web 管理台支持：
- 默认勾选 **YOLO 全权限 + 全目录放行** 一键发卡，可配置 `all` / `allow` / `deny` 三态目录策略、`auto` / `code` / `remote` 模式、`auto` / `split` / `unified` 工具面（4-tool / 3-tool）与凭证级 `default_cwd`；
- 点击「策略」热更新目录白/黑名单、模式、工具面与默认工作目录，或轮换/撤销密钥（即时生效，无需重启）；
- 实时查看运行诊断（含引擎中性的 `活跃 Cell`）、SSH 隧道健康、**持久进程 / 终端**（统一 `p_*` ID、`[PTY RxC]` / `[PIPE]` 标记与进程树关闭）、最近任务与 **6 卡 AI 诊断与 Token 效率面板**（单 Cell 均出字节、Spill 落盘/回读、Dedent 缩进自愈与 Edit 未命中）。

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

> `mode: "auto"` 在检测到 `ssh` 配置时自动解析为 `remote`。启动后 Reach 自动维护 `-R 127.0.0.1:18080:127.0.0.1:42373`（仅绑定远端回环，启用 `ServerAliveInterval=10`/`ServerAliveCountMax=4` 心跳与断线退避重连，且远端 `/mcp` HTTP/1.1 返回 `Connection: close` 防死连接）；**Web 管理台 `42374` 永不自动转发**。

3. **同进程多客户端路由**：
   - 本机客户端：连 `http://127.0.0.1:42373/mcp`，请求头加 `"X-Reach-Mode": "code"`、`"X-Reach-Surface": "unified"`，可选 `"X-Reach-Cwd": "C:\\ProjectA"`；
   - 远端客户端：连 `http://127.0.0.1:18080/mcp?mode=remote&surface=split&cwd=C%3A%5CProjectB`（`?cwd=` 为 UTF-8 percent-encoded）；
   - 若远端需要通过外网域名 HTTPS 转发，反代（Caddy / Nginx）须将上游 `Host` 头覆盖为 `127.0.0.1:18080` 并关闭响应缓冲（`flush_interval -1` / `proxy_buffering off`）。

---

## `config.json` 配置参考

完整示例见 [config.example.json](config.example.json)。所有字段严格校验（`deny_unknown_fields`）：

| 字段 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `listen` | *必填*（`init` 默认 `127.0.0.1:42373`） | MCP 监听地址（**必须为回环地址**） |
| `auth_file` | *必填* | 密钥存储文件绝对路径（仅存 SHA-256；启动时强校验） |
| `default_cwd` | *必填* | 默认工作目录（已存在的绝对路径） |
| `state_dir` | *必填* | 任务账本、日志、恢复记录与 PID 目录（绝对路径） |
| `mode` | `"auto"` | 服务端默认提示词模式：`auto`（有 `ssh` 为 `remote`，否则 `code`）、`code`（别名 `local`）、`remote` |
| `tool_surface` | `"split"` | 服务端默认工具面：`split`（4 工具审批面）或 `unified`（3 工具 YOLO 单入口） |
| `host_label` | `null`（回退 OS 主机名） | `remote` 模式下展示给客户端的主机名标识（1..=64 可打印字符，禁止反引号与控制字符） |
| `admin` | `null` | `{ listen, tickets_file }`；监听地址须为独立回环端口（`init` 默认 `127.0.0.1:42374`） |
| `ssh` | `null`（未启用须显式为 `null`） | 可选反向隧道 `{ host, hostname, host_key_alias, remote_port }` |
| `shell` | `"auto"` | `auto`（Windows 依次 `pwsh` → `powershell` → `cmd`，其他平台 `bash`）或显式指定 |
| `js_engine` | `"v8"` | Code Mode 引擎：统一为 `v8`（旧配置中的 `"quickjs"` 会平滑兼容为 `"v8"` 并输出弃用提示） |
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
reach --config <CONFIG> serve [--background] [--js-engine v8]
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

- **身份与归属**：密钥格式 `reach_<32hex>.<64hex>`，服务端仅保存 SHA-256。持久进程（`p_*`）、任务与隐式 OCC `SnapshotCache` 按 `principal` 严格隔离；Code Mode `store()` / `_out_N` Spill 环、`Wait`（`c_*`）与 V8 复用按 `credential_id` 隔离；撤销与路径策略热更新在每次嵌套调用时即时重校验。
- **管理台与遥测**：Web 管理台仅监听独立本机回环地址，采用一次性票据、HttpOnly Cookie、CSRF 校验与严格 CSP；Agent Bearer 密钥永不能访问管理台。`/api/metrics` 仅保存聚合计数与不含内容/路径的摩擦元数据。
- **OS 边界声明**：路径策略（`all`/`allow`/`deny`）与 `protected_paths` 作用于文件工具与 CWD 校验；一旦授予 `exec`、`terminal` 或 `*`，命令运行在当前 OS 账户权限下。**任务归属与路径策略不是 OS 级沙箱**，处理不可信代码请结合独立系统账户、容器或虚拟机。
- **提示词缓存边界**：Reach 不控制调用方客户端的提示词拼装、供应商侧 prompt caching 或客户端是否使用初始化指令。

---

## 开发与验证

运行测试请使用独立监听端口与私有状态目录，不要改动正在运行的部署。

```powershell
# 准备测试所需的微软签名 ConPTY 运行库
./scripts/prepare-windows-runtime.ps1 -Destination ./target/debug/deps

# 格式、静态检查、Rust 全量测试、v2.0 核心契约与架构适应度测试
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo test --locked --test v2_core_contract
cargo test --locked --test arch_fitness

# JS 运行时（含混沌测试）与管理台 UI 逻辑测试
node --test scripts/test-helpers.mjs
node --test scripts/test-helpers-chaos.mjs
node --test scripts/test-ui-logic.mjs

# 打包 Windows 便携 Release ZIP 与校验文件
./scripts/build-windows-release.ps1 -Destination .\dist
```

## 文档与致谢

- [架构说明](docs/architecture.md) · [配置示例](config.example.json) · [第三方声明（ConPTY / V8 / Codex）](THIRD_PARTY_NOTICES.md)
- Code Mode 设计致敬 [openai/codex](https://github.com/openai/codex)（`codex-rs/code-mode*`，Apache-2.0）。
- 本项目基于 [Apache License 2.0](LICENSE) 开源（详见 [NOTICE](NOTICE) 与 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)）。

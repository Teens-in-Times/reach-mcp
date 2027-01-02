<div align="center">

# Reach 0.4.15

独立、AI-Native 的 Rust MCP 执行服务（Workspace 解耦双 crate 架构：`reach` 纯本地核心 + `reach-connect` / `reach-relay` 独立传输层）：统一 `REACH_HOME` 与便携模式（Portable）、极简 v4 `Core + advanced` 配置、一站式 `reach up/down/restart/status/logs/diag/service/tray/upgrade/rollback` 运维工作流、原生 Win32 系统托盘与事务化原子自升级/回滚，配合 **Obsidian Prism** Zero-Build ESM 5-Tab 本机 Web 管理台、`split`（4 工具审批面）/ `unified`（3 工具 YOLO 单入口）双工具面、11 热 + 5 冷原语、V8 Code Mode 与支持热重载 / 多 SPKI 钉扎 / 双钥 `nodes.json` 轮换的四模式独立传输层。

[![Version](https://img.shields.io/badge/Version-0.4.15-24684f?style=flat-square)](crates/reach-core/Cargo.toml)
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
> 请帮我部署 `https://github.com/Teens-in-Times/reach-mcp`（v4.0 架构）到本地回环服务：优先从 GitHub Releases 下载最新 `reach-v4.0.0-windows-x86_64.zip`（或在本机用 `cargo build --workspace --release --locked` 构建并运行 `./scripts/prepare-windows-runtime.ps1 -Destination C:\Reach\bin` 放置 ConPTY），放到独立目录（例如 `C:\Reach\bin`），执行 `reach init --cwd <我的默认工作目录>` 初始化 `REACH_HOME`（如需便携模式可加 `--portable`），签发一把默认 YOLO 全权限 + 全目录放行且定位为本机 Code Mode 的密钥（`reach token issue --principal local --label "Local Agent" --preset full --mode code --surface unified --default-cwd <我的默认工作目录> --ttl 365d --token-file <REACH_HOME>\local.token`），使用 `reach up` 后台启动服务（按需运行 `reach service install` 注册开机自启与系统托盘），将 `http://127.0.0.1:42373/mcp`（含 `Authorization: Bearer ...` 与 `"X-Reach-Mode": "code"`、`"X-Reach-Surface": "unified"`，按需加 `"X-Reach-Cwd"`）写入我当前 MCP 客户端配置文件（Antigravity 为 `~/.gemini/config/mcp_config.json`），最后运行 `reach status` 与 `reach diag` 验证全部绿灯（不要把任何密钥或私有目录提交到 Git）。

### 2. 远程部署版（`reach` 纯本地核心 + `reach-connect` 独立隧道 / `reach-relay` 单端口盲转发）

> **复制发送给 AI：**
>
> 请帮我按 v4.0 解耦架构部署 `https://github.com/Teens-in-Times/reach-mcp` 为远程受控端并接入我的远端 Agent：先在本机准备 `reach.exe`、`reach-connect.exe` 与 ConPTY（下载 Release 或 `cargo build --workspace --release --locked`），执行 `reach init --cwd <本机默认目录> --with-connect` 初始化 `REACH_HOME` 与 starter `connect.json`，在 `config.json` 中按需设置 `allowed_hosts`、`host_label` 与 `protected_paths`，签发一把 `remote` 模式密钥（`reach token issue --principal remote-agent --label "Remote Agent" --preset full --mode remote --surface unified --ttl 365d --token-file <REACH_HOME>\remote.token`），编辑 `<REACH_HOME>\connect.json`（支持同一配置并发托管 `ssh` / `tls` / `relay` / `proxy` 四种模式，状态自动写入 `<REACH_HOME>\state\connect-status.json` 供管理台与托盘只读展示；可用 `reach-connect keygen self-signed` / `keygen ed25519` / `fingerprint` 零 `openssl` 一键生成证书与 SPKI 指纹），执行 `reach-connect check` 校验后直接运行 `reach up` 一键拉起 Core 与 Connect（并可用 `reach service install` 注册用户级开机自启与系统托盘），最后用 `reach status`、`reach diag` 与远端 `/mcp` `initialize` 握手确认隧道在线且进入 `remote` 模式。

---

## Reach 4.0 核心亮点

- **统一 `REACH_HOME` 与便携模式（4 级自动发现）**：告别每条命令手打 `--config <path>`。解析优先级为：① 显式 `--home` / `--config` 参数 → ② `REACH_HOME` 环境变量 → ③ 可执行文件同目录存在 `reach.portable` 或 `config.json` 时自动进入便携模式 → ④ OS 默认用户配置目录（Windows `%LOCALAPPDATA%\reach`、macOS `~/Library/Application Support/reach`、Linux `$XDG_CONFIG_HOME/reach` 或 `~/.config/reach`）。目录下自动派生标准化布局：`config.json`、`credentials.json`、`connect.json`、`state/{core,connect}.{pid,lock,log,shutdown.req}`、`state/connect-status.json`、`state/login-tickets.json`、`state/audit.jsonl`、`state/tasks/`、`state/terminals/`。
- **v4 `Core + advanced` 分层配置**：`config.json` 仅保留 9 个常用核心字段（`listen`、`admin_listen`、`default_cwd`、`shell`、`mode`、`tool_surface`、`host_label`、`allowed_hosts`、`protected_paths`），其余调优项归入可选 `advanced` 嵌套块（零配置即可开跑，严格 `deny_unknown_fields`）。
- **一站式运维 CLI + 用户级 OS 服务**：`reach up` / `down` / `restart` 自动联动 `reach` 与同目录 `reach-connect`；`reach status [--json]`、`reach diag`、`reach logs [core|connect|audit] [-f]` 提供聚合诊断与轮转日志追踪；`reach service install` 免 UAC / 免 root 注册用户级开机自启（Windows Task Scheduler 同时注册 `ReachCore` 与 `ReachTray`，可用 `--no-tray` 跳过托盘；Linux `systemd --user`；macOS `launchd` LaunchAgent）。
- **原生 Win32 系统托盘（`reach tray [--background]`）**：纯 `windows-sys 0.61` 原生实现（零 Tauri/Electron/winit 膨胀、零外部 `.ico` 依赖），按 `REACH_HOME` 哈希建立单实例命名互斥锁、监听 `TaskbarCreated` 在 `explorer.exe` 重启后自动恢复图标、每 10 秒后台轮询 `/health` 与 `connect-status.json` 刷新状态提示；左键双击或右键「打开管理台」直接进程内签发一次性登录票据拉起浏览器，右键菜单支持状态摘要气泡、异步启动/重启/停止服务、打开数据目录与退出托盘（不杀后台守护进程）。
- **事务化原子自升级与单槽回滚（`reach upgrade` / `reach rollback`）**：纯 Rust `zip` + `sha2` + 系统 `curl`（继承系统代理与 OS 根证书，零 `reqwest`/`rustls` 膨胀），强制校验 `SHA256SUMS.txt` 与防 Zip-Slip 路径穿越，优雅停服后将旧文件原子重命名至单槽 `.rollback/`（不堆积历史备份）并写入 `rollback.json`，升级后自动拉起并探测 `/health` 及校验 `reach-connect --version` 一致性——任一步失败自动回滚并恢复旧版本；重启时自动清理残留 `.upgrade-staging/`、`.rollback-failed/` 与 `*.old` 文件。
- **Obsidian Indigo Zero-Build ESM 5-Tab 管理台**：仅监听本机回环地址，一次性票据 + HttpOnly Cookie + CSRF + 严格 CSP，侧边栏导航搭配实时链路拓扑图、SVG 仪表盘与柱状图、终端风格结构化日志视图与自定义确认弹窗，支持多 SPKI Pin 编辑器与免重启热更新。
- **v0.4.2 确定性 AI 体工学升级（`reach-core`）**：三层自适应输出引擎（Plain-Object Lean 分段 + 水位线公平预算 + 1 行 Manifest TOC 溢出 + 3 级 `max_output_tokens` 覆盖）、跨重启持久化 OCC `read-cache.json`、5 分钟 TTL 多块 `edit` 草稿暂存（`draft_id` 仅修失败块）+ 改后行号漂移校准、二进制安全 `delete` / `recover`、Cell 级 `cd(dir)`、被动 AST 路标（`next_symbols` / `enclosing_symbol`）、`glob` 最新优先 + 大小/双时间戳、`grep` 非法正则自动降级字面量、纯 JS `Buffer` shim 与 ±2 行 `SyntaxError` 代码帧。
- **v0.4.1 传输层演进（`reach-connect` / `reach-relay`）**：支持 `SIGHUP` / `relay.reload.req` 零停机证书与 `nodes.json` 热重载、`nodes.json` 双钥宽限期无缝轮换、`relay_spki_sha256` / `pinned_spki_sha256` 多 SPKI 数组零停机钉扎、`AuthErr.current_epoch` 快速恢复、`yamux_window_bytes` BDP 调优、`--ws-path` 对称参数与 `reach-connect doctor [--json]` 诊断子命令。
- **极简外层工具面与 Token 节流引擎**：默认 `split`（4-tool：`Explore`/`Exec`/`Wait`/`Cancel`）与 `unified`（3-tool YOLO 单入口：`Exec`/`Wait`/`Cancel`），统一 `c_*`/`p_*` ID 空间、11 热 + 5 冷原语（含原生图片/音频/Blob、流式 `/files` & `/transfer/{ticket}`、只读 `git`、AST `grep(kind)`、`sh(compact:"auto")`）、4 槽 `_out_N` Spill-to-Store、括号语言 Tier-3 Dedent 与多文件原子编辑，以及零隐私遥测 `/api/metrics`。

---

## 架构概览（双 Crate 零互依赖 + L0–L4 分层 DAG）

`crates/reach-core/tests/arch_fitness.rs` 强制校验两 crate 绝对零互依赖（`arch_workspace_crates_decoupled`）、顶层模块无环 DAG（L4 → L0）、`windows_pty` 边界、单文件 `<= 1600` 生产行（零白名单）与零生产 `.unwrap()`：

```mermaid
flowchart TB
    subgraph CORE["crates/reach-core（bin: reach · 纯本地 MCP 核心）"]
        C_L4["L4: http/* · admin/* · cli/{args,lifecycle,logs,serve,service,status,token,tray/*,upgrade*} · main"]
        C_L3["L3: code_mode (V8 Worker Pool · _out_N Spill) · engine/* · catalog"]
        C_L2["L2: operation · results · normalize · format (Lean Wire)"]
        C_L1["L1: ops/{config_store,connect_bridge,logs} · policy · auth · audit · files · outline · patch · changes · journal · jobs · process · terminal · windows_pty"]
        C_L0["L0: types · util · config/{mod,home,advanced,validate} · error"]
        C_L4 --> C_L3 --> C_L2 --> C_L1 --> C_L0
    end

    subgraph CONN["crates/reach-connect（bins: reach-connect, reach-relay · 零互依赖传输层）"]
        T_L4["L4: lib · main · runner · bin/reach_relay (单端口 443 盲转发)"]
        T_L3["L3: ssh (-R 守护 + 进程树隔离) · daemon (serve/stop/status)"]
        T_L2["L2: config (ssh/tls/relay/proxy 四模式) · relay (WSS/ALPN + yamux + Mode B proxy)"]
        T_L1["L1: status · status_file (原子快照) · dialer (Direct/SOCKS5/HTTP CONNECT) · tls (热重载 + mTLS/SPKI) · keygen (纯 Rust X.509/Ed25519/PSK)"]
        T_L0["L0: home · sanitize · forward · crypto (ring-only)"]
        T_L4 --> T_L3 --> T_L2 --> T_L1 --> T_L0
    end

    CONN -. "TCP 回环转发 -> 127.0.0.1:42373\n只读 state/connect-status.json 快照" .-> CORE
```

---

## 外层接口与内层原语一览

### 外层 MCP 接口（`split` 4-tool / `unified` 3-tool）

| 外层工具 | 审批属性 | 说明 |
| :--- | :--- | :--- |
| **`Explore`** | `readOnlyHint: true` | 仅在 `split`（默认）模式暴露：只读 JS 编排沙箱（仅注入已授权只读 `tools.*`），支持数组或对象 Map 形态 `inputs` |
| **`Exec`** | `readOnlyHint: false`（`unified` 只读凭证为 `true`） | JS 编排沙箱：`split` 下增量复用 `Explore` 声明；`unified` 下自包含暴露全部已授权 `tools.*`；支持双形态 `inputs` |
| **`Wait`** | `readOnlyHint: true` | 统一只读观测与续读：无 `id` 默认仅列出活跃 `c_*`/`p_*`（`include_closed: true` 可含已结束项）；传 `id: "c_*"` 续读让出 Cell；传 `id: "p_*"` 观测持久进程状态与输出 |
| **`Cancel`** | `readOnlyHint: false` | 统一终止入口：传 `id: "c_*"` 终止运行中的 JS Cell（连带清理其 `shell` 进程树），或传 `id: "p_*"` 关闭持久进程/终端 |

### 内层 JS 原语（11 热原语 + 5 冷原语）

| 分类 | 原语 | 核心能力 |
| :--- | :--- | :--- |
| **热原语（11）** | `read` | 读取 UTF-8 文件（支持 `path:start-end`、`eof`、`#Symbol`、`diff: true`、`outline: true`、图片/音频/Blob 自动渲染、`raw`、`binary`、`download_ticket`；冷选项 `metadata_only: true` 见 `tools.help("read")`） |
| | `glob` | 按 ignore 规则返回排序后的工作区相对短 POSIX 路径 |
| | `grep` | 正则或字面量检索，支持上下文行、AST `kind` 过滤与 `include_symbols: true` |
| | `write` | 创建、覆写或追加 UTF-8 文件（自动建父目录；隐式 OCC，修改已有文件须先读或提供 `expected_sha256`） |
| | `edit` | 单文件编辑（`old_string` / 行号 / `symbol` / `edits[]`）或 `files[]`（`1..=25` 文件）多文件原子编辑；含 OCC 保护、自动预检与括号类语言 Tier-3 Dedent 缩进自愈 |
| | `delete` | 删除单个 UTF-8 文件（支持 `if_exists`、写前日志可恢复）或单个空目录（`empty_dir: true`） |
| | `rename` | 重命名/移动单个 UTF-8 文件（拒绝覆盖已存在目标；写前日志可恢复） |
| | `shell`（别名 `sh`） | 执行命令直至退出（字符串或 `argv[]`）；自动清洗 ANSI SGR 与 `\r`、Head+Tail 截断、`quiet` / `compact: "auto"` / 超限自动 Spill 至 `_out_N`、`LiveTail`、Cell 取消即清理进程树 |
| | `proc_open` | 启动独立于 Cell 生命周期的持久进程（`pty: false` 管道守护进程或 `pty: true` 交互式 PTY），返回 `p_<uuid>` |
| | `proc_read` | 纯只读读取 `p_<uuid>` 增量输出（`idle_ms`/`dropped_bytes`/`screen: true`） |
| | `proc_send` | 向 `p_<uuid>` 发送文本、按键/修饰键、EOF 或 PTY `resize`，支持 `wait_ms` / `wait_for` / `close` |
| **冷原语（5）** | `apply_patch` | 预览或应用多文件补丁（`*** Begin Patch` 或 Unified Diff），附带逐文件 OCC 校验 |
| | `recover` | 查看或还原已记账的文件提交（省略 `id` 或传 `last: true` 默认指向最新提交） |
| | `info` | 查询运行时能力、权限 scope、生效 `default_cwd` 与终端后端诊断信息 |
| | `transfer` | 生成或管理流式文件传输票据（配合 `/files` & `/transfer/{ticket}`） |
| | `git` | 只读仓库状态、日志、分支与差异查询 |

---

## 安装与构建

### 预编译包（Windows x86_64 推荐）

从 [GitHub Releases](https://github.com/Teens-in-Times/reach-mcp/releases/latest) 下载 `reach-v4.0.0-windows-x86_64.zip` 解压即可。请保持 `reach.exe`、`reach-connect.exe`、`reach-relay.exe`、`conpty.dll` 与 `x64/OpenConsole.exe` 的相对目录结构不变。后续升级直接运行 `reach upgrade` 即可自动校验 `SHA256SUMS.txt` 并原子替换。

### 从源码构建

```powershell
# 默认构建（features: ast — 内置 V8 隔离工作进程池 + tree-sitter AST 大纲）
cargo build --workspace --release --locked

# 纯 V8 构建（移除 tree-sitter AST，仍保留 Markdown / TOML 大纲）
# cargo build -p reach-core --release --locked --no-default-features

# 放置微软签名 ConPTY 运行库到输出目录（使用持久 PTY 终端时需要）
./scripts/prepare-windows-runtime.ps1 -Destination ./target/release
```

---

## 快速上手与部署

### 1. 初始化与启动（免填 `--config`）

```powershell
# 初始化默认 REACH_HOME（Windows: %LOCALAPPDATA%\reach；加 --portable 则落盘在 reach.exe 同目录）
reach init --cwd C:\Workspace

# 签发本地密钥（支持 --preset full|write|read 与人类可读 --ttl 15m|24h|365d）
reach token issue --principal local --label "Local Agent" --preset full --mode code --surface unified --ttl 365d --token-file local.token

# 一键启动（若 REACH_HOME\connect.json 存在则自动联动启动 reach-connect）
reach up

# 打开本机 5-Tab Web 管理台（一次性票据免密登录）
reach ui

# 可选：启动 Windows 原生系统托盘 / 注册用户级开机自启（含 Core + Tray，免 UAC）
reach tray --background
reach service install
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

### 2. 远程接入（`reach-connect` 四模式统一托管 + `reach-relay` 单端口盲转发）

`reach` 拒绝直接绑定 `0.0.0.0`，所有远程传输与代理拨号均由零互依赖的 `reach-connect` / `reach-relay` 承担。初始化时传入 `--with-connect` 会在 `REACH_HOME` 生成 starter `connect.json`（完整四模式示例见 [connect.example.json](connect.example.json)）：

```powershell
# 零 openssl 生成 Ed25519 / X.509 自签证书与 SPKI 指纹
reach-connect keygen ed25519 --out-key node.key --out-pub node.pub
reach-connect keygen self-signed --san node-a.relay.example.com --out-cert cert.pem --out-key key.pem
reach-connect fingerprint --cert fullchain.pem

# 校验 connect.json 与运行时健康后，由 reach up / down / restart 统一启停
reach-connect check
reach-connect doctor [--json]
reach restart
```

---

## `config.json` v4 配置参考（`Core + advanced`）

完整示例见 [config.example.json](config.example.json)。所有字段严格校验（`deny_unknown_fields`）：

| 核心字段 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `listen` | `127.0.0.1:42373` | MCP 监听地址（**必须为回环地址**） |
| `admin_listen` | `127.0.0.1:42374` | 本机管理台回环监听地址（设为 `null` 可关闭管理台） |
| `default_cwd` | *必填* | 默认工作目录（已存在的绝对路径） |
| `shell` | `"auto"` | `auto`（Windows 依次 `pwsh` → `powershell` → `cmd`，Unix `bash`）或显式指定 |
| `mode` | `"code"` | 服务端默认提示词模式：`code`（本机）或 `remote`（远端） |
| `tool_surface` | `"split"` | 服务端默认工具面：`split`（4 工具审批面）或 `unified`（3 工具 YOLO 单入口） |
| `host_label` | `null`（回退 OS 主机名） | `remote` 模式下展示给客户端的主机名标识（1..=64 可打印字符） |
| `allowed_hosts` | `[]` | 允许的额外 `Host` 头白名单（供反代域名或 `tls-direct` 场景使用） |
| `protected_paths` | `[]`（自动叠加 `REACH_HOME`） | 禁止所有文件工具访问的额外路径列表（所有目录模式下均强制生效） |
| `advanced` | *可选省略* | 高级调优块：`telemetry`（`"local"` 默认 \| `"off"`）、`durability`、`default_max_output_tokens`、`requests_per_minute`、`terminal_idle_s`、`max_processes`、`max_memory_mb`、`protect_sensitive_paths`、`protect_sensitive_reads`、`redact_secrets` |

---

## 常用 CLI 命令（v4.0）

```powershell
# 全局选项（可选，未传时自动按 REACH_HOME 4 级优先级发现）
#   -H, --home <DIR>       显式指定 REACH_HOME 目录
#   --config <FILE>        显式指定 config.json（自动推导父目录为 REACH_HOME）

# 生命周期、诊断与日志
reach init [--cwd <DIR>] [--listen 127.0.0.1:42373] [--admin-listen 127.0.0.1:42374] [--no-admin] [--portable] [--with-connect]
reach up [--foreground] [--core-only]                  # 启动 Core（并自动联动 reach-connect）
reach down [--core-only]                               # 优雅停止 Connect 与 Core
reach restart [--core-only]                            # 重启并探测端口健康
reach status [--json]                                  # 聚合状态（Core / Connect / OS Service / ConPTY）
reach diag                                             # 深度自检（配置、版本一致性、ConPTY、端口、Shell、磁盘）
reach logs [core|connect|audit] [-n 100] [-f]          # 查看或实时追踪轮转日志
reach ui [--no-open]                                   # 打开或打印管理台一次性登录链接
reach check                                            # 校验 config.json 与凭证库
reach catalog                                          # 导出暴露的 MCP 工具目录 JSON

# OS 服务与 Windows 原生系统托盘
reach service install [--no-tray]                      # 注册用户级开机自启（Windows 默认同时注册 Core + Tray）
reach service uninstall                                # 卸载用户级开机自启服务与托盘任务
reach service status | start | stop                    # 查询或控制已注册服务
reach tray [--background]                              # 启动 Windows 原生系统托盘（非 Windows 友好提示）

# 事务化原子自升级与单槽回滚
reach upgrade [--version v4.0.1] [--file <ARCHIVE>] [--sha256 <HEX>] [--repo Teens-in-Times/reach-mcp] [--no-restart]
reach rollback [--no-restart]                          # 从单槽 .rollback/ 还原上一版本并健康自检

# 密钥与策略管理（均热生效，无需重启）
reach token issue --principal <P> [--label <L>] [--preset full|write|read] [--ttl 24h] [--token-file <FILE>] [--path-mode all|allow|deny] [--root <DIR> ...] [--deny-path <PATH> ...] [--mode auto|code|remote] [--surface auto|split|unified] [--default-cwd <ABS_PATH|auto|clear>]
reach token list
reach token update <CRED_ID> [--path-mode all|allow|deny] [--root <DIR> | --add <DIR> | --remove <DIR> | --deny-path <PATH>] [--mode auto|code|remote] [--surface auto|split|unified] [--default-cwd <ABS_PATH|auto|clear>]
reach token revoke <CRED_ID>
```

---

## Local-Only Telemetry & Privacy

> **100% Local-Only, Zero Phone-Home.**
> Reach 二进制内不含任何第三方遥测 SDK、无任何远程上报域名、无任何后台外联请求。所有指标仅保存在本机 `REACH_HOME/state/{telemetry.db,telemetry.json}`（Owner-Only 私有文件权限），供你自己在本地终端或本机回环管理台检视跨版本编排效率与报错自愈率。多机离线对比时，只需将 `state/telemetry.db` 复制到本地通过 SQLite `ATTACH DATABASE` 合并查询即可。

| 类别 | 具体字段与范围 |
| :--- | :--- |
| **本地记录项（纯结构化枚举与计数）** | 外层与内层工具种类及折叠调用序列（如 `Read+->Edit->Shell`）、白名单参数存在性与调用形态（`pos` / `obj`）、三层零 PII 过滤后的安全别名/未知参数名、受控二级错误分类枚举（`err_cat` / `err_sub`）与恢复提示枚举（`tip_emitted`）、1-Turn 自愈标记、真实原始/投递字节数与压缩量、节省轮次与会话上下文重放 Token 保守下界、耗时、`reach_version` + 7 位构建 `git_sha`、以及进程内随机盐生成的不可逆短会话哈希 `sess_hash`（重启自动轮换）。 |
| **绝不记录项（类型级硬隔离）** | **绝不记录**任何文件路径、工作目录路径、文件内容、源代码片段、参数值、`Exec` JS 脚本代码、命令原文、`stdout` / `stderr` 输出、`inputs` / `env` 自定义字典键名、环境变量、Bearer Token / 密钥或未脱敏原始报错文本。 |

**关闭与一键彻底清空：**

- **环境变量最高优先级关闭**（零建库、零写盘）：启动前设置 `REACH_TELEMETRY=off`。
- **配置文件持久关闭**：在 `config.json` 中设置 `"advanced": { "telemetry": "off" }`（默认 `"local"`；执行 `reach rollback` 回退至 `< 0.5.0` 旧版本时会自动剥离该可选键以保持旧版兼容）。
- **终端检视与一键清空**：
  ```powershell
  reach telemetry summary [--version <v>] [--compare <v1>..<v2>] [--days 7]
  reach telemetry clear
  ```
  也可在本机 Web 管理台「配置与指标」页点击 **清空**（调用 `POST /api/metrics/reset`），同步清零内存计数、`state/telemetry.json` 与 `state/telemetry.db`。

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

# 格式、静态检查、Rust 全量测试与架构适应度测试
cargo fmt --check
cargo clippy --workspace --locked --all-targets -- -D warnings
cargo clippy -p reach-core --locked --no-default-features --all-targets -- -D warnings
cargo test --workspace --locked
cargo test -p reach-core --locked --no-default-features --lib --test arch_fitness --test code_mode_worker
REACH_V8_JITLESS=1 cargo test -p reach-core --locked --test code_mode_worker

# JS 运行时（含混沌测试）与管理台 UI 逻辑测试
node --test scripts/test-ui-logic.mjs scripts/test-helpers.mjs scripts/test-helpers-chaos.mjs

# 打包 Windows 便携 Release ZIP 与 SHA256SUMS.txt
./scripts/build-windows-release.ps1 -Destination .\dist
```

## 文档与致谢

- [架构说明](docs/architecture.md) · [配置示例](config.example.json) · [连接器配置示例](connect.example.json) · [第三方声明（ConPTY / V8 / Codex）](THIRD_PARTY_NOTICES.md)
- Code Mode 设计致敬 [openai/codex](https://github.com/openai/codex)（`codex-rs/code-mode*`，Apache-2.0）。
- 本项目基于 [Apache License 2.0](LICENSE) 开源（详见 [NOTICE](NOTICE) 与 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)）。

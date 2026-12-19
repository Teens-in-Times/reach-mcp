<div align="center">

# Reach 1.0

独立、AI-Native 的 Rust MCP 执行服务：支持 `split`（5 工具审批面）与 `unified`（4 工具 YOLO 单入口）双工具面与 Code Mode，为本地或远程 AI Agent 提供本机文件、Shell、AST、恢复与 ConPTY 终端能力。

[![Version](https://img.shields.io/badge/Version-1.0.0-24684f?style=flat-square)](Cargo.toml)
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
> 请帮我部署 `https://github.com/Teens-in-Times/reach-mcp`（v1.0.0）到本地回环服务：优先从 GitHub Releases 下载最新 `reach-*-windows-x86_64.zip`（或在本机用 `cargo build --release --locked` 构建并运行 `./scripts/prepare-windows-runtime.ps1` 放置 ConPTY），放到独立目录（例如 `C:\Reach\bin`），执行 `reach init --directory C:\Reach\private --cwd <我的默认工作目录>`，签发一把默认 YOLO 全权限 + 全目录放行且定位为本机 Code Mode 的密钥（`reach --config C:\Reach\private\config.json token issue --principal local --label "Local Agent" --scopes "*" --path-mode all --mode code --ttl-hours 8760 --token-file C:\Reach\private\local.token`），使用 `serve --background` 后台启动服务，将 `http://127.0.0.1:42373/mcp`（含 `Authorization: Bearer ...` 与 `"X-Reach-Mode": "code"`）写入我当前 MCP 客户端配置文件（Antigravity 为 `~/.gemini/config/mcp_config.json`），最后运行 `reach status` 并调用一次 `/health` 验证全部绿灯（不要把任何密钥或私有目录提交到 Git）。

### 2. 远程部署版（SSH 反向隧道 · 远程主机操作 + Code Mode）

> **复制发送给 AI：**
>
> 请帮我把 `https://github.com/Teens-in-Times/reach-mcp`（v1.0.0）部署为远程受控端并接入我的远端 Agent：先在本机准备 `reach.exe` 与 ConPTY（下载 Release 或 `cargo build --release --locked`），执行 `reach init --directory C:\Reach\private --cwd <本机默认目录>`，确保本机 `~/.ssh/config` 已配置可免密登录目标服务器的别名且已写入 `known_hosts`，在 `C:\Reach\private\config.json` 中配置 `ssh` 段（`host`、`hostname`、`host_key_alias`、`remote_port`，`mode` 保持 `"auto"` 或显式设为 `"remote"`，按需设置 `host_label` 并将私有目录与 `.ssh` 加入 `protected_paths`），签发一把 YOLO 全权限 + 全目录放行（或按需 `--path-mode allow/deny`）的远程密钥（`reach --config C:\Reach\private\config.json token issue --principal remote-agent --label "Remote Agent" --scopes "*" --path-mode all --mode remote --ttl-hours 8760 --token-file C:\Reach\private\remote.token`），用 `serve --background` 启动守护进程与自动重连的 `-R 127.0.0.1:<remote_port>:127.0.0.1:42373` 反向隧道，再把 `http://127.0.0.1:<remote_port>/mcp` 与 `Authorization: Bearer ...`（若需外网域名转发则配合 Caddy/Nginx 覆盖 `Host` 头为 `127.0.0.1:<remote_port>` 并关闭缓冲）写入远端 Agent 的 MCP 配置，最后通过 `reach status` 和远端对 `/mcp` 的 `initialize` 握手确认隧道在线且提示词正确进入 `remote` 模式。

---

## Reach 1.0 核心亮点

- **双工具面（`split` 5-tool 审批面 vs `unified` 4-tool YOLO 单入口）+ AI-Native 契约**：默认 `split` 暴露 `Explore` / `Exec` / `Wait` / `Tasks` / `Cancel`（静态总开销 ~10.6 KB）；面向 YOLO/全自动 Agent 可切为 `unified` 隐藏 `Explore`，暴露自包含 4-tool 单入口（`Exec` / `Wait` / `Tasks` / `Cancel`），物理消除 `Explore` 误调并去除重复工具壳与前置声明（静态总开销 **~9.6 KB**，较 `split` 节省 ~1.1 KB）。按 **HTTP Header `X-Reach-Surface` > URL `?surface=` > `Credential.surface` > `Config.tool_surface`** 三级优先级独立路由，只读凭证在 `unified` 下自动标记 `readOnlyHint: true` 并强制只读沙箱。
- **单进程多客户端动态提示词路由（`code` / `remote`）**：同一个 `reach serve` 进程可同时服务不同定位的客户端（例如本机 Claude Code 走 `code` 模式，远端服务器上的 Antigravity 走 `remote` 模式），按 **HTTP Header `X-Reach-Mode` > URL `?mode=` > `Credential.mode` > `Config.mode`** 三级优先级实时路由（`initialize.instructions`、首行环境锚点与 `tools.info()` 同步切换）。
- **默认 YOLO + 三态 CWD 目录策略（`all` / `allow` / `deny`）**：
  - **`all`（新签默认）**：全目录放行（OS 账户权限内），**始终强制保留 Reach 自身保护**（`auth_file`、`state_dir`、`tickets_file`、`.lock`、可执行文件与 ConPTY DLL、`protected_paths`，以及禁止删除文件系统根目录）；
  - **`allow`（白名单）**：仅允许访问 `roots` 列表（对旧版 `credentials.json` 自动 fail-closed 兼容）；
  - **`deny`（黑名单）**：全盘放行但排除 `denied_paths`（`Read` / `Glob` / `Grep` 自动剪枝屏蔽子树）。
  - 所有目录策略、凭证撤销与提示词模式均支持 CLI / Web 管理台**免重启热更新**。
- **确定性宽容、隐式 OCC 与报错自愈（`if/else` > 提示词）**：
  - **原生 JS 沙箱体验**：支持无显式 `text()` 自动捕获 `return` / 顶层表达式返回值；支持单参快捷调用（`tools.read("a.rs")`、`tools.read(["a.rs","b.rs"])`、`tools.glob("**/*.rs")`、`tools.shell("cargo test")`、`tools.delete("tmp")`、`tools.rename("a","b")`）；未知工具名通过 `tools` Proxy 给出精准替代签名；内置格内无副作用作用域视图 `inDir("sub")`。
  - **Rust 确定性入参归一化**：无歧义高频字段别名（`file_path`/`cmd`/`old_text`/`new_text`/`sha256` 等，与标准字段冲突即拒）、只读上界参数自动 Clamp、`file:///` 与 `~/` 路径预清洗（清洗后仍 100% 经 `Policy` 校验）、未知字段编辑距离 ≤ 2 的 `Did you mean` + 完整签名纠偏。
  - **服务端自动隐式 OCC**：基于按 `principal` 严格隔离的 `SnapshotCache`，同会话读过文件后若 `Edit` / `Write(replace|append)` / `Delete` / `Rename` 未显式传 `expected_sha256`，自动使用最后一次读取/写入的 64 位 SHA 校验乐观锁，外部并发改动即触发 `Conflict` + 统一 Diff，自身连写自动同步不自冲突。
  - **精准失败上下文与跨 Shell 自愈**：`Edit` 支持唯一命中的行尾空白归一化（多命中拒绝并列出前 5 处行号），未命中时附带行号前缀误带检测或有界邻近源码片段 + 16 位短 `sha256`；`Shell` 非零退出时自动附带跨 Shell 误用诊断 `hint`（PowerShell 5.1 `&&`/`||`、行首 `VAR=val`、`<`/`<<`、缺失 POSIX 工具）与多语言 `error_context`（Rust / Python / MSVC / TypeScript `tsc` / Node `file:///` / Go / pytest）。
- **高级文件能力、恢复与 ConPTY 持久终端**：单趟流式读、`since_sha256` 条件差分读、`tree-sitter` AST 符号大纲与 `path#Symbol` 直达、图片自适应缩放、多文件原子提交与 `Recover` 回滚、Windows `pwsh` 热池、免 Shell 的 `argv` 直启与微软签名 ConPTY 持久终端。

---

## 架构概览

```mermaid
flowchart LR
    LocalClient["本机 Agent (X-Reach-Mode: code)"] -->|"Loopback Streamable HTTP"| Http["reach serve<br/>127.0.0.1:42373/mcp"]
    RemoteClient["远端 Agent (?mode=remote)"] -->|"SSH 反向隧道 / 反向代理"| Http
    Browser["本机浏览器"] -->|"一次性票据 + 双因子会话 + CSRF"| Admin["Web 管理台 (可选)<br/>127.0.0.1:42374"]

    subgraph Reach["Reach 1.0 (Rust)"]
        Http --> Guard["Host 校验 · Bearer 鉴权 · 限流 · Mode 路由 · 审计"]
        Admin --> Guard
        Guard --> CM["Code Mode (QuickJS-NG / 可选 V8)<br/>split: Explore/Exec/Wait/Tasks/Cancel · unified: Exec/Wait/Tasks/Cancel"]
        CM -->|"Promise.all + inDir + Proxy"| Norm["确定性入参归一化 & 路径预清洗"]
        Norm --> Hand["Hand 统一执行核心 + 三态 Policy"]
        Hand --> Files["文件 / AST / 搜索 / 隐式 OCC / 补丁 / Recover"]
        Hand --> Jobs["Shell / 自愈 Hint / 多语言 ErrorCtx / Journal"]
        Hand --> Pty["Terminal (可选 ConPTY)"]
    end
```

---

## 安装与构建

### 预编译包（Windows x86_64 推荐）

从 [GitHub Releases](https://github.com/Teens-in-Times/reach-mcp/releases/latest) 下载 `reach-*-windows-x86_64.zip` 解压即可。请保持 `reach.exe`、`conpty.dll` 与 `x64/OpenConsole.exe` 的相对目录结构不变。

### 从源码构建

```powershell
# 默认构建（QuickJS-NG + tree-sitter AST，体积小、零子进程开销）
cargo build --release --locked

# 如需同时编译可选 V8 引擎（Windows 下确保 CARGO_TARGET_DIR 与 CARGO_HOME 同盘符）
# cargo build --release --locked --features js-v8

# 如不需要 tree-sitter 代码大纲（仍保留 Markdown / TOML 大纲与 QuickJS-NG）
# cargo build --release --locked --no-default-features --features js-quickjs

# 放置微软签名 ConPTY 运行库到输出目录（使用持久终端时需要）
./scripts/prepare-windows-runtime.ps1 -Destination ./target/release
```

---

## 部署与配置方案

> **路径约定**：`reach init` 的 `--directory` 必须是**不存在的绝对路径**，`--cwd` 必须是**已存在的绝对路径**；`config.json` 中所有路径也必须为绝对路径，且启用了 `deny_unknown_fields`（不允许未知字段或 JSON 注释）。

### 方案一：本地轻量模式（无管理台，3 条命令开跑）

```powershell
# 1. 初始化私有目录（自动收紧当前用户 SID + SYSTEM 的 Windows ACL / Unix 0700）
reach init --directory C:\Reach\local --cwd C:\Workspace --no-admin

# 2. 签发本地密钥（1.0 默认 --scopes "*" 且 --path-mode all）
reach --config C:\Reach\local\config.json token issue `
  --principal local `
  --label "Local Agent" `
  --mode code `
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

### 方案二：本地完整模式（含本机 Web 管理台）

去掉 `--no-admin` 即可同时启用仅本机可访问的 Web 管理台（默认 `127.0.0.1:42374`）：

```powershell
reach init --directory C:\Reach\private --cwd C:\Workspace
reach --config C:\Reach\private\config.json serve --background
reach --config C:\Reach\private\config.json ui
```

Web 管理台支持：
- 默认勾选 **YOLO 全权限 + 全目录放行** 一键发卡，也可按需切换 `all` / `allow` / `deny` 三态目录策略与 `auto` / `code` / `remote` 提示词模式；
- 点击「策略」热更新目录白/黑名单与提示词模式、轮换或撤销密钥（路径策略与撤销即时生效，无需重启服务）；
- 实时查看运行状态、SSH 隧道健康、活跃终端与最近任务。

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

3. **同进程同时服务本机与远端客户端**：
   - 本机 Claude Code：连 `http://127.0.0.1:42373/mcp`，请求头加 `"X-Reach-Mode": "code"`；
   - 远端服务器上的 Antigravity：连 `http://127.0.0.1:18080/mcp`（或 `?mode=remote`），自动获得 `Remote Host Operation + Code Mode` 提示词。
   - 若远端需要通过外网域名 HTTPS 转发，反代（Caddy / Nginx）须将上游 `Host` 头覆盖为 `127.0.0.1:18080` 并关闭响应缓冲（`flush_interval -1` / `proxy_buffering off`）以支持 SSE 保活。

---

## 双工具暴露面与 Code Mode

外层 MCP 接口按凭证 `scopes` 与 `ToolSurface`（`split` 默认 5 工具 / `unified` 4 工具单入口）精确过滤（底层 22 个原语均在 JS 沙箱中通过 `tools.*` 编排）：

| 外层工具 | 审批属性 | 说明 |
| :--- | :--- | :--- |
| **`Explore`** | `readOnlyHint: true` | 仅在 `split`（默认）模式暴露：只读 JS 编排沙箱（仅注入已授权只读 `tools.*`，客户端可放心自动放行） |
| **`Exec`** | `readOnlyHint: false`（`unified` 只读凭证为 `true`） | JS 编排沙箱：`split` 下增量复用 `Explore` 声明；`unified` 下自包含暴露全部已授权 `tools.*`（可用 `config.tool_surface`、CLI `--surface unified`、`X-Reach-Surface: unified` 或 `?surface=unified` 启用） |
| **`Wait`** | `readOnlyHint: true` | 纯只读续读已让出的 `Explore` / `Exec` Cell 输出（无终止能力） |
| **`Tasks`** | `readOnlyHint: true` | 统一只读任务观测：无 `task_id` 列出近期任务；带 `task_id` 轮询状态、分页日志、`hint` 与 `error_context` |
| **`Cancel`** | `readOnlyHint: false` | 统一终止入口：传 `cell_id` 强杀运行中的 JS Cell，或传 `task_id` 取消已归属的持久任务 |

### Code Mode 原生示例

```js
// 1. 格内目录视图 + 单参快捷调用 + 隐式 OCC（读过即自动防并发覆盖）
const repo = inDir("G:/Project/my-app");
const hits = await repo.grep({ path: "src", pattern: "old_name", context: 1 });
const files = [...new Set(hits.matches.map((m) => m.path))];

await Promise.all(
  files.map((p) =>
    repo.edit({
      path: `src/${p}`,
      old_string: "old_name",
      new_string: INPUTS["next"],
      expected_sha256: hits.file_hashes[p],
      replace_all: true,
    })
  )
);

// 2. 免 Shell 直启 + 无显式 text() 时自动捕获 return 返回值
const check = await repo.shell({ argv: ["cargo", "check"] });
return { updated: files.length, status: check.status, exit: check.exit_code, hint: check.hint, errors: check.error_context };
```

### 沙箱内置全局 API

| API | 说明 |
| :--- | :--- |
| `tools.<snake_case>(args)` | 调用已授权原语（支持单参快捷调用 `read("a")`、`read(["a","b"])`、`glob("*.rs")`、`shell("...")`、`delete("a")`、`rename("a","b")`；未知工具名 Proxy 报错指路） |
| `inDir(dir)` | 返回自动注入默认 `cwd` 的只读 `tools` 代理视图，支持嵌套 `inDir("a").inDir("b")`，不污染并发调用与跨格状态 |
| `INPUTS` | 由可选 `inputs: [{ key, value }]` 注入的冻结严格 Proxy（缺键抛 `ReferenceError`；64 项 / 键 ≤ 256 B / 总计 ≤ 8 MiB），适合多行代码与补丁 |
| `text(...args)` / `console.log(...)` / `return` | 显式输出文本；若整个脚本未调用任何输出函数而有非 `undefined` 返回值，自动格式化输出 |
| `help(nameOrPrefix?)` / `ALL_TOOLS` | 同步按需查询完整 TS 签名与字段说明（覆盖冷区 `recover`/`info`/`input` 及前缀匹配） |
| `image(item)` / `content(block)` | 输出原生 MCP 图片或 `ContentBlock`（支持 `data:` URI、`tools.read` 返回值；拒绝 `http(s)` 外链） |
| `store(k, v)` / `load(k)` / `store_keys()` | 按 `credential_id` 隔离的跨轮 JSON 存储（`split` 下 `Explore`/`Exec` 共享、`unified` 下跨 `Exec` cells 共享；64 键 / 4 MiB） |
| `yield_control()` / `exit()` | 主动让出控制权返回 `cell_id`，或立即成功退出并保留 `store()` 写入 |
| `setTimeout` / `clearTimeout` / `as_settled` / `stream_settled` / `performance.now()` | 异步定时、按完成顺序消费并发 Promise 与单调计时 |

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

# 密钥与三态目录策略管理（均热生效，无需重启）
# 默认 --scopes "*" 且 --path-mode all（传 --root 自动推断 allow，传 --deny-path 自动推断 deny）
reach --config <CONFIG> token issue --principal <P> [--label <L>] [--scopes "*"] [--path-mode all|allow|deny] [--root <DIR> ...] [--deny-path <PATH> ...] [--mode auto|code|remote] [--ttl-hours 720] [--token-file <FILE>]
reach --config <CONFIG> token list
reach --config <CONFIG> token roots <CRED_ID> --path-mode all [--mode auto|code|remote]
reach --config <CONFIG> token roots <CRED_ID> --path-mode allow --root <ABS_DIR>
reach --config <CONFIG> token roots <CRED_ID> --path-mode deny --deny-path <ABS_PATH>
reach --config <CONFIG> token revoke <CRED_ID>
```

---

## 安全边界与默认配额

- **身份与归属**：密钥格式 `reach_<32hex>.<64hex>`，服务端仅保存 SHA-256。`Tasks`、`Terminal` 与隐式 OCC `SnapshotCache` 按 `principal` 严格隔离；Code Mode `store()`、`Wait` 与 V8 复用按 `credential_id` 隔离；撤销与路径策略热更新在每次嵌套调用时即时重校验。无 `read` 权限的 `write-only` 凭证在编辑冲突与回执中会被完整脱敏。
- **JS 运行时**：
  - **QuickJS-NG（默认）**：独立 OS 线程，64 MiB 堆上限、512 KiB 栈上限、禁用所有 `import`。
  - **V8（可选 `--features js-v8`）**：独立 `reach __v8-worker` 子进程（24 MiB 管道 IPC 帧上限），禁用 `import`、`Atomics`、`SharedArrayBuffer`、`WebAssembly` 与可缩放 `ArrayBuffer`；Isolate 128 MiB 堆 + 64 MiB 固定 `ArrayBuffer` 上限，Windows 下叠加 `KILL_ON_JOB_CLOSE`、`ActiveProcessLimit=1` 与 384 MiB Job Object 内存上限。
- **OS 边界声明**：路径策略（`all`/`allow`/`deny`）与 `protected_paths` 作用于文件工具与 CWD 校验；一旦授予 `exec`、`terminal` 或 `*`，命令运行在当前 OS 账户权限下。**任务归属与路径策略不是 OS 级沙箱**，处理不可信代码请结合独立系统账户、容器或虚拟机。

<details>
<summary>展开查看 22 个底层原语与默认容量配额</summary>

### 底层原语（对应 `tools.<snake_case>`）

- **文件与搜索**：`Read` / `ReadMany` / `Glob` / `Grep`
- **编辑与恢复**：`Write` / `Edit` / `ApplyPatch` / `Delete`（支持 `empty_dir: true`） / `Rename` / `Recover`
- **命令与任务**：`Shell` / `Tasks`（`limit` `1..=200`） / `Poll` / `Input` / `Cancel`
- **持久终端**：`TerminalOpen` / `TerminalRead` / `TerminalInput` / `TerminalResize` / `TerminalClose` / `Terminals`
- **自省**：`Info`

### 默认容量配额

| 资源 | 默认上限 |
| :--- | :--- |
| 活跃 Code Mode Cell | 全局 16 / 单 `credential_id` 8 / 最长存活 10 分钟 |
| `inputs` / `INPUTS` 旁路 | 单次 64 项 / 键名 ≤ 256 B / 总计 ≤ 8 MiB |
| 单 Cell 嵌套调用 / 并发 / 定时器 | 500 次 / 并发 8（全局 32）/ 活跃定时器 256 |
| 单 Cell 堆内存 | QuickJS-NG 64 MiB / V8 128 MiB（Windows 子进程 Job 384 MiB） |
| `store()` / `load()` | 每桶 64 键 / 4 MiB / 单值 1 MiB（按 `credential_id` 分桶，全局 16 桶） |
| 并发执行 Worker | 4 |
| 活跃 / 排队任务 | 全局 32 / 单 `principal` 8 |
| 已结束任务保留 | 128 条 / 日志 256 MiB / 恢复数据 256 MiB / 7 天 |
| `operation_id` 幂等墓碑 | 10,000 条 |
| 审计日志 | 5 MiB 轮转（保留 1 个历史代，仅记录元数据） |

</details>

---

## 开发与验证

运行测试请使用独立监听端口与私有状态目录，不要改动正在运行的部署。

```powershell
# 准备测试所需的微软签名 ConPTY 运行库
./scripts/prepare-windows-runtime.ps1 -Destination ./target/debug/deps

# 格式、静态检查与测试
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked

# 打包 Windows 便携 Release ZIP 与校验文件
./scripts/build-windows-release.ps1 -Destination .\dist
```

## 文档与致谢

- [架构说明](docs/architecture.md) · [配置示例](config.example.json) · [第三方声明（ConPTY / V8 / Codex）](THIRD_PARTY_NOTICES.md)
- Code Mode 设计致敬 [openai/codex](https://github.com/openai/codex)（`codex-rs/code-mode*`，Apache-2.0）。
- 本项目基于 [MIT License](LICENSE) 开源。

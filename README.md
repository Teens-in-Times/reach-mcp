<div align="center">

# Reach

独立的 Rust MCP 执行服务，通过 Streamable HTTP 向本地或远程 AI Agent 提供本机工具与 Code Mode。

[![Release](https://img.shields.io/github/v/release/Teens-in-Times/reach-mcp?style=flat-square&color=24684f)](https://github.com/Teens-in-Times/reach-mcp/releases)
[![Rust](https://img.shields.io/badge/Rust-2024%20Edition-24684f?style=flat-square&logo=rust)](Cargo.toml)
[![Runtime](https://img.shields.io/badge/Code%20Mode-QuickJS--NG%20%7C%20V8-24684f?style=flat-square)](src/code_mode/mod.rs)
[![Platform](https://img.shields.io/badge/Primary-Windows%20x86__64-24684f?style=flat-square)](THIRD_PARTY_NOTICES.md)
[![License](https://img.shields.io/badge/License-MIT-4e5b54?style=flat-square)](LICENSE)

</div>

---

Reach 不嵌套第二个 Agent，也不依赖外部 Python 或 Node.js 运行时。**调用方客户端负责操作审批，Reach 负责鉴权、路径边界、参数校验、任务归属、持久化恢复与进程树清理。**

默认内嵌进程内 **QuickJS-NG**（冷启动亚毫秒级、无子进程开销），也支持编译启用 **V8** 隔离工作进程池。当前提供 **Streamable HTTP** 传输（含本地回环与 SSH 反向隧道接入），暂不提供 `stdio` 模式；Windows 为首要目标平台。

## 为什么用 Reach

- **Code Mode 压缩往返**：`Explore` / `Exec` 在隔离的 ES 模块 JS 环境中运行，支持顶层 `await` 与 `Promise.all`，把多轮「搜 → 读 → 改 → 验」合并成一次 MCP 请求。
- **按需附带上下文**：
  - `Grep` 带 `context`（`0..=25`）时直接返回带行号与 `>` 标记的 `snippet`，并对最终保留的最多 32 个命中文件惰性计算 8 位短 `file_hashes`。
  - `Shell` 非零退出时自动提取前 3 个授权目录内的报错位置与源码片段（硬上限 1,500 字节；在 `Shell` 即时响应与 `Tasks` / `Poll` 详情中输出）。
  - `Edit` / `Write` 发生版本冲突且缓存命中时，自动附上统一 Diff 与最新版本号；`Edit` 失败时附带文件路径、`edits[i]` 索引、最多 11 行邻近代码，以及 `AmbiguousMatch` 前 8 处行号。
- **受保护的文件编辑与恢复**：支持单趟流式读、`since_sha256` 条件差分读、`tree-sitter` AST 大纲与 `path#Symbol` 直达、图片缩放；写/改强制校验 8–64 位 SHA-256 乐观锁，支持行区间编辑、`*** Begin Patch` 与 Unified Diff；Windows 单文件替换优先走 `MoveFileExW`，并提供 `Recover` 显式回滚。
- **Shell 与 ConPTY 终端**：自动探测 `pwsh` / `powershell` / `cmd` / Git `bash`，支持免 Shell 的 `argv` 直启、Windows `pwsh` 热池、一次性 `stdin` 与 SSE 保活；授予 `terminal` scope 后可使用微软签名 ConPTY 持久终端。
- **默认收紧的安全边界**：MCP 与管理台均仅允许监听回环地址且校验 `Host` 头；Web 管理台采用一次性票据登录、端口级 `HttpOnly` Cookie + `X-Reach-Session` 双因子会话与 CSRF 校验。

## 架构概览

```mermaid
flowchart LR
    Client["本地 / 远程 MCP 客户端"] -->|"Loopback 或 SSH 反向隧道<br/>Streamable HTTP (JSON / SSE) + gzip"| Http["reach serve<br/>127.0.0.1:42373/mcp"]
    Browser["本机浏览器"] -->|"一次性票据 + 双因子会话 + CSRF"| Admin["Web 管理台 (可选)<br/>127.0.0.1:42374"]

    subgraph Reach["Reach (Rust)"]
        Http --> Guard["Host 校验 · Bearer 鉴权 · 限流 · 审计"]
        Admin --> Guard
        Guard --> CM["Code Mode (QuickJS-NG / 可选 V8)<br/>Explore / Exec / Wait / Tasks / Cancel"]
        CM -->|"Promise.all"| Hand["Hand 统一执行核心"]
        Hand --> Files["文件 / AST / 搜索 / 补丁 / Recover"]
        Hand --> Jobs["Shell / Tasks / Poll / Journal"]
        Hand --> Pty["Terminal (可选 ConPTY)"]
    end
```

## 安装与构建

### 预编译包（Windows x86_64 推荐）

从 [GitHub Releases](https://github.com/Teens-in-Times/reach-mcp/releases/latest) 下载 `reach-*-windows-x86_64.zip` 解压即可。请保持 `reach.exe`、`conpty.dll` 与 `x64/OpenConsole.exe` 的相对目录结构不变。

### 从源码构建

```powershell
# 默认构建（QuickJS-NG + tree-sitter AST）
cargo build --release --locked

# 如需同时启用可选 V8 引擎（Windows 下确保 CARGO_TARGET_DIR 与 CARGO_HOME 同盘符）
# cargo build --release --locked --features js-v8

# 如不需要 tree-sitter 代码大纲（仍保留 Markdown / TOML 大纲与 QuickJS-NG）
# cargo build --release --locked --no-default-features --features js-quickjs

# 下载并放置微软签名 ConPTY 运行库到输出目录（使用持久终端时需要）
./scripts/prepare-windows-runtime.ps1 -Destination ./target/release
```

---

## 部署与配置方案

> **路径约定**：`reach init` 的 `--directory` 必须是**不存在的绝对路径**，`--cwd` 必须是**已存在的绝对路径**；`config.json` 中所有路径也必须为绝对路径，且服务端启用了 `deny_unknown_fields`（不允许未知字段或 JSON 注释）。

### 方案一：本地轻量模式（无管理台，推荐单人快速上手）

无需配置 SSH，也不启动 Web 管理台，3 条命令即可跑通本机回环 HTTP 服务：

```powershell
# 1. 初始化私有目录（自动收紧当前用户 SID + SYSTEM 的 Windows ACL / Unix 0700）
reach init --directory C:\Reach\local --cwd C:\Workspace --no-admin

# 2. 签发一把本地密钥（默认 scopes: read,write,exec,tasks）
reach --config C:\Reach\local\config.json token issue `
  --principal local `
  --label "本地助手" `
  --root C:\Workspace `
  --ttl-hours 8760 `
  --token-file C:\Reach\local\local.token

# 3. 后台启动服务（默认监听 127.0.0.1:42373）
reach --config C:\Reach\local\config.json serve --background
```

在支持 Streamable HTTP 的本地 MCP 客户端（如 Antigravity、Claude Code、Codex、Cursor 等）中填入（Antigravity 全局配置位于 `~/.gemini/config/mcp_config.json`，旧版位于 `~/.gemini/antigravity/mcp_config.json`）：

```json
{
  "mcpServers": {
    "reach": {
      "type": "http",
      "url": "http://127.0.0.1:42373/mcp",
      "headers": {
        "Authorization": "Bearer reach_REPLACE_WITH_YOUR_KEY"
      }
    }
  }
}
```

验证服务是否就绪（`/health` 同样要求有效 Bearer Token）：

```powershell
reach --config C:\Reach\local\config.json status
```

### 方案二：本地完整模式（带本机 Web 管理台）

如果你经常需要签发/轮换/撤销多把密钥、热更新授权目录、或查看运行中的任务与终端，去掉 `--no-admin` 即可：

```powershell
reach init --directory C:\Reach\private --cwd C:\Workspace
reach --config C:\Reach\private\config.json serve --background
reach --config C:\Reach\private\config.json ui
```

`ui` 会生成 3 分钟有效的一次性登录票据并在浏览器打开 `http://127.0.0.1:42374`（支持 `--no-open` 仅打印 URL）。在页面中新建客户端后可直接复制 MCP JSON 配置，后续修改目录、轮换或撤销密钥**均无需重启服务**。

### 方案三：云端 / 远程 Agent 接入（SSH 反向隧道）

Reach 拒绝直接绑定 `0.0.0.0`。要让运行在远端服务器或云端的 Agent 访问本机，推荐使用内置 **SSH 反向隧道**（不改系统 VPN、路由或 DNS）：

**1. 准备免密 SSH 与主机指纹**

Reach 会以 `BatchMode=yes` 与 `ExitOnForwardFailure=yes` 调用本机 `ssh.exe` / `ssh`，因此必须先能免密登录且 `known_hosts` 中已有对应条目。在 `~/.ssh/config` 添加：

```sshconfig
Host reach-relay
  HostName 203.0.113.10
  User reach
  IdentityFile ~/.ssh/id_ed25519_reach
  IdentitiesOnly yes
  StrictHostKeyChecking yes
```

先手动执行一次 `ssh -N -T reach-relay` 确认无需交互输入密码或确认指纹。

**2. 在 `config.json` 中启用 `ssh` 段**

```json
{
  "listen": "127.0.0.1:42373",
  "auth_file": "C:\\Reach\\private\\credentials.json",
  "default_cwd": "C:\\Workspace",
  "state_dir": "C:\\Reach\\private\\state",
  "ssh": {
    "host": "reach-relay",
    "hostname": "203.0.113.10",
    "host_key_alias": "reach-relay",
    "remote_port": 18080
  },
  "protected_paths": ["C:\\Reach\\private", "C:\\Users\\YOUR_USER\\.ssh"]
}
```

> 启动后 Reach 会建立 `-R 127.0.0.1:18080:127.0.0.1:42373`（仅绑定远端回环，断线自动退避重连）。**Web 管理台端口 `42374` 永远不会被自动转发。**

**3. 远端 / 云端客户端连接**

- **Agent 就在同一台远端主机上**：直接连 `http://127.0.0.1:18080/mcp`，带上同一把 `Authorization: Bearer reach_...` 即可。
- **Agent 在外部云端服务，需要通过域名 HTTPS 访问**：在远端主机前挂一层带 TLS 的反向代理（如 Caddy / Nginx）。**关键点：Reach 的 HTTP 中间件严格要求 `Host` 头为 `localhost`、`127.0.0.1` 或 `::1`，转发时必须覆盖 `Host` 头，并关闭代理缓冲以兼容 SSE 保活。**

  Caddy 示例：
  ```caddyfile
  reach.example.com {
      reverse_proxy 127.0.0.1:18080 {
          header_up Host 127.0.0.1:18080
          flush_interval -1
      }
  }
  ```

  Nginx 示例：
  ```nginx
  location /mcp {
      proxy_pass http://127.0.0.1:18080;
      proxy_http_version 1.1;
      proxy_set_header Host 127.0.0.1:18080;
      proxy_set_header Connection "";
      proxy_buffering off;
      proxy_read_timeout 600s;
  }
  ```

  建议仅转发 `/mcp`（不要把其他端口暴露到公网），并结合反代侧的 IP 白名单、mTLS 或云端网关鉴权做纵深防护。

### 多会话与密钥规划建议

可用 `scopes`：`read`、`write`、`exec`、`tasks`、`terminal`、`*`。

| 场景 | 建议 `scopes` | `principal` / 密钥策略 |
| :--- | :--- | :--- |
| 只读审查 / 探索 | `read`（需观测任务时追加 `tasks`） | 独立密钥（客户端可放心自动放行 `Explore` / `Wait`） |
| 日常编码助手 | `read,write,exec,tasks` | 读写分离，`Explore` / `Wait` / `Tasks` 自动放行，`Exec` / `Cancel` 按需审批 |
| 需交互式 TUI / REPL | `read,write,exec,tasks,terminal` | 按需追加 `terminal` |
| 两个云端会话并行 | 按需 | **各签一把密钥**：各自 `store()`、`Wait`、`Cancel({ cell_id })` 与 V8 复用按 `credential_id` 隔离；若要连任务和终端也彻底隔离，设不同 `principal` |

---

## 统一 5 工具 MCP 接口与 Code Mode

Reach 已移除旧版 `profile` 与 `native` 逐工具直调模式；外层 MCP 接口按凭证 `scopes` 精确过滤，最多暴露 5 个审批友好的工具（所有 22 个底层原语均通过 JS 沙箱内 `tools.*` 编排调用）：

| 外层工具 | 审批属性 | 说明 |
| :--- | :--- | :--- |
| **`Explore`** | `readOnlyHint: true` | 只读 JS 编排沙箱（仅注入已授权只读 `tools.*`，客户端可放心自动放行） |
| **`Exec`** | `readOnlyHint: false` | 全权限 JS 编排沙箱（增量引用 `Explore` 的沙箱与只读方法，仅追加写/执行/终端等变更签名） |
| **`Wait`** | `readOnlyHint: true` | 纯只读续读已让出的 `Explore` / `Exec` Cell 输出（不具备终止能力） |
| **`Tasks`** | `readOnlyHint: true` | 统一只读任务观测：省略 `task_id` 列出近期持久任务；传入 `task_id` 轮询状态、分页日志与 `error_context` |
| **`Cancel`** | `readOnlyHint: false` | 统一终止入口：传入 `cell_id` 强杀运行中的 JS Cell，或传入 `task_id` 取消已归属的持久任务（二选一） |

### Code Mode 示例

顶层参数传入 `cwd: "C:\\Workspace\\my-app"`、`yield_time_ms: 30000`、`max_output_tokens: 4000` 与 `inputs: [{ key: "next", value: "new_name" }]`（避开 JS 字符串转义）：

```js
const hits = await tools.grep({ path: "src", pattern: "old_name", context: 1 });
const files = [...new Set(hits.matches.map((m) => m.path))];

await Promise.all(
  files.map((path) =>
    tools.edit({
      path: `src/${path}`,
      old_string: "old_name",
      new_string: INPUTS["next"],
      expected_sha256: hits.file_hashes[path],
      replace_all: true,
    })
  )
);

// 省略 wait_seconds 时自动继承当前 Cell 剩余 yield_time_ms 预算
const check = await tools.shell({ argv: ["cargo", "check"] });
if (check.status === "running") {
  text("running:", check.task_id, check.live?.stdout_tail);
} else {
  text({ updated: files.length, status: check.status, exit: check.exit_code, errors: check.error_context });
}
```

### 运行时内置全局 API

| API | 说明 |
| :--- | :--- |
| `INPUTS` | 由可选 `inputs: [{ key, value }]` 注入的冻结严格 Proxy（null 原型，访问不存在的键抛 `ReferenceError`；上限 64 项 / 键名 ≤ 256 B / 总计 ≤ 8 MiB），适合传文件内容、补丁或正则 |
| `tools.<snake_case>(args)` | 调用已授权原语（如 `tools.read`、`tools.apply_patch`），resolve 为 JSON 结果，失败 reject |
| `help(nameOrPrefix?)` / `ALL_TOOLS` | 同步按需查询完整工具 TS 签名与字段说明（支持冷区原语 `recover` / `info` / `input` 及前缀匹配）；`ALL_TOOLS` 暴露结构化元数据 |
| `text(...args)` / `console.log(...)` | 输出文本到 Cell 响应（对象自动 `JSON.stringify`） |
| `image(item)` / `content(block)` | 输出原生 MCP 图片或 `ContentBlock`（支持 `data:` URI、`{ image_url }`、`tools.read` 返回值或 `tools.read_many` 单项 `files[i]`；拒绝 `http(s)` 外链） |
| `store(key, val)` / `load(key)` / `store_keys()` | 按 `credential_id` 分桶的跨轮 JSON 键值存储（同凭证内 `Explore` 与 `Exec` 共享；传 `undefined` 删除；每桶 64 键 / 4 MiB） |
| `yield_control()` / `exit()` | `yield_control()` 返回 `undefined` 并请求外层 `Explore`/`Exec` 提前刷新输出并返回 `cell_id`；`exit()` 立即成功退出并保留 `store()` 写入 |
| `setTimeout` / `clearTimeout` | 异步定时器（Cell 退出时自动清理） |
| `as_settled` / `stream_settled` | 按完成顺序消费并发 Promise 集合 |
| `performance.now()` | 单调毫秒计时 |

---

## `config.json` 配置参考

完整示例见 [config.example.json](config.example.json)。所有字段均严格校验，未知字段会报错：

| 字段 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `listen` | `127.0.0.1:42373` | MCP 监听地址（**必须为回环地址**） |
| `auth_file` | *必填* | 密钥存储文件绝对路径（仅存 SHA-256） |
| `default_cwd` | *必填* | 默认工作目录（已存在的绝对路径）；当其位于凭证授权 `roots` 内且未被 `protected_paths` 拒绝时优先使用，否则回退到凭证首个 `root` |
| `state_dir` | *必填* | 任务账本、日志、恢复记录与 PID 目录（绝对路径） |
| `admin` | `null` | `{ listen, tickets_file }`；监听地址须为独立回环端口（`init` 默认 `127.0.0.1:42374`） |
| `ssh` | `null` | 可选反向隧道 `{ host, hostname, host_key_alias, remote_port }` |
| `shell` | `"auto"` | `auto`（Windows 依次 `pwsh` → `powershell` → `cmd`，其他平台 `bash`）或 `pwsh` / `powershell` / `cmd` / `bash` |
| `js_engine` | `"quickjs"` | Code Mode 引擎：`quickjs`（默认）或 `v8`（需编译开启 `js-v8`；可用 `serve --js-engine` 临时覆盖） |
| `durability` | `"balanced"` | `balanced`（默认，原子落盘但跳过逐次 `fsync`）或 `strict`（每次落盘屏障同步 `sync_all`） |
| `default_max_output_tokens` | `null`（即 `10000`） | 可选 Code Mode 默认输出 token 预算（`128..=50000`，约 4 字节/token；按目标宿主截断阈值调整） |
| `requests_per_minute` | `240` | 单客户端每分钟请求上限 |
| `exec_limits` | `{ max_processes: 256, max_memory_mb: null, restricted_token: false }` | Windows Job Object 进程数/内存上限与降权令牌选项 |
| `protected_paths` | `[私有目录]` | 禁止所有文件工具访问的路径列表（建议加入私有目录、`.ssh` 等；配置文件与可执行文件本身也会受保护） |

## 常用 CLI 命令

```powershell
# 服务管理
reach init --directory <NEW_ABS_DIR> --cwd <ABS_DIR> [--listen 127.0.0.1:42373] [--admin-listen 127.0.0.1:42374] [--no-admin]
reach --config <CONFIG> check                                # 校验配置与目录
reach --config <CONFIG> serve [--background] [--js-engine quickjs|v8]
reach --config <CONFIG> status                               # 查看运行状态与隧道状态（别名 doctor）
reach --config <CONFIG> ui [--no-open]                       # 打开或打印管理台一次性登录链接
reach --config <CONFIG> stop                                 # 校验 daemon.pid 并停止进程树
reach --config <CONFIG> catalog                              # 导出当前工具目录

# 密钥管理（均支持热生效，无需重启）
reach --config <CONFIG> token issue --principal <P> [--label <L>] [--scopes read,write,exec,tasks] [--ttl-hours 720] [--root <ABS_DIR> ...] [--token-file <FILE>]
reach --config <CONFIG> token list
reach --config <CONFIG> token roots <CRED_ID> --add <ABS_DIR>
reach --config <CONFIG> token roots <CRED_ID> --remove <ABS_DIR>
reach --config <CONFIG> token revoke <CRED_ID>
```

---

## 安全边界与默认配额

- **身份与归属**：密钥格式 `reach_<id>.<secret>`，服务端仅保存 SHA-256。`Tasks` 与 `Terminal` 按 `principal` 隔离；Code Mode 的 `store()`、`Wait` 与 V8 工作进程复用按 `credential_id` 隔离（同一凭证内的 `Explore` 与 `Exec` 共享状态，撤销与目录热更新在每次嵌套调用时即时重校验）。无 `read` 权限的 `write-only` 凭证在编辑冲突与回执中会被脱敏，不回显源码片段与 `diff`。
- **JS 运行时**：
  - **QuickJS-NG（默认）**：独立 OS 线程，64 MiB 堆上限、512 KiB 栈上限、禁止所有 `import`。
  - **V8（可选 `--features js-v8`）**：独立 `reach __v8-worker` 子进程（24 MiB 管道 IPC 帧上限），禁用 `import`、`Atomics`、`SharedArrayBuffer`、`WebAssembly` 与可缩放 `ArrayBuffer`；Isolate 128 MiB 堆 + 64 MiB 固定 `ArrayBuffer` 上限，Windows 下叠加 `KILL_ON_JOB_CLOSE`、`ActiveProcessLimit=1` 与 384 MiB Job Object 内存上限。单次 OOM abort 仅终止该 worker。
- **OS 边界**：文件工具限制在授权 `roots` 内并拒绝 `protected_paths` 与符号链接跟随；一旦授予 `exec` 或 `terminal`，命令运行在当前 OS 账户权限下。**任务归属不是 OS 沙箱**，处理不可信代码请结合独立系统账户、容器或虚拟机。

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

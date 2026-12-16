<div align="center">

# Reach

**给 AI Agent 装上一双真正的本机手**

单文件、零运行时依赖的 Rust MCP 服务 —— 让本地或远程 Agent 直接、安全、低 Token 消耗地操作你的电脑。

[![Release](https://img.shields.io/github/v/release/Teens-in-Times/reach-mcp?style=flat-square&color=24684f)](https://github.com/Teens-in-Times/reach-mcp/releases)
[![Rust](https://img.shields.io/badge/Rust-2024%20Edition-24684f?style=flat-square&logo=rust)](Cargo.toml)
[![Platform](https://img.shields.io/badge/Windows-x86__64%20ConPTY-24684f?style=flat-square)](THIRD_PARTY_NOTICES.md)
[![License](https://img.shields.io/badge/License-MIT-4e5b54?style=flat-square)](LICENSE)

</div>

---

Reach 直接向支持 Streamable HTTP 的 MCP 客户端提供原生级**文件读写、AST 代码导航、精确编辑与多文件补丁、一次性 Shell 与持久 ConPTY 终端**能力。不套娃第二个 Agent，不依赖 Python / Node 运行时胶水层；由 MCP 客户端负责调用审批，Reach 负责鉴权、路径沙箱、参数校验、资源归属与进程树兜底。

## 核心特性

- **极轻交付，开箱即用**：独立 Rust 二进制（Windows 附带微软签名 ConPTY 运行库），内置浅/暗色双主题本机 Web 控制台与可选 SSH 反向隧道，零外部运行时依赖。
- **为低 Token 与高命中率打磨**：默认 `balanced` 模式仅暴露 5–6 个全厂商兼容的扁平强类型工具，配合双轨输出（紧凑纯文本 + 强类型 JSON）与 HTTP `gzip` 透明压缩，大幅压低上下文开销。
- **代码原生级阅读与编辑**：单趟流式读、条件差分读（`since_sha256`）、`tree-sitter` 多语言 AST 大纲与 `#Symbol` 直达、图片智能缩放；编辑强制 12 位短 SHA-256 乐观锁（OCC），支持行区间替换、`*** Begin Patch` 与标准 Unified Diff 双格式补丁。
- **崩溃原子与可追溯恢复**：Windows 单文件优先使用 `ReplaceFileW` 崩溃原子替换，多文件提交落盘前保留原始副本并持有排他句柄；可通过 `Recover` 显式安全回滚，服务中断或重启绝不静默重放未完成命令。
- **顺手的 Shell 与真 PTY 终端**：自动探测 `pwsh` 7+ / `powershell` / `cmd` / Git `bash`，支持免 Shell 直启 `argv`、一次性 `stdin`、ANSI/`\r` 降噪与 SSE 进度保活；按需授予 `terminal` scope 即可使用完整 ConPTY 全屏持久终端。
- **清晰的本机安全边界**：默认仅监听回环地址；每个客户端独立签发 Bearer 密钥，支持工作目录热更新与即时撤销；Windows 子进程与终端全程受 Job Object 进程树护栏（可选内存上限与受限令牌降权）约束，管理控制台与 Agent 密钥完全隔离。

## 架构一览

```mermaid
flowchart LR
    Agent["本地 / 远程 AI Agent<br/>(MCP Client)"] -->|"Loopback 或 SSH 反向隧道<br/>Streamable HTTP + gzip"| Server["reach serve<br/>127.0.0.1:42373/mcp"]
    Browser["本机浏览器<br/>(一次性登录票据)"] -->|"Local Only + CSRF"| Admin["内嵌 Web 控制台<br/>127.0.0.1:42374"]

    subgraph Reach["Reach 单体执行器 (Rust)"]
        Server --> Guard["Bearer 鉴权 · 路径沙箱 · 限流 · 审计"]
        Admin --> Guard
        Guard --> Files["Read / Search / Edit<br/>AST 大纲 · OCC · ReplaceFileW · Recover"]
        Guard --> Exec["Shell / Tasks<br/>Job Object · SSE 保活 · 崩溃不重放"]
        Guard --> Pty["Terminal (可选)<br/>ConPTY · VT100 屏幕快照"]
    end
```

## 快速开始

### 1. 获取二进制

**方式 A：直接下载预编译便携包（Windows x86_64 推荐）**

前往 [GitHub Releases](https://github.com/Teens-in-Times/reach-mcp/releases/latest) 下载 `reach-*-windows-x86_64.zip` 并解压。请保持 `reach.exe`、`conpty.dll` 和 `x64/OpenConsole.exe` 的相对目录结构不变。

**方式 B：从源码构建**

```powershell
cargo build --release --locked
./scripts/prepare-windows-runtime.ps1 -Destination ./target/release
```

> 如需更小体积且不需要 `tree-sitter` 代码大纲，可加上 `--no-default-features` 构建（仍保留 Markdown / TOML 大纲与全部核心能力）。

### 2. 初始化并启动

```powershell
# 初始化私有配置目录（需为新目录，自动收紧 Windows ACL / Unix 0700 权限）
reach init --directory C:\Reach\private --cwd C:\Workspace

# 后台启动服务（默认 MCP: 127.0.0.1:42373，管理台: 127.0.0.1:42374）
reach --config C:\Reach\private\config.json serve --background

# 查看运行状态 / 打开本机 Web 控制台 / 停止服务
reach --config C:\Reach\private\config.json status
reach --config C:\Reach\private\config.json ui
reach --config C:\Reach\private\config.json stop
```

> 不需要 Web 控制台可在 `init` 时附加 `--no-admin`。`stop` 会校验 `daemon.pid` 对应镜像并清理整个进程树；未完成任务在下次启动时统一标记为 `interrupted`，绝不重放。

## 接入 MCP 客户端

### 方式 A：通过本机 Web 控制台（最省事）

运行 `reach --config C:\Reach\private\config.json ui`，浏览器会自动打开带 3 分钟一次性登录票据的控制台。点击**「添加客户端」**选择权限与工作目录，即可一键复制完整的 MCP JSON 配置；后续也可在页面里随时**热更新工作目录**、**轮换**或**撤销**密钥，无需重启服务。

### 方式 B：通过 CLI 签发密钥

```powershell
# 签发一把编码助手钥匙（默认 balanced 模式）
reach --config C:\Reach\private\config.json token issue `
  --principal coding-agent `
  --label "代码助手" `
  --profile balanced `
  --scopes read,write,exec,tasks `
  --root C:\Workspace `
  --ttl-hours 2160 `
  --token-file C:\Reach\private\coding-agent.token

# 常用维护命令
reach --config C:\Reach\private\config.json token list
reach --config C:\Reach\private\config.json token roots <credential-id> --add C:\OtherWorkspace
reach --config C:\Reach\private\config.json token revoke <credential-id>
```

将签发好的密钥写入你的 MCP 客户端配置（具体外层字段名依客户端而定）：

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

**远程 Agent 接入**：在 `config.json` 中填写 `ssh` 配置段（参考 [config.example.json](config.example.json)），Reach 会自动维护一条指向远端回环端口的 SSH 反向隧道（`-R 127.0.0.1:<remote_port>:127.0.0.1:42373`），加密传输且不修改系统 VPN、路由或 DNS；管理端口 `42374` 永远不会被自动转发。

## 工具面与暴露模式

Reach 提供三种工具呈现模式，共用同一套强类型执行引擎，可按客户端分别指定：

| 模式 | 工具数量 | 特点与适用场景 |
| :--- | :---: | :--- |
| **`balanced`** *(推荐默认)* | 5–6 个 | 读写/搜索/编辑/执行权限清晰分离，零顶层 `oneOf` 全厂商 Schema 兼容，Token 成本与一次命中率最均衡 |
| **`compact`** | 2 个 | 仅注册 `Run` 与 `Discover`，极度压缩工具列表体积，按需查询详细参数签名 |
| **`native`** | 全展开 | 每个底层操作独立注册为单独工具，适合需要逐操作细粒度审批的客户端 |

### 核心能力一览（以 `balanced` 为例）

| 工具 | 涵盖操作 | 核心亮点 |
| :--- | :--- | :--- |
| **`Read`** | 读文件 · 目录树 · 看图 | 单趟流式读、`path:start-end` 行切片、`outline:true` 多语言 AST 大纲（Rust / Python / TS / JS / Markdown / TOML）、`path#Symbol` 符号直达、`since_sha256` 条件差分读、递归目录树（`depth: 1..4`）、PNG/JPEG/GIF/WebP 自动缩放到 1568px（可选 `original_image:true`） |
| **`Search`** | `glob` · `grep` | 并行有序遍历与正则检索，自动遵循 `.gitignore`（可开关），支持上下文行与结果上界控制 |
| **`Edit`** | `edit` · `write` · `patch` · `recover` | 显式 `create`/`replace`/`append` 杜绝隐式覆盖；精确文本或 `start_line`/`end_line` 行区间单次/批量替换；CRLF 自适应、行尾空白容错与失配邻近行诊断；同时支持 `*** Begin Patch` 与 Unified Diff；支持 `preview:true` 预览与 `Recover` 显式回滚 |
| **`Shell`** | `run` · `poll` · `input` · `cancel` · `tasks` | 支持 Shell 命令或免冷启动 `argv` 直启、单次覆盖 `shell`/`env`/`stdin`；默认 `PYTHONUTF8=1` 与 Windows OEM/ACP 解码；ANSI/`\r` 进度条自动降噪；运行中实时尾部预览、非零退出码不误报 `isError`；最长 300s 等待并支持 SSE `notifications/progress` 保活 |
| **`Terminal`** *(可选)* | `open` · `read` · `input` · `resize` · `close` · `list` | 需显式授予 `terminal` scope；真正的微软签名 ConPTY 持久会话，支持全屏 TUI、VT100 屏幕快照差分、回滚历史与扩展按键（Ctrl/Alt/F1–F12/ShiftTab） |
| **`Info`** | 环境自省 | 返回服务版本、当前与可用 Shell 列表、当前身份/权限/授权根目录与实际终端后端能力 |

## 常用配置项

完整示例见 [config.example.json](config.example.json)：

| 配置字段 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `listen` | `127.0.0.1:42373` | MCP 服务监听地址（仅限回环） |
| `admin.listen` | `127.0.0.1:42374` | 本地 Web 管理台地址（可删去或用 `--no-admin` 关闭） |
| `shell` | `"auto"` | Shell 选择：`auto`（Windows 优先 `pwsh` → `powershell` → `cmd`，其他平台 `bash`）或固定为 `pwsh` / `powershell` / `cmd` / `bash` |
| `ssh` | `null` | 可选内置 SSH 反向隧道配置（`host` / `hostname` / `host_key_alias` / `remote_port`） |
| `exec_limits` | `max_processes: 256` | Windows Job Object 护栏：进程数上限、可选 `max_memory_mb` 内存上限、可选 `restricted_token: true` 剥离管理员特权 |
| `protected_paths` | `[私有目录]` | 禁止所有文件工具访问的受保护路径（建议包含私有目录、程序目录与 `.ssh`） |
| `requests_per_minute` | `240` | 单客户端每分钟请求速率上限 |

## 安全边界与进阶保证

- **密钥与归属**：密钥格式为 `reach_<id>.<secret>`（32 字节 OS 随机数），服务端仅落盘 SHA-256。相同 `principal` 共享任务与终端视图，不同 `principal` 相互不可见。管理台登录票据有效期 3 分钟且用后即废，兑换 `HttpOnly; SameSite=Strict` Cookie（最长 8 小时 / 闲置 30 分钟失效）并强制校验 CSRF 与 `Origin`/`Host`。
- **执行边界**：文件工具严格限制在授权 `roots` 内并拒绝访问 `protected_paths`；但授予 `exec` / `terminal` 后，命令运行在当前 OS 用户上下文下（即使启用了 `restricted_token`），面向不可信代码仍建议结合独立 OS 账户、容器或 VM 隔离。Bearer 鉴权不替代公网 OAuth/TLS，如需公网暴露请前置 TLS/OAuth 网关。

<details>
<summary>展开查看完整默认配额、文件原子性与断连/重试语义</summary>

### 文件版本、提交与恢复
- 修改已有文件必须提供当前内容 SHA-256（完整 64 位或 12 位以上短前缀，如 `Read` 返回的 `v=a1b2c3d4e5f6`；补丁亦支持文件头内联 `@<hash>`）。
- 完整保留 UTF-8/BOM、CRLF、混合换行与无尾换行；显式拒绝 UTF-16 与二进制文件文本修改。
- 单文件覆盖优先走崩溃原子路径（Windows 同目录落盘 + `ReplaceFileW`，Unix `NamedTempFile::persist`，回执标记 `crash_atomic: true`）；遇跨卷/ACL 限制自动回退为排他句柄原位写入。多文件提交持有排他句柄统一核验、写入与回滚，逐文件报告 `applied` / `rolled_back` / `rollback_failed`。
- `Recover(source_task_id)` 会对比原始、目标与当前版本，恢复时须显式传入各文件当前版本并作为新任务执行，避免误覆盖外部改动。

### 任务、终端与断连语义
- HTTP 断连不会取消已提交的任务或终端。需要幂等安全重试时，应在首次调用显式指定 `operation_id`（终端输入对应 `input_id`）；未指定 ID 的临时任务到期自动回收，避免长期运行占满账本。
- 服务重启后，上次未结束的任务与终端均标记 `interrupted`，不会自动重建或重放。

### 默认容量配额
| 资源 | 默认上限 |
| :--- | :--- |
| 并发执行 Worker | 4 |
| 活跃/排队任务 | 总计 32 / 单 `principal` 8 |
| 结束任务保留 | 128 条 / 日志总计 256 MiB / 恢复数据 256 MiB / 最长 7 天 |
| 单流日志 / 单页读取 | 16 MiB / 12 KiB |
| 显式 `operation_id` 幂等墓碑 | 10,000 条 |
| 持久终端会话 | 总计 8 / 单 `principal` 4 / 闲置 30 分钟回收 |
| 终端输出环 / 结束缓存 | 单会话 1 MiB / 结束后最多 64 个、保留 1 小时 |
| 终端输入队列 | 32 项 / 单次最大 8 KiB |
| 审计日志轮转 | 5 MiB（保留 1 个历史代，仅记录元数据不记录正文） |

</details>

## 开发与验证

```powershell
# 准备测试所需的微软签名 ConPTY 运行库
./scripts/prepare-windows-runtime.ps1 -Destination ./target/debug/deps

# 格式、静态检查（双 feature）与单元测试
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo clippy --locked --no-default-features -- -D warnings
cargo test --locked

# 打包 Windows 便携 Release ZIP 与校验文件
./scripts/build-windows-release.ps1 -Destination .\dist
```

仓库中的 `scripts/test-service-recovery.cjs` 与 `scripts/test-ui.cjs` 仅用于开发期真实进程故障恢复与管理页 DOM 行为验收，服务端运行不依赖 Node。

## 文档与许可

- [架构说明](docs/architecture.md) · [v0.3 重构验收记录](docs/refactor-v0.3.md) · [配置示例](config.example.json) · [第三方声明（ConPTY 等）](THIRD_PARTY_NOTICES.md)
- Windows x86_64 为核心验证目标；非 Windows 平台可用，但不保证同等的强制文件锁与进程树清理语义。
- 本项目采用 [MIT License](LICENSE) 开源。

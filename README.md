<div align="center">

# Reach

**给 AI Agent 装上一双真正的本机手（QuickJS-NG / 可选 V8 Code Mode 驱动）**

基于 Rust + 内嵌 QuickJS-NG（默认，可选 V8）引擎的独立 MCP 服务 —— 以一次往返编排整段工具链，让本地或远程 Agent 高效、安全地操控你的电脑。

[![Release](https://img.shields.io/github/v/release/Teens-in-Times/reach-mcp?style=flat-square&color=24684f)](https://github.com/Teens-in-Times/reach-mcp/releases)
[![Rust](https://img.shields.io/badge/Rust-2024%20Edition-24684f?style=flat-square&logo=rust)](Cargo.toml)
[![Runtime](https://img.shields.io/badge/Code%20Mode-QuickJS--NG%20%7C%20V8-24684f?style=flat-square)](src/code_mode/mod.rs)
[![Platform](https://img.shields.io/badge/Windows-x86__64%20ConPTY-24684f?style=flat-square)](THIRD_PARTY_NOTICES.md)
[![License](https://img.shields.io/badge/License-MIT-4e5b54?style=flat-square)](LICENSE)

</div>

---

Reach 直接向支持 Streamable HTTP 的 MCP 客户端提供 **OpenAI Codex 风格 Code Mode**（默认内嵌 QuickJS-NG，可选 `--features js-v8` 启用 V8）与原生级底层原语（文件读写、AST 代码导航、精确编辑与多文件补丁、一次性 Shell、持久 ConPTY 终端）。不套娃第二个 Agent，不依赖外部 Python / Node 运行时；由 MCP 客户端负责调用审批，Reach 负责鉴权、路径沙箱、参数校验、资源归属与进程树兜底。

> **v0.6.0 破坏性更新**：工具暴露模式已全面切换为 Code Mode 优先（`code` / `code_only` / `native`），移除了旧版 `compact` 与 `balanced` 模式。

## 核心特性

- **OpenAI Codex 风格 Code Mode**：每次 `Explore` / `Exec` 在全新隔离的 JS 运行时（默认进程内 QuickJS-NG，~1ms 冷启动、硬 64 MiB 堆与 512 KiB 栈限制；可选 `--features js-v8` 启用隔离 V8 子进程池）中运行 ES 模块 JavaScript（支持顶层 `await` 与 `Promise.all` 并发），通过 `tools.*` 直接调用本机底层操作，把过去 5–10 轮「搜 → 读 → 改 → 测」往返压缩成 1 次请求。
- **完整 Cell 生命周期与跨轮状态**：原生支持 `// @exec: {"yield_time_ms": 10000, "max_output_tokens": 10000}` 首行 pragma、`yield_control()` 主动让出与超时返回 `cell_id`、`Wait` 增量续读或强杀（`terminate: true`）、`exit()` 提前成功退出、`store()` / `load()` 按 `credential_id` 隔离的跨轮持久化（同读写凭证内 `Explore` 与 `Exec` 共享）、`as_settled` / `stream_settled` 并发流式组合器与 `ALL_TOOLS` 元数据。
- **顺手上下文（Piggyback Context）**：大幅减少无意义的补充 `Read` 往返：
  - `Shell` 非零退出时，自动从 `stderr`/`stdout` 解析前 3 个授权目录内的报错位置（Rust/Go/TS/Python/MSVC），附带上下 3 行源码与 12 位短 `v=<hash>`（硬上限 1,500 字节，严格过路径沙箱，即时响应与 `Tasks`/`Poll` 延迟查询一致）。
  - `Grep` 搜索时顺手附带最多 32 个命中文件的 12 位短 `file_hashes`（复用已读内存零额外 I/O，`files_only` 文本输出同样附带 `(v=hash)`），命中即改无需先读。
  - `Edit` / `Write` 发生乐观锁版本冲突时，若快照缓存命中，自动附上统一 Diff 与最新版本号。
- **代码原生级阅读、编辑与恢复**：单趟流式读、`since_sha256` 条件差分读、`tree-sitter` 多语言 AST 大纲与 `#Symbol` 直达、图片智能缩放；编辑强制 12 位短 SHA-256 乐观锁，支持行区间替换、`*** Begin Patch` 与标准 Unified Diff 双格式补丁；Windows 单文件优先 `MoveFileExW` 崩溃原子替换，支持 `Recover` 显式安全回滚。
- **顺手的 Shell 与真 PTY 终端**：自动探测 `pwsh` 7+ / `powershell` / `cmd` / Git `bash`，支持免 Shell 直启 `argv`、一次性 `stdin`、ANSI/`\r` 降噪与 SSE 进度保活；按需授予 `terminal` scope 即可使用微软签名 ConPTY 全屏持久终端。
- **内置管理台与安全边界**：仅监听回环地址，内置浅/暗色双主题本机 Web 控制台（一次性登录票据 + `HttpOnly` Cookie + 同源 `X-Reach-Session` 双因子会话 + CSRF + 登录限流）与可选 SSH 反向隧道；默认 QuickJS-NG Cell 在独立线程中受 64 MiB 堆上限与栈深上限保护，启用 V8 时运行在独立 `reach __v8-worker` 子进程（剥离 `Atomics` / `SharedArrayBuffer` / `WebAssembly`、禁止所有 `import` 与可缩放 `ArrayBuffer`，Windows 受 `KILL_ON_JOB_CLOSE` + `ActiveProcessLimit=1` + 384 MiB Job Object 内存上限约束），单次超大堆分配导致的 V8 abort 不会拖垮主服务。

## 架构一览

```mermaid
flowchart LR
    Agent["本地 / 远程 AI Agent<br/>(MCP Client)"] -->|"Loopback 或 SSH 反向隧道<br/>Streamable HTTP + gzip"| Server["reach serve<br/>127.0.0.1:42373/mcp"]
    Browser["本机浏览器<br/>(一次性登录票据)"] -->|"Local Only + CSRF"| Admin["内嵌 Web 控制台<br/>127.0.0.1:42374"]

    subgraph Reach["Reach 执行器 (Rust + QuickJS-NG / V8)"]
        Server --> Guard["Bearer 鉴权 · 路径沙箱 · 限流 · 审计"]
        Admin --> Guard
        Guard --> CM["Code Mode 调度器<br/>Explore / Exec / Wait · store/load"]
        CM -->|"Promise.all 并发路由"| Core["统一强类型执行核心 (Hand)"]
        Guard -->|"native 模式直调"| Core
        Core --> Files["Read / Glob / Grep / Edit / Patch<br/>AST 大纲 · OCC · MoveFileExW · Recover"]
        Core --> Exec["Shell / Tasks + 错误源码上下文<br/>Job Object · SSE 保活 · 崩溃不重放"]
        Core --> Pty["Terminal (可选)<br/>ConPTY · VT100 屏幕快照"]
    end
```

## 工具面与暴露模式

Reach 提供三种模式，可按客户端密钥分别指定；Code Mode 下所有内部工具均以 **TypeScript `.d.ts` 声明**注入工具描述（而非冗长嵌套 JSON Schema）：

| 模式 | 暴露工具 | 适用场景 |
| :--- | :--- | :--- |
| **`code`** *(推荐默认)* | `Explore` · `Exec` · `Wait` | **读写分离**：`Explore` 仅注入只读 `tools.*`（客户端可放心自动放行）；`Exec` 注入全部已授权 `tools.*`；两者共享 `store()` / `load()` |
| **`code_only`** | `Exec` · `Wait` | **极致精简**：对标 Codex CLI `code_mode_only`，适合全自动放行的主力 Agent |
| **`native`** | 最多 22 个原子工具 | 直接暴露每个底层 MCP 操作，适合需要逐操作细粒度审批或兼容传统客户端的场景 |

### Code Mode 示例（1 次往返完成搜 → 读 → 改 → 验）

```js
// @exec: {"yield_time_ms": 15000, "max_output_tokens": 4000}
const hits = await tools.grep({ cwd: "src", pattern: "old_name" });
const files = [...new Set(hits.matches.map((m) => m.path))];

await Promise.all(
  files.map((path) =>
    tools.edit({
      cwd: "src",
      path,
      old_string: "old_name",
      new_string: "new_name",
      expected_sha256: hits.file_hashes[path.replace(/\\/g, "/")],
      replace_all: true,
    })
  )
);

const check = await tools.shell({ argv: ["cargo", "check"], wait_seconds: 60 });
text({ updated: files.length, exit: check.result?.exit_code, errors: check.result?.error_context });
```

### 内置全局辅助函数（Code Mode 运行时内）

| 辅助 API | 说明 |
| :--- | :--- |
| `INPUTS` | 可选 `inputs?: Array<{ key, value }>` 旁路参数注入的只读冻结严格 Proxy 对象（null 原型、访问未知键直接抛 `ReferenceError` 并列出可用键；上限 64 项 / 唯一键 ≤ 256B / 总计 8 MiB），传文件内容、`edit`/`apply_patch` 片段或正则可省去 JS 双重转义（路径名如 `"src/app.py"` 可直接作 `key`） |
| `tools.<snake_case>(args)` | 异步调用已授权的 Reach 原语（如 `tools.read`、`tools.apply_patch`、`tools.terminal_open`），resolve 为强类型 JSON 结果，失败 reject |
| `ALL_TOOLS` | 当前 Cell 可用工具的 `{ name, description, signature }[]` 数组 |
| `text(val)` / `console.log(...)` | 输出文本（对象自动 `JSON.stringify`，不污染宿主 stdout） |
| `image(item)` / `content(block)` | 输出原生 MCP 图片或 `ContentBlock`（支持 `data:` URI、`{ image_url }` 或直接传入 `tools.read`/`tools.image` 的结果；拒绝 `http(s)` 外链） |
| `store(key, val)` / `load(key)` | 按 `(credential_id, 只读/读写级别)` 分桶的跨轮 JSON 键值存储（同读写凭证内 `Explore`/`Exec` 共享，每桶上限 64 键 / 4 MiB） |
| `yield_control()` / `exit()` | 主动刷新输出并返回 `cell_id` 继续后台运行 / 立即成功退出并保留已写入的 `store()` |
| `setTimeout` / `clearTimeout` | 异步定时器（Cell 退出时自动取消） |
| `as_settled` / `stream_settled` | 按完成顺序异步消费并发 Promise 集合 |

## 快速开始

### 1. 获取二进制

**方式 A：下载预编译便携包（Windows x86_64 推荐）**

前往 [GitHub Releases](https://github.com/Teens-in-Times/reach-mcp/releases/latest) 下载 `reach-*-windows-x86_64.zip` 并解压。请保持 `reach.exe`、`conpty.dll` 和 `x64/OpenConsole.exe` 的相对目录结构不变。

**方式 B：从源码构建**

```powershell
# 默认构建（QuickJS-NG + tree-sitter AST，轻量快速）：
cargo build --release --locked
# 如需同时启用可选 V8 引擎（Windows 启用 js-v8 时确保 CARGO_TARGET_DIR 与 CARGO_HOME 同盘符）：
# cargo build --release --locked --features js-v8
./scripts/prepare-windows-runtime.ps1 -Destination ./target/release
```

> 如不需要 `tree-sitter` 代码大纲，可使用 `--no-default-features --features js-quickjs`（仍保留 Markdown / TOML 大纲与完整 QuickJS-NG Code Mode）。

### 2. 初始化并启动

```powershell
# 初始化私有配置目录（需为新目录，自动收紧 Windows ACL / Unix 0700 权限）
reach init --directory C:\Reach\private --cwd C:\Workspace

# 后台启动服务（默认 MCP: 127.0.0.1:42373，管理台: 127.0.0.1:42374）
reach --config C:\Reach\private\config.json serve --background

# 查看状态 / 打开本机 Web 控制台 / 停止服务
reach --config C:\Reach\private\config.json status
reach --config C:\Reach\private\config.json ui
reach --config C:\Reach\private\config.json stop
```

> 不需要 Web 控制台可在 `init` 时附加 `--no-admin`。`stop` 会校验 `daemon.pid` 镜像并清理整个进程树；未完成任务在下次启动时标记 `interrupted`，绝不重放。

## 接入 MCP 客户端

### 方式 A：通过本机 Web 控制台（推荐）

运行 `reach --config C:\Reach\private\config.json ui`，浏览器自动打开带 3 分钟一次性登录票据的控制台。点击**「添加客户端」**选择权限、模式（`code` / `code_only` / `native`）与工作目录，一键复制完整 MCP JSON 配置；后续支持**热更新工作目录**、**轮换**与**撤销**密钥，无需重启服务。

### 方式 B：通过 CLI 签发密钥

```powershell
# 签发一把编码助手钥匙（默认 code 模式；全自动客户端可改为 --profile code_only）
reach --config C:\Reach\private\config.json token issue `
  --principal coding-agent `
  --label "代码助手" `
  --profile code `
  --scopes read,write,exec,tasks `
  --root C:\Workspace `
  --ttl-hours 2160 `
  --token-file C:\Reach\private\coding-agent.token

# 常用维护命令
reach --config C:\Reach\private\config.json token list
reach --config C:\Reach\private\config.json token roots <credential-id> --add C:\OtherWorkspace
reach --config C:\Reach\private\config.json token revoke <credential-id>
```

将签发好的密钥写入你的 MCP 客户端配置：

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

**远程 Agent 接入**：在 `config.json` 中填写 `ssh` 配置段（参考 [config.example.json](config.example.json)），Reach 会自动维护一条指向远端回环端口的 SSH 反向隧道，加密传输且不修改系统 VPN、路由或 DNS；管理端口 `42374` 永远不会被自动转发。

## 常用配置项

完整示例见 [config.example.json](config.example.json)：

| 配置字段 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `listen` | `127.0.0.1:42373` | MCP 服务监听地址（仅限回环） |
| `admin.listen` | `127.0.0.1:42374` | 本地 Web 管理台地址（可用 `--no-admin` 关闭） |
| `shell` | `"auto"` | Shell 选择：`auto`（Windows 优先 `pwsh` → `powershell` → `cmd`，其他平台 `bash`）或显式指定 |
| `ssh` | `null` | 可选内置 SSH 反向隧道配置（`host` / `hostname` / `host_key_alias` / `remote_port`） |
| `exec_limits` | `max_processes: 256` | Windows Job Object 护栏：进程数上限、可选 `max_memory_mb`、可选 `restricted_token: true` |
| `protected_paths` | `[私有目录]` | 禁止所有文件工具访问的受保护路径（建议包含私有目录、程序目录与 `.ssh`） |
| `requests_per_minute` | `240` | 单客户端每分钟请求速率上限 |

## 安全边界与进阶保证

- **密钥与归属**：密钥格式 `reach_<id>.<secret>`（32 字节 OS 随机数），服务端仅存 SHA-256。相同 `principal` 共享任务、终端与 Cell；`store()` / `load()` 进一步按 `(principal, 只读/读写级别)` 分桶（同一读写凭证的 `Explore` 与 `Exec` 共享状态，同 `principal` 的只读与读写凭证彼此隔离）；不同 `principal` 严格隔离。
- **V8 隔离边界**：使用 `denoland/rusty_v8` 预编译库（未启用需自定义 fork 的 `v8_enable_sandbox` 编译开关，但每个 Cell 运行在独立一次性 `reach __v8-worker` 子进程中，最小环境变量与 stdio 句柄继承，通过带 magic 与 24 MiB 帧上限的管道 IPC 通信）。Windows 下子进程受 `KILL_ON_JOB_CLOSE` + `ActiveProcessLimit=1` + 384 MiB Job Object 内存上限约束，单次超大堆分配或 V8 内部 fatal OOM abort 仅终止该 worker 而不影响主 MCP 服务。Isolate 内设 128 MiB 堆上限 + 64 MiB 固定 `ArrayBuffer` 堆外上限 + 引导层禁用可缩放 `ArrayBuffer`（`maxByteLength`）+ 单次近 OOM 终止回调，移除 `Atomics`/`SharedArrayBuffer`/`WebAssembly`，禁止静态与动态 `import`，单 Cell 上限 500 次嵌套调用（并发 8，先于全局 32 槽位获取）、16 MiB 待处理输入 / 单次回复 / 待排空回复预算、256 个活跃定时器、最长存活 10 分钟；每次嵌套工具调用均实时重校验密钥状态（撤销与目录热更新即时生效），并记录执行、拒绝与取消审计日志。
- **OS 执行边界**：文件工具严格限制在授权 `roots` 内并拒绝 `protected_paths`；授予 `exec` / `terminal` 后命令运行在当前 OS 用户上下文下，面向不可信代码仍建议结合独立 OS 账户、容器或 VM 隔离。

<details>
<summary>展开查看底层原语清单与默认容量配额</summary>

### 底层原语（22 个，对应 `tools.<snake_case>`）
- **文件与搜索**：`Read` / `Glob` / `Grep` / `Image`（`Read` 支持 `metadata_only: true` 批量取哈希与行尾统计、`raw: true` 去行号，并在命中 `cwd` 内时附带 POSIX `rel_path`）
- **编辑与恢复**：`Write` / `Edit` / `ApplyPatch` / `Delete` / `Rename` / `Recover`（`Delete` 支持 `empty_dir: true` 安全删空目录；`Explore`/`Exec` 支持顶层无状态已存在 `cwd` 继承）
- **命令与任务**：`Shell` / `Tasks`（`limit` `1..=200`） / `Poll` / `Input` / `Cancel`
- **持久终端**：`TerminalOpen` / `TerminalRead` / `TerminalInput` / `TerminalResize` / `TerminalClose` / `Terminals`
- **自省**：`Info`

### 默认容量配额
| 资源 | 默认上限 |
| :--- | :--- |
| 活跃 V8 Cell | 总计 16 / 单 `principal` 8 / 最长存活 10 分钟 |
| `inputs` / `INPUTS` 旁路 | 单次调用最多 64 项 / 唯一键名 ≤ 256B / 总计 ≤ 8 MiB（与 `code` 8 MiB 上限独立；支持任意路径作 `key`） |
| 单 Cell 嵌套工具调用 / 堆内存 | 500 次 / 128 MiB |
| `store()` / `load()` 存储 | 每桶 64 键 / 4 MiB / 单值 1 MiB（按 `(principal, 读写级别)` 分桶，全局 64 桶） |
| 并发执行 Worker | 4 |
| 活跃/排队任务 | 总计 32 / 单 `principal` 8 |
| 结束任务保留 | 128 条 / 日志总计 256 MiB / 恢复数据 256 MiB / 最长 7 天 |
| 显式 `operation_id` 幂等墓碑 | 10,000 条 |
| 持久终端会话 | 总计 8 / 单 `principal` 4 / 闲置 30 分钟回收 |
| 审计日志轮转 | 5 MiB（保留 1 个历史代，仅记录元数据） |

</details>

## 开发与验证

```powershell
# 准备测试所需的微软签名 ConPTY 运行库
./scripts/prepare-windows-runtime.ps1 -Destination ./target/debug/deps

# 格式、静态检查与单元测试
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked

# 打包 Windows 便携 Release ZIP 与校验文件
./scripts/build-windows-release.ps1 -Destination .\dist
```

## 文档与致谢

- [架构说明](docs/architecture.md) · [配置示例](config.example.json) · [第三方声明（ConPTY / V8 / Codex 致谢）](THIRD_PARTY_NOTICES.md)
- Code Mode 运行时设计致敬 [openai/codex](https://github.com/openai/codex)（`codex-rs/code-mode*`，Apache-2.0）。
- 本项目采用 [MIT License](LICENSE) 开源。

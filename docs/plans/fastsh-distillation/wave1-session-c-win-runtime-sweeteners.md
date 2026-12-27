# Wave 1 / 会话 C（W1-C）：Windows 原生引擎（IOCP / Node Shim / PS 引导）、Win32 锁退避与 Shell 三颗小糖果

- **推荐分支名**：`feat/w1-c-win-runtime`
- **包含项**：
  - `P0-4`：Windows `sh` 统一 IOCP + Job Object **150ms 孤儿管道截断** + `PYTHONUNBUFFERED=1` + 排除 `conhost.exe`/`openconsole.exe`
  - `P0-5`：Node `.cmd` Shim 安全直调 `node.exe` + 冷 PowerShell `[ScriptBlock]::Create(FromBase64)` 去 CLIXML + `cmd.exe` 防当前目录劫持
  - `P0-7`：Win32 瞬时共享锁指数退避 (`[10, 25, 50, 100, 150]ms`)
  - 🍬 **`S1`**：`compact: "auto"` 精确读防误伤 + 零计数/CJK/主流 Linter 错误保底
  - 🍬 **`S2`**：PowerShell ↔ Bash 方言误写检测与精准自愈提示
  - 🍬 **`S3`**：10 分钟限频精准可替代命令活体脚标提示 + `rg`/`grep`/`diff` `exit 1` 非错误语义
  - **MIT 开源致谢**：`NOTICE` + `THIRD_PARTY_NOTICES.md`
- **外层 Prompt 预算影响**：**0 B**
- **子 Agent 额度规划**：**9 名独立 Agent**（3 施工 + 2 一审 + 2 修复 + 2 全量二审，预留 1 个应急槽位，严格 `<= 10`）

---

## 1. 严格文件归属（严禁越界修改 W1-A / W1-B 的文件）

### 允许创建/修改的文件
- **Builder-1 (`Builder-WinIocpShim`) 归属**：
  - `crates/reach-core/Cargo.toml`（**仅**在现有 `windows-sys` features 中新增 `"Win32_System_IO"`，禁止增删任何 crate！）
  - **新建**：`crates/reach-core/src/windows_pty/iocp.rs`（T0，严禁引用 `engine`/`code_mode`/`jobs`/`http`，控制 `<= 550` 生产行）
  - **新建**：`crates/reach-core/src/windows_pty/node_shim.rs`（T0，控制 `<= 400` 生产行）
  - `crates/reach-core/src/windows_pty/piped.rs`（当前 492 行 — 保持 `<= 600` 生产行）
  - `crates/reach-core/src/windows_pty/mod.rs`（当前 480 行 — 保持 `<= 550` 生产行）
  - `crates/reach-core/src/process/mod.rs`（当前 227 行 — 保持 `<= 350` 生产行）
  - `crates/reach-core/src/process/sh/windows.rs`（当前 258 行 — 保持 `<= 320` 生产行）
- **Builder-2 (`Builder-WinLockBackoff`) 归属**：
  - `crates/reach-core/src/changes/io.rs`（当前 490 行 — 保持 `<= 560` 生产行）
  - `crates/reach-core/src/changes/locked.rs`（当前 242 行 — 保持 `<= 350` 生产行）
  - `NOTICE`
  - `THIRD_PARTY_NOTICES.md`
- **Builder-3 (`Builder-ShellSweeteners`) 归属**：
  - `crates/reach-core/src/process/sh/compact.rs`（当前 220 行 — 保持 `<= 500` 生产行）
  - **新建**：`crates/reach-core/src/engine/shell_hints.rs`（T3，控制 `<= 400` 生产行）
  - `crates/reach-core/src/engine/shell.rs`（当前 577 行 — **严守 `<= 650` 生产行**，所有新增提示逻辑放进 `shell_hints.rs`，仅在 `shell.rs` 做轻量调用！）
  - `crates/reach-core/src/engine/shell_helpers.rs`（当前 427 行 — 保持 `<= 500` 生产行）

### 严禁触碰的文件（留给 W1-A / W1-B）
- 严禁修改：`code_mode/*`、`operation/*`、`catalog.rs`、`http/*`、`crates/reach-connect/*`。

---

## 2. 精确技术规格

### 2.1 `P0-4`：Windows `sh` 统一 IOCP + Job Object 150ms 孤儿管道收尾 + `PYTHONUNBUFFERED=1`

1. **`windows_pty/iocp.rs`**（参考 `QwinkleTee/fastsh` `src/runner_win.rs` MIT 模式）：
   - 为 `sh` 的 stdout/stderr 创建重叠单实例命名管道（`CreateNamedPipeW` `PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE | PIPE_REJECT_REMOTE_CLIENTS`，随机高熵名防抢注），子端用可继承同步句柄（通过 `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` 严格限定仅继承 stdio 3 个句柄）。
   - 将 Job Object（`JobObjectAssociateCompletionPortInformation`）+ stdout 读端 + stderr 读端 + 手动重置 Abort Event（`RegisterWaitForSingleObject` → `PostQueuedCompletionStatus`）统一绑定到**同一个 IOCP**。
   - **收尾状态机**：
     - 监听 `JOB_OBJECT_MSG_EXIT_PROCESS` / `JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO`，并在主进程退出后做 200ms `QueryInformationJobObject(JobObjectBasicAccountingInformation)` 兜底轮询（Windows 不保证 Job 消息 100% 投递）。
     - 主进程退出后若残留后台子进程，保留短暂优雅窗口（10–50ms）即调用 `TerminateJobObject`；
     - **核心提速**：当 Job 活跃进程归零（`job_zero == true`）而管道因脱离 Job 的外部/Store 别名句柄仍未 EOF 时，启用 **`LEFT_OPEN_GRACE = 150ms`** 空闲宽限（持续写入上限 **`LEFT_OPEN_LIMIT = 2s`**），超时即 `CancelIoEx` + 50ms 排空在途 `OVERLAPPED` 后安全释放（**替代当前 `process/sh/windows.rs` 的 2 秒固定 `drain_deadline` 阻塞**）。
     - 实时向 Reach 现有 `LiveTail` / `StreamAccumulators` 回调送入字节，保持 `LiveTail` 与 `idle_ms` 100% 兼容！
   - **`Drop` 内存安全红线**：`OVERLAPPED` 与读缓冲必须堆分配固定地址（`Box`）；退出循环或异常 unwind 时必须先 `CancelIoEx` + `GetOverlappedResult(..., bWait = TRUE)` 确保内核不再写入该内存，再释放 `Box`！`UnregisterWaitEx(..., INVALID_HANDLE_VALUE)` 确保线程回调全部退出后再释放上下文！
   - **`PYTHONUNBUFFERED=1`**：在 `windows_pty/piped.rs` 的 `DEFAULT_UTF8_ENV_BLOCK` 与 `EnvBlock::build` 中与 `PYTHONUTF8=1` / `PYTHONIOENCODING=utf-8` 一同默认注入 `PYTHONUNBUFFERED=1`（用户显式传入时尊重用户值）。

### 2.2 `P0-5`：Node `.cmd` Shim 安全直调 + 冷 PowerShell 无 CLIXML 引导 + `cmd.exe` 防劫持

1. **`windows_pty/node_shim.rs`**：
   - 当 `piped.rs` 执行扩展名为 `.cmd` 的目标程序时，调用 `try_match_node_cmd_shim(program, cwd, env)`：
     - 仅检查 `0 < len <= 16 KiB`、合法 UTF-8 的文件；
     - 显式拒绝包含 `NPM_PREFIX_JS`/`NPM-PREFIX.JS`/`FOR /`/`POWERSHELL`/`PWSH`/`SETX ` 的脚本（防绕过复杂逻辑）；
     - 严格匹配 4 类标准 npm/Node `cmd-shim` 模板（现代 `GOTO START` / 传统 `@IF EXIST "%~dp0\node.exe"` / `NPM_SHIM_JS` / 极简包装），且校验相对目标路径无 `%`/控制符/绝对路径/shell 元字符且 `.js` 目标真实存在；
     - 严格保留原模板的 `node.exe` 选择优先级（同目录 `node.exe` vs `PATH`）；匹配成功则直接返回 `(node_exe, prefix_args)` 跳过 `cmd.exe`；任何不匹配一律安全退回原 `cmd.exe /d /s /c` 路径。
2. **冷启动 PowerShell `[ScriptBlock]::Create(...)` 引导（`process/mod.rs`）**：
   - 保留 Reach 现有的暖 `PwshPool` 快路径不动！
   - 对冷启动路径（`Powershell` 5.1 / 无 standby 的 `Pwsh`），将 `-EncodedCommand` 替换为 `-NoLogo -NoProfile [-NonInteractive] -Command <bootstrap>`：
     - 小脚本（`<= 20,000 B`）用标准 UTF-8 Base64 内联 `[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('...'))`，超长脚本落安全临时文件后 `[IO.File]::ReadAllText(...)`（RAII 守卫退出清理）；
     - 通过 `[ScriptBlock]::Create($text)` 整本预解析并执行，彻底消除 PowerShell `-EncodedCommand` 把 stderr 异常包装成 `#< CLIXML ...` 的顽疾，且保持原 `$LASTEXITCODE` / `$?` 退出码语义完全一致。
3. **`cmd.exe` 当前目录劫持防护（`process/mod.rs`）**：
   - 当通过 `ShellKind::Cmd` 启动且调用方未显式设置 `NoDefaultCurrentDirectoryInExePath` 时，若命令行未引用仅存在于 `cwd` 的本地脚本，默认注入 `NoDefaultCurrentDirectoryInExePath=1`（或明确在单测验证安全行为）。

### 2.3 `P0-7`：Win32 瞬时共享锁退避（`changes/io.rs` & `changes/locked.rs`）

- 定义退避序列 `const WIN_LOCK_BACKOFF_MS: [u64; 5] = [10, 25, 50, 100, 150];`（总计最多 335ms）。
- 在 Windows 下打开独占写句柄（`Locked::open`）或原子重命名遇到瞬时共享违例（`raw_os_error() == Some(32 | 33)`，或非只读文件的 `Some(5)`）：
  - **绝不**对 `FILE_ATTRIBUTE_READONLY` 的 `os error 5` 做无效重试；
  - **绝不**绕过 `reject_reparse_point`（符号链接/重解析点必须立刻 fail-closed）；
  - 重试耗尽仍被占用则照常返回 Reach 原有 `Failure::conflict(...)`。

### 2.4 🍬 Shell 三颗小糖果（`S1` / `S2` / `S3`）

1. **🍬 `S1`：`compact: "auto"` 精确读防误伤 + 零计数/CJK/Linter 保底（`process/sh/compact.rs`）**
   - 新增命令行意图识别：当最终命令阶段为 `cat`/`diff`/`git diff`/`git show`/`rg`/`grep`/`ls`/`head`/`tail`/`nl` 时，**跳过 stdout 折叠**（仍允许 stderr 折叠），防止代码或 diff 中连续相同行（如连续 `}`、空行）被误折成 `[... repeated N more times]`！
   - 升级错误信号守卫：
     - 支持零计数排除（`"0 errors"`, `"0 failed"`, `"Errors: 0"`, `"0个错误"`, `"无错误"` 不算真错误）；
     - 支持中文（`错误`/`失败`/`报错`/`致命`）与日文（`エラー`/`失敗`/`例外`）错误行 100% 保留；
     - 新增 Linter 警告保底识别（`cargo clippy`, `go vet`, `eslint`, `ruff`, `mypy`, `tsc`, `biome`, `pyright`, `dotnet`）：显式检查警告的工具绝不把 `warning:` 折叠丢弃。
2. **🍬 `S2`：PowerShell ↔ Bash 方言误写自愈提示（`engine/shell_hints.rs`）**
   - 当 `sh` 执行失败（`exit_code != 0`）时做零成本启发式诊断（写入现有 `ShellReply.hint` 并累计 `shell_hints_emitted`）：
     - 在 Bash/sh 下检测到 PowerShell cmdlet（如 `Get-ChildItem`/`Get-Content`/`Select-String`/`Invoke-WebRequest`）：提示对应 Reach 原生工具或 POSIX 等价命令；
     - 在 Windows PowerShell 5.1 下检测到 `&&` / `||` 解析报错：提示改用 `; if ($?) { ... }` 或 `shell: "pwsh"`；
     - 在 PowerShell 下检测到常见 POSIX 报错习惯（如 `export FOO=bar`、`2>&1 | head -n`、`rm -rf`）：给出精准改写建议或指向 `tools.glob`/`tools.read`/`tools.delete`。
3. **🍬 `S3`：10 分钟限频精准可替代命令活体脚标 + `exit 1` 非错误语义（`engine/shell_hints.rs`）**
   - 在 `sh` 成功运行后，若命令属于**纯参数级可精确替代的外部开壳**（严格保守，不误伤带复杂参数的命令）：
     - `findstr` / `Select-String`（简单搜索）→ 提示 `tools.grep`；
     - `Get-Content` / `cat`（单文件查看，无管道重定向）→ 提示 `tools.read`；
     - `Get-ChildItem` / `dir /s /b`（无复杂脚本块）→ 提示 `tools.glob`；
     - `python -c` 仅做 `json.load` 格式化 → 提示可在 JS Code Mode 直接 `JSON.parse`；
     - 同一替换对全局限频 **10 分钟内最多提示 1 次**（避免刷屏，测试可注入时钟），并记录 `telemetry.record_shell_hint()`。
   - **非错误 `exit 1` 语义**：当单条命令（不含 `&&`/`||`/`;`/多行）为 `rg`/`grep`/`diff` 且 `exit_code == Some(1)`、`stderr` 为空时，不触发失败诊断提示（不污染 `hint` 与 `error_context`）。

### 2.5 MIT 开源合规致谢（`NOTICE` & `THIRD_PARTY_NOTICES.md`）

- 按 Reach 现有 `openai/codex` 致谢体例，在 `NOTICE` 与 `THIRD_PARTY_NOTICES.md` 新增 `QwinkleTee/fastsh`（`https://github.com/QwinkleTee/fastsh`, Copyright (c) 2026 fastsh contributors, MIT License）完整 MIT 许可原文及借鉴模块清单；在所有新借鉴算法文件头部加上 `// Adapted in part from QwinkleTee/fastsh (...), Copyright (c) 2026 fastsh contributors, licensed under MIT.`。

---

### 2.6 云端 Linux 容器施工特别红线（关键！）

若云端环境为 **Linux 容器**，默认 `cargo test`/`clippy` 不会编译 `#[cfg(windows)]` 块，因此必须遵守以下 3 条硬规则：
1. **纯逻辑与 Win32 FFI 解耦**：
   - `node_shim.rs` 的 4 类模板解析/校验逻辑、`compact.rs`、`engine/shell_hints.rs`、`changes` 退避策略判定逻辑、冷 PowerShell bootstrap 字符串拼装与 Base64 编码逻辑，全部写成**平台无关纯 Rust 代码**，在 Linux 与 Windows 上均可直接跑满单元测试！
   - 仅将真正的 Win32 API 调用（`CreateNamedPipeW`、`CreateIoCompletionPort`、`GetQueuedCompletionStatus`、`CancelIoEx`、`GetOverlappedResult`、`RegisterWaitForSingleObject` 等）放在 `#[cfg(windows)]` 薄封装层内。
2. **强制 Windows 目标交叉检查**：在云端环境检查是否可用 `cargo check --target x86_64-pc-windows-gnu`（或 `x86_64-pc-windows-msvc`）；若环境已安装 Windows target 或 `cargo-xwin`，**必须**跑通 Windows target 编译检查；若环境无 Windows stdlib，Phase 2 `Reviewer-Win32Safety` 与 Phase 4 `Auditor-WinRuntimeTests` 必须逐一对照 `Cargo.lock` 中 `windows-sys 0.61` 真实 crate 源码核验每一个导入符号、结构体字段名、函数参数类型与 feature 门控，严禁盲写 Windows API 签名！
3. **非 Windows 回归零破坏**：确保 Linux/macOS 下的 `cargo test --workspace --locked` 与 `--no-default-features` 100% 通过。

---

## 3. 验收标准与测试清单

- [ ] **孤儿管道基准测试**：在 Windows 下运行子进程立即打印就绪并启动后台孙进程休眠 25s 且继承 stdout/stderr 的用例，`sh` 在 **`< 500ms`** 内干净返回（远快于旧的 2s+ 排空），且后台孙进程被 Job Object 彻底收割。
- [ ] **Node `.cmd` Shim 测试**：覆盖 4 类标准模板直调成功、含 `FOR /` 或 `NPM_PREFIX_JS` 的复杂 `.cmd` 安全回退 `cmd.exe`、目标路径穿越字符被拒。
- [ ] **PowerShell 无 CLIXML 测试**：故意在冷启动 PowerShell 抛出异常，验证 stderr 为干净纯文本，不含 `#< CLIXML`。
- [ ] **Win32 瞬时锁退避测试**：模拟临时文件短暂独占锁 60ms 后释放，验证 `Locked::open` 自动退避成功；只读文件与符号链接/重解析点立刻失败不重试。
- [ ] **小糖果 `S1` / `S2` / `S3` 全覆盖测试**：精确读不折叠、`"0 errors"`/`"0个错误"` 不误判、方言误写精准提示、可替代命令 10 分钟限频、`grep`/`diff` `exit 1` 空 stderr 不误报诊断。
- [ ] `arch_fitness` 全绿（特别注意 `arch_windows_pty_boundary_clean`、`arch_no_prod_unwrap`、每文件 `<= 700` 生产行），全套 7 条验证命令全绿（Windows 先跑 `scripts/prepare-windows-runtime.ps1`）。

---

## 4. 云端会话编排提示词（直接复制给云端主控 Agent）

```markdown
你正在执行 Reach MCP 特性蒸馏计划的 **Wave 1 / 会话 C（W1-C）**。
请先完整阅读 `AGENTS.md` 和 `docs/plans/fastsh-distillation/wave1-session-c-win-runtime-sweeteners.md`，以及相关现有源码（`windows_pty/{piped.rs,mod.rs,job.rs}`、`process/{mod.rs,sh/windows.rs,sh/compact.rs}`、`engine/{shell.rs,shell_helpers.rs}`、`changes/{io.rs,locked.rs}`、`NOTICE`、`THIRD_PARTY_NOTICES.md`）。

### 编排纪律（严格遵守）
- 本会话采用**四阶段多 Agent 流水线**，总独立子 Agent 数量严格控制在 **9 个**（硬上限 10，预留 1 个应急槽位），**禁止同一子 Agent 跨阶段自审自修**：
  1. **Phase 1 并行施工（3 名独立 Builder，文件零重叠）**：
     - `Builder-WinIocpShim`：负责 `crates/reach-core/Cargo.toml`（仅加 `Win32_System_IO`）、`windows_pty/{iocp.rs, node_shim.rs, piped.rs, mod.rs}`、`process/mod.rs`、`process/sh/windows.rs`（实现 P0-4 IOCP 150ms 孤儿管道 + `PYTHONUNBUFFERED=1`，P0-5 Node `.cmd` 直调 + 冷 PS `[ScriptBlock]::Create` 无 CLIXML + `cmd.exe` 防劫持，及完整单元/集成测试）。
     - `Builder-WinLockBackoff`：负责 `changes/{io.rs, locked.rs}`、`NOTICE`、`THIRD_PARTY_NOTICES.md`（实现 P0-7 Win32 瞬时共享锁退避与测试，并规范写入 `QwinkleTee/fastsh` MIT 致谢）。
     - `Builder-ShellSweeteners`：负责 `process/sh/compact.rs`、`engine/{shell_hints.rs, shell.rs, shell_helpers.rs}`（实现小糖果 S1/S2/S3 与完整单测，严格控制 `engine/shell.rs <= 650` 生产行）。
  2. **Phase 2 独立一审（派发 2 名全新 Reviewer）**：
     - `Reviewer-Win32Safety`：重点审计所有 `unsafe` Win32 代码（`OVERLAPPED` 生命周期与 `CancelIoEx`+`GetOverlappedResult` 同步排空、`UnregisterWaitEx` 同步销毁、命名管道安全标志、`node_shim` 注入防护、`changes` 锁退避绝不绕过只读/重解析点、`windows_pty` T0 模块边界）。
     - `Reviewer-ShellSemantics`：专审冷 PS 退出码与 `$LASTEXITCODE`/`$?` 一致性、`S1`/`S2`/`S3` 误判率、700 行红线、零 `.unwrap()`、`NOTICE`/`THIRD_PARTY_NOTICES.md` MIT 合规性及文件归属洁净度。
  3. **Phase 3 独立修复（派发 2 名全新 Fixer）**：
     - `Fixer-Win32AndLocks` 与 `Fixer-ShellSweeteners` 逐条关闭所有一审问题并补充回归测试。
  4. **Phase 4 全量二审（派发 2 名全新 Final Auditor）**：
     - `Auditor-WinRuntimeTests`：执行 `scripts/prepare-windows-runtime.ps1` 后重点验收 Windows PTY / IOCP 孤儿管道 / Node Shim / PS 无 CLIXML / Lock Backoff 实战测试。
     - `Auditor-FullGates`：运行完整验证矩阵（`cargo fmt --check`、双 `clippy -- -D warnings`、双 `cargo test`、`REACH_V8_JITLESS=1`、`node --test`），确认全部通过、零告警、零越界修改。

严禁触碰 `code_mode/*`、`operation/*`、`catalog.rs`、`http/*`、`crates/reach-connect/*`。全部 Phase 4 审核通过后输出总结报告。
```

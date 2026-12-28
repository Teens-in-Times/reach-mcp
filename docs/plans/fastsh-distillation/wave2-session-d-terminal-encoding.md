# Wave 2 · 会话 W2-D 深度实现规格（`P1-4` 终端流控强化 + `P1-6` Windows 非 UTF-8 无损编码引擎）

> **源码出处**：蒸馏自 `QwinkleTee/fastsh` (`v2.0.3`, MIT) `src/session.rs`（5,915 行）、`src/runner_win.rs`（`write_all_handle_overlapped_timeout`）与 `src/encoding.rs`（2,953 行）。
> **归属模块**：T0 `crates/reach-core/src/util.rs` + `util/encoding.rs`（NEW）；T2 `terminal/**`、`files/read/{snapshot_read.rs, large_stream.rs}`、`files/edit/{apply.rs, plan.rs, fs_ops.rs, tests.rs}`、`files/search/grep/scan.rs`。
> **兼容约束**：① **零外层 Schema 改动**（`port:<N>`/`@exit`/`/regex/` 复用现有 `wait_for: Option<String>`）；② 不破坏 `snapshot_read.rs` 原有公共函数签名（保证与并行 W2-C 零编译冲突）；③ 优先**零新依赖**（不改 `Cargo.toml`/`Cargo.lock`），绝不碰 `reach-connect`。

---

## 一、`P1-4`：终端流控强化（`crates/reach-core/src/terminal/`）

### 1.1 精确常量（来自 `fastsh/src/session.rs`）
```rust
const STDIN_STALL_MS: u64 = 10_000;                      // Windows 重叠写 stdin 卡死超时 10s
const LINE_GRACE: Duration = Duration::from_millis(100); // stdout/stderr 跨流等待行完整宽限 100ms
const HELD_SPILL_BYTES: usize = 64 * 1024;               // 暂存另一流上限 64 KiB（防内存膨胀）
const REGEX_SCAN_OVERLAP_BYTES: usize = 2_048;           // 单行正则增量扫描重叠窗口 2 KiB
const REGEX_SCAN_MULTILINE_OVERLAP_BYTES: usize = 16 * 1024; // 多行正则重叠窗口 16 KiB
const WAIT_FOR_CACHE_MAX: usize = 32;                    // 编译后 wait_for 正则缓存上限
const WAIT_FOR_CACHE_MAX_PATTERN_BYTES: usize = 1_024;   // 超 1 KiB 正则不缓存
const PORT_PROBE_TIMEOUT_MS: u64 = 10;                   // 单次 TCP loopback 探测超时 10ms
const PORT_POLL_INTERVAL_MS: u64 = 25;                   // port:<N> 探测间隔 25ms
```

### 1.2 `wait_for` 增强解析与执行（`terminal/session/ops/wait.rs`）
复用现有 `wait_for: Option<String>`，保持对纯字面量子串 100% 向后兼容：
1. **`@exit`**：等待会话进程彻底退出且输出管道排空（`is_fully_finished()`），超时返回当前缓冲并标记 `matched = false`。
2. **`port:<N>`**：
   - 解析 `1..=65535`（`port:0` 或非法数字在启动/等待前直接报明确错误，绝不泄漏子进程！）；
   - **关键防误命中守卫**：每轮 TCP 探测**之前**先检查进程是否已退出或被 kill（防止子进程因 `EADDRINUSE` 死亡却误连到外部已监听的旧服务！）；
   - 双栈探测：`TcpStream::connect_timeout(127.0.0.1:N, 10ms)` 失败且未取消时再探 `[::1]:N`；连上后再复检一次 `!exited` 才认定 `connected = true`；
   - 探测失败则用 `Condvar::wait_timeout`（受进程退出/取消即时唤醒）等 `25ms` 后下一轮。
3. **`/pattern/`（及 `(?i)` 等内联标志）**：
   - **Reach 兼容语法**：以 `/` 起止（且长度 `>= 2`，支持 `\/` 转义，或尾部 `i`/`m`/`s` 标志）解析为正则，其余普通字符串保持现有字面量语义（避免破坏已有含 `.`/`[`/`(` 的字面量 `wait_for` 调用！）。
   - **CRLF + 多行兼容关键点**（`fastsh` #96 实战坑）：用 `RegexMatcherBuilder::new().multi_line(true).crlf(true).line_terminator(None).size_limit(2 MiB).dfa_size_limit(2 MiB)`（若用 `regex::RegexBuilder` 亦配置 `multi_line(true)` + `crlf(true)` + `size_limit(2 MiB)` + `dfa_size_limit(2 MiB)`，使 `^`/`$` 识别 `\r\n` 同时允许正则直接匹配 `\r?\n`）。
   - **增量重叠窗口（`snapshot_window_raw_from`）**：
     - 普通单行正则回看 `2 KiB`（对齐到换行后起始），多行正则回看 `16 KiB`（向前回溯至上一 `\n` 且**绝不劈裂 `\r\n` 对**）；
     - 跳过前导 `0..=3` 个 UTF-8 续字节（`(b & 0b1100_0000) == 0b1000_0000`）对齐到合法字符边界；
     - 若窗口起始不在行首，记录守卫字节 `prev_byte`（非 `\n` 时在匹配缓冲前拼入 1 字节非 ESC 字符并从偏移 `1` 起搜，防止 `^` 在窗口截断处误匹配！）；
     - **排除写前旧输出（`start_cursor` + `regex_matches_with_min_pos`）**：`proc_send(..., wait_for)` 在写入 stdin 前一刻快照输出偏移 `start_cursor`，剥离 ANSI 时同步跟踪偏移（`strip_ansi_with_offset`），要求匹配区间满足 `m.end() > min_pos`（零宽匹配要求 `m.start() >= min_pos`）；遇旧输出命中时按 1 个 UTF-8 标量推进 `pos`（并跳到 `min_pos - 2 KiB` 处防止退化为 O(N²) 扫描），确保横跨旧/新边界的重叠匹配（如 `aba` 跨 `aba`+`ba`）绝不漏检！

### 1.3 非 PTY 管道 `100ms LINE_GRACE` 行完整性对齐（`terminal/session/state.rs`）
Python/Node/Cargo 经常分两次 `write()` 发出正文与 `\n`，导致非 PTY 合并 stdout/stderr 时警告插到 stdout 半行中间。精确状态机：
- 新增字段：`open_line: Option<(Stream, Instant)>`、`held: Vec<u8>`、`held_since: Option<Instant>`。
- **`push_stream(stream, data, cap)`**：
  1. 先调用 `release_overdue()`（若 `held_since.elapsed() >= 100ms` 立即刷出 `held`）。
  2. 若 `open_line` 属于**另一条流**（`open != stream`）：把 `data` 暂存进 `held`，设置 `held_since.get_or_insert_with(Instant::now)`；若 `held.len() > 64 KiB` 则立即 `release_held()` 防堆积。
  3. 若 `open_line` 属于**当前流**且 `data` 中含 `\n`（找到最后一个换行 `whole = memrchr(b'\n', data) + 1`）且 `held_since.is_some()`：
     - 先把 `data[..whole]` 推入主缓冲并清空 `open_line`；
     - 取出 `held`，将其完整行部分推入主缓冲，再将 `data[whole..]` 与 `held` 剩余半行递归整理入队！
  4. 否则直接追加并更新 `open_line = (*data.last() != b'\n').then_some((stream, now))`。
- **`end_stream(stream)`**：若 `open_line` 属于刚 EOF 的流，立刻 `release_held()`。
- **Condvar 等待步进**：当 `held_since.is_some()` 时，`wait_timeout` 步长上限夹紧到 `LINE_GRACE (100ms)`，超时即调用 `release_overdue()` 并立即可见，绝不饿死无换行交互提示符（如 `>>> `）。
- **末尾不完整 UTF-8 标量扣留（`drainable_len`）**：进程仍存活且未指定显式非 UTF-8 编码时，若缓冲末尾 `1..=3` 字节是不完整的 UTF-8 前导序列（`from_utf8` 返回 `error_len() == None`），暂不排空这 `1..=3` 字节留待下一块拼齐，彻底消除跨块假 `U+FFFD`。

### 1.4 Windows 重叠非阻塞 stdin 写 + `10s` 超时 + `stdin_desynced` 断路器（`ops/send.rs` + `session/io/`）
解决子进程不读 stdin 导致 `WriteFile` 永久阻塞、且**强关写句柄会发 EOF 误执行半截 shell 命令**的致命痛点：
- Windows 非 PTY 管道创建时，stdin 写端采用重叠命名管道（`FILE_FLAG_OVERLAPPED`），配每会话手动重置 `shutdown_event`。
- **`write_all_handle_overlapped_timeout(handle, data, stall_timeout=10s, cancel, shutdown_event)`**：
  1. 创建独立手动重置 `io_event`（**严禁 `ov.hEvent == NULL`**！）；按 **`8 KiB`** 分块循环写（每写完一块刷新 10s 卡死计时器）。
  2. 每次 `WriteFile` 前检查 `cancel` 与 `shutdown_event`，并调用 `ResetEvent(io_event)`。
  3. `WriteFile` 返回 `ERROR_IO_PENDING` 时，在 `[io_event, shutdown_event]` 上循环 `WaitForMultipleObjects`（步长 `1..=25ms`，边等边查 `cancel` 与 `stall_timeout`）。
  4. **Wave 1 内存安全铁律**：一旦超时/取消/关机（`abort.is_some()`），**必须先 `CancelIoEx(handle, &ov)` 再同步阻塞 `GetOverlappedResult(handle, &ov, &mut partial, TRUE)`** 彻底排空内核 I/O 后才能返回或释放栈上 `ov` 与 `data` 切片！
  5. 累计已确认字节数 `written += partial`；判定 `delivery_uncertain = !completed && last_err != ERROR_OPERATION_ABORTED`。
- **`stdin_desynced` 断路器**：
  - 若写入失败且 `bytes_written != 0 || delivery_uncertain`：记录 `stdin_desynced = Some((bytes_written, total))`，**保持写句柄打开（绝不发 EOF！）**，返回明确错误告知已确认字节数；
  - 后续任何 `proc_send` 调用在 `ensure_writable` 处立即 fail-closed 拒绝，提示用户 `proc_read` 或关闭/重建会话。
- 非 Windows 平台：同样保留 `stdin_desynced` 状态字段与无阻塞/超时写保护，确保契约跨平台一致。

---

## 二、`P1-6`：Windows 非 UTF-8 无损编码引擎（T0 `crates/reach-core/src/util/encoding.rs`）

### 2.1 依赖策略（优先零新依赖！）
- **首选方案（零 `Cargo.toml`/`Cargo.lock` 改动，离线 `--locked` 100% 稳过）**：
  - UTF-8 零拷贝快路径 + 纯 Rust UTF-16LE/BE（含/不含 BOM）+ 纯 Rust Windows-1252（80–9F 精确映射表）；
  - `#[cfg(windows)]` 直接链接 `kernel32` FFI：
    - `GetConsoleOutputCP() -> u32`、`GetOEMCP() -> u32`、`GetACP() -> u32`；
    - `MultiByteToWideChar(cp, MB_ERR_INVALID_CHARS, ...)`（严格拒绝非法多字节）+ `WideCharToMultiByte(cp, WC_NO_BEST_FIT_CHARS / WC_ERR_INVALID_CHARS, ..., &mut used_default_char)`（严格拒绝静默替换 `?`，注意 UTF-8/GB18030 代码页 65001/54936 不支持 `lpUsedDefaultChar` 需传 `NULL` 并配合 `WC_ERR_INVALID_CHARS`！）。
  - `#[cfg(not(windows))]`：纯 Rust 支持 UTF-8（含 BOM）、UTF-16LE/BE（含/不含 BOM）、Windows-1252；未知非 UTF-8 编码标注 `lossy` 并在 `edit` 写前 fail-closed 拒绝静默破坏。
- 若 VM 有 crates.io 访问且确需在 Linux 上也完整编解码 CJK 代码页，可仅在 `crates/reach-core/Cargo.toml` 引入 `encoding_rs = "0.8"`（绝不碰 `reach-connect`）。

### 2.2 Windows 16 代码页映射与自动探测优先级（直接取自 `fastsh/src/encoding.rs`）
- 支持的 Windows 代码页表：`866 (IBM866)`, `874`, `932 (Shift-JIS)`, `936 (GBK)`, `949 (EUC-KR)`, `950 (Big5)`, `1250..=1258`, `54936 (GB18030)`。
- **三段式优先级 `detect_windows_codepage_encoding(console_cp, oem_cp, acp)`**：
  1. 非 0 且非 `65001` 的 `GetConsoleOutputCP()` 优先（例如用户 `chcp 936`）；
  2. 后台 MCP 服务无附着控制台（`console_cp == 0`）或 UTF-8 控制台（`65001`）时，看 `GetOEMCP()`（映射表中命中 `932`/`936`/`949`/`950`/`866`/`874` 等）；
  3. 再看 CJK 多字节 ANSI 代码页：`matches!(acp, 932 | 936 | 949 | 950 | 54936)`（**故意不把 Western CP437/65001 主机上的乱码盲目当 Windows-1252**！）。
- 支持环境变量 `REACH_FALLBACK_ENCODING`（三态 `Explicit(enc) | Disabled | Unset`；`none`/`utf-8`/空串显式关闭，未设置走系统代码页）。

### 2.3 解码流程、UTF-16 BOM 陷阱与 `SourceEncoding` 无损往返
```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceEncoding {
    Utf8 { bom: bool },
    Utf16Le { bom: bool },
    Utf16Be { bom: bool },
    Codepage(CodePageId),
}
```
1. **UTF-8 零拷贝快路径**：有效 UTF-8 字节直接返回（检测是否带 `\xEF\xBB\xBF` BOM 以在编辑回写时保留原 BOM！）。
2. **UTF-16LE/BE BOM 精确校验（`decode_utf16_bom_body`）**：
   - 空体（仅 2 字节 BOM）必须合法返回空串；
   - 不含 NUL 但恰巧合法 UTF-8 的汉字 UTF-16LE（如 `漢字` = `22 6F 57 5B`）因已有 BOM 仍必须按 UTF-16 解码；
   - 对前 `FALLBACK_PROBE_BYTES (64 KiB)` 严格无替换解码，拒绝孤立代理项或解码出 `U+0000`（防止二进制伪装成 UTF-16）。
3. **非 UTF-8 探测（`probe_needs_fallback`）**：检查前 `64 KiB` + 从首个 UTF-8 错误偏移起的 `64 KiB` 无 NUL 字节，且目标代码页能**零错误**完整解码该探测窗口。
4. **`files/edit` 写前强制无损校验（`verify_lossless_source_roundtrip`）**：
   - 遇二进制（`is_binary`）→ 拒绝原地编辑；
   - `decoded.invalid_sequences > 0` 或 `encode_text_for_source(&decoded.text, src_enc) != Ok(raw_bytes)` → **fail-closed 报错拒绝修改**（绝不静默把 GBK/Shift-JIS/UTF-16 文件洗成 UTF-8 或吞掉无法往返的字节！）；
   - 编辑成功后调用 `encode_text_for_source(&new_text, src_enc)`：若新文本引入了原代码页无法表达的字符（`had_unmappable`），同样报错拒绝写盘；通过则按**原编码 + 原 BOM** 原子回写。
   - **安全铁律**：`!can_read` write-only 模式下，编码校验失败报错**绝不可包含任何原文片段**（必须走现有 `scrub_write_only_error`）。
5. **`files/read/{snapshot_read.rs, large_stream.rs}` 与 `files/search/grep/scan.rs`**：
   - `snapshot_read.rs` 保持既有公开函数签名不变（新信息可通过新增辅助函数或结构体非破坏性方法提供，防与 W2-C 合并冲突）；
   - `grep/scan.rs` 在 UTF-8 探测失败时回落到探测编码解码扫描，并在发生 lossy `U+FFFD` 替换时记录告警。

---

## 三、必测回归与对抗清单（`crates/reach-core/tests/w2_terminal_encoding.rs`）

1. **`wait_for` 全模式**：
   - `port:<N>`：本地临时监听 `TcpListener`（IPv4 & IPv6）启动延迟监听命中、进程提前退出不误连外部端口、`port:0` 拒绝；
   - `@exit`：进程正常退出与超时返回；
   - `/regex/`：跨块多行匹配、`\r\n` 边界、`start_cursor` 排除发送前的旧提示符、ANSI 转义码下的偏移对齐、无效正则报错不 panic。
2. **`100ms LINE_GRACE` 与 UTF-8 续字节**：stdout 拆两包发 `"hello "` + `"world\n"` 期间 stderr 到达 `"WARN\n"` → 不插进 `"hello "` 中间；无换行提示符 `"> "` 超过 100ms 后自动释放不阻塞；3 字节中文字符跨块不产生 `U+FFFD`。
3. **`stdin_desynced` 断路器（含 Windows 重叠写）**：阻塞消费者填满管道触发超时 → 返回已确认字节数并进入 `stdin_desynced`，后续 `proc_send` 立即拒绝且不发 EOF。
4. **编码无损往返全家桶**：UTF-8（无 BOM / 有 BOM）、UTF-16LE/BE（有 BOM / 空体 / 汉字无 NUL 体）、Windows-1252、以及 Windows 下的 GBK(936)/Shift-JIS(932) 读写编辑后字节与原编码/BOM 100% 一致；非法混合字节与不可编码新字符在 `edit` 前被 `verify_lossless_source_roundtrip` fail-closed 拦截且磁盘原文件字节丝毫未动；write-only 模式下错误无内容泄漏。

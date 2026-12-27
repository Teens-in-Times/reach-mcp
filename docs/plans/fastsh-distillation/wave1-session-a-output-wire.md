# Wave 1 / 会话 A（W1-A）：JSON-Escaped Wire Cap、Code-Fence 保护与失败优先 Section 预算

- **推荐分支名**：`feat/w1-a-output-wire`
- **包含项**：`P0-1`（Antigravity JSON 转义线缆上限收敛 + 共享 Spill + Markdown 围栏安全截断）+ `P0-6`（`=== key ===` 失败段优先加权 Water-Filling + 溢出批内去重 `[same as <key>]`）
- **外层 Prompt 预算影响**：**0 B**（不改动外层 Tool 描述与 Schema）
- **子 Agent 额度规划**：**8 名独立 Agent**（2 施工 + 2 一审 + 2 修复 + 2 全量二审，预留 2 个应急槽位，严格 `<= 10`）

---

## 1. 严格文件归属（严禁越界修改 W1-B / W1-C 的文件）

### 允许创建/修改的文件
- **新建**：`crates/reach-core/src/code_mode/output/wire_fence.rs`（T3，控制 `<= 450` 行）
- **修改**：
  - `crates/reach-core/src/code_mode/output/mod.rs`（当前 16 生产行）
  - `crates/reach-core/src/code_mode/output/render.rs`（当前 9 生产行 / 369 总行 — 保持 `<= 500` 生产行）
  - `crates/reach-core/src/code_mode/output/sections.rs`（当前 228 生产行 — 保持 `<= 550` 生产行）
  - `crates/reach-core/src/code_mode/actor/payload.rs`（透传保守线缆上限开关）
  - `crates/reach-core/src/code_mode/types.rs`（如需小辅助常量/字段）
  - `crates/reach-core/src/chaos_tests/v2_lean_wire_tests.rs`（补充对抗与边界测试）

### 严禁触碰的文件（留给 W1-B / W1-C）
- 严禁修改：`Cargo.toml`、`NOTICE`、`THIRD_PARTY_NOTICES.md`、`operation/*`、`catalog.rs`、`http/*`、`code_mode/control.rs`、`windows_pty/*`、`process/*`、`engine/*`、`changes/*`。

---

## 2. 精确技术规格

### 2.1 `P0-1`：JSON-Escaped Wire Cap 收敛 + 共享 Spill + Code-Fence 平衡

1. **为什么需要**：
   - Antigravity 内联工具返回上限在 ~10 KB **JSON-RPC 线缆字节**。Reach 给 Antigravity 默认 `2,200 tokens * 4 = 8,800` 原始字节，但当文本含大量 `\n`（2B）、`"`（2B）、Windows 路径 `\`（2B）或控制字符（6B）时，序列化为 JSON 字符串后会膨胀至 10–13 KB，触发宿主二次落盘截断。
2. **`wire_fence.rs` 核心原语**（参考 `QwinkleTee/fastsh` `src/output.rs` & `src/digest.rs` MIT 设计，clean-room 贴合 Reach 实现）：
   - `pub(crate) const ANTIGRAVITY_CONSERVATIVE_RAW_BYTES: usize = 8_800;`
   - `pub(crate) const ANTIGRAVITY_MAX_WIRE_BYTES: usize = 9_200;`
   - `pub(crate) fn json_escaped_len(s: &str) -> usize`：精确匹配 `serde_json::to_string(s).len() - 2`（`"`/`\`/`\n`/`\r`/`\t`/`0x08`/`0x0c` 计 2B；其余 `0x00..=0x1f` 计 6B；其余按 UTF-8 字节计 1B）。
   - `pub(crate) fn wire_cap_for_raw_budget(raw_max_bytes: usize) -> Option<usize>`：当 `raw_max_bytes > 0 && raw_max_bytes <= ANTIGRAVITY_CONSERVATIVE_RAW_BYTES` 时返回 `Some(ANTIGRAVITY_MAX_WIRE_BYTES)`（或等比例更严上限 `min(9200, raw_max_bytes.saturating_mul(105) / 100)`，注意极小测试预算不被破坏；精确规则：若 `raw_max_bytes <= 8_800` 且开启 wire cap，则要求最终输出同时满足 `out.len() <= raw_max_bytes` **且** `json_escaped_len(&out) <= wire_limit`，其中 `wire_limit = ANTIGRAVITY_MAX_WIRE_BYTES` 在 `raw_max_bytes == 8_800` 时生效；若 `raw_max_bytes < 8_800`，按 `raw_max_bytes.max(ANTIGRAVITY_MAX_WIRE_BYTES.min(raw_max_bytes + raw_max_bytes / 10))` 或统一只在 `raw_max_bytes <= 8_800 && json_escaped_len > 9_200` 时收敛，避免误伤低预算单测！）。
     - **关键兼容细节**：现有单测中可能用极小 `max_tokens`（如 `100`、`200`）测 `render_collected`，因此收敛触发条件应为：**`max_bytes <= ANTIGRAVITY_CONSERVATIVE_RAW_BYTES && json_escaped_len(&rendered) > ANTIGRAVITY_MAX_WIRE_BYTES`**（或更一般地：当 `raw_max_bytes` 落在保守档 `<= 8_800` 且转义后超 `9_200` 时触发最多 3 轮比例缩减重渲染 + 最终 `trim_utf8_fence_safe_to_wire_budget` 兜底！这样所有短单测 100% 零回归，同时保证 8,800 B 保守档绝对不越过 9,200 B 线缆红线！）。
   - **单次 Spill 复用（禁止重渲染产生重复 `_out_N`）**：
     - 在 `render_collected` 中，先计算/落盘一次 `spill_key`（已有 `spill.and_then(|f| f(&combined))`），**把同一个 `spill_key` 传入所有收敛重渲染迭代**，绝对不允许在 3 轮收敛中多次调用 `spill` 回调浪费 `_out_N` 槽位。
   - **CommonMark `FenceTracker` + 平衡截断**：
     - 实现 `FenceTracker`（遵守 CommonMark：最多 3 个前导空格、`` ` `` 或 `~` 长度 `>= 3`、反引号 info string 内含反引号不是围栏、闭合围栏长度 `>=` 开启长度且行尾为空）。
     - `truncate_head_tail` 与 `sections.rs` 单段截断接入围栏平衡：
       - 若 Head 停在未闭合代码块内，在 omission marker 前自动闭合该围栏；
       - 若 Tail 落在一个从更早开启的代码块中，在 Tail 头部自动补开对应围栏，且若 Tail 尾部未闭合则自动闭合；
       - 严格保证补围栏后总字节数仍 `<= max_bytes`（必要时回退收缩正文，绝不超预算、绝不劈裂 UTF-8 字符）。

### 2.2 `P0-6`：Plain-Object `=== key ===` 失败优先加权 Water-Filling + 溢出批内去重

1. **失败/错误段检测（零计数 & CJK 感知）**：
   - 在 `sections.rs`（或 `wire_fence.rs`）实现轻量 `section_has_error_signal(body: &str) -> bool`：
     - 识别结构化失败标志：`"ok": false` / `ok: false` / `exit_code: <非0>` / `"exit_code": <非0>` / `error:` / `error[` / `FAILED` / `panicked at` / `Traceback (most recent call last)` / `--- FAIL` / 中文 `错误:`/`失败:`/`报错` / 日文 `エラー:`/`失敗:`；
     - **零计数排除**：严格排除 `"0 errors"` / `"0 failed"` / `"Errors: 0"` / `"failed: 0"` / `"0个错误"` / `"无错误"` / `"exit code 0"` / `"exit_code: 0"` 等假阳性！
2. **失败优先加权 Water-Filling**：
   - 当 `budget_sections` 检测到**部分段含错误信号、部分段无错误信号**（全有或全无时退回原有公平 Water-Filling）：
     - 第一梯队（通过段保底）：每个非空通过段先给最多 `128 B` 可见性保底（所有通过段保底总计不超过可用正文池的 `25%`），通过公平 water-fill 分配；
     - 第二梯队（失败段优先）：剩余正文池全部优先按 max-min water-fill 分配给失败段，保证报错堆栈尽可能完整；
     - 第三梯队（余量回流）：失败段全部吃饱后的剩余字节，回流公平 water-fill 给通过段。
   - Manifest TOC 保持原有格式，若有失败段可在 manifest 括号内附简短标记（如 `key (4.2K/80L, err)`）或保持向后兼容（先核查现有 `sections.rs` 和 `v2_lean_wire_tests.rs` 对 manifest 字符串的精确断言，**绝不破坏现有断言**！）。
3. **溢出批内去重（`[same as <first_key>]`）**：
   - 仅当 `budget_sections` 触发（即总长度超出 `max_bytes`）时启用；
   - 对非失败且长度大于 `"[same as <k>]".len()` 的段，若其 `body` 与前面某非失败段字节完全一致，直接用 `[same as <earlier_name>]` 替代正文，把省出的预算让给其他超长段！
   - 保证 `load("_out_N", { section: "<dup_key>" })` 在 Spill 原文中依然完整保留原始正文（因为 Spill 存的是去重前的 `combined`）。

---

## 3. 验收标准与测试清单

- [ ] `json_escaped_len` 与 `serde_json::to_string(s).len() - 2` 在随机 ASCII / CJK / 控制字符 / Windows 路径 / 转义引号上 100% 字节一致。
- [ ] 当 8,800 B 原始文本包含大量 `\` 与 `\n`（转义后 > 13,000 B）时，`render_collected` 收敛输出满足 `json_escaped_len(&out) <= 9_200`、有效 UTF-8、且 `spill` 回调**仅被调用 1 次**。
- [ ] Head+Tail 截断跨越 ```` ```rust ```` / `~~~~` 代码块时，输出中所有围栏 100% 平衡闭合，且长度 `<= max_bytes`。
- [ ] 10 个 `=== key ===` 段中 1 个失败（4 KB 堆栈）+ 9 个成功（各 2 KB 日志）在 `max_bytes = 5,000` 下：失败段保留绝大部分堆栈，成功段保留 >= 128 B 摘要，无任何段被静默丢弃。
- [ ] 包含 `"0 errors; 0 failed"` / `"0个错误"` 的成功段不会被误判为失败段。
- [ ] 溢出时两个相同内容的成功段，后者折叠为 `[same as <first>]`，且原 `_out_N` 仍可按段名完整读取。
- [ ] 所有生产文件 `<= 700` 行，零生产 `.unwrap()`，全套 7 条验证命令全绿。

---

## 4. 云端会话编排提示词（直接复制给云端主控 Agent）

```markdown
你正在执行 Reach MCP 特性蒸馏计划的 **Wave 1 / 会话 A（W1-A）**。
请先完整阅读 `AGENTS.md` 和 `docs/plans/fastsh-distillation/wave1-session-a-output-wire.md`，以及 `crates/reach-core/src/code_mode/output/{mod.rs,render.rs,sections.rs}` 与 `crates/reach-core/src/code_mode/actor/payload.rs`。

### 编排纪律（严格遵守）
- 本会话采用**四阶段多 Agent 流水线**，总独立子 Agent 数量严格控制在 **8 个**（硬上限 10，预留 2 个应急槽位），**禁止同一子 Agent 跨阶段自审自修**：
  1. **Phase 1 并行施工（2 名独立 Builder，文件零重叠）**：
     - `Builder-WireFence`：负责 `code_mode/output/wire_fence.rs`（新建）、`render.rs`、`actor/payload.rs`、`types.rs`（实现 P0-1：JSON 转义线缆上限收敛 <= 9,200 B、共享单次 spill、CommonMark `FenceTracker` 与 Head+Tail 围栏平衡截断，及对应单元测试）。
     - `Builder-Sections`：负责 `code_mode/output/sections.rs`、`mod.rs`、`chaos_tests/v2_lean_wire_tests.rs`（实现 P0-6：零计数/CJK 感知错误信号识别、失败段优先加权 Water-Filling、溢出批内去重 `[same as <key>]`，先与 `Builder-WireFence` 约定好共享辅助函数签名）。
  2. **Phase 2 独立一审（派发 2 名全新 Reviewer）**：
     - `Reviewer-WireBudget`：专审转义字节计算数学、UTF-8/多字节边界、Markdown 围栏各种畸形嵌套、Spill 单次调用保证、失败段误判与预算守恒。
     - `Reviewer-ArchGates`：专审 `AGENTS.md` 硬门禁（<= 700 生产行、零生产 `.unwrap()`、T3 DAG 洁净、严禁越界修改 W1-B/W1-C 文件、零破坏现有 manifest 断言与 Prompt 预算）。
  3. **Phase 3 独立修复（派发 2 名全新 Fixer）**：
     - `Fixer-WireFence` 与 `Fixer-Sections` 逐条关闭 Phase 2 全部 P0/P1/P2 Review Findings，并针对每条发现补齐回归测试。
  4. **Phase 4 全量二审（派发 2 名全新 Final Auditor）**：
     - `Auditor-TestsAndChaos`：独立审阅全部 diff 并补跑对抗边界场景与全部单元/混沌测试。
     - `Auditor-FullGates`：运行完整验证矩阵（`cargo fmt --check`、双 `clippy -- -D warnings`、双 `cargo test`、`REACH_V8_JITLESS=1`、`node --test`），确认零告警、零失败、零越界修改。

严禁触碰 `Cargo.toml`、`NOTICE`、`THIRD_PARTY_NOTICES.md`、`operation/*`、`catalog.rs`、`http/*`、`windows_pty/*`、`process/*`、`engine/*`、`changes/*`。全部 Phase 4 审核通过后汇总变更文件、行数统计与测试结果。
```

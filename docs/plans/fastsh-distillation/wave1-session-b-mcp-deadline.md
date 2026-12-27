# Wave 1 / 会话 B（W1-B）：MCP 宿主协议兼容、0-`$defs` 拍平与 Antigravity 175s 无缝让出

- **推荐分支名**：`feat/w1-b-mcp-deadline`
- **包含项**：`P0-2`（外层工具 `_meta["anthropic/alwaysLoad"]=true` + 0-`$defs`/0-`anyOf` Schema 拍平 + 严格 Budget Client 识别 + `rmcp` 缓存提示核查）+ `P0-3`（Antigravity 175s 宿主时限无缝 Yield 兜底 + 同 Principal 双生任务告警）
- **外层 Prompt 预算影响**：**严守门禁**（`Unified (*) <= 6,800 B`、`Split (*) <= 7,800 B`，不膨胀描述正文；仅合法增补极短 `_meta` 字段并在 `catalog::tests` 中实测通过）
- **子 Agent 额度规划**：**8 名独立 Agent**（2 施工 + 2 一审 + 2 修复 + 2 全量二审，预留 2 个应急槽位，严格 `<= 10`）

---

## 1. 严格文件归属（严禁越界修改 W1-A / W1-C 的文件）

### 允许创建/修改的文件
- **修改**：
  - `crates/reach-core/src/operation/mod.rs`（当前 387 生产行 — 保持 `<= 550` 生产行）
  - `crates/reach-core/src/catalog.rs`（当前 476 生产行 — 保持 `<= 580` 生产行）
  - `crates/reach-core/src/http/overrides.rs`（当前 301 生产行 — 保持 `<= 420` 生产行）
  - `crates/reach-core/src/http/mcp_handler.rs`（当前 282 生产行 — 保持 `<= 450` 生产行）
  - `crates/reach-core/src/http/outer_op.rs`（如需传递宿主 deadline 给 `Exec`/`Wait`）
  - `crates/reach-core/src/code_mode/control.rs`（当前 172 生产行 — 保持 `<= 320` 生产行）
  - `crates/reach-core/src/code_mode/mod.rs`（双生运行中 Cell 轻量哈希指纹登记与查询）
  - `crates/reach-core/src/auth/mod.rs`（仅若需给 `Principal` 增加 `client_is_antigravity: bool` 标志，必须同步补全 HTTP 集成测试）
  - **测试（强制）**：`crates/reach-core/src/http_tests/` 新增端到端 HTTP MCP 集成测试（验证 `_meta`、`0-$defs`、Antigravity 175s 截断让出、双生任务跨 Principal 隔离）

### 严禁触碰的文件（留给 W1-A / W1-C）
- 严禁修改：`Cargo.toml`、`NOTICE`、`THIRD_PARTY_NOTICES.md`、`code_mode/output/*`、`code_mode/actor/payload.rs`、`windows_pty/*`、`process/*`、`engine/*`、`changes/*`。

---

## 2. 精确技术规格

### 2.1 `P0-2`：外层 MCP Schema 极洁与 `_meta["anthropic/alwaysLoad"]`

1. **`_meta: { "anthropic/alwaysLoad": true }`**：
   - 在 `operation::typed_tool`（或 `catalog::exposed_with_env_mode_and_surface`）为所有外层暴露工具（`Explore`, `Exec`, `Wait`, `Cancel`）注入 `_meta: { "anthropic/alwaysLoad": true }`。
   - **重要核验**：当前 `reach-core` 使用 `rmcp = "=3.5.0"`。施工前先检查 `rmcp::model::Tool` 在 3.5.0 中是否包含 `meta` 字段及其 JSON 键名（`_meta`）；确保 `serde_json::to_value(&tool)` 实际输出 `"_meta": {"anthropic/alwaysLoad": true}`，不因 `serde` 忽略未知字段而静默丢失！
   - **关于 MCP `2026-07-28` `ttl_ms`/`cache_scope`**：核查 `rmcp 3.5.0` 的 `ListToolsResult` 与 `ProtocolVersion` 是否存在该字段/变体；**若 `rmcp 3.5.0` 尚无此字段，不要私自升级 `Cargo.toml`**（避免跨会话冲突），在 `mcp_handler.rs` 留下简洁 `TODO(rmcp>=3.12)` 注释即可。
2. **外层 Tool Schema 彻底 0-`$defs` / 0-`anyOf` / 0-nullable-type-array**：
   - 核查 `operation/mod.rs::clean_schema`：目前 `DefInliner` 只内联 `ref_counts <= 1` 的 `$defs`。
   - 新增面向外层工具的完整内联模式（带最大递归深度保护与循环 `$ref` 熔断，防无限展开），确保 `Explore`/`Exec`/`Wait`/`Cancel` 的 `inputSchema`：
     - 不含 `$schema`、`title`、`$defs`、`$ref`；
     - 不含 `anyOf` / `oneOf`（除非某个字段本身为合法多态，先检查 `ExecArgs` / `WaitArgs` / `CancelArgs` 的 `inputs` 等字段——注意 `ExecArgs.inputs` 支持 dual-form，切勿破坏其合法校验；若存在 `["string", "null"]` 或 `anyOf: [T, null]` 必须全部拍平！）；
     - 不含 `uint*` format。
   - 在 `catalog::tests` 中加入强断言测试：验证 `Unified` 与 `Split` 外层工具均满足 `<= 6,800 B` / `<= 7,800 B` 预算、带 `_meta["anthropic/alwaysLoad"] == true`、且零 `$defs` / 零 `["...", "null"]` / 零 `uint*`。
3. **严格识别 Budget Client（`clientInfo.name` 与 `clientInfo.title`）**：
   - 升级 `http/overrides.rs::client_default_max_output_tokens`：同时兼容 `clientInfo.name` 和 `clientInfo.title`（当 `name` 未命中时回退检查 `title`），并新增 `pub(crate) fn is_antigravity_client(name: &str, title: Option<&str>) -> bool`。
   - 绝不依赖服务端环境变量把未知客户端抬高预算（保持 fail-safe）。

### 2.2 `P0-3`：Antigravity 175s 宿主时限无缝 Yield 兜底 + 双生任务告警

1. **为什么需要**：
   - 实测 Antigravity 在 MCP 单次调用达到 **180 秒** 时会硬性中断请求并丢弃全部输出（即使服务端一直在发 `notifications/progress`）。
   - Reach 的 `Exec` 默认 `Sync-Yield`（~10s）已经非常安全，但如果模型显式传了超长 `yield_time_ms`（如 240000）或调用 `Wait({ id, timeout_ms: 240000 })`，依然会撞上 180s 悬崖导致本轮输出全丢！
2. **宿主时限常量与配置**：
   - `DEFAULT_ANTIGRAVITY_CALL_LIMIT_MS: u64 = 180_000`
   - `HOST_DEADLINE_RESERVE_MS: u64 = 5_000`（提前 5 秒优雅返回）
   - 支持环境变量 `REACH_ANTIGRAVITY_CALL_LIMIT_MS` 覆盖（`0` 表示关闭；`<= 5000` 表示关闭；测试中可直接通过构造参数或测试钩子设为例如 `300ms` 做快速确定性集成测试，绝不依赖真睡 175 秒！）。
3. **无丢字节无缝让出逻辑**：
   - 当请求方经 `clientInfo` 确认为 Antigravity，且 `call_tool` 执行 `Explore` / `Exec` / `Wait`：
     - 计算 `effective_max_wait = (host_limit - reserve).saturating_sub(elapsed)`；
     - 自动将本次 `Exec` 的 `yield_time_ms` 与 `Wait` 的 `wait_ms`/`timeout_ms` 上限钳制到 `effective_max_wait`；
     - **绝不取消底层正在运行的 Cell / Proc**——它继续在后台运行，当前 MCP 调用按 Reach 原生 Yield 语义返回已收集输出 + `cell_id` (`c_*`)，并在头部/提示中附明确提醒：
       `NOT FINISHED (paused before host 180s call deadline): cell c_xxxxxx is still running. Do not re-run it; call Wait({ id: "c_xxxxxx", wait_ms: 170000 }) or Cancel({ id: "c_xxxxxx" }).`
4. **同 Principal 双生任务检测（严格主权隔离！）**：
   - 在 `CodeMode` 活跃 Cell 注册表中为每个运行中 Cell 记录 `(owner: credential_id, code_hash: u64, cwd_hash: u64, cell_id)`。
   - **安全铁律**：仅在同一 `principal.credential_id` 下比对指纹！绝不允许 Principal A 探测到 Principal B 正在运行相同代码（跨租户侧信道泄露严禁！）。
   - 当同一 Principal 启动一个新 Cell（或等待完成），且发现同 `credential_id` 下**已有另一个活跃 Cell 具有相同 `(code_hash, cwd_hash)`** 时，在输出附带一句非破坏性提示：
     `[note: an identical cell is already running as c_xxxxxx — consider Wait({ id: "c_xxxxxx" }) instead of duplicating work]`

---

## 3. 验收标准与测试清单

- [ ] `catalog::tests` 验证 `Explore`/`Exec`/`Wait`/`Cancel` 均序列化出 `"_meta": {"anthropic/alwaysLoad": true}`、零 `$defs`、零 `uint*`，且 `Unified <= 6,800 B`、`Split <= 7,800 B`。
- [ ] HTTP MCP 集成测试（`http_tests/`）：模拟 `clientInfo.name = "antigravity"`，注入短测试宿主时限（如 400ms / reserve 100ms），执行耗时 1.5s 的 `Exec` / `Wait`，验证：
  - 请求在宿主 deadline 前准时返回 `NOT FINISHED` + `c_*`；
  - 底层 Cell **未被杀掉**，后续 `Wait({ id: c_* })` 完整取回剩余全部输出且零字节丢失；
  - 非 Antigravity 客户端（如 `claude-code`）不受 175s 钳制影响。
- [ ] HTTP MCP 集成测试：同一 Principal 并发发起两个相同代码的慢 Cell 时返回双生提醒；**不同 Principal** 并发发起相同代码时**绝不**出现对方 `c_*` ID 或双生提醒（隔离性验证）。
- [ ] 所有生产文件 `<= 700` 行，零生产 `.unwrap()`，全套 7 条验证命令全绿。

---

## 4. 云端会话编排提示词（直接复制给云端主控 Agent）

```markdown
你正在执行 Reach MCP 特性蒸馏计划的 **Wave 1 / 会话 B（W1-B）**。
请先完整阅读 `AGENTS.md`、`docs/plans/fastsh-distillation/wave1-session-b-mcp-deadline.md`，以及 `crates/reach-core/src/{operation/mod.rs,catalog.rs,http/mcp_handler.rs,http/overrides.rs,http/outer_op.rs,code_mode/control.rs,code_mode/mod.rs}`。

### 编排纪律（严格遵守）
- 本会话采用**四阶段多 Agent 流水线**，总独立子 Agent 数量严格控制在 **8 个**（硬上限 10，预留 2 个应急槽位），**禁止同一子 Agent 跨阶段自审自修**：
  1. **Phase 1 并行施工（2 名独立 Builder，文件零重叠）**：
     - `Builder-McpSchema`：负责 `operation/mod.rs`、`catalog.rs`（验证 `rmcp 3.5.0` 的 `Tool` 元数据序列化，为外层工具加 `_meta["anthropic/alwaysLoad"]=true`，实现外层 Schema 完整 0-`$defs`/0-`uint*`/0-nullable-array 拍平，严守 `Unified <= 6,800 B` / `Split <= 7,800 B` 并补齐单测）。
     - `Builder-HostDeadline`：负责 `http/overrides.rs`、`http/mcp_handler.rs`、`http/outer_op.rs`、`auth/mod.rs`（若需）、`code_mode/{control.rs,mod.rs}` 与 `http_tests/`（实现 Antigravity 175s 宿主时限无缝 Yield 兜底 + 严格同 Principal 隔离的双生运行中 Cell 提示 + 端到端 HTTP 集成测试）。
  2. **Phase 2 独立一审（派发 2 名全新 Reviewer）**：
     - `Reviewer-ProtocolSec`：专审跨 Principal 双生检测隔离性（严防侧信道）、Schema 静态性与字节预算、`rmcp 3.5.0` 实际 JSON 线缆输出、`auth/policy` HTTP 集成测试完备度。
     - `Reviewer-Lifecycle`：专审 175s 钳制与用户显式 `Cancel`/断开连接/Cell 正常结束的竞态、确认绝不提前杀 Cell 且零丢输出，同时检查 700 行红线、零 `.unwrap()`、DAG 边界与文件归属。
  3. **Phase 3 独立修复（派发 2 名全新 Fixer）**：
     - `Fixer-McpSchema` 与 `Fixer-HostDeadline` 逐条修复一审所有发现并补充回归测试。
  4. **Phase 4 全量二审（派发 2 名全新 Final Auditor）**：
     - `Auditor-HttpIntegration`：独立审计所有 HTTP/MCP 端到端用例与安全边界。
     - `Auditor-FullGates`：运行完整验证矩阵（`cargo fmt --check`、双 `clippy -- -D warnings`、双 `cargo test`、`REACH_V8_JITLESS=1`、`node --test`），确认全绿与零越界修改。

严禁触碰 `Cargo.toml`、`NOTICE`、`THIRD_PARTY_NOTICES.md`、`code_mode/output/*`、`windows_pty/*`、`process/*`、`engine/*`、`changes/*`。全部 Phase 4 审核通过后汇报最终结果。
```

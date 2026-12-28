# Wave 2 · 会话 W2-C 深度实现规格（`P1-3` Spill 7 类语义蒸馏 + 纯 Rust BM25 + `P1-5` 多区间 `read` 与目录 AST 大纲）

> **源码出处**：蒸馏自 `QwinkleTee/fastsh` (`v2.0.3`, MIT) `src/digest.rs`（4,338 行）与 `src/builtins_code.rs`（`slice` 多区间 + `outline` 目录模式）。
> **归属模块**：新建 T3 `crates/reach-core/src/code_mode/output/digest/` + 扩展 `code_mode/output/{mod.rs, spill_query.rs, render.rs}`、`code_mode/runtime/load_opts.rs`、`code_mode/schema/**`、`code_mode/wire_ts_contract_tests.rs`、`operation/args.rs`、`files/read/{path_spec.rs, views.rs, dir.rs, dispatch.rs, formatter.rs}`。
> **核心门禁**：纯 Rust 零新依赖；外层 Prompt 预算死守 `Unified (*) <= 6,800 B`、`Split (*) <= 7,800 B`；`--no-default-features`（无 `ast` 特性）必须编译通过。

---

## 一、`P1-3`：单遍 7 类 `DocKind` 分类器 + 结构地图（`code_mode/output/digest/profile.rs`）

### 1.1 7 类 `DocKind` 与 `Chunk` 结构
```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DocKind { Json, Table, BuildLog, Markdown, Code, Diff, Flat }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Chunk {
    pub start_line: usize,   // 1-based inclusive
    pub end_line: usize,     // 1-based inclusive
    pub level: u8,           // 0 = intro/flat, 1..=6 = ATX heading / diff file(1) / hunk(2)
    pub heading: String,
    pub breadcrumb: String,  // 例如 "# Title > ## Sub"（每段超 72B 按字符边界截断加 …）
    pub preview: String,     // 首条非噪声摘要行（<= 110B）
    pub is_boilerplate: bool,
    pub has_code: bool,
    pub byte_start: usize,
    pub byte_end: usize,
}
```

### 1.2 单遍 `DocProfile::analyze(text, kind_hint, build_chunks)` 精确判别树
按以下严格优先级判定（先判 JSON，再单遍扫描所有行并同步缓存每行信号位 `line_signals: Vec<u8>`，避免后续重复正则/小写扫描）：
1. **`Json`**：`trimmed` 以 `{` 或 `[` 开头，满足以下之一：
   - `serde_json::from_str::<Value>(trimmed)` 成功（缓存 `parsed_json` 避免二次解析）；
   - `kind_hint == Some("json")`；
   - 前两行非空行各自为合法 JSON（NDJSON）；
   - 行数 `<= 2` 且 `text.len() > 1024` 且含 `":`（截断/单行大 JSON）。
2. **单遍扫描计数**（用 `FenceTracker` 跟踪 CommonMark 围栏，围栏内绝不计入标题/代码符号/表格）：
   - **重要防误伤守卫**：除非 `kind_hint` 是 `"log"`/`"failed"`，源码注释行（`//`, `/*`, `* `）跳过日志错误信号统计（防代码注释里的 `// error:` 把源码误判成 BuildLog！）。
   - 前 400 行探测 `diff --git `、`--- `、`+++ `、`@@ `；
   - 前 300 行探测 `looks_like_code_symbol(line)`、`is_yaml_kv_line(tr)`、`is_shell_construct_line(tr)`；
   - 前 200 行探测 Markdown 管道表行（首尾 `|` 且至少 3 个 `|`）与 CSV 同列数（`commas >= 2`）最高频次 `max_csv`；
   - 全文统计 ATX 标题数 `heading_cnt` 与二级及以上 `h2_plus_cnt`（仅允许 `0..=3` 前导空格、`1..=6` 个 `#` + 空白）。
3. **最终分类优先级**：
   1. `has_diff_git || (has_diff_minus && has_diff_plus && has_diff_hunk)` → **`DocKind::Diff`**
   2. `chatter_or_pass >= 5 || (crit_cnt >= 2 && chatter_or_pass >= 2) || (kind_hint == Some("log") && (hard_err >= 1 || warn >= 2 || chatter_or_pass >= 1))` → **`DocKind::BuildLog`**
   3. `kind_hint == Some("failed") && crit_cnt >= 1` → **`DocKind::Flat`**（非构建工具出错时保留头尾 + 错误行）
   4. `kind_hint == Some("csv") || (sample_non_empty >= 4 && (pipe_rows * 100 / sample >= 60 || max_csv * 100 / sample >= 60))` → **`DocKind::Table`**
   5. `code_sym_cnt >= 3 && kind_hint != Some("md")` → **`DocKind::Code`**
   6. `kind_hint != Some("md") && h2_plus_cnt == 0 && (has_shebang || code_sym_cnt >= 1 || yaml_kv_cnt >= 3 || shell_kw_cnt >= 2)` → `code_sym_cnt >= 1` 为 **`DocKind::Code`**，否则 **`DocKind::Flat`**
   7. `heading_cnt >= 2` → **`DocKind::Markdown`**
   8. 其余 → **`DocKind::Flat`**

### 1.3 Markdown 样板节抑制与 `Chunk` 切分
- **8 类样板标题**（小写匹配，且子标题继承父级 `is_boilerplate`）：
  `trait implementations`（含前缀）、`auto trait implementations`（含前缀）、`blanket implementations`（含前缀）、`references`、`bibliography`、`footnotes`、`see also`、`external links`。
- **行内链接剥离与预览清洗（`extract_preview`）**：跳过围栏内行、分隔线、图片 `![...]`、噪声按钮行（`run`/`source`/`src`/`copy`/`expand`/`collapse`/`show declaration`/`read`、`play.rust-lang.org`、含 `>= 4` 个 `%` 的 URL 编码行），剥离 `[label](url) -> label` 与锚点符号（`§`, `¶`, `#`, `🔗`），截断至 `<= 110 B`。
- **段落级 fallback 切块**（`Flat`/`Table`/`BuildLog`/`Json` 或无标题文档）：不在围栏内时，遇空行/`---` 且当前块 `>= 12` 行，或块长达 `32` 行即切分。
- **BM25 二级细切分（`split_for_bm25`）**：任何跨度 `>= 35` 行的 `Chunk`，在非围栏内的空行（`sub_len >= 16`）或达 `35` 行处再切为子块，继承原 `heading`/`breadcrumb`/`is_boilerplate`。
- **7 类结构化渲染器（当非 sectioned 输出超预算触发 spill 时生成高价值结构地图，而非纯头尾硬截）**：
  - `Json`：`json_skeleton(val, depth)`（`MAX_DEPTH = 4`, `MAX_KEYS = 12`, `MAX_STR_BYTES = 80`, 对象数组采 1 项、标量数组采 3 项，标明 `… (+N more items/keys)`）；NDJSON 展示首尾记录骨架。
  - `Table`：保留表头（含 Markdown `|---|` 分隔行）+ 前 `<= 8` 行 + `... (+N rows omitted; lines La-Lb) ...` + 末行。
  - `BuildLog`：提取诊断块（`is_error_pre_context` 回溯 1–2 行如 `---- test stdout ----`；`is_error_continuation` 吞并缩进、`-->`、`= note:`/`= help:`、`E   `/`at `/`File "`/`Caused by:`/`left:`/`right:`/数字`|`；panic/traceback 块上限 64 行，普通 error 块上限 14 行，warning 上限 20 行）；多块超预算时按 **55% 头部块 + `[N blocks omitted]` + 45% 尾部块** 分配。
  - `Markdown` / `Code` / `Diff` / `Flat`：输出带 `Lstart-end` 行号与 `preview` 的紧凑大纲地图（样板节压至末尾/折叠）+ 提示可用 `load("_out_N", { query: "..." })` 或 `{ section / grep / offset, limit }` 钻取！

---

## 二、`P1-3`：纯 Rust 标识符 + CJK BM25 引擎与围栏安全居中窗口（`code_mode/output/digest/bm25.rs`）

### 2.1 标识符感知 + CJK 分词器（零额外 crate）
- **ASCII 标识符拆分（`for_each_ident_part`）**：
  - 全小写无下划线 ASCII 走零分配快路径（`len >= 2`）；
  - 先发射完整小写词，再按 `_`、驼峰边界（`prev.is_lowercase() && ch.is_uppercase()`）、缩写边界（`prev.is_uppercase() && ch.is_uppercase() && next.is_lowercase()`，如 `HTTPServer → http + server`）、字母↔数字边界（`prev.is_alphabetic() != ch.is_alphabetic()`）拆出 `>= 2` 字符子词。
- **CJK 1/2-gram（`for_each_cjk_ngram`）**：覆盖日文假名 `3040..=30FF`、CJK 统一表意 `3400..=4DBF` / `4E00..=9FFF` / `F900..=FAFF` / `20000..=2FA1F`、韩文 `AC00..=D7AF`；依次发射每个单字（1-gram）、相邻双字（2-gram）、若长 `>= 3` 再发射整段连续串。
- **30 个英文停用词（`STOPWORDS`）**：`the, and, for, with, that, this, from, are, was, were, how, what, does, into, your, have, can, not, use, using, about, when, where, which, but, all, any, its, our, out`（若过滤后为空则退回未过滤词表，去重）。

### 2.2 稀疏 Query-Only BM25 精确公式（零每块 HashMap）
仅对查询词 `terms` 建立 `term_index: HashMap<&str, usize>`，复用 `scratch_tf: Vec<f64>` 和 `touched: Vec<usize>`：
- 正文命中每词 `tf += 1.0`；面包屑 `c.breadcrumb` 命中权重 **`tf += 2.5`**（标题强加权！）；
- 精确 BM25 打分：
  - `k1 = 1.2`，`b = 0.75`；
  - `idf = ((n_docs - term_df + 0.5) / (term_df + 0.5) + 1.0).ln().max(0.1)`；
  - `score += idf * (tf * (k1 + 1.0)) / (tf + k1 * (1.0 - b + b * (doc_len / avg_len)))`；
- 额外校准：
  - 完整查询串 `q_low`（`len >= 3`）精确子串命中：**`score += 2.0`**；
  - `chunk.is_boilerplate == true`：**`score *= 0.65`**；
- 选 Top-K（最多 8 个命中块，装入预算后**按文档自然行号 `start_line` 重新排序**输出，附带 `Unshown: L... | ...` 剩余未展节提示）；无命中时自动回退输出结构地图。

### 2.3 段落居中窗口 + `settle_fence_bounds`（绝不撕裂代码块！）
1. **`centered_snippet_with_bounds`**：
   - 逐行打分：每个命中 query term `+3`，完整短语 `+5`；取 `±3` 行滑动窗口总分最高的行 `best`（有命中时跳过 0 分行）。
   - 从 `best` 向前后扩展至完整自然段落（空行止），再交替向前后扩充至 `target_bytes`；超预算时优先收缩离 `best` 更远的一端。
2. **`settle_fence_bounds(lines, lo, hi, target_bytes, hard_cap_bytes)`**（`FENCE_CLOSE_SLACK = 1_500 B`）：
   - 扫描 `0..=hi` 跟踪 `FenceTracker` 并记录未闭合围栏的起点 `open_at`；
   - 若 `lo` 落在已开启围栏内 → 将 `lo` 回拉到 `open_lo`；
   - 若 `hi` 结束时围栏仍开着 → 向后扫描寻找闭合围栏 `close_at`，只要 `line_span_bytes(lo..=close_at) <= min(target_bytes + 1500, hard_cap_bytes)` 就扩到闭合行；否则把 `hi` 退回到 `open_i - 1`（绝不留下半截未闭合 ```！）。

### 2.4 `load(key, opts)` 接入（Reach Code Mode 契约）
- 在 `code_mode/runtime/load_opts.rs` 与 `code_mode/output/spill_query.rs` 为 `load(key, opts)` 增加可选参数 `query?: string`（同时支持 `section?`, `grep?`, `offset?`, `limit?`）：
  - 当传入 `query` 时（可选配合 `section` 先缩定范围），运行纯 Rust BM25 检索，按当前 `limit` / 预算返回带 `[in: <breadcrumb> (Ls-e)]` 标注的精准片段；
  - 同步更新 `code_mode/schema/**` 与 `code_mode/wire_ts_contract_tests.rs`，并确认外层 Prompt 字节数仍在 **`Unified <= 6,800 B`、`Split <= 7,800 B`** 预算内。

---

## 三、`P1-5`：`read` 单文件多区间与目录级真 AST `outline`

### 3.1 多区间解析（`files/read/path_spec.rs`）
参考 `fastsh/src/builtins_code.rs` 的 `parse_slice_spec` 并无缝兼容 Reach 现有语法：
- 支持：`file.rs:1-20,80-120,200-220`、单行 `file.rs:42`、`file.rs:L1-L20,L80-L120`、开放尾 `file.rs:100-`、以及保留原有 `file.rs:-50`（尾 50 行）。
- **Windows 盘符安全**：用 `spec.rfind(':')` 定位最后冒号（因此 `C:\repo\a.rs:1-10,20-30` 与 `a,b.txt:3` 都能正确拆分；若最后冒号后段为空或含空逗号段如 `1-5,` / `1-5,,9` 或非合法行号区间，则返回原路径或明确解析错误，**绝不把 `C:\foo.rs` 的盘符冒号误当范围**）。
- **合并与单次读盘**：将所有 1-based 闭区间按 `start` 排序并合并重叠/相邻区间（`next.start <= cur.end + 1`），**仅读取一次磁盘**并写入 `SnapshotCache`（确保后续 `tools.edit` 自动享有 OCC 保护！），输出时各区间以清晰分隔线（如 `--- L80-L120 ---`）隔开且保持精准行号与 `eof` 字段。

### 3.2 目录级真 Tree-sitter AST `outline`（`files/read/{dir.rs, views.rs, dispatch.rs, formatter.rs}` + `operation/args.rs`）
相比 `fastsh` 的纯文本前缀启发式，Reach 拥有真正的 `tree-sitter` AST（`crates/reach-core/src/outline/`），结合 `fastsh` 的目录大纲产品巧思效果炸裂：
- 为 `ReadArgs` 增加可选过滤字段 `match`（或 `symbol_match` / `match` 别名，注意 `r#match` 为 Rust 关键字，JSON wire 字段名 `"match"`，保持热 `ReadOpts` 简洁不超 Prompt 预算）。
- 当 `tools.read("src", { outline: true, match?: "fn run_" })` 目标为目录时：
  1. 复用既有路径策略/忽略规则遍历目录，施加单次最大文件数与字节上限（如单文件 `<= 2 MiB`、跳过二进制 NUL 文件、遵守 `max_lines` / 字符预算）；
  2. **代码目录抑制 Markdown 标题噪音**（直接取自 `fastsh/src/builtins_code.rs`）：若目录遍历中发现任何支持的代码文件（`.rs`/`.ts`/`.tsx`/`.js`/`.py`/`.go`/`.java`/`.cs`/`.kt`/`.c`/`.cpp`/`.rb` 等），自动跳过目录里的 `.md`/`.markdown` 文件，避免 `README.md`/`CHANGELOG.md` 标题淹没代码大纲；但当用户显式传入单个 `.md` 文件或目录为纯文档目录（无代码文件）时，正常提取 Markdown 标题大纲；
  3. 当提供 `match` 正则时，仅计数与输出匹配该正则的声明行（无效正则立即返回清晰错误）；
  4. **`--no-default-features`（未启用 `ast`）**：自动回退到轻量声明行规则或清晰降级输出，保证编译与全量测试通过。

---

## 四、必测回归与契约清单（`crates/reach-core/tests/w2_digest_read_tests.rs`）

1. **7 类 `DocKind` 全覆盖**：JSON / NDJSON / 截断 JSON、Markdown/CSV 表格、Cargo/Pytest BuildLog（含源码注释防误判）、Markdown（含 `Trait Implementations`/`See Also` 样板压制）、Code、Unified Diff、Flat。
2. **纯 Rust BM25 + CJK + 围栏安全**：`camelCase` / `snake_case` / `HTTPServer` / 中文词检索排序正确；命中位于长代码块内时 `settle_fence_bounds` 绝不输出未闭合 ``` 围栏；超预算截断不劈裂 UTF-8 字符。
3. **`load(key, { query })` 端到端**：超大 spill 后用 V8 Cell 调用 `load("_out_1", { query: "..." })` 命中正确行段；验证 `wire_ts_contract_tests` 与 `catalog` Prompt 字节预算全绿。
4. **`read` 多区间与 OCC 联动**：`C:\path\a.rs:10-20,1-5,15-25` 合并为 `[1-5, 10-25]` 单次读取，随后 `edit` 无需重新 `read` 即可通过 OCC；非法逗号 `a.rs:1-5,` 报错不 panic。
5. **目录 AST `outline`**：混合代码+README 目录自动压制 README 标题、纯 docs 目录保留 Markdown 标题、`match` 正则过滤、symlink 越界拒绝、`--no-default-features` 降级通过。

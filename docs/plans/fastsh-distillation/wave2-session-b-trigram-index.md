# Wave 2 · 会话 W2-B 深度实现规格（`P1-2`：磁盘持久化零假阴性 Regex-to-Trigram 倒排索引）

> **源码出处**：蒸馏自 `QwinkleTee/fastsh` (`v2.0.3`, MIT) `src/trigram_index.rs`（2,496 行）及 `src/workspace_cache.rs` 中的 `SharedDirMetaCache` / `TreeRecord::set_trigram_index_if_unchanged`。
> **前置条件**：必须在 **W2-A** 合入 `main` 后启动（挂接在 `WorkspaceCache` 的 `TreeRecord` 之上）。
> **归属模块**：新建 T2 `crates/reach-core/src/files/search/trigram/{mod.rs, extract.rs, query.rs, disk.rs}` + 接入 `files/search/{mod.rs, grep/engine.rs, grep/visit.rs}` + `files/cache/workspace/{mod.rs, tree.rs}` + `engine/mod.rs`（仅传 `REACH_HOME/state/index` 路径）。

---

## 1. 精确常量与位标志（来自 `fastsh/src/trigram_index.rs`）

```rust
const INDEX_MAGIC: [u8; 8] = *b"RCHIDX01";           // Reach 专用魔数（对应 fastsh FSHIDX01）
const INDEX_VERSION: u32 = 1;                        // 对应 fastsh v3 完整布局
pub const MAX_TRIGRAMS_PER_FILE: usize = 8_192;      // 单文件去重 trigram 上限（超则 ALWAYS_SCAN）
pub const MAX_INDEXED_FILE_BYTES: usize = 512 * 1024; // 512 KiB（与 W2-A 缓存上限一致）
const MAX_DISK_INDEX_BYTES: usize = 64 * 1024 * 1024; // 单 `.ridx` 文件上限 64 MiB
const MAX_DISK_CACHE_TOTAL_BYTES: u64 = 256 * 1024 * 1024; // `state/index/` 目录总上限 256 MiB
const MAX_REGEX_DEPTH: usize = 64;                   // 递归深度上限防栈溢出

pub const FILE_FLAG_BINARY: u8           = 1 << 0;
pub const FILE_FLAG_ALWAYS_SCAN: u8      = 1 << 1;
pub const FILE_FLAG_INDEXED: u8          = 1 << 2;
pub const FILE_FLAG_LINE_COUNT_VALID: u8 = 1 << 3;
pub const FILE_FLAG_IS_FILE: u8          = 1 << 4;
```

---

## 2. O(1) 重置提取器与零假阴性守卫（`extract.rs`）

### 2.1 `TrigramScratch`：零堆分配开放寻址去重表
每个搜索/构建工作线程复用 1 个 `TrigramScratch`：
- 固定容量 `CAP = 16_384`（`>= 2 × MAX_TRIGRAMS_PER_FILE`，2 的幂，`MASK = 16_383`）。
- 仅含 `slots: Vec<u32>`、`stamps: Vec<u16>`、`gen: u16`（初始 1）。
- **`reset()`**：`gen = gen.wrapping_add(1)`；仅在回绕到 `0`（每 65,535 个文件一次）时 `stamps.fill(0); gen = 1`。
- **`insert(tri: u32) -> bool`**：黄金比例乘哈希 `idx = ((tri.wrapping_mul(0x9E37_79B1)) >> 18) as usize & MASK`，线性探测。
- `pack_trigram(b0, b1, b2) = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32)`。

### 2.2 `extract_file_index` 的 7 条零假阴性硬规则
1. 用 `memchr_iter(b'\n', bytes).count()` 精确统计 `line_count`（溢出 `u32` 时清掉 `FILE_FLAG_LINE_COUNT_VALID`）。
2. 前 8 KiB 检测 NUL 字节（排除 UTF-16 BOM）→ 标 `FILE_FLAG_BINARY`（普通搜索跳过，不入 `always_scan`）。
3. **UTF-16 BOM**（`\xFF\xFE` 或 `\xFE\xFF`）→ 标 `FILE_FLAG_ALWAYS_SCAN`（因为字节间插 NUL 且扫描器会转码搜索）。
4. **`bytes.len() > 512 KiB` 或 `std::str::from_utf8(bytes).is_err()`** → 标 `FILE_FLAG_ALWAYS_SCAN`。
5. **Rust Regex Unicode→ASCII 折叠陷阱**：若 `!bytes.is_ascii()` 且字节流包含：
   - `U+017F`（LATIN SMALL LETTER LONG S，UTF-8 `0xC5 0xBF`，`(?i)` 下与 `'s'`/`'S'` 折叠）；或
   - `U+212A`（KELVIN SIGN，UTF-8 `0xE2 0x84 0xAA`，`(?i)` 下与 `'k'`/`'K'` 折叠）
   → 必须标 `FILE_FLAG_ALWAYS_SCAN`！
6. **绝不跨换行提取 trigram**：扫描中所有字节先 `to_ascii_lowercase()`；遇 `\r` 或 `\n` 时重置 `run_len = 0`，仅当连续非换行字节 `run_len >= 3` 时才产出 `pack_trigram(b0, b1, b2)`。
7. 若去重 trigram 数达到 `MAX_TRIGRAMS_PER_FILE (8,192)` → 立刻中止并标 `FILE_FLAG_ALWAYS_SCAN`（清空 `trigrams`）。

---

## 3. Sound Regex-to-Trigram 布尔编译器（`query.rs`）

```rust
pub enum TrigramQuery {
    All,                        // 无法安全剪枝 -> 全量扫描
    Trigrams(Vec<u32>),         // 必现 trigram 合取（已排序去重）
    And(Vec<TrigramQuery>),
    Or(Vec<TrigramQuery>),
}
```

### 3.1 `from_patterns` 入口与 Smart-Case 陷阱
- 凡 `invert_match || text_mode || non_utf8_explicit || patterns.is_empty()` 直接返回 `TrigramQuery::All`。
- **Smart-Case 陷阱**：正则里 `(?P<A>...)`、`\S`、`(?U)` 虽含大写字母，但 `grep-regex` 不把它们视为大写字面量。因为索引始终对 ASCII 字节小写化，对 smart-case 的正则**保守设置 `ci = true`**——既保留 100% ASCII trigram 剪枝能力，又保证所有非 ASCII 字面量绝不假阴性！
- 固定字面量（`fixed_strings = true`）下遇 `\r`/`\n` 或 `ci && !ch.is_ascii()` 时断开当前连续 `run`。

### 3.2 `RegexTrigramParser` 递归下降（必须还原全部精妙边界）
中间表示 `enum ExprVal { ExactLit(Vec<u8>), Query(TrigramQuery), Wildcard }`（保留连续字面量邻接性，直到被通配/量词打断）：
- **分组与行内标志**：
  - 支持 `(...)`、`(?:...)`、`(?P<name>...)`、`(?<name>...)`、`(?flags:...)` 及独立标志语句 `(?i)` / `(?-i)` / `(?m)` / `(?s)` / `(?U)` / `(?u)` / `(?R)`。
  - **关键 1**：独立标志 `(?i)` 必须在同一分组内**持续生效到后续的 `|` 分支**（如 `(?i)bar|été` 第二支也受 `(?i)` 影响！）。
  - **关键 2**：遇到开启 `(?x)`（extended whitespace 模式）或前后瞻 `(?=`/`(?!`/`(?<=`/`(?<!` 或回溯引用 `\0..\9` → **立刻 fail-open 返回 `None` → `TrigramQuery::All`**。
- **量词叠加 `parse_stacked_quantifiers`**：
  - 处理 `?`、`*`、`+`、`{m}`、`{m,}`、`{m,n}`（含花括号内任意 Unicode 空白如 `z{ 0 , 2 }`、惰性修饰 `?` 如 `+?`）、以及叠加量词（如 `z{2}{0}` → 合并为 `Optional`！）。
  - `Optional`（`?`, `*`, `{0,n}`）：保留先前 `cur_lit`，丢弃当前原子并打断邻接。
  - `AtLeastOne(min, max)`：
    - 若 `max == Some(min)` 且 `bytes.len() * min <= 64`：直接把 `bytes` 重复 `min` 次拼进 `cur_lit`。
    - 否则（如 `foob+ar`）：**首尾保邻接技巧**——先把 `bytes` 拼到 `cur_lit` 末尾 flush（得到 `prefix + X` 的 trigram 如 `oob`），再把 `bytes` 重新放进新的 `cur_lit` 开头（供后续拼出 `X + suffix` 如 `bar`）！
- **字符类 `skip_char_class`**：
  - 正确处理首字符 `^` 与紧跟其后的字面 `]`；
  - 区分 Rust regex 的 POSIX 字符类 `[:name:]`/`[:^name:]` 与嵌套字符类（如 `[[.[.]]abc]`、`[[=a=]abc]` 属于嵌套类，深度 `depth += 1` 不可误提前闭合！）。
- **转义 `parse_escape`**：
  - `\b`/`\B` 需支持带花括号形式 `\b{start}`/`\b{end}`/`\b{start-half}`；
  - `\p{...}`/`\P{...}`、`\x{...}`/`\xHH`、`\u{...}`/`\uHHHH`/`\UHHHHHHHH` 精准消费；
  - `\t` → `[b'\t']`，`\f` → `[0x0C]`，ASCII 非换行 `\xHH` 可作 `ExactLit`，其余转义字符类归 `Wildcard`。
- **简化规则**：
  - `simplify_and` 忽略 `All`、合并扁平 `Trigrams`；
  - `simplify_or` 只要**任意一个分支为 `All`**（如 `ab|longliteral` 中的 `ab` 不足 3 字节）整个 `Or` 立刻坍缩为 `All`！

---

## 4. Delta-LEB128 倒排表、查询求值与并发安全（`mod.rs`）

### 4.1 索引内存结构（`WorkspaceTrigramIndex`）
- `files: Vec<IndexedFileMeta>`（与 `TreeRecord.entries` 按 `file_id: u32` 1:1 对齐）。
- `path_to_id: HashMap<Box<str>, u32>`：小写规范键 → `file_id`；若同一树中出现大小写冲突（Windows 大小写敏感目录下 `Foo.txt` 与 `foo.txt` 折叠到同一 `lru_key`），**两者都加入 `always_scan` 并置哨兵 `u32::MAX`**！
- `trigram_table: Arc<Vec<TrigramEntry>>`（按 `trigram` 严格升序，每项 16B：`trigram, offset, byte_len, doc_freq`）+ `prefix_offsets: [u32; 257]`（按最高字节 `(tri >> 16) & 0xFF` 做 O(1) 桶定位，再桶内二分）。
- `postings_data: Arc<Vec<u8>>`：每个 trigram 的有序 `file_id` 列表用 **delta-LEB128 varint** 编码存储。
- 构建并行化：256 桶按 `(tri << 32) | fid` 收集，总对数 `>= 32,768` 时 `thread::scope` 并行 `sort_unstable` 后线性编码。
- 脏位图：`dirty_any: AtomicBool` + `dirty_bits: RwLock<Vec<u64>>`。当文件修改时 `mark_dirty_lkeys` 置位对应 bit；查询 `evaluate()` 永远并入 `always_scan ∪ dirty_bits`。

### 4.2 查询求值（零额外分配原地求交）
- `Trigrams(tris)`：任一必现 trigram 不在表中 → 立刻返回 `Some(Vec::new())`（再并 `always_scan ∪ dirty`）；否则按 `doc_freq` **升序排序**，解码最稀有的首个 posting 列表到 `cands`，其余用 `intersect_postings_in_place(&mut cands, slice)` 边解码 varint 边原地双指针求交（且 `prev > max_cand` 提前剪枝跳出！）。
- `And` 遇空立即短路；`Or` 遇 `None`（不可剪枝）立即返回 `None`。

### 4.3 关闭 TOCTOU 窗口（挂回 `TreeRecord`）
直接复用 `fastsh` 的双锁验证模式：
- 构建索引前先 `snapshot_epochs() -> (pre_reset, pre_mut)`；
- 构建完成后在 `TreeRecord::set_trigram_index_if_unchanged(dw, pre_reset, pre_mut, idx)` 中**在持有 `trigram_index.write()` 写锁内部**复核 `!self.dirty && dw.id == self.watcher_id && dw.is_unchanged(pre_reset, pre_mut)`，通过才发布并异步落盘！

---

## 5. `.ridx` 磁盘格式、全量校验、增量复用与 GC（`disk.rs`）

### 5.1 二进制线格式（全 Little-Endian，112 字节定长头 + Payload）
| 偏移 | 长度 | 字段 |
| --- | :---: | --- |
| `0..8` | 8 B | `INDEX_MAGIC` (`b"RCHIDX01"`) |
| `8..12` | 4 B | `version: u32` (`1`) |
| `12..16` | 4 B | `reserved_flags: u32` (`0`) |
| `16..20` | 4 B | `num_files: u32` |
| `20..24` | 4 B | `num_trigrams: u32` |
| `24..28` | 4 B | `postings_len: u32` |
| `28..32` | 4 B | `always_scan_len: u32` |
| `32..48` | 16 B | `indexed_at_ns: u128` |
| `48..112` | 64 B | Payload (`data[112..]`) 的小写 hex SHA-256（可用 `ring::digest::SHA256` 或既有 crate） |
| `112..` | 变长 | **Payload**：① `num_files` 条 `[rel_len:u32, rel_utf8, size:u64, mtime_ns:u128, change_time:i64, file_id:u64, line_count:u32, flags:u8]`；② `num_trigrams` 条 `[tri:u32, offset:u32, byte_len:u32, doc_freq:u32]`；③ `postings_len` 字节；④ `always_scan_len` 个 `u32` |

### 5.2 反序列化防御（绝不 panic、绝不 OOM）
1. 校验 `112 <= data.len() <= MAX_DISK_INDEX_BYTES (64 MiB)`、魔数、版本号、SHA-256（防 1 字节翻转损坏）。
2. 全程 `checked_add` / `checked_mul` / `data.get(...)`；`trigram_table` 必须严格升序且 `offset + byte_len <= postings_len`；`always_scan` 必须严格升序且 `< num_files`；末尾必须恰好 `pos == data.len()`。
3. **语义级验证每条 posting 列表（`validate_posting_slice`）**：即使攻击者/故障伪造了合法 SHA-256，也逐条验证无截断/溢出 varint、严格递增（`count > 0 => delta > 0`）、所有 `fid < num_files`、解码条数 `== doc_freq`（`trigram_table.len() >= 4096` 时 `thread::scope` 并行验证）。任一校验失败直接返回 `None` 静默丢弃重建。

### 5.3 磁盘存储路径、安全 GC 与增量复用
- **落盘位置**：`REACH_HOME/state/index/<sha256_32hex>.ridx`（哈希键：`v{VER}|{vol:x}:{file_id:x}|{canon_root}|h={0|1}|ni={0|1}|d={max_depth}`）。
- **原子写盘 + 异步后台落盘**：不阻塞当前查询返回；在 `WorkspaceCache::Drop` 中等待挂起的写线程收尾。
- **GC 安全守卫（`is_owned_ridx_file`）**：仅清理文件名恰好为 32 位小写 hex + `.ridx` 且前 12 字节魔数与版本号合法的自有索引文件（绝不误删用户无关文件）；当目录总大小 `> 256 MiB` 时按 `mtime` 从旧到新删除，直到回落至 `<= 192 MiB`（`3/4` 水位）。
- **增量复用 `build_merged_from_disk`**：
  - Windows 上配合 `SharedDirMetaCache`（16 分片 `OnceLock`，通过 `GetFileInformationByHandleEx(FileIdBothDirectoryInfo)` 每目录 1 次 syscall 批量拿 `(ChangeTime, FileId)`）比对 `(size, mtime_ns, change_time, file_id)`；
  - 若 **100% 1:1 未变动**（`fresh_extracts.is_empty()` 且映射为恒等排列）：**零重建快路径**，直接 `Arc::clone` 复用 `DiskIndex` 的 `trigram_table` 与 `postings_data`！
  - 若部分文件变动：仅重读变更文件，把未变文件的旧 `old_fid` 重映射到 `new_fid` 合并编码。

---

## 6. 必测 Soundness 与回归矩阵（`crates/reach-core/tests/w2_trigram_soundness.rs`）

1. **核心零假阴性对比测试**：构造混合语料（ASCII、中文、`U+017F` ſ、`U+212A` K、UTF-16LE/BE BOM、非 UTF-8、含 NUL 二进制、`> 512 KiB` 大文件、高熵 `> 8,192` trigrams 文件、空文件、改写后热失效文件），跑 40+ 组多样正则 + 随机组合正则，断言 `trigram_pruned_grep` 与 `brute_force_grep` 命中文件集合与命中行 **100% 严格相等**。
2. **正则边界反例集**（直接照搬 `fastsh` 踩坑回归）：`foo?`、`foob*`、`foo{0,2}`、`foo{1,2}`、`ab|longliteral`、`foob+ar`、`(?x) f o o`、`\b{start}foo`、`fooz{ 0 }`、`fooz{2}{0}`、`fooz{2}?{0}`、`(?i)bar|été`、`(?P<A>été)`（smart-case）、`[[.[.]]abc]`、`[[=a=]abc]`、`[[:alpha:]abc]`。
3. **磁盘损坏与伪造校验和拒绝**：1 字节翻转、截断、合法 SHA-256 但越界/重复 `fid` 或错误 `doc_freq` 的 `.ridx` 全部安全返回 `None`；`is_owned_ridx_file` 保护无关 `.ridx` 文件不被 GC 误删。

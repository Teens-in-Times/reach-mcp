# Wave 2 · 会话 W2-A 深度实现规格（`P1-1`：工作区 64 MiB CLOCK 缓存 + `ReadDirectoryChangesW` + Singleflight）

> **源码出处**：蒸馏自 `QwinkleTee/fastsh` (`v2.0.3`, MIT) `src/workspace_cache.rs`（4,967 行实战打磨），并按 Reach MCP 的 **T2/T3 单向 DAG** 与 **每 `Hand` 独立状态**原则做架构适配。
> **归属模块**：新建 T2 `crates/reach-core/src/files/cache/workspace/` + 接入 `files/search/{mod.rs, grep/engine.rs, grep/visit.rs}` + T3 `engine/{mod.rs, files/{execute.rs, ops.rs, delete_dir.rs}, recover.rs}`。
> **依赖约束**：`crates/reach-core/Cargo.toml` 已启用 `windows-sys 0.61` 的 `Win32_Storage_FileSystem`、`Win32_System_IO`、`Win32_System_Threading`、`Win32_Foundation`，**零 `Cargo.toml` 改动**。

---

## 1. 精确常量与预算（来自 `fastsh/src/workspace_cache.rs`）

```rust
pub const MAX_CACHE_CONTENT_BYTES: usize = 64 * 1024 * 1024; // 64 MiB 总内容上限
pub const MAX_SINGLE_CACHED_FILE_BYTES: usize = 512 * 1024;  // 512 KiB 单文件上限
pub const MAX_CACHED_TREE_ENTRIES: usize = 250_000;          // 单树条目上限
pub const MAX_WATCHED_ROOTS: usize = 8;                      // 最多同时监听 8 个根（FIFO 淘汰）
pub const MAX_CACHED_TREES: usize = 24;                      // 最多 24 棵 TreeRecord
pub const CACHE_SHARD_COUNT: usize = 16;                     // 16 分片（每片 4 MiB）
pub const MAX_CLOCK_REF: u8 = 3;                             // Saturating-CLOCK 引用计数上限
pub const BINARY_SENTINEL_COST_BYTES: usize = 256;           // 二进制负缓存占位成本
pub const WATCHER_BUF_U32_LEN: usize = 16 * 1024;            // 64 KiB, 4 字节对齐的 ReadDirectoryChangesW 缓冲区
pub const WATCHER_PING_TIMEOUT_MS: u64 = 5;                  // APC Ping 屏障最长等 5ms
pub const SINGLEFLIGHT_WAIT_SECS: u64 = 5;                   // 并发等待冷 walk 上限 5s（每 100ms 检查取消）
```

---

## 2. 核心数据结构与 Reach 架构适配

### 2.1 **严禁全局可变缓存**（Reach 相对 `fastsh` 的关键改造）
`fastsh` 是单进程局部 CLI/MCP，用了 `static WORKSPACE_CACHE: OnceLock<WorkspaceCache>`。Reach 是多 `Hand`/多测试实例并行运行的服务端：
- 在 `crates/reach-core/src/engine/mod.rs` 的 `Hand` 上新增 `workspace_cache: Arc<WorkspaceCache>`；
- 初始化时读取环境变量 `REACH_NO_WORKSPACE_CACHE`（`1`/`true`/`TRUE`/`yes` 禁用直通）；
- `Drop for WorkspaceCache` / `Drop for DirWatcher` 必须立即发停止事件并回收监听线程，防止 `#[tokio::test]` 退出挂死。

### 2.2 16-分片缓存行对齐与 FNV-1a Mixed 哈希
```rust
#[repr(align(64))]
struct ContentShard {
    lru: RwLock<ContentLru>,
    hits: AtomicU64,
    misses: AtomicU64,
}

fn fnv1a_mixed(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 31;
    h
}
// shard_idx = (fnv1a_mixed(key.as_bytes()) as usize) & (CACHE_SHARD_COUNT - 1)
```

### 2.3 Saturating-CLOCK 淘汰算法（`clock_lru.rs`）
`ContentLru` 解决全仓冷 `grep` 一次扫完把热工作集全部冲垮的经典 LRU 退化问题：
- 每个 `FileContentEntry` 持有：`size: u64`, `mtime_ns: u128`, `watcher_id: u64`, `content_epoch: u64`, `gen_num: u64`, `is_binary: bool`, `ref_count: AtomicU8`, `bytes: Arc<Vec<u8>>`。
- **命中 `touch_entry`（只持读锁，零写锁争用！）**：用 `compare_exchange_weak` 把 `ref_count` 饱和递增到 `MAX_CLOCK_REF = 3`。
- **二进制负缓存**：前 8 KiB 检测 NUL 字节（排除 UTF-16 BOM `\xFF\xFE` 和 `\xFE\xFF`）→ `is_binary = true`，`bytes = empty_bytes()`，仅计入 `256 B` 预算；下次 `grep` 零 syscall 直接返回 `SearchReadResult::SkipBinary`。
- **插入与淘汰循环**：
  - 原位更新命中键且 `new_total <= max_bytes` 时不入 `order` 队尾，直接刷新元数据并饱和递增 `ref_count`。
  - 淘汰循环上限 `max_spins = order.len() * (MAX_CLOCK_REF + 1) + 4`（防极端死循环）：
    - 弹出队头 `(evict_key, evict_gen)`；
    - 若 `map` 中不存在或 `gen_num != evict_gen` → `Stale` 直接丢弃；
    - 若 `ref_count > 0` → `ref_count -= 1` 并重新 `push_back` 到队尾（`Decay`）；
    - 若 `ref_count == 0` → 从 `map` 移除并扣减 `total_bytes`（`Evict`）。
  - **队列压缩 `compact_if_needed()`**：当 `order.len() > map.len() * 2 + 128` 时 `retain` 清理过期代际条目。
- **未监听条目绝不盲信**：`watcher_id == 0` 的条目绝不可从 `get_unchecked` / `get_checked_watched` 返回；仅在校验磁盘 `(size, mtime_ns)` 且**在锁外**流式 `disk_matches(path, bytes)`（16 KiB 块逐字节比对含 EOF，防同秒同长改写）或有活跃 watcher 覆盖时才命中。

### 2.4 路径规范化与 `lru_key`
- Windows 下统一剥离 `\\?\UNC\` → `\\`、`\\?\` → `""`，斜杠转 `\`，跳空段和 `.`，ASCII 小写化（盘符根如 `c:` 补尾 `\` 为 `c:\`）；非 Windows 保持大小写敏感规范路径。
- 使用 `thread_local!` 缓冲 `LRU_KEY_SCRATCH` 避免热路径反复堆分配。
- `canonical_key(p)`：若路径已被删除（`canonicalize` 失败），向上回溯到最近存在的祖先目录做 `canonicalize`，再把剩余段词法拼回（确保删除/改名后的失效键与缓存键完全一致！）。

---

## 3. Windows 内核监听状态机（`watcher_win.rs`）

这是 `fastsh` 最硬核的部分，必须完整保留 6 个关键机制：

### 3.1 `DirectoryId` 防目录改名与 Junction 偷换
Windows 目录句柄打开后会跟随目录重命名（改名后 `ReadDirectoryChangesW` 还在监听旧目录，但原路径可能已被替换为新目录/Junction）：
```rust
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DirectoryId(pub u64, pub u128); // (VolumeSerialNumber, 128-bit FILE_ID_INFO.FileId)
```
- 使用 `GetFileInformationByHandleEx(handle, FileIdInfo, &mut FILE_ID_INFO, size)` 获取。
- 每次信任缓存前检查 `watcher.matches_root(&self.root)`：用 `FILE_READ_ATTRIBUTES | FILE_FLAG_BACKUP_SEMANTICS` 轻量打开路径并比对 `DirectoryId`；不匹配时立即 `watcher.stop()` 退役并返回 `false`。

### 3.2 **APC `Ping` 屏障 + `rearming` 双检查括号**（解决 `ReadDirectoryChangesW` 延迟可见性）
Windows 通过向发起 `ReadDirectoryChangesW` 的线程投递内核 APC 来完成事件通知——在监听线程被调度前，磁盘写入虽已结束但缓存失效可能还没跑完。`fastsh` 的零竞态方案：
1. 监听线程持有 3 个手动重置事件：`io_event`、`stop_event`、`ping.event`，并用 `SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL)` 提升优先级。
2. 每次重挂 `ReadDirectoryChangesW` 时，先设 `rearming = true` → `ResetEvent(io_event)` → 发起 `ReadDirectoryChangesW` → 设 `rearming = false`。
3. 调用方验证新鲜度调用 `watcher.current()`：
   - 调用 `ticket = ping.ask()`（`asked.fetch_add(1) + 1` 并 `SetEvent(ping.event)`）；
   - 自旋让出 CPU 最多 **`5ms`** 等待 `ping.is_answered(ticket) && !self.pending()`；
   - `pending()` 使用双检查括号：`rearming.load() || WaitForSingleObject(io_event, 0) != WAIT_TIMEOUT || rearming.load()`。
   - 监听线程 `WaitForMultipleObjects(3, [io_event, stop_event, ping.event], FALSE, INFINITE)`：
     - 收到 `WAIT_OBJECT_0 + 2`（`ping`）时执行 `answer_unless_changed(io_event)`：先 `ResetEvent(ping.event)`，读取 `ticket = asked.load()`，连续两次调用 `WaitForSingleObject(io_event, 0) == WAIT_TIMEOUT`（给刚排队的内核 APC 调度窗口），仅两次皆 `WAIT_TIMEOUT` 才 `answered.fetch_max(ticket)`；否则重新 `SetEvent(ping.event)` 待处理完变更后再答复！
   - 若 5ms 超时（监听线程积压）→ `current()` 返回 `false`（本次退回读磁盘，但不杀掉 watcher）。

### 3.3 `OverlappedIoGuard` + `WatcherExitGuard`（Wave 1 Windows 铁律）
- `OverlappedIoGuard<'a>` 持有 `dir: HANDLE`, `ov: Box<OVERLAPPED>`（**`ov.hEvent = io_event.raw()` 绝不可为 NULL！**）, `buf: &'a mut [u32]`, `pending: bool`。
- `Drop for OverlappedIoGuard`：若 `pending == true`，必须先 `CancelIoEx(dir, ov)` 再**同步阻塞调用 `GetOverlappedResult(dir, ov, &mut dummy, 1)`**，确保内核彻底释放对 `buf` 与 `ov` 的引用后才回收内存（彻底杜绝 UAF）。
- `WatcherExitGuard` 挂在监听线程栈顶：`Drop` 时无论正常退出还是错误/panic 退出，统一执行：`active = false` → `reset_epoch += 1` → `mutation_seq += 1` → `tree_epoch += 1` → 清空 `root` 下全部内容缓存分片 → `settled_seq += 1`。
- `DirWatcher::stop_and_join()`：置 `stop = true` + `SetEvent(stop_event)`，在非本线程上 `WaitForSingleObject(thread_handle, 50ms)` 后 `join()`（卡死时不无限阻塞请求）。

### 3.4 `FILE_NOTIFY_INFORMATION` 解析与 NTFS 实战陷阱过滤
- 监听掩码：`FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_SIZE`，`bWatchSubtree = 1`。
- **溢出事件（`ERROR_NOTIFY_ENUM_DIR` 或 `returned == 0`）**：直接全量递增 `tree_epoch`/`reset_epoch`/`mutation_seq` 并清空 `root` 下全部内容分片，继续监听。
- **过滤 NTFS 良性目录 `mtime` flush**：NTFS 在首次打开/关闭目录时会延迟回写目录 `mtime` 触发 `FILE_ACTION_MODIFIED`，若该条目为普通非重解析点目录且非 `.gitignore`/`.ignore`，必须跳过，避免误杀并发冷遍历。
- **区分文件修改 vs 结构变更**：
  - `FILE_ACTION_MODIFIED` → 仅把 `raw_key` 与 `canon_key` 加入 `modified_keys`（若文件名为 `.gitignore`、`.ignore` 或 `.git/info/exclude` 则也置 `structural_change = true`）；
  - 创建/删除/重命名 → 加入 `prefix_keys`（按前缀清空目录下全部子文件缓存）并置 `structural_change = true`。
- **严格原子递增顺序**：先递增 `mutation_seq`（以及必要时 `tree_epoch`），**之后**再从内容分片批量删除 `modified_keys`/`prefix_keys` 并标记关联 `TreeRecord` 脏，最后 `settled_seq += 1`。
  - 为什么必须先增 `mutation_seq` 再删键？确保在读盘过程中与写入并发的读线程在写入缓存前复检 `dw.is_unchanged(pre_reset, pre_mut)` 时必能感知变更，绝不把旧字节回填到新 epoch！

### 3.5 三大文件系统安全守卫（实战必踩坑）
1. **硬链接守卫（`file_link_count(file) == 1`）**：在已打开的 `File` 句柄上调用 `GetFileInformationByHandle`（零额外 `open`）；`nNumberOfLinks > 1` 的文件可能经由另一目录的硬链接被外部修改而不触发本目录事件，禁止进入内容缓存（查询失败时保守按 `2` 处理）。
2. **NTFS 大小写敏感目录守卫（`FILE_CS_FLAG_CASE_SENSITIVE_DIR = 0x1`）**：调用 `GetFileInformationByHandleEx(handle, FileCaseSensitiveInfo, &mut flags, 4)` 并按祖先目录缓存结果（`cs_ancestors`，上限 4,096 项）；若目录或其任一祖先启用了大小写敏感，禁止对该根使用小写化 key 缓存（防 `Foo.rs` 与 `foo.rs` 串味）。
3. **父级忽略文件签名守卫（`outside_ignore_sigs`）**：walk 根之上的 `.gitignore` 不受当前目录 watcher 监听；每次 walk 计算外部祖先 `.gitignore` 签名并调用 `sync_outside_ignore_rules(root, sig)`，签名变化时立即 `invalidate_tree(root)`。

---

## 4. `TreeRecord` 与 Singleflight 冷遍历合并（`tree.rs`）

- `TreeKey { root, hidden, no_ignore, max_depth }`。
- `TreeRecord` 预留 `trigram_index: RwLock<Option<Arc<...>>>`（或为 W2-B 留好扩展槽位）、`dirty: Arc<AtomicBool>`、`watcher_id`、`watcher_epoch`、`entries: Arc<Vec<CachedFileEntry>>`。
- **Singleflight（`get_or_lead_tree`）**：
  - 先查热缓存 `get_tree()`，命中即返回 `TreeLookup::Hit(rec)`；
  - 否则查 `in_flight_trees: Mutex<HashMap<TreeKey, Arc<(Mutex<bool>, Condvar)>>>`：
    - 若不存在，插入信号并返回 `TreeLookup::Lead(TreeBuildGuard)`（`Drop` 时**无论成功、早退或 panic** 都自动移除 key、置 `*done = true` 并 `notify_all()`，绝不死锁）；
    - 若已存在，等待方以 100ms 步长循环 `wait_for`，最长 5s，同时轮询 `abort_flag`；唤醒后重新查 `get_tree()`，最多重试 2 轮，超时或被取消则降级 `TreeLookup::Bypass`。
- **提交原子性（`put_tree`）**：在持 `trees.map.write()` 写锁期间复验 `dw.is_active() && dw.tree_epoch == walk_epoch`，确保遍历途中发生结构变更的过时快照绝不入库。

---

## 5. 非 Windows 平台回退（`watcher_unix.rs`）

- `#[cfg(not(windows))]` 下提供同构 `DirWatcher` / `DirectoryId` 桩实现：
  - 内容缓存走 `(size, mtime_ns, ino)` 校验 + `disk_matches` 兜底，或提供短 TTL + 显式 T3 失效钩子；
  - 所有公开 API 签名跨平台一致，保证 Linux/macOS 下 `cargo clippy`、`cargo test` 与 `--no-default-features` 零警告全绿。

---

## 6. Reach T3 失效闭环接线表（死守 DAG，禁改 `changes/*`）

在 `crates/reach-core/src/engine/` 的所有文件系统写路径**完成后**（包含部分失败已写盘的情况），调用 `self.workspace_cache.invalidate_file_mutation(path, created_or_deleted)` 或 `invalidate_tree(dir)`：

| Reach T3 调用点 | 对应操作 | 失效调用 |
| --- | --- | --- |
| `engine/files/execute.rs` | `write` / `edit` / `apply_patch` | `invalidate_file_mutation(path, created)`（写前不知是否存在则 `created = !existed_before`） |
| `engine/files/ops.rs` | `delete` / `rename` | 删除：`invalidate_file_mutation(path, true)`；重命名：对 `from` 与 `to` 均调 `invalidate_tree` |
| `engine/files/delete_dir.rs` | 递归删目录 | `invalidate_tree(dir)` |
| `engine/recover.rs` | `recover` 事务回滚 | 对所有恢复/删除路径调 `invalidate_tree(parent_or_path)` |

---

## 7. 必测回归与对抗清单（`crates/reach-core/tests/w2_workspace_cache.rs`）

1. **Saturating-CLOCK 抗扫穿透**：热文件访问 3 次后灌入 2 倍容量冷文件，热文件仍留存；随后冷扫多轮后能正常衰减淘汰。
2. **Singleflight 并发与 Panic 安全**：8 线程同目录冷查只遍历一次；Lead 线程 panic 时等待者立刻唤醒不死锁。
3. **Epoch 防回填竞态**：`begin_watched_walk` 后同步触发 `invalidate_tree`，随后 `put_tree` 必须被拒绝。
4. **Windows 真监听端到端（`#[cfg(windows)]`）**：目录改写、删除子目录、重命名目录（`DirectoryId` 变化）、APC `Ping` 屏障立即可见性、`Drop` 后线程退出无泄漏。
5. **硬链接跳过 & `REACH_NO_WORKSPACE_CACHE=1`**：2 个硬链接指向同 inode 时修改另一路径绝不返回脏缓存；关闭开关时零缓存直通。
6. **T3 引擎端到端联动**：通过 `Hand` 执行 `glob`/`grep` → `write`/`edit`/`delete`/`rename`/`recover` → 再次 `glob`/`grep`，结果 100% 实时准确。

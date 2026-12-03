# 存储设计：Maildir + SQLite 索引

- 状态：已实现（0.1.0）
- 关联：D1（不导入既有邮件，仅重建同名账号）、D18（多域名）、O8（Maildir 兼容 + 自有索引）

## 1. 设计目标

1. **磁盘布局兼容 Maildir**（可被 mbsync/notmuch/rsync/人工查看，也可由第三方工具直接接管）。
2. **索引可丢弃可重建**：索引损坏不丢信，只丢速度。
3. **崩溃一致**：任何时刻 kill -9 / 断电后，Maildir 与索引都能自愈。
4. **IMAP 语义正确**：UID 永久稳定、UIDVALIDITY、`\Recent`、CONDSTORE modseq、QRESYNC vanished。

## 2. 目录布局

```
/var/mail/<user>/                       # 每用户 Maildir（标准兼容布局）
├── Maildir/                            # INBOX 根
│   ├── cur/ new/ tmp/
│   └── .Sent/ .Drafts/ .Trash/ .Junk/ .Archive/  # Maildir++ 子邮箱（.name）
├── .rustmail/                          # 本系统的私有元数据（不属于 Maildir 规范，第三方工具会忽略）
│   ├── index.db                        # SQLite（每用户一个，独立 WAL）
│   ├── uidvalidity                     # 每邮箱一行：<mailbox>\t<uidvalidity>\t<uidnext>
│   └── vanished.log                    # QRESYNC 墓碑（保留天数见配置）
```

**为什么每用户一个 SQLite**：1–10 用户场景下，单库锁竞争是主要瓶颈；每用户独立 WAL 可并行写，
且单用户损坏不影响他人。总量可控（每用户索引 ~ 邮箱大小 × 1–2%）。

### 2.1 默认邮箱与导入账号补建

新账号的默认邮箱（`Sent/Drafts/Trash/Junk/Archive`，含 `RFC 6154` SPECIAL-USE）只在账号
**首次打开存储**时创建（`Store::open_with` 发现 Maildir 根不存在，即首次登录/收信；
`rustmail user add` 只写账号库，不建 Maildir）。
**通过账号导入**创建的账号只搬了邮件、没走这条初始化路径，因此可能只有 INBOX：客户端看不到
"已发送/垃圾箱"，`\Junk` 特殊用途也失效（垃圾邮件分类、自动归档到垃圾箱都不生效）。

补建入口是 `crates/rustmail-store/src/store.rs` 的 `Store::ensure_default_mailboxes`
（批量版 `StoreRegistry::ensure_default_mailboxes`）：

| 现状 | 行为 | 报告 |
|---|---|---|
| 索引行不存在 | 建 Maildir 目录（`cur/new/tmp`，0700）+ 索引行 + SPECIAL-USE | `Created` |
| 已存在、`special_use` 有值 | **什么都不做**（目录 / UID / UIDVALIDITY / 邮件都不动） | `Existing` |
| 已存在、`special_use` 为 NULL | 只 `UPDATE mailboxes SET special_use = ? WHERE special_use IS NULL` | `SpecialUseFilled` |

不变量：

- **幂等**：重复执行只会得到全 `Existing` 的报告，不重复建邮箱、不报错；
- **绝不改动已有邮件 / UID / UIDVALIDITY**：只 `CREATE` 缺的目录与索引行，或补空的属性列；
  已有属性（例如用户把 `Archive` 手工设成 `\All`）不会被默认值覆盖；
- 目录被同名普通文件占用时返回带路径的 `StoreError::Io`（不假装成功）；
- 单用户失败不影响其他用户（批量入口逐个收集结果，CLI 据此非零退出）。

触发点：

1. **应用启动**：`App::run` 的后台任务里、首轮 `recover` **之前**对全部账号调用一次
   （不阻塞监听器就绪；先补目录，同一轮 `recover` 顺带完成索引校准）；
2. **运维 CLI**（不启动服务、可随时重跑）：

```bash
# 全部账号
sudo -u rustmail rustmail user repair-mailboxes --config /etc/rustmail/config.toml
# 只处理一个账号
sudo -u rustmail rustmail user repair-mailboxes --user alice --config /etc/rustmail/config.toml
```

输出逐邮箱列出 `+ 新建` / `~ 已存在，补写 SPECIAL-USE` / `= 已存在，跳过`，末尾给小结；
有账号失败时退出码非 0（已成功的账号不受影响）。

补建后 IMAP `LIST "" "*"` 应返回 `(\Junk \HasNoChildren) "/" "Junk"` 这类属性
（`RFC 6154` SPECIAL-USE，客户端据此识别垃圾箱 / 已发送），且 INBOX 的
`MESSAGES` / `UIDNEXT` / `UIDVALIDITY` 与补建前一致。

## 3. Maildir 文件名规范（UID 外置，索引可重建）

```
<uid>.<unix_secs>.M<microsecs>P<pid>Q<seq>.<host>,S=<size>[,W=<vsize>][,F=<flags>]:2,<maildir_flags>
```

- `uid` 前缀：Maildir 允许任意文件名，把它作为 **UID 的权威来源**（索引丢失后用文件名即可恢复 UID→文件映射）。
- `,F=` 存完整 IMAP flags 字符串（自定义扩展，沿用同名约定）。
- `:2,<flags>` 是标准 Maildir flags，映射规则：`S→\Seen`、`R→\Answered`、`F→\Flagged`、`T→\Deleted`、`D→\Draft`。
- **不覆盖已有文件名**：任何 flag 修改 = `rename` 出新文件名（原子操作，Maildir 工具同样兼容）。

## 4. 索引 schema（`index.db`，WAL 模式）

```sql
PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=5000;

CREATE TABLE mailboxes (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,           -- "INBOX" / "Sent"（层级用 . 分隔，ModUTF7 已解码）
  uidvalidity INTEGER NOT NULL,
  uidnext INTEGER NOT NULL,
  highest_modseq INTEGER NOT NULL DEFAULT 1,
  last_seen_uid INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE messages (
  mailbox_id INTEGER NOT NULL REFERENCES mailboxes(id) ON DELETE CASCADE,
  uid INTEGER NOT NULL,
  modseq INTEGER NOT NULL,
  internaldate INTEGER NOT NULL,        -- unix seconds
  size INTEGER NOT NULL,
  flags INTEGER NOT NULL,               -- bitmask: SEEN=1 ANSWERED=2 FLAGGED=4 DELETED=8 DRAFT=16 RECENT=32
  filename TEXT NOT NULL,               -- 当前磁盘文件名（flag 变化时更新）
  msgid TEXT,                           -- Message-ID 去重/线程用
  subject_collapsed TEXT,               -- 排序/搜索用（折叠空白+小写，可选）
  PRIMARY KEY (mailbox_id, uid)
);
CREATE INDEX idx_messages_msgid ON messages(msgid);
CREATE INDEX idx_messages_modseq ON messages(mailbox_id, modseq);
CREATE INDEX idx_messages_filename ON messages(mailbox_id, filename);

CREATE TABLE vanish (                   -- QRESYNC 墓碑
  mailbox_id INTEGER NOT NULL, uid INTEGER NOT NULL,
  modseq INTEGER NOT NULL,
  PRIMARY KEY (mailbox_id, uid)
);

CREATE TABLE conv (                     -- 线程/会话聚合缓存（SORT/THREAD 用）
  msgid TEXT PRIMARY KEY, thread_id TEXT
);
```

> 表结构以 `docs/protocols/imap-extensions.md` 的"存储层倒逼总账"为准；QRESYNC/THREAD 需要 modseq 与 msgid 双索引，
> 这里已预留。

## 5. 崩溃一致性与自愈

### 写入（收信落盘，三段式）

APPEND 拆成 A/B/C 三段（实现：`crates/rustmail-store/src/{append,commit}.rs`）：

```
A 写盘      1. 建 Maildir/tmp/<unique>（每封独立文件，天然并发）
             2. 流式写入正文（流式路径固定 64 KiB 缓冲）
             3. fsync(file)                       —— 文件内容持久化
B 持锁提交   BEGIN IMMEDIATE                     —— 下面 4–7 是同一个 SQLite 事务
             4. 配额校验（check_quota）
             5. 分配 UID（uidnext 事务内自增，只增不复用）
             6. rename(tmp → new/<uid>.<...>,S=..)  （原子）
             7. INSERT INTO messages（+ keywords + quota usage + modseq）
             COMMIT                               —— 唯一可见性原子点
C 锁外持久化 8. 目录 fsync（策略相关，见 §5.2）    —— 目录项持久化
             9. 应答 250 / APPEND OK
```

- **写锁覆盖 B 段 + A 段里「名字 → 目录」这一小步**：写正文、`fsync(file)`、目录 fsync
  都在锁外，同一用户的并发 APPEND 因此可以重叠（实测吞吐见 `docs/operations/benchmarks.md` §5.7）。
  A 段唯一的锁内操作是「按名字解析邮箱 → 在它的 `tmp/` 建暂存文件」（微秒级）。为什么这一
  小步必须与 `RENAME` 互斥：`RENAME` 是「先把磁盘目录原子改名、再改索引」两步，跨
  maildir 与 SQLite 两个存储、无法原子提交，两步之间必然存在「索引里还是旧名字、目录已经
  搬走」的撕裂窗口；A 段不互斥就会按旧名字去建文件而撞上 `ENOENT`，并发改名期间 APPEND
  大面积失败（见 §6.1）。A 段产物只存在于 `tmp/`，任何并发读都看不到。
- **B 段是一个 `BEGIN IMMEDIATE` 事务**：UID 分配、文件名、索引行、配额记账在**同一个
  提交点**生效。任何并发读者（WAL 只读连接）要么看不到该 UID，要么看到「`uidnext` 已前进
  + 完整索引行 + 配额已记」的状态，不存在「`uidnext` 已前进、行还不可见」的中间态。
  `MULTIAPPEND` 同理：整段 UID 区间与全部行在同一个事务里提交。
- **A 段的前置校验**（邮箱存在、配额软限额）走 WAL 只读连接，与建暂存文件在同一个
  临界区内完成；权威配额校验在 B 段事务内（`check_quota`），两者都在失败时清理 `tmp/`。
- **任一步失败都完整回滚**：`tmp/` 残文件删除、已 `rename` 的文件删除、索引行/配额/`uidnext`
  随事务一起回退；B 段失败后再用 `SET_UIDNEXT_FLOOR` 把已分配的 UID 烧成空洞
  （`reserve_uidnext_floor`），保持「UID 分配后不复用」——被烧掉的 UID 永远没有行，是
  合法空洞（`RFC 3501 §2.3.1.1` 允许 UID 不连续）。失败注入矩阵见
  `crates/rustmail-store/tests/append_pipeline.rs`，并发/原子性用例见
  `crates/rustmail-store/tests/{append_concurrency,append_atomic}.rs`
  （共享工具在 `tests/append_common/`）。
- **崩溃窗口**（未 ack 允许丢）：
  - 崩在 A：`tmp/` 残文件由 reaper 按年龄清理，绝不会被校准当成邮件；
  - 崩在 `rename` 后、`COMMIT` 前：WAL 回滚 → 索引无行、`uidnext` 也回退；`new/` 里的
    完整文件由启动校准按文件名里的 UID 补录（等价于"崩在索引前"）。若崩后**未先校准**
    就有新 APPEND 复用了这个 UID，校准会优先保留索引行指向的文件、把残留文件重新分配
    新 UID（`reconcile.rs` 的 `file_still_present` 分支），已 ack 邮件的 UID 永不被改写；
    若复用该 UID 的邮件随后被 EXPUNGE（`vanish` 墓碑仍在），校准也不会复活这个 UID，
    而是给残留文件分配新 UID（`Index::is_vanished` 判据）；
  - 崩在 `COMMIT` 后、目录 fsync 前：索引有行而 `rename` 可能未持久化 → 启动校准删除
    该行并写墓碑。
- **索引写失败不再留给校准兜底**：B 段事务失败时主动删掉刚 `rename` 的文件，避免
  "文件在、索引无"的孤儿被下次校准补录成重复邮件（客户端重试会再加一封）。

### 5.2 组提交与目录 fsync 合并（`FsyncPolicy`）

C 段（第 8 步）有两条路径，由 `storage.fsync_policy`（`rustmail-core` 配置）选择，
对应 `crates/rustmail-store/src/fsync.rs`：

| 策略 | 行为 | 默认 |
|---|---|---|
| `always` | 每个 APPEND 在 C 段（锁外）自己 `fsync(new/)`，失败即回滚文件 + 索引行；逐封两次 fsync（file + dir）。 | ✅ |
| `batched` | APPEND 在 C 段把目录登记进组提交（同样锁外）；批次 leader 在 `max_delay` 内收集最多 `max_batch` 个请求，对涉及的目录**各 fsync 一次**后唤醒整批等待者。leader 的凑批目标是 `min(在飞 APPEND 数, max_batch)`：所有在飞请求都进批后立即 flush，单连接 / 低并发不必干等满 `max_delay`。 | |

- 配置：`storage.fsync_policy = "always" | "batched"`、`storage.fsync_max_batch`（1..=4096）、
  `storage.fsync_max_delay_ms`（1..=1000）。
- 环境变量覆盖（测试 / 排障注入，优先级**高于**配置文件）：
  `RUSTMAIL_FSYNC_POLICY`、`RUSTMAIL_FSYNC_MAX_BATCH`、`RUSTMAIL_FSYNC_MAX_DELAY_MS`。

**语义红线**（`benches/crash_test.sh`、`crates/rustmail-store/tests/{group_commit,crash_kill,append_pipeline,append_concurrency,append_atomic}.rs` 覆盖）：

1. **ack 即持久化**：两种策略都在覆盖本请求的目录 fsync 完成后才返回成功；批次 leader
   先 flush 再唤醒，等待者拿到的是同一批次的完成结果。
   `crates/rustmail-store/tests/append_pipeline.rs` 的「ack 后立刻读文件」用例对
   `always` / `batched` 各测一遍。
2. **失败必传**：批次内任一目录 fsync 失败，该批**所有**等待者都收到错误
   （`StoreError::Io`，`is_transient() == true`，协议层回 4xx/`NO`）。失败回滚覆盖
   A/B 的产物：删除文件（含被 `SELECT` 认领到 `cur/` 的情况）、`remove_messages`
   删除索引行并扣减配额，不静默成功、不留半截文件。C 段失败发生在 B 段事务提交之后，
   因此已消耗的 UID 不回退（按 `UID` 精确回滚行/文件，UID 保持单调）。
3. **文件 fsync 不合并**：数据块无法跨文件合并，`batched` 只合并目录项持久化
   （一次批量写入后目录只需 fsync 一次）；每封仍有一次 `fsync(file)`。
4. **崩溃语义**：任何时刻 kill -9，已 ack 的邮件都在盘上（目录 fsync 已覆盖 rename）；
   crash_test.sh 的 `--fsync-policy batched` 变体断言"磁盘 ≥ 客户端收到 250 的封数"。

**为什么把慢操作移出写锁是安全的**：

- A 段（写 `tmp/`、`fsync(file)`）的产物在任何并发读里都不可见——`tmp/` 不参与扫描、
  也不进索引，所以写正文与 `fsync(file)` 不需要写锁；只有「名字 → 目录」解析与建暂存
  文件这一小步要与 `RENAME` 互斥（原因见 §6.1）；
- B 段在一个 `BEGIN IMMEDIATE` 事务里完成 `rename` 与索引写入：UID 分配、文件名、索引行
  严格一一对应，不存在"索引行指向半成品/已消失文件"的窗口；提交是唯一的可见性原子点，
  也不存在"`uidnext` 已前进、行还不可见"的窗口（`docs/operations/benchmarks.md` §5.7.6）；
- C 段只做目录项持久化（`fsync(dir)`），它不改变可见性，只是把已完成的 `rename`
  钉到盘上；失败则整条回滚（文件 + 索引行 + 配额），不影响 B 段已提交的 UID 单调性。
- 索引行先于目录 fsync 写入（两种策略一致），因此：
  - 对其它会话，消息可能短暂"可见但未持久"；若 fsync 失败，索引行与文件一起回滚；
  - 崩溃时索引行可能比 rename 先落盘（WAL），重启后 `recover` 校准按"磁盘为准"删除孤儿行
    并写墓碑；未 ack 的消息允许丢失（§5）；
  - 校准只会看到"文件 + 索引行成对存在"的状态，不会把在途 APPEND 误判为重复 UID。

**延迟权衡**：`batched` 的 leader 只等到「当前在飞的 APPEND 都已进批」或 `max_delay` 到点
就 flush。因此单连接（在飞数 = 1）零等待；2–16 条并发连接在双方进入提交段后立即形成批次，
不必干等满 `max_delay`。并发越高、单次 fsync 越慢（机械盘），收益越大；NVMe 上写盘本身
已能在 A 段并发重叠，组提交省下的目录 fsync 只占小头（实测与结论见
`docs/operations/benchmarks.md` §5.4、§5.7）。

### 启动校准（每邮箱，增量）

```
读取 .rustmail/uidvalidity → 与 DB 对比
扫描 cur/ + new/（按 mtime 增量：只扫 mtime > last_scan 的文件）
  文件有 UID 前缀但 DB 无   → 补录（复用 UID）
  DB 有但文件不存在         → 删除记录 + 写 vanish 墓碑
  文件名 flags 与 DB 不一致 → 以文件为准（外部工具可能改过）
  同 UID 两个文件、DB 行指向的文件仍在盘 → 保留 DB 行，另一个文件重分配新 UID
  文件 UID 在 vanish 墓碑里       → 重分配新 UID（已宣布消失的 UID 不得复活）
```

校准在后台 task 中按邮箱逐个执行，**不阻塞启动**；日志记录差异数量（>1000 条差异告警）。

### 标志修改

```
rename(cur/old → cur/new) → 更新 DB filename+flags+modseq （事务）
```
崩溃在 rename 与 DB 之间：以文件为准，校准修复。**消息内容永不重写**（"每次标已读都改写正文"这一失败模式在此结构性排除）。

## 6. 并发模型

- 同一邮箱的写操作（append/store/expunge）串行化：**每用户一个写锁**（进程内
  `std::sync::Mutex`），读操作（FETCH/SEARCH）走索引只读连接，无需锁。
- **APPEND 的慢步骤都在锁外**：A 段的写正文 + `fsync(file)`、C 段的目录 fsync / 组提交
  都不持锁，同一用户的并发 APPEND 因此可以重叠写盘与等待持久化；写锁内只剩
  「A 段：解析名字 + 建暂存文件」与「B 段：配额校验 + 分配 UID + `rename` + 索引写入」
  （B 段四步是同一个 `BEGIN IMMEDIATE` 事务，微秒级）。实测吞吐见
  `docs/operations/benchmarks.md` §5.7、§5.7.6。
- `store` / `expunge` / 校准 / 邮箱改名仍然全程持锁（它们改的是索引与文件名的映射，
  语义不变）。与在途 APPEND 的并发语义见 §6.1。
- 跨进程（未来多进程扩展）不需要：单进程内锁足够。
- SQLite 连接池：写 1 个连接，读 4 个（`pooled` 简单实现即可，不引第三方池）。

### 6.1 并发 `RENAME` / `DELETE` 与 APPEND 的语义

`RENAME` 保留 `mailbox_id`、只改名字与目录；`DELETE` 让 `mailbox_id` 消失。APPEND 的
名字只在**到达时**解析一次，之后一律按 `mailbox_id` 追踪邮箱：

| 竞态窗口 | 语义 | 结果 |
|---|---|---|
| A 段名字解析时邮箱名已不在（改名正在进行中） | 名字此刻无效 | `MailboxNotFound` → IMAP `NO [NONEXISTENT]`；不写盘 |
| A→B 之间邮箱被 `RENAME` | 同一个邮箱换了名字 | APPEND **成功**，邮件落到新名字下（暂存文件随目录搬走，`Staged::rebind` 按文件名找回）；客户端看到的 UID 与内容不受影响 |
| A→B 之间邮箱被 `DELETE` | 邮箱已不存在 | `MailboxNotFound`（可重试的明确错误），A 段产物被 `Store::discard_staged` 丢弃（含已随目录进 `.rustmail/trash` 的情况） |
| B 段之后、C 段之前被 `RENAME` | 目录路径已变 | 按 `mailbox_id` 解析当前名字后重新 `fsync`；**重试时持写锁**，避免连续改名把重试撞进撕裂窗口 |
| B 段之后、C 段之前被 `DELETE` | 邮箱已不存在 | `MailboxNotFound`；B 段提交的索引行已随删邮箱的级联事务消失、文件随目录进 `.rustmail/trash`（启动清理），不做回滚 |
| `RENAME INBOX x` 期间对 INBOX 的 APPEND | INBOX 的 `mailbox_id` 不变 | APPEND 等到改名结束后照常成功落到 INBOX（`RENAME INBOX` 只搬邮件，不搬 INBOX 本身） |

红线：**改名期间 APPEND 不允许出现「全部失败」或「路径撕裂的 I/O 错误」**。这两个缺陷
曾经同时存在（B 段按名字重新解析 → 改名窗口内的 APPEND 全部 `MailboxNotFound`；A 段不持
锁 → 撞上「磁盘目录已改名、索引未改名」窗口报 `ENOENT`），由
`crates/rustmail-store/tests/{rename_append,append_concurrency}.rs` 覆盖：

- `rename_append.rs` 用可注入的 `FsyncOps` 在 A 段的 `fsync(file)` 处精确停住 APPEND
  （**确定性**制造 A→B 窗口），断言改名后 APPEND 成功、删除后干净失败；
- `append_concurrency.rs::append_during_mailbox_rename_stays_consistent` 用 4 个 APPEND
  线程 + 连续改名做压力验证，断言失败只能是 `MailboxNotFound`（不再允许 `ENOENT`）、
  ack 数量远大于 0、已 ack 的每封都能定位且内容完整、索引与磁盘一致。

**已知代价**：`RENAME`（尤其 `RENAME INBOX`，要逐封搬文件）全程持写锁，期间的 APPEND
A 段会等锁而不是失败；这是"改名要么一致要么明确失败"的取舍，改名期间的写延迟上界是
一次改名的时长。

## 7. 配额

- 权威值：`SELECT SUM(size) FROM messages WHERE mailbox_id IN (...)`（每秒最多重算一次，缓存）。
- 软校验：RCPT/APPEND 时用缓存值 + 增量记账，超限 `452 4.2.2` / IMAP `NO [OVERQUOTA]`。
- 删除消息后立即扣减（避免"配额只增不减"的缺陷）。

## 8. `\Recent` 语义（IMAP 正确性关键）

- `new/` 目录中的文件 = recent；首次被会话看到后 rename 到 `cur/` 并清除 recent。
- 每邮箱维护 `last_seen_uid`：`\Recent` 只对 `uid > last_seen_uid` 的消息成立，
  同一消息只被一个会话标记 recent（RFC 3501 §2.3.2）。

## 9. 内存

- 索引行按需查询，**不做全量缓存**；SEARCH 走游标流式返回。
- 每用户连接共享 1 个 `sqlite3` 读连接（WAL 下读不阻塞写）。
- Maildir 扫描流式（`readdir` 分批 512 项），不一次性载入。

## 9. 摘要缓存失效（升级注意）

`messages.bodystructure_summary` 缓存渲染后的 `BODYSTRUCTURE` 字节，按 `(mailbox_id, uid)` 存，
消息不可变、缓存**无版本号**。因此修复渲染逻辑（如 RFC 3501 §7.4.2 单 part 扩展字段顺序）后，
**已存在的实例不会自动失效**：

```sql
-- 升级后一次性清理（或重建索引）
UPDATE messages SET bodystructure_summary = NULL;
```

全新部署（首次部署时新建 `/var/lib/rustmail`）不受影响。将来如需自动处理，可在索引
schema 版本号里带上渲染器版本，版本变化时清空该列。

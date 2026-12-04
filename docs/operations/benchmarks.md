# 基准报告（草稿）

> 数据采集：2026-12-02，开发机（AMD R7 7735HS，16 核可用，NVMe），release 构建，
> 全部走本机环回、自签证书。原始输出见 `benches/results/20261202-043120/summary.txt`。
> §5.9 为**生产 VPS**（Ubuntu 20.04 / 1 vCPU / 981MB）实测，其余章节为开发机数据。
> **尚未包含：** Thunderbird 客户端验证 —— 见 §6 待办（W8–W10 已完成，见 §5.2）。

## 1. 结论摘要

1. **内存**：空载 **25.9MB**（基线实现 113.4MB，约 1/4）；1000 空闲 IMAPS 连接 **53.8MB**，
   每连接 **28.5KiB**；压测全程峰值 **83.6MB**。2026-12-03 复测（同机、release）：空载
   **27.1MiB**、250/500/1000/2000 空闲连接 **34.3/42.6/55.1/82.2MiB**（≈28.2KiB/连接，
   线性拟合 R²=0.999），活跃峰值 98.7MiB（并发认证）——内存随连接数近似线性、随活跃请求短时上升，
   见 [`memory-budget.md`](../architecture/memory-budget.md) §1。
2. **SMTP 吞吐**：单连接 1,240 msg/s，20 并发 **3,472 msg/s**（p99 9.5ms）；
   100KB 大正文 10 并发 **2,549 msg/s**（≈250MB/s 落盘），内存与邮件大小无关（流式）。
3. **启动/退出**：SIGTERM 优雅退出 **255ms**（6 个监听器 + 队列 worker 收尾）。
4. **APPEND 持久化**：默认每封两次 fsync（文件 + 目录）。写锁已缩到「UID 分配 + 索引事务」，
   写盘与 fsync 全部在锁外并发（§5.7）：同一用户 16 并发 Store 层 **388 → 2,198 封/s（5.7×）**，
   真实 SMTP 同用户并发约 16×；组提交（`FsyncPolicy::Batched`）在 NVMe 上不再占优，
   保留给慢盘（§5.4）。IMAP 端到端瓶颈（会话层跨会话重同步）已在 §5.7.5 修复：
   10 会话共用 INBOX 并发 APPEND **≈205 → ≈2,080 封/s（约 10×）**，达独立邮箱对照的 85%，
   单连接与读路径不回归。UID 分配与消息插入已合并为**一个 SQLite 事务**（§5.7.6），
   读者不再可能看到"`uidnext` 已前进、索引行不可见"的半提交状态。

## 2. 环境

| 项 | 值 |
|---|---|
| CPU | AMD R7 7735HS（16 逻辑核可用） |
| 内核 | 7.3.5-zen1-1-zen |
| 磁盘 | NVMe（环回，非 tmpfs） |
| 二进制 | `rustmail 0.1.0`，release，14.2MB（含内嵌前端 45KB gzip） |
| 配置 | 6 监听器（25/587/465/993/995/8443）全开，mailauth 关闭，单用户 |

## 3. 结果

| 场景 | 指标 | 数值 |
|---|---|---|
| S0 空载 | RSS | **25.9 MB** |
| S1 1000 空闲 IMAPS | RSS 增量 | 27.9 MB（**28.5 KiB/连接**），总 53.8 MB |
| W1 单连接投递 1KB ×1000 | 吞吐 / p50 / p99 | **1,240 msg/s** · 0.75ms · 1.39ms |
| W2 20 连接并发 1KB | 吞吐 / p50 / p99 | **3,472 msg/s** · 5.57ms · 9.50ms |
| W2b 10 连接 × 100KB | 吞吐 / p50 / p99 | **2,549 msg/s** · 3.64ms · 6.48ms |
| W6 IMAP 读（20 连接 SELECT+FETCH 1:20） | 轮/s / p50 / p99 | 249.5 轮/s · 46.1ms · 292.7ms |
| W7 IMAP 写（10 连接，每轮 APPEND×20） | 轮/s / p50 | 5.5 轮/s（≈110 封/s）· 1.81s（**注：此数含客户端 Nagle 假延迟，修正后见 §5.6；会话层改造后再降 10×，见 §5.7.5**） |
| 压测后 RSS | — | 83.6 MB |
| SIGTERM 优雅退出 | 耗时 | 255 ms |

## 4. 与基线实现（baseline）的对比（同机实测）

环境：同机、同 1KB 正文、同注入脚本（`benches/smtp_inject.py`）；基线实现用其仓库代码在临时目录
部署（独立 venv，端口 20025/20587，bcrypt cost 12，TLS 自签）；rustmail 用 release 构建。

| 场景 | 基线实现 | rustmail | 备注 |
|---|---|---|---|
| 空载内存（全栈） | 113.4 MB（3 进程 + nginx 5.7MB） | **25.9 MB**（单进程 6 监听器） | 约 1/4 |
| 587 提交，单连接 50 封 | 156.5 msg/s（p50 2.00ms） | **589.5 msg/s**（p50 1.37ms） | 两者都含 AUTH 开销：bcrypt-12 ≈0.3s vs argon2(8MiB,t=1) ≈20ms |
| 587 提交，单连接 200 封 | 382.3 msg/s | — | 首封 AUTH 被后续摊薄 |
| 587 提交，20 连接并发 | 279.7 msg/s，**16/20 连接认证失败**（`535 5.7.8 Too many authentication attempts`） | **2,919 msg/s，0 失败** | 基线实现并发认证直接崩；rustmail 限流为排队 |
| 25 入站，单连接 | **0.2 msg/s**（p50 **4.07s**） | 1,148 msg/s（认证关闭）/ 852 msg/s（认证开启） | 基线实现把 SPF/DKIM/DMARC 的 DNS 查询放进**接收路径**且无缓存；本机 DNS 下每封 ~4s |
| IMAP 读路径 | 不可比（基线实现 IMAP STORE 会改写正文、`*` 序列集命中全箱，见审计） | 249.5 轮/s（20 连接） | 只列定量，不做等价断言 |

结论（保守表述）：

1. 内存：单进程方案把空载从 113.4MB 降到 **25.9MB**，且无解释器/框架开销。
2. 吞吐：提交路径 **1.5–3.8×**；入站路径在本机 DNS 环境下差距达 **3 个数量级**，主因是基线实现
   把同步 DNS 查询放在接收路径——该数字受本机 DNS 延迟放大，不宜直接外推到生产，但"接收路径
   不允许阻塞 DNS"这一架构结论成立。
3. 健壮性：基线实现 20 并发认证有 80% 连接失败；rustmail 零失败（认证并发被限流而不是失败）。

## 5. 内存曲线解释

- 空闲→2000 连接：每连接 24–34KiB（读缓冲 4KiB 起 + TLS 会话 + task 开销），符合
  `memory-budget.md` §4 的每连接成本预算。
- 峰值 83.6MB 出现在 IMAP 写路径之后：SQLite 页缓存 + mimalloc 保留的页（进程不立即还页，
  见 `memory-budget.md` §8）。
- 并发场景曾出现 **171MB**（glibc 每线程 arena 保留 argon2 工作集），已用 mimalloc +
  `max_blocking_threads(8)` + 认证并发 2 修复，详见 `memory-budget.md` §6/§8。

## 5.1 远程部署验收（测试机，systemd 非 root）

在测试机（28 核 / 15.8G / **机械硬盘 HDD**）上用 `deploy/` 产物做了一次完整部署排练：

| 检查项 | 结果 |
|---|---|
| systemd 托管、`User=rustmail` | ✅ `ps -o user` = rustmail |
| capability 仅 `CAP_NET_BIND_SERVICE` | ✅ `CapEff=0x400` |
| 标准端口 25/587/465/993/995 + 管理 8443（仅回环） | ✅ 6 个监听器 |
| 端到端协议 | ✅ 7/7（入站/提交/465/未知用户 550/IMAPS/POP3S/未认证 530） |
| 空载 RSS | 29 MB（启动后）/ 57 MB（压测后） |
| 吞吐（HDD） | 7.4 msg/s（单连接）、8.8 msg/s（10 连接） |

**结论**：功能与运维形态在真实 systemd 环境验证通过；吞吐在 HDD 上受 fsync 限制（每封文件+目录两次
fsync，HDD 单次 ~100ms），生产 VPS 为 SSD（`vda`），本机 NVMe 实测 1,240 msg/s 可佐证。
组提交已实现（`FsyncPolicy::Batched`，不牺牲 ack 语义，见 **§5.4**）：本机用串行化 fsync 延迟
模拟 HDD（每次 5ms）时 8 并发从 74 涨到 114 msg/s（≈1.5×，目录 fsync 400→125）；
**真实 HDD 机器上尚未复测**，不能直接引用"一个量级"。

## 5.2 健壮性测试（W8–W10，本机）

| 测试 | 方法 | 结果 |
|---|---|---|
| **W8 崩溃注入** | 注入 5000 封过程中 `kill -9` | ✅ 客户端收到 250 的 368 封 = 磁盘 368 = 重启后 IMAP 368；tmp 零残留（`benches/crash_test.sh`） |
| **W9 慢速攻击** | 300 条半命令连接每 2s 发 1 字节，期间正常客户端投递 | ✅ 正常投递 1,207 msg/s 不受影响；RSS 26.9→36.3MB；服务端 5s 读超时主动断开 **300/300** 条慢连接（`benches/slowloris_test.sh`） |
| **W10 队列积压** | 500 封投到 `.invalid`（必然 MX 失败） | ✅ 500 封全部安全落入 `failed/`（eml+meta 配对），RSS 41.3MB，worker 未崩（`benches/queue_backlog_test.sh`） |

## 5.3 出站并发对比（W11）

**目的**：验证出站队列 worker 从"串行投递"改为"两级并发（`global_concurrency` /
`per_destination_concurrency`）"后的吞吐与延迟收益，同时用假 MX 实测连接数峰值确认
并发**封顶**生效（不是靠不限流刷出来的数字）。

**方法**：进程内假 MX（`crates/rustmail-smtp/tests/outbound_common`，`TcpListener`），
每封在收到正文后固定延迟 **10 ms** 再应答 `250`（模拟对端处理/网络往返），随后统计
`tick()` 处理 500 封的总耗时与逐封完成时刻（p50 = 中位数完成延迟），并用
假 MX 侧的"同时打开连接数峰值"核对并发上限。

```bash
cargo test --release -p rustmail-smtp --test outbound_concurrency \
  -- --ignored --nocapture benchmark_outbound_serial_vs_concurrent
```

**结果**（本机 NVMe、环回；release 构建；500 封 × 1KB；对端固定 10 ms/封）：

| 场景 | 并发配置 | 总耗时 | 吞吐 | p50 | 连接峰值 |
|---|---|---|---|---|---|
| 串行（单域） | `global=1` / `per_dest=1` | 5.946 s | **84.1 msg/s** | 2984.7 ms | 1 |
| 默认并发（单域） | `global=16` / `per_dest=4` | 1.486 s | **336.4 msg/s**（4.0×） | 750.0 ms | 4 |
| 默认并发（四域轮转） | `global=16` / `per_dest=4` | 0.393 s | **1273.4 msg/s**（15.1×） | 201.3 ms | 16 |

**结论**：

1. 同域并发严格落在 `per_destination_concurrency=4`（连接峰值 4），不会对同一 MX 开更多连接；
   这是"单域 4.0×"而非 16× 的原因，也是避免被对端限流/灰名单的代价。
2. 跨域场景能把全局窗口 `global_concurrency=16` 填满（连接峰值 16），吞吐提升 **15.1×**，
   p50 从 2985 ms 降到 201 ms。
3. 两个上限都由信号量强制：任务数恒 ≤ `global_concurrency`（有界 spawn，不会随队列深度增长），
   单域恒 ≤ `per_destination_concurrency`；`outbound_in_flight` /
   `outbound_destination_slots_used` 可直接在 `/metrics` 观察。

**说明**：本基准只测 worker 侧并发度，不含真实公网 RTT 与对端限流策略；对端平均处理时间更长时
（真实 MTA 常见 50–500 ms），并发收益会更明显，而单域并发仍受 4 条连接约束。

## 5.4 APPEND 组提交对比（2026-12-02）

实现：`crates/rustmail-store/src/fsync.rs` + `commit.rs`，设计见
`docs/architecture/storage.md` §5.2。策略由 `storage.fsync_policy` 选择（默认 `always`）。

- `always`（默认，行为不变）：每封 `fsync(file)` + `fsync(dir)`；
- `batched`：每封仍 `fsync(file)`，**目录 fsync** 由组提交合并；APPEND 在
  `rename` + 索引写入后释放写锁进入批次，返回成功前必须等到覆盖它的那次目录 fsync 完成。

harness（store 层，可复现）：

```bash
cargo run --release -p rustmail-store --example append_bench -- \
    --policy batched --threads 8 --per-thread 200            # 同用户并发（共享 Store）
cargo run --release -p rustmail-store --example append_bench -- \
    --policy batched --users 8 --per-thread 200              # 跨用户（每线程独立 Store）
cargo run --release -p rustmail-store --example append_bench -- \
    --policy batched --threads 8 --per-thread 50 --max-delay-ms 20 --fsync-latency-us 5000
```

环境：AMD R7 7735HS（16 逻辑核）/ 内核 7.3.5-zen1 / NVMe（`~/dev`，非 tmpfs）/ release 构建。
测量期间机器上并行跑着其他压测与编译，`loadavg` 4–7，绝对值偏低；同一配置重复 2 次给区间。
除注明外 `max_batch=128`、`max_delay=5ms`、1KiB 正文。

### 5.4.1 Store 层：同用户多并发（等价 IMAP 同账号多连接）

| 并发 | always msg/s | batched msg/s | 目录 fsync 次数 |
|---|---|---|---|
| 1 线程 × 200 封 | 313 / 385 | 346 / 357 | 200 / 200（单连接不凑批，持平） |
| 8 线程 × 200 封 | 296 / 386 | **412 / 607** | 1600 → **403–510** |
| 16 线程 × 200 封 | 83–386（写锁串行排队，噪声大） | **542 / 586** | 3200 → **823–869** |

- 同用户并发时组提交确实生效：目录 fsync 从 N 降到 N/2–N/4，吞吐 1.4–1.8×。
- 单连接不退化：`Store` 检测到"只有自己一条在飞 APPEND"时立即 flush，不白等 `max_delay`。
- 代价是 **p50 延迟**：batched 的 p50 12–27ms（要等整批目录 fsync），always 2.5–3ms；
  batched 用延迟换吞吐。

`--users 8` 的跨用户并发见 §5.4.3。

### 5.4.2 端到端 IMAP APPEND（同一用户 admin，NVMe）

| 来源 | always | batched |
|---|---|---|
| 10 连接 × 5 轮 × 20 封 | 9.09s，p50 1809.6ms，5.5 轮/s ≈ **110 封/s** | 8.88s，p50 1754.9ms，5.6 轮/s |
| 10 连接 × 10 轮 × 20 封（复测） | 17.49s，5.7 轮/s ≈ 115 封/s | 17.33s，5.8 轮/s ≈ 116 封/s |
| 5 连接 × 5 轮 × 20 封 | 8.56s | 8.59s |
| 1 连接 × 5 轮 × 20 封 | 4.80s | 4.61s |

**结论（如实）**：同用户 IMAP 端到端几乎没有提升。先排除一个容易得出的错误结论——
"`Store` 对同一用户写操作全程串行加锁，所以单用户内没有凑批窗口"：**实测否定**。
实现上写锁只覆盖"分配 UID + rename + 索引事务"，目录 fsync 在锁外等待
（`crates/rustmail-store/src/commit.rs`，安全性见 `docs/architecture/storage.md` §5.2），
所以 IMAP 多条连接共享同一 `Store` 时有并发窗口；Store 层同用户 8 线程实测
目录 fsync 从 1600 降到 403（§5.4.1），确实凑了批。

真正原因是 **NVMe 上目录 fsync 不是端到端瓶颈**：

- Store 层 8 并发从 385 → 607 封/s，但同一机器 IMAP 端到端只有 ~115 封/s；
- IMAP 每封还有约 5–6ms 的非目录 fsync 串行开销（TLS、协议帧解析、索引事务、
  `spawn_blocking` 调度；本任务未定位），端到端差距 3–5× 时，省掉一半目录 fsync 落在噪声里。

因此组提交的价值在"fsync 昂贵的盘"（HDD，§5.4.4）而不是 NVMe 端到端。
端到端每封 ~5–6ms 的固定开销建议单独立项定位。

### 5.4.3 跨用户并发（多 Store）

| 场景 | always | batched | 目录 fsync |
|---|---|---|---|
| 8 个独立 Store（8 用户 × 200 封） | 1753 msg/s | 1710 msg/s | 1600 / 1600 |
| 16 个独立 Store（16 用户 × 100 封） | 2936 msg/s | 3157 msg/s | 1600 / 1600 |

- 跨用户两个策略都随并发线性扩展：不同用户 = 不同写锁 / 索引库 / 组提交协调器，本来就并行。
- 组提交协调器是**每 Store 一个**，单个用户只有 1 条在飞 APPEND 时不会凑批
  （`dir_syncs == appends`），因此跨用户并发**不额外获益、也不退化**。
- 组提交的收益场景是"同一用户有多条并发写入"：IMAP 同账号多连接、SMTP 并发投递同账号、
  COPY/MOVE 批量追加。

### 5.4.4 机械盘（无本机 HDD，用串行化 fsync 延迟模拟）

本机两块盘都是 NVMe，没有机械盘。用 `--fsync-latency-us 5000` 注入：每次 fsync 固定睡 5ms
且**全局串行**（模拟单盘 fsync 队列），其余仍落真实目录。8 线程 × 50 封：

| 策略 | msg/s | 目录 fsync | p50 |
|---|---|---|---|
| always | 74.1 / 75.6 | 400 | 13.3ms |
| batched，`max_delay=5ms` | **更差**：leader 等 5ms，而下一次 file fsync 也要 5ms，正好错过窗口 → 每批 1 个，白等一次 | 400 | — |
| batched，`max_delay=20ms` | **113.6 / 114.1（≈1.5×）** | **125** | 65ms |
| batched，`max_delay=20ms`，16 线程 | 113.2 / 114.9 | 198–204 | 139ms |

结论：慢盘上组提交有效（≈1.5×，目录 fsync 400→125），但 **`max_delay` 必须大于单次 fsync 延迟**
（HDD 建议 10–20ms）；`max_delay` 太小时组提交反而比 always 慢。
测试机的 HDD 实测（§5.1，always 策略 7.4 msg/s）尚未用 batched 复测，不能直接宣称"提升一个量级"。

### 5.4.5 反例：fsync 免费时（tmpfs）

`/tmp` 在本机是 tmpfs（fsync 空操作）。8 线程 × 400 封：always **6318 msg/s** vs
batched **1445 msg/s**——fsync 不花钱时 `max_delay` 就是纯延迟，组提交不划算。
因此崩溃测试 / 压测的工作目录必须放真实盘：`crash_test.sh` 支持
`RUSTMAIL_CRASH_WORK=<真实盘目录>`（默认 `/tmp` 可能落在 tmpfs）。

### 5.4.6 崩溃语义验证

- `crates/rustmail-store/tests/group_commit.rs`（21 个）：并发正确性 / 索引一致 /
  "ack 后立刻读文件内容完整" / fsync 失败注入 → 整批等待者都报错且回滚无残留 /
  目录 fsync 计数 < APPEND 数 / `Always` 回归 / 环境变量注入。
- `crates/rustmail-store/tests/crash_kill.rs::batched_acked_messages_survive_kill9`：
  子进程按 batched 策略 APPEND，父进程读到 8 个 ack 后 kill -9；重启 `recover` 后逐封校验
  UID 存在、内容哈希一致、索引与磁盘一致。
- `benches/crash_test.sh --fsync-policy batched`（真实盘，`RUSTMAIL_CRASH_WORK=target/...`，
  避免 `/tmp` 的 tmpfs）：客户端 ack 51 封 / 磁盘 52 / 重启后 IMAP 52，三项 PASS
  （注入封数随 kill 时机变化；脚本会从服务端日志确认策略注入生效）。

**已知问题（与策略无关，需要其他 crate 修）**：app 启动路径没有调用 `Store::recover()`，
若 kill -9 恰好落在"rename 已对内核可见、索引行还没写"的窗口，重启后 `IMAP == 磁盘` 判定会
FAIL（本次 `always` 变体 4 次里命中 2 次：磁盘 54 / ack 53 / IMAP 53；batched 因为索引先写、
窗口形状不同，未命中）。`Store::recover()` 在 store crate 有实现且有测试，需要在 app 启动时接线。

### 5.4.7 后续优化方向

1. ~~把 `tmp/` 写入与 `fsync(file)` 也移出写锁~~：**已完成**，见 §5.7
   （同用户 16 线程 388 → 2,198 封/s，真实 SMTP 同用户并发约 16×）。
2. `max_delay` 自适应（按最近 fsync 延迟估算），减少"慢盘 delay 太小 / 快盘 delay 太大"的调参负担。
3. 端到端 IMAP APPEND 每封 ~5–6ms 非 fsync 开销定位（TLS / 协议帧 / 索引事务 / 调度）。
4. 真实 HDD（测试机）上用 `storage.fsync_policy = "batched"` 复测 §5.1 的 7.4 msg/s 场景。

## 5.5 真机 HDD 复测（测试机，sda2 机械盘）

测试机的 `/tmp` 是 tmpfs（首轮测量无效，已弃用），改用 `/opt/hddtest`（sda2，ROTA=1）。
配置 `fsync_max_delay_ms = 20`（大于单次 fsync 延迟）。

| 场景 | always | batched | 结论 |
|---|---|---|---|
| SMTP 25 单连接 200 封 | 24.60s / **8.1 msg/s**（p50 117ms） | 24.75s / 8.1 msg/s | 单连接无凑批窗口，无差异 |
| SMTP 25 10 连接 × 20 封 | 21.20s / **9.4 msg/s** | 26.14s / 7.7 msg/s | 组提交在 HDD 的 SMTP 路径**反而略慢**（delay 换取批量的代价） |
| IMAP APPEND（10 连接 × 1000 封） | 79.74s / **12.5 封/s** | 63.15s / **15.8 封/s（1.26×）** | APPEND 有收益，但远离“一个量级” |

**如实结论**：
1. HDD 上瓶颈是每封文件的 `fsync`（~100ms/次），组提交只省掉目录 fsync 那一次，所以提升有限；
2. 模拟盘（5ms fsync）测出的 1.5× 在真机 HDD 上只有 1.26×，不能用模拟值宣称收益；
3. 默认策略保持 `always`；`batched` 仅建议“IMAP 重写入、慢盘”场景，且 `max_delay` 需按盘调（HDD 20ms）；
4. tmpfs 上组提交纯亏（fsync 免费时只增加等待），压测/崩溃测试必须落在真实盘上。

## 5.6 基准客户端缺陷修正：TCP 延迟 ACK 造成的 40ms 假延迟（2026-12-02）

排查 APPEND 性能时发现：**我们自己的压测客户端没有设置 `TCP_NODELAY`**，IMAP APPEND 的
"命令行 + 字面量"两次小写触发客户端 Nagle + 服务端 delayed ACK，产生固定 **~41ms** 的假延迟。
同一连接、同一服务端，仅给客户端加 `TCP_NODELAY`：

| 客户端设置 | APPEND p50 | 200 封总耗时 |
|---|---|---|
| 默认（Nagle 开） | **41.9ms** | 8.4s |
| `TCP_NODELAY=1` | **0.4ms** | 0.08s |

**这不是服务端缺陷**（IMAP/SMTP/POP3 的 accept 路径都已 `set_nodelay(true)`），但此前
所有"APPEND ≈110 封/s / fsync 是瓶颈"的结论都不成立，修正如下（NVMe，单用户）：

| 场景 | 修正后 | 旧口径（作废） |
|---|---|---|
| 1 连接 APPEND | **2.75ms/封 ≈ 364 封/s** | 110 封/s |
| 10 连接 APPEND | **46ms/封 ≈ 211 封/s** | 110 封/s |
| HDD 单连接 APPEND | **~96ms/封 ≈ 10.4 封/s**（fsync 主导，符合预期） | — |

**新发现（已知限制）**：同一用户的 10 并发连接 APPEND 吞吐（211 封/s）**低于**单连接（364 封/s）。
原因是每用户写锁内的 fsync 串行 + 索引事务竞争；这解释了为什么组提交在端到端始终无收益
（`Always` 930ms vs `Batched` 930ms/轮）。后续优化方向：把 `fsync(file)` 与索引事务移出写锁、
按邮箱而非按用户加锁。

`benches/imap_bench.py`、`benches/smtp_inject.py` 已默认设置 `TCP_NODELAY`（可用 `--no-nodelay`
复现旧延迟）。

## 5.7 写锁临界区三段式改造（2026-12-02）

**背景**：§5.6 发现同一用户 10 并发 IMAP APPEND（211 封/s）低于单连接（364 封/s）。
根因是 `Store::append_with_keywords` / `append_from_reader_keywords` 在写**整个 Maildir**
期间持有每用户写锁：建 tmp、写正文、`fsync(file)`、`rename`、目录 fsync、索引事务全在锁内，
并发 APPEND 只能排队，大邮件还会把锁占满。

**改造**（`crates/rustmail-store/src/{append,commit,fsync}.rs`，设计见
`docs/architecture/storage.md` §5/§5.2/§6）：

| 段 | 锁 | 操作 |
|---|---|---|
| A | **无锁** | 建 `tmp/` 文件、流式写正文、`fsync(file)`（每封独立 tmp，天然并发） |
| B | 写锁 | 配额校验、分配 UID、`rename(tmp → new/)`、索引事务（SQLite 单写者，微秒级） |
| C | **锁外** | 目录 fsync：`always` 本线程做；`batched` 交给组提交协调器；失败回滚 A+B |

另：`batched` 的 leader 凑批目标从「等满 `max_delay`」改为
`min(在飞 APPEND 数, max_batch)`——所有在飞请求都进批后立即 flush，低并发不再白等 5ms。

环境同 §5.4：AMD R7 7735HS（16 逻辑核）/ NVMe（`~/dev`，btrfs）/ release；
测量时机器 `loadavg` 4–5（桌面与其他任务并行）。改造前 = `git archive HEAD` 单独构建的
**同一份代码**的旧二进制，新旧交替跑 3 轮取中位数（个别 >3σ 的系统卡顿轮次剔除并注明）。

### 5.7.1 Store 层 A/B（`crates/rustmail-store/examples/append_bench.rs`）

1KiB 正文、每线程 200 封、`max_batch=128`、`max_delay=5ms`。**该基准不经网络栈**
（进程内线程直接调 `Store::append`，客户端开销为零），只反映落盘与写锁路径；

| 场景 | `always` 改造前 | `always` 改造后 | 倍数 | `batched` 改造前 | `batched` 改造后 | 倍数 |
|---|---|---|---|---|---|---|
| 1 线程（单连接回归） | 406 msg/s | **425** | 持平 | 424 msg/s | 405 | 持平（噪声内） |
| 16 线程 · 同一用户 | 388 msg/s | **2,198** | **5.7×** | 612 msg/s | **1,767** | **2.9×** |
| 16 线程 · 16 用户（不退化验证） | 2,715 msg/s | **2,902** | 持平 | 2,878 msg/s | 3,145 | 持平 |

- **同用户并发从此不再退化为单连接**：`always` 16 线程 = 单连接的 5.2 倍（改造前 0.96 倍）。
- 文件 fsync 与正文写入在 A 段重叠，锁内只剩 UID 分配 + 索引事务；
  （2026-12-02 修订：A 段的「名字解析 + 建 tmp 文件」也移到写锁内——微秒级临界区，
  解决 RENAME 与 APPEND 并发时的路径撕裂；正文写入与 `fsync(file)` 仍完全在锁外重叠，见 storage.md §6.1）
  `dir_syncs` 仍等于 APPEND 数（`always`），但不再是串行瓶颈。
- `batched` 在 NVMe 上**不如 `always`**（1767 vs 2198）：目录 fsync 只占小头，批等待反而
  增加延迟；`batched` 的收益场景仍是慢盘（§5.4.4）。8 线程同用户 `batched` 606 → 1,503（2.5×）。
- p50/p99（16 线程同用户）：`always` 2.4ms/9.0ms → 6.3ms/16ms（单封延迟升高是因为 16 封真正
  并发了，吞吐 5.7×）；`batched` 25.7ms/37ms → 6.9ms/19ms（不再白等 `max_delay`）。
- 跨用户（16 用户）两策略都不退化：不同用户本来就是不同写锁 / 索引库 / 组提交协调器。

### 5.7.2 真实 IMAP APPEND（`benches/imap_bench.py --conns 10 --append 20`）

同一用户 `admin`、10 连接 × 5 轮 × 20 封（1000 封），新旧二进制交替 2 轮：

| 版本 | 耗时 | 每轮 p50 | 吞吐 |
|---|---|---|---|
| 改造前 | 4.78s / 4.93s | 928ms / 963ms | **≈ 205 封/s** |
| 改造后 | 4.87s / 4.90s | 943ms / 966ms | **≈ 204 封/s** |

**端到端没有变化**，但**不是 store 层的锅**。用诊断脚本（每连接 SELECT/APPEND 各自独立邮箱，
避免跨会话事件）在真实 IMAP 路径上测同一份代码：

| 场景 | 改造前 | 改造后 | 倍数 |
|---|---|---|---|
| 10 连接（各自独立邮箱） | 372 / 371 封/s | **1,385 / 1,477 封/s** | **3.7–4.0×** |
| 1 连接 | 284 / 265 封/s | 266 / 281 封/s | 持平 |

即：store 层改造在真实 IMAP 协议栈上确实生效（10 并发 ≈ 5× 单连接），
**共用一个 INBOX 时的端到端瓶颈在 IMAP 会话同步层**：每次 APPEND 都会向事件总线广播
`Appended`，其余 9 个已 SELECT 同一邮箱的会话在下一个命令边界执行
`resync_from_index`（`claim_recent` 写事务 + 全量 `uids()` / `stats()` 扫描），
把并发压回单连接水平。**该瓶颈已在 §5.7.5 修复**（事件合并 + 安全点增量重同步）。

真实 SMTP 投递路径（同一用户并发投递，`benches/smtp_inject.py`，1KiB）：

| 场景 | 改造前 | 改造后 | 倍数 |
|---|---|---|---|
| 20 连接 × 100 封 | **103–306 封/s**（4 次；p50 60–65ms，p99 最高 13.8s，锁排队） | **1,657–1,877 封/s**（p50 9.4–10.3ms，p99 19–27ms） | 约 **16×**（中位 116 → 1,833） |
| 10 连接 × 100 封 | 309 封/s | 1,283 封/s | 4.2× |

### 5.7.3 正确性验证（改造后）

- `crates/rustmail-store/tests/{append_pipeline,append_concurrency}.rs`（新增 25 个用例，
  共享工具在 `tests/append_common/`）：
  A 段 `fsync(file)` 并发会合点（若仍持锁会超时失败）· 16 并发 APPEND UID 唯一连续（两策略）·
  ack 后立刻读文件字节完整 · 写流 / 文件 fsync / rename / 索引事务（SQLite 触发器注入 ABORT）/
  目录 fsync 五类失败完整回滚（tmp / new/ / 索引行 / 配额全清）· 回滚后 `recover()` 校准无差异
  且可继续投递 · 并发 APPEND + STORE + EXPUNGE 混跑后索引与磁盘一致 · 并发 RENAME 邮箱时
  APPEND 干净成功或失败 · `batched` 组提交仍合并目录 fsync · 流式 64 KiB 缓冲不退化。
- `crates/rustmail-store/tests/{group_commit,crash_kill,concurrency}.rs` 全部保持通过
  （`crash_kill` 的 kill -9 语义不变）。
- 真实服务器 kill -9（`benches/crash_test.sh`，真实盘 `RUSTMAIL_CRASH_WORK=$PWD/target/...`）：
  - `always`：客户端 ack 60 / 磁盘 60 / 重启后 IMAP 60，tmp 残留 0 → 三项 PASS；
  - `batched`：客户端 ack 65 / 磁盘 65 / 重启后 IMAP 65，tmp 残留 0 → 三项 PASS。

### 5.7.4 结论与遗留

1. 同用户并发 APPEND 的写锁串行已消除：Store 层 5.7×，真实 IMAP（无跨会话干扰）3.7–4.0×，
   真实 SMTP 同用户并发约 16×；单连接与跨用户均不退化。
2. `always` 现在是默认+推荐策略；`batched` 在 NVMe 上不如 `always`，只保留给慢盘/HDD
   （§5.4.4 的 `max_delay=20ms` 场景）。
3. **新暴露的端到端瓶颈**：IMAP 会话同步层的跨会话事件重同步（见 §5.7.2）——
   已由 §5.7.5 修复，10 连接共享 INBOX 从 ≈205 提升到 ≈2,080 封/s。
4. 单连接每封仍有 ~5ms 固定开销（TLS / 协议帧 / 索引事务），见 §5.4.7 第 3 项。

### 5.7.5 IMAP 会话同步层改造（2026-12-02）

**背景**：§5.7.2 把端到端瓶颈定位到 `crates/rustmail-imap/src/session/`——每次 `APPEND`
广播 `Appended`/`Expunged`/`FlagsChanged`，其余已 SELECT 同一邮箱的会话在**每个命令边界**
执行 `resync_from_index`（`claim_recent` 写事务 + 全量 `uids()` + 全量 `stats()` 聚合），
并发被压回单连接水平，且每次重同步还要多一次小 write，触发服务器侧 Nagle +
客户端 delayed ACK 的 ~40ms 停顿。

**改造**（只动 `crates/rustmail-imap/**`，store crate 未改）：

1. **事件合并**：命令边界只做 `drain_events()`（O(事件数)，**不访问索引**）。
   `Expunged` 的 UID 并入 `pending_expunge`（墓碑被 GC 时的兜底），
   `Appended`/`FlagsChanged` 不落逐事件状态；整批变化由安全点的一次 O(1) 水位比较统一发现。
2. **只在协议允许的时机重同步**：

   | 时机 | 行为 | 依据 |
   |---|---|---|
   | `FETCH`/`STORE`/`SEARCH`/`SORT`/`THREAD`/`COPY`/`MOVE`/`EXPUNGE`/`UID EXPUNGE`/`CLOSE` 之前 | 先送合并后的 `EXPUNGE`/`VANISHED` → `EXISTS` → `RECENT`，再执行命令 | `RFC 3501 §5.2`（命令应答期间可发 untagged）、`§7.4.1`（`FETCH`/`STORE`/`SEARCH` 执行期间不得插 `EXPUNGE`） |
   | `NOOP` / `CHECK` | 无条件与索引核对一次（增量，O(1) 探测） | `RFC 3501 §6.1.2` / `§6.4.1` |
   | `IDLE` 唤醒 | 5ms 合并窗口把同批事件折叠后一次增量同步；轮询兜底同样走 O(1) 水位探测 | `RFC 2177 §3` |
   | 其他命令（`STATUS`/`LIST`/`APPEND`/`CAPABILITY`/`IDLE` 进入前等） | 只折叠事件，不访问索引；变更不丢，下次安全点合并送达 | `RFC 3501 §5.2` |

3. **增量重同步**：以 `Selected::meta` 的 `(uidvalidity, 已观察 uidnext, highest_modseq)` 为水位：
   - 新增 UID：`messages_in_range(known_uidnext, index_uidnext-1)`（走 `messages(mailbox_id, uid)` 主键）；
   - expunge：`vanished_since(known_modseq)`（走 `vanish(mailbox_id, modseq)` 索引），
     QRESYNC 会话发 `* VANISHED`，其余逐条 `* n EXPUNGE` 且 seqno 按**当前**映射重算；
   - `\Recent`：只在确实存在未认领邮件时开一次写事务（基线实现每次重同步都开）；
   - 水位只推进到「已看到的最大 UID + 1」。**当时的根因**：store 的 B 段先提交
     `allocate_uid_range`（独立事务）再提交 `insert_messages`，两个事务之间存在
     「uidnext 已前进、行还不可见」的窗口；直接采纳索引 `uidnext` 会永久跳过正在写入的
     那封（`session_resync.rs` 的 10 会话并发 APPEND 用例曾稳定复现）。**该窗口已在存储层
     消除**（§5.7.6，UID 分配与插入合并为单事务）；IMAP 侧这层防御仍保留但已成为纯冗余。
   - 回退全量重算的触发：事件通道 `Lagged`、`RENAME`、`UIDVALIDITY` 变化、1 小时安全阀
     （`vanish` 墓碑默认保留 30 天，安全阀远早于淘汰边界）。
4. **APPEND 语义不变**：执行 `APPEND` 的会话仍按 `RFC 3501 §6.3.11` SHOULD **立即**回
   `* n EXISTS`，且在同一阻塞任务里就算好增量（含并发 expunge），条数准确；
   APPEND 路径不做 `\Recent` 写事务。
5. **写合并**：untagged 应答不再单独 `flush`，与命令的 tagged 应答一次写出。
   拆分两次小 write 会触发 Nagle + delayed ACK 的 ~40ms 停顿——这正是改造前 W7
   「每封 ~46ms」的主要构成（协议栈本身并不慢）。

**A/B 方法**：AMD R7 7735HS（16 线程）/ 内核 `7.3.5-zen1-1-zen` / `~/dev` btrfs NVMe /
release（24.7MB，`rustmail 0.1.0`）/ 本机环回 + 自签 TLS / 6 监听器 / mailauth 关闭 / 单用户。
改造前 = `git archive HEAD`（`9670aaa`，代码只差本任务的 imap 会话层）单独构建的二进制；
新旧交替跑 3 轮（共用 INBOX 每轮各测 2 次，其余场景各 1 次），取中位数；运行期
`loadavg` 4.3–6.2。原始输出只留在采集机临时目录（`benches/` 属压测组范围，未入库）。
命令：`benches/imap_bench.py --conns 10 --rounds 5 --append 20`（共用 INBOX，1000 封）、
同一脚本改成每连接 `SELECT`/`APPEND` 自己的 `bench<N>`（独立邮箱对照）、
`--conns 1`（单连接回归）、`--conns 20 --rounds 10`（W6 读路径回归）。

| 场景 | 改造前 | 改造后 | 结论 |
|---|---|---|---|
| W7 10 连接共用 INBOX（5 轮 × 20 封 = 1000 封） | 4.75–4.89s，p50 923–963ms/轮，**≈205 封/s** | 0.46–0.50s，p50 71–77ms/轮，**≈2,080 封/s** | **约 10×** |
| 10 连接各自独立邮箱（同协议栈对照） | 0.40–0.41s，**≈2,440 封/s** | 0.41–0.42s，**≈2,440 封/s** | 持平；共用 INBOX 达独立邮箱的 **85%** |
| 1 连接（单连接回归） | 0.29–0.30s，17.0 轮/s | 0.29–0.30s，17.0 轮/s | 持平 |
| W6 20 连接 SELECT+FETCH 1:20（读路径） | 1,404–1,479 轮/s，p50 1.5–1.9ms | 1,465–1,480 轮/s，p50 1.3–1.6ms | 持平/略好 |

> W6 与本报告 §3 的 249.5 轮/s 不可直接比：§3 采集时客户端仍有 Nagle 假延迟
> （§5.6 修正）。上表 A/B 使用同一客户端（默认 `TCP_NODELAY`）同参数。
>
> 共用 INBOX 比独立邮箱仍低约 15%：每个 `APPEND` 仍要发布广播事件、做一次水位读
> （多数命中「只有自己这一封」的快速路径），并把 `EXISTS` 写给客户端——属于协议语义成本。

**一致性证据**：每轮压测后 `STATUS INBOX (MESSAGES UIDNEXT)` = `1000 / 1001`，
`SEARCH ALL` 命中 1000 封；50 轮全部成功（失败 0），无 UID 重复/丢失。

**正确性测试**：`crates/rustmail-imap/tests/session_resync.rs` 新增 24 个协议级用例
（裸字节断言）：10 会话共用 INBOX 并发 `APPEND` 最终一致（UID 1..30 完整）、
事件合并后只发一条 `EXISTS`、合并后不丢 `EXPUNGE`、`IDLE` 唤醒及时（<1s）与批量合并、
CONDSTORE `CHANGEDSINCE`/`HIGHESTMODSEQ`、QRESYNC `VANISHED`（`NOOP` 与 `FETCH` 前）、
`APPEND` 与并发 expunge 下 `EXISTS` 准确、未见过的邮件删除不发 `EXPUNGE`、
事件通道 `Lagged` 回退全量、外部投递 `NOOP`/`CHECK` 探测、单连接 50 连发回归、
非视图命令延迟但不丢事件、`STORE`/`SEARCH` 的 seqno 重排。
三道门槛全绿：`cargo fmt --check`、`cargo clippy --workspace --all-targets -- -D warnings`、
`cargo test -p rustmail-imap -p rustmail-store -p rustmail-smtp`；
`cargo test --workspace` **1,563** 通过（基线 1,539 + 新增 24）。

**已知缺口**：

1. 增量 expunge 依赖 `vanish` 墓碑；若把 `storage.uidvalidity_keep_days` 调到小于安全阀
   （1 小时）且期间没有 `NOOP`/`IDLE`，极端情况下可能漏 `EXPUNGE`（事件兜底与 1 小时全量
   重算缓解；默认 30 天无此问题）。
3. 「不单独 flush」依赖现有「命令结束必 flush」的约定：新增 untagged 发送点时不能自己
   flush，否则重新引入 ~40ms 停顿。
4. ~~store 的 UID 分配与索引插入仍是两个事务~~：**已修复**（§5.7.6）。IMAP 侧
   「已观察 uidnext」这层防御已无正确性依赖，代码里仍保留（本任务范围不含 IMAP crate），
   建议 IMAP 组按 §5.7.6 的存储不变量改为直接采纳索引 `uidnext`，并同步更新
   `crates/rustmail-imap/src/session/sync.rs` 里"两个事务之间存在窗口"的过时注释。

### 5.7.6 存储层：UID 分配与消息插入合并为单事务（2026-12-02）

**背景（已知竞态，已修复）**：§5.7.3 之后 store 的 B 段仍是两步——先提交 `allocate_uid(_range)`
（独立事务，`uidnext` 前进），再 `rename` + 提交 `insert_messages`（索引行可见）。两个事务
之间存在「`uidnext` 已前进、行还不可见」的窗口。IMAP 会话层的增量重同步直接采纳索引
`uidnext` 会永久跳过正在写入的那封（`session_resync.rs` 的 10 会话并发 APPEND 用例曾稳定
复现）；当时的防御是「水位只推进到已观察最大 UID + 1」（§5.7.5 第 3 条）。该防御把竞态
**挡在协议层**，但存储层仍会对任何读者暴露半提交状态。

**改造**（只动 `crates/rustmail-store/**`，设计见 `docs/architecture/storage.md` §5）：

```text
B 段（持每用户写锁）
  BEGIN IMMEDIATE
    check_quota                              -- 权威配额校验
    UPDATE mailboxes SET uidnext = uidnext + N RETURNING …   -- N=1 单封 / N=COUNT 批量
    rename(tmp/<unique> → new/<uid>.<…>,S=<size>) × N
    INSERT INTO messages × N（+ keywords + quota usage + modseq）
  COMMIT                                     -- 唯一可见性原子点
```

1. **可见性原子**：`uidnext` 前进、索引行、配额记账在同一个提交里生效。并发读者
   （WAL 只读连接）要么看不到该 UID、要么看到完整行；不再有"半个 UID"。
2. **MULTIAPPEND 整批一个事务**：整段 UID 区间、全部文件、全部行同进同退，读者看不到
   "区间只前进了一半"。
3. **UID 不复用**：事务回滚会把 `uidnext` 一起退回，B 段失败后用 `SET_UIDNEXT_FLOOR`
   把已分配的 UID 烧成空洞（`reserve_uidnext_floor`）；被烧掉的 UID 永远没有行，是合法
   空洞（`RFC 3501 §2.3.1.1` 允许 UID 不连续）。
4. **崩溃语义**：崩在 `rename` 后、`COMMIT` 前，WAL 回滚 → 无索引行且 `uidnext` 回退；
   `new/` 里的完整文件仍按文件名 UID 补录（原有校准语义）。若崩后未先校准就有新 APPEND
   复用了该 UID，校准优先保留索引行指向的文件、把残留文件重分配新 UID（`reconcile.rs`
   新增 `file_still_present` 分支），已 ack 邮件的 UID 永不被改写；若该 UID 已被 EXPUNGE
   （`vanish` 墓碑仍在），校准也不会复活它，而是给残留文件换新 UID
   （`Index::is_vanished` 判据）。
5. **ack 语义不变**：C 段目录 fsync 仍在锁外、仍先于 ack；失败回滚（文件 + 索引行 +
   配额）与两种 `FsyncPolicy` 的行为完全不变。

**A/B 方法**：AMD R7 7735HS（16 线程）/ NVMe / release；
`cargo run --release -p rustmail-store --example append_bench`，1KiB、每线程 200 封、
`max_batch=128`、`max_delay=5ms`。改造前 = `git stash` 暂存本次改动后构建的前一版本二进制，
新旧**交替跑 5 轮**取中位数；测量时同机还有其它任务（编译/服务），`loadavg` 4–7。
已剔除 3 个明显受外部干扰的轮次（2 个 `p99` 达 307–589ms；1 个吞吐掉到 236 封/s 但同轮
p50 与其它轮一致），其余轮次参与中位数。

| 场景 | 改造前 | 改造后 | 变化 |
|---|---|---|---|
| 16 线程 · 同用户 `always`（5/5 轮） | **2,163 封/s** · p50 6.43ms | **2,307 封/s** · p50 5.66ms | **+6.7%**（p50 −12%） |
| 16 线程 · 同用户 `batched`（各 4 轮） | **1,710 封/s** · p50 7.66ms | **1,756 封/s** · p50 7.62ms | **+2.7%** |
| 1 线程（单连接回归，5/4 轮） | 399 封/s · p50 2.43ms | 395 封/s · p50 2.43ms | 持平（−1%，噪声内） |
| `file_syncs` / `dir_syncs`（16 线程 `always`） | 3,200 / 3,200 | 3,200 / 3,200 | 不变（fsync 策略未改） |

绝对值比 §5.7.1 的 2,198 封/s 低，是因为本轮采集时同机并发任务更多（`loadavg` 4–7），
只有交替 A/B 的比值可比。

**结论**：单事务在并发下**没有性能回退**，反而略快——每个 APPEND 的 SQLite 提交次数从
2 次降为 1 次；主要成本仍是 `fsync(file)` 与目录 fsync（都在锁外），所以收益是个位数百分比。
"单事务会把写锁临界区拉长"没有发生：临界区只多了一次事务内的 `rename`（微秒级），
而整体提交次数减半。`batched` 的组提交计数（251–270 次目录 fsync / 3,200 封）也不变。

**正确性测试**：新增 `crates/rustmail-store/tests/append_atomic.rs`（17 个用例，
共享工具复用 `tests/append_common/`）：

- 并发写 + 读线程持续探测 `mailbox_by_name().uidnext` 与 `messages_in_range(1, MAX)`，
  断言「`[1, uidnext)` 无空洞」与「可见行指向的文件已落盘」（`always` / `batched` 各一组、
  另有一组 32 线程并发）；
- MULTIAPPEND 整批原子可见（读者看不到半批）+ 整批 UID 连续；
- 失败回滚：rename 失败 / 索引事务失败（SQLite 触发器注入 ABORT）/ 批量索引失败 /
  目录 fsync 失败，均断言无残行、无残文件、无配额污染、已分配 UID 不复用；
- 与 `recover()` / 重开 Store 的交互（校准无差异、UID 水位不回退）；
- 崩溃残留文件（`rename` 后、`COMMIT` 前被杀）不会顶替已 ack 邮件；UID 空闲时仍被补录；
  已 EXPUNGE 的 UID 不会被残留文件复活（`vanish` 墓碑判据）；
- 单线程 200 封回归（UID 连续、内容完整、fsync 计数不变、两种策略各一遍）；
- `ack` 返回时 `uidnext` / 索引行 / 文件三者同时可见。

门槛：`cargo fmt --check`、`cargo clippy --workspace --all-targets -- -D warnings`、
`cargo test -p rustmail-store -p rustmail-imap -p rustmail-smtp` 全绿；
`cargo test --workspace` **1,580** 通过（基线 1,563 + 新增 17），0 失败（当次快照；2026-12-02 最终验收复跑 **1,588**）。

**red → green 证据**：把 `crates/rustmail-store/src/**` 回退到改造前（`git stash`），
`concurrent_appends_never_expose_half_committed_uid_always` 首轮即失败：
`UID 3 不可见但 uidnext 已推进到 4（半个 UID 泄露；可见最大 UID=Some(2)）`；
`multiappend_commits_whole_range_atomically` 同样失败。恢复改造后 17/17 通过，
`cargo test -p rustmail-store` 全绿（store crate 用例 146 → 163）。

**IMAP 侧防御层是否仍需要**：**不需要**（存储层已保证可见性原子），但**代码仍保留**
（本次改动范围只到 `crates/rustmail-store/**`，未动 IMAP crate）。保留时它只会让水位"保守一拍"：新 UID 在下次
安全点才并入，结果正确、无丢信，只是多一次区间查询。建议由 IMAP 组按 §5.7.6 的存储不变量
把 `SyncWatermark` 改为直接采纳索引 `uidnext`，并删除 `session/sync.rs` 中过时注释
（§5.7.5 第 3 条的防御说明也按此更新）。

**已知风险**：

1. 崩溃窗口（`rename` 后、`COMMIT` 前）从"UID 已消耗、只差索引行"变成"UID 也回退"，
   因此崩后若在后台校准之前就有新 APPEND，才可能让残留文件与已 ack 邮件同 UID；校准的
   `file_still_present` 分支保证已 ack 邮件 UID 不变，残留文件重分配新 UID；若该 UID 已被
   EXPUNGE，`is_vanished` 判据保证它不被复活（代价是一封未 ack 邮件被补录、换新 UID，
   与旧行为同类）。§5.7.6 的 `crash_leftover_same_uid_does_not_steal_committed_row` /
   `expunged_uid_is_not_resurrected_by_crash_leftover` 覆盖。墓碑按
   `storage.uidvalidity_keep_days`（默认 30 天）保留；若校准晚于墓碑 GC（极端场景）理论
   上仍可能复活旧 UID，此时 QRESYNC 历史也已过期，客户端只能全量重同步。
2. B 段事务内包含 `rename`：若底层文件系统 rename 极慢（网络盘），SQLite 写锁持有时间会
   被拉长；但同用户 APPEND 本来就被每用户写锁串行化，读者走 WAL 不被阻塞，未观察到回退。
3. 失败后的 UID 空洞是**永久性**的（烧掉不复用），极端频繁失败时 `uidnext` 会比实际邮件数
   增长更快；`RFC 3501 §2.3.1.1` 允许 UID 不连续，客户端无需特殊处理。

## 5.8 生产形态预演（测试机，全功能配置 + 标准端口）

配置与生产一致：`[mailauth]` 开启（SPF/DKIM/DMARC + 双域 DKIM 密钥）、`[mta_sts]` 发布、
`[filters]` 开启、`fsync_policy = always`、systemd 托管、`User=rustmail`、仅 `CAP_NET_BIND_SERVICE`。

| 检查项 | 结果 |
|---|---|
| 端到端（25/587/465/993/995） | **7/7 PASS** |
| MTA-STS 策略文件 | 自动生成（`version: STSv1 / mode: testing / mx / max_age: 86400`） |
| 运行身份 / capability | `rustmail`（非 root）/ `CapEff=0x400` |
| 空载 RSS（重启后稳定） | **31.8 MB**（目标 ≤50MB） |
| 1000 空闲 IMAPS | 31.0 → 58.1 MB，**27.7 KiB/连接** |
| 25 入站单连接（HDD + mailauth） | 4.7 msg/s，p50 159ms，**p99 5.4s** |
| 587 提交 10 连接（HDD） | 22.1 msg/s，p50 414ms |

**p99 5.4s 的定位与修复**：SPF/DKIM/DMARC 的 DNS 查询沿用了 hickory 默认 **5s** 超时，
慢 DNS 会把单封 250 应答拖到 5 秒级。已改为可配置 `[mailauth] dns_timeout_ms`（默认 **2000**，
范围 200–10000）。这是"本地测试测不出、生产配置才暴露"的问题。

**说明**：测试机是机械盘（`sda2`，ROTA=1），fsync 单次约 100ms，吞吐不能代表生产 VPS（SSD）；
本表用于验证"生产配置能起来、协议正确、内存达标"，性能基线见 §1–§5。

## 5.9 生产 VPS 实测（2026-12-02，上线后）

**环境（生产机 `mail.example.com`，`ssh root@<server-ip>`）**

| 项 | 值 |
|---|---|
| 系统 | Ubuntu 20.04.6 LTS（KVM），kernel 5.4.0-28-generic |
| CPU / 内存 / 盘 | **1 vCPU** / **981 MiB** / `/dev/vda1` 14G（6.6G 可用，云盘） |
| 二进制 | `rustmail 0.1.0`（`/opt/rustmail/bin/rustmail`，glibc ≤2.30，sha256 `5b3c057c…cdbfcf`） |
| 服务 | `rustmail.service` active，`MainPID 66803`，非 root（`User=rustmail`，仅 `CAP_NET_BIND_SERVICE`） |
| 配置 | `[mailauth]` 开（`spf_enforce=true`、`dkim_verify=true`、`dns_timeout_ms=2000`）、`[mta_sts] enabled`、`[filters] enabled`、`fsync_policy=always`、软限 100 / 硬限 140 MiB |

采集方式：脚本 `tests/e2e/idle_conns.py`、`benches/smtp_inject.py`、`benches/imap_bench.py` scp 到生产 `/tmp/bench/` 后本机运行；
RSS 用 `systemctl show -p MainPID --value rustmail` + `/proc/<pid>/status` 读取。压测前服务已运行约 1 小时，除验收测试邮件外无业务流量。

| 场景 | 指标 | 生产实测 |
|---|---|---|
| 空载 | VmRSS / VmHWM / 线程 | **60.6 MiB**（07:44 采集，VmHWM 同值）/ 7 线程；压测后回收至 **47.5 MiB**（VmHWM 87.4 MiB） |
| 500 空闲 IMAPS（`idle_conns.py 500 993`） | RSS 增量 | 52.5 → **55.3 MiB**（**+5.8 KiB/连接**），500/500 连接建立成功 |
| 25 入站，单连接 1KB×200（`smtp_inject.py`） | 吞吐 / p50 / p99 | **92.2 msg/s** · 9.20 ms · 37.41 ms（200/200 成功，0 错误） |
| 25 入站，10 连接×50 封 | 吞吐 / p50 / p99 | **228.2 msg/s** · 41.71 ms · 70.79 ms（500/500 成功，0 错误） |
| IMAP 读，10 连接×5 轮（SELECT+FETCH 1:20+NOOP） | 轮/s / p50 / p99 | **35.0 轮/s** · 59.5 ms · 768.5 ms（50/50 轮成功，0 失败） |
| 严格 TLS 端到端（`acceptance_e2e.py`，临时验收脚本；备查副本 `/root/ops-example/acceptance_e2e.py`） | 993/587/465 | **5/5 PASS**（993 收信、587 STARTTLS+AUTH、465 隐式 TLS，`ssl.create_default_context()` 不关校验）；修复 ufw 后开发机外部复测 5/5 PASS |

**解读与已知边界（如实记录）**

1. **25 入站只有 92 msg/s，不是回归**：本机 NVMe 单连接 1,240 msg/s 的前提是多核 + 快盘；生产是
   1 vCPU + `fsync_policy=always`（每封文件+目录两次 fsync，云盘单次约数毫秒）+ `mailauth` 在线
   SPF/DKIM/DMARC 校验，p50 9.20ms 与「单封持久化 + 认证校验」的成本同量级。10 连接并发把总吞吐拉到
   228 msg/s，说明主要瓶颈在单核与 fsync 而非协议层。要提升需 `fsync_policy=batched`（慢盘/高并发场景，
   见 §5.4）或更强 VPS，不在本次验收范围内改动。
2. **SPF 强制开启的注入口径**：`spf_enforce=true`，从回环 `127.0.0.1` 用 `bench@example.com`（`example.com`
   发布 `-all`）会 `550 5.7.23`；本表用 `--host <server-ip> --mailfrom bench@example.com` 走真实
   「公网源 IP + 本域 SPF pass」路径（`127.0.0.1` 亦可用 `bench@localhost` 通过）。
3. **500 空闲连接 +5.8 KiB/连接**：低于本机 1000 连接口径的 27.7–28.5 KiB（§1/§5.8），本次只测到 500 条且
   TLS 会话缓冲区较省；首次测量基线含尚未回收的 mimalloc 保留区（60.6→54.0 MiB），第二次测得稳定增量，
   生产内存余量按「压测峰值 87.4 MiB < 软限 100 MiB」判定。
4. **IMAP p99 768.5 ms 是小样本长尾**：仅 50 轮、INBOX 约 700 封（含本次注入的 700 封基准邮件），
   每轮 SELECT 触发跨会话 resync；本机同口径 20 连接 249.5 轮/s 是 NVMe + 16 核数据，不可直接外推。
5. **465 外部入口（验收时发现并已修复，2026-12-02）**：服务监听与回环真实证书校验通过，但生产 ufw 未放行
   465/tcp（`deploy/README.md` §5 的 `ufw allow 465/tcp` 未执行），外部客户端连不上。用户授权后已执行
   `ufw allow 465/tcp`（仅新增该规则）；**开发机与测试机** 对外 465 严格校验均 `Verify return code: 0 (ok)`、
   SAN 4 域；开发机外部 E2E（`E2E_HOST=<server-ip>`，993/587/465 全外部）**5/5 PASS**（465 隐式 TLS+AUTH
   `235/250`，投递落盘）。
6. **脚本兼容**：生产机 3.8 解释器不支持 `argparse.BooleanOptionalAction`，`/tmp/bench/` 下的脚本副本
   仅做该兼容替换（并将密码改为从环境变量读取，避免命令行暴露），**仓库内脚本未修改**。

## 6. 待办

1. 基线实现（baseline）对照（W1–W3、空闲内存），需在独立 venv 部署基线并绕过其已知缺陷。
2. ~~生产 VPS（1C1G，`root@<server-ip>:622`）轻量验收：S0/S1/W1/W6 + 真实 TLS~~
   （已完成，见 §5.9）。
3. Thunderbird 客户端 100% 可用验证（需安装并写 profile，在 Xvfb 下跑）。
4. ~~W8 崩溃注入 / W9 慢速攻击 / W10 队列积压~~（已完成，见 §5.2）。
5. `benches/run_all.sh` 在测试机上跑一遍（压测机与被测机分离）。

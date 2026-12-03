# 最终验证快照（2026-12-02）

> 一次性跑完全部验收项，命令与原始输出见下。**EXIT=0**，无残留进程。
> 环境：AMD R7 7735HS / 16 线程 / NVMe / Arch Linux / release 构建。

## 结果汇总

| # | 项目 | 结果 |
|---|---|---|
| 1 | `cargo fmt --all --check` | PASS |
| 2 | `cargo clippy --workspace --all-targets -- -D warnings` | PASS |
| 3 | `cargo test --workspace` | **1,580 passed / 0 failed** |
| 4 | 协议 E2E（25/587/465/993/995） | **7/7 PASS** |
| 5 | 空载 RSS（E2E 后） | 42,852 KB（纯空载 31.8 MB，见 §5.8） |
| 6 | 1000 空闲 IMAPS | 41.8 → 56.8 MB（**15.3 KiB/连接**） |
| 7 | Web 面板 API | 登录 200、`/api/users` 200、`/metrics` 含 41 行 rustmail/smtp/mtasts 指标 |
| 8 | 崩溃注入（kill -9） | PASS：ack 333 = 磁盘 333 = 重启后 IMAP 333，tmp 零残留 |
| 9 | 慢速攻击（300 慢连接） | PASS：正常投递不受影响，300/300 被读超时断开，RSS 27.8→37.1 MB |
| 10 | 队列积压（200 封 `.invalid`） | PASS：200 封全部安全入 `failed/`，零丢失 |

## 关键原始输出

```text
=== 3. tests ===
tests=1580 failed=0
=== 4. E2E ===
ALL 7 PASS
=== 6. 1000 空闲 IMAPS ===
空闲连接数: 1000
RSS: 基线 41.8 MB → 56.8 MB（增量 14.9 MB，每连接 15.3 KiB）
=== 7. Web 面板 API 冒烟 ===
login=200
users=200
metrics_lines=41
=== 8. 崩溃注入 ===
PASS 已确认邮件零丢失（磁盘 333 ≥ ack 333，策略 always）
PASS 索引自愈（IMAP 333 == 磁盘 333）
=== 9. 慢速攻击 ===
基线 RSS: 27.8 MB / 慢连接期间 31.9 MB / 投递后 37.1 MB
服务端已断开: 300/300 条慢连接
PASS 服务在慢速连接压力下仍可正常投递
=== 10. 队列积压 ===
消息总数: 200（提交 200）
PASS 无消息丢失
=== DONE ===
EXIT=0
```

## 复现方式

```bash
bash benches/final_verify.sh     # 或按 docs/operations/acceptance-criteria.md 的"一键回归"逐项执行
```

> 注：`final_verify.sh` 已在仓库外验证过，建议提交到 `benches/` 后作为发版脚本；当前版本见本报告。

# 贡献指南

感谢你愿意参与 rustmail。本文说明开发环境、代码规范、测试门槛与 PR 流程。

## 1. 开发环境

| 依赖 | 版本 / 说明 |
|---|---|
| Rust | `rust-version = 1.100`（`edition 2024`）；用 [rustup](https://rustup.rs) 安装即可 |
| 前端（可选） | Node.js 20+，仅构建管理面板时需要；面板源码在 `web/`（Svelte 5 + Vite） |
| 系统 | Linux（开发机与生产均为 Linux）；邮件端口测试需要能绑定 25/587/465/993/995 |
| 可选 | `zig`（生产交叉构建，见 `deploy/build-for-prod.sh`）、`openssl`（手工验证 TLS） |

```bash
git clone <repo-url> rustmail && cd rustmail
cargo build --workspace          # 首次构建
cd web && npm ci && npm run build && cd ..   # 可选：构建管理面板
cargo test --workspace           # 跑全量测试
```

本地起服务需要一个可写的配置目录。最小做法是复制 `deploy/config.example.toml`，
把 `server.data_dir` / `maildir_base` / `spool_dir` 指到临时目录、`[listen]` 改成 1025 以上的高位端口
（避免占用系统邮件端口），然后：

```bash
./target/debug/rustmail --check-config --config /tmp/rustmail-dev.toml
RUSTMAIL_LOG=debug ./target/debug/rustmail --config /tmp/rustmail-dev.toml
```

配置校验必须通过 `--check-config`；需要额外检查证书/目录是否存在时加 `--check-paths`。

## 2. 代码规范

- **错误处理**：库内部用 `thiserror`，边界（`main`、任务入口）用 `anyhow`；协议错误必须是
  **有类型的**（能映射到 SMTP/IMAP 应答码），不允许字符串拼接错误。
- **异步**：tokio 多线程运行时；**禁止在 async 上下文做阻塞 IO**（文件、DNS、SQLite 一律
  `spawn_blocking` 或有界专用线程池）。
- **`unsafe`**：默认禁止。确有必要时必须写 `// SAFETY:` 论证并附测试。
- **内存预算**：禁止无界 channel / 无界缓存 / 无上限并发；大邮件（上限 50 MiB）必须流式处理，
  不得整封读入内存；每个连接有独立缓冲上限。
- **外部输入不可信**：协议行、邮件头、命令行、配置都要做长度上限、字符集校验、路径穿越防护。
- **时间**：一律 UTC 存储，线路上用 RFC 5322 格式。
- **文档语言**：技术文档写中文，协议术语/RFC 引用/代码标识符保持英文。协议引用写成
  `RFC 5321 §4.5.3.1.6` 这种可定位格式，禁止只写"按规范"。

## 3. 提交规范（Conventional Commits）

```
<type>(<scope>): <简短描述>

<正文：为什么改、影响面、兼容性说明>
```

| type | 用途 |
|---|---|
| `feat` | 新功能 |
| `fix` | 缺陷修复 |
| `perf` | 性能优化（**需附基准数据或场景说明**） |
| `refactor` | 不改变行为的重构 |
| `docs` | 文档 |
| `test` | 测试 |
| `chore` | 构建、依赖、工具 |

`scope` 用 crate 短名或模块名：`smtp` / `imap` / `pop3` / `store` / `web` / `auth` / `mailauth` /
`filters` / `admin` / `deploy` / `docs`。

示例：

```
fix(store): 修复 RENAME 与并发 APPEND 的竞态

RENAME 期间新 APPEND 的消息会落在旧目录，索引与磁盘不一致。
改为在 rename 期间持有目录级写锁，并在切换后重新扫描。

影响面：仅 store；无配置或协议变化。
```

**不提交**：密钥、证书、真实用户数据、压测原始大文件、`web/dist` 产物、编辑器临时文件。

## 4. 测试门槛（合并前必须全绿）

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
```

也可以一条命令跑完：`make check`（与 CI 的 fmt / clippy / test / doc 四个任务等价）。

此外：

1. **协议改动**必须附带协议级测试——用裸 TCP 发包断言应答字节，不能只测内部函数。
2. **存储/队列改动**必须过崩溃安全测试：`bash benches/crash_test.sh`（kill -9 注入）。
3. **修 bug 先写复现测试**（red → green）；没有复现测试的修复不予合并。
4. **性能改动**附 `benches/run_all.sh` 前后的同机对比数据，并说明测试环境。
5. **前端改动**附 `cd web && npm test` 结果；体积改动看 `npm run size`（gzip 后 < 300 KiB）。

内存相关改动额外要求：`bash benches/idle-rss.sh` 确认空载 RSS 没有回退（基线见
[`docs/architecture/memory-budget.md`](docs/architecture/memory-budget.md)）。

## 5. PR 流程

1. Fork 仓库，从 `main` 切分支：`feat/xxx`、`fix/xxx`。
2. 一个 PR 只做一件事；附带**动机、改动点、验证命令与结果**。
3. 描述里贴出上面「测试门槛」三条命令的输出摘要（通过/失败）。
4. 涉及以下内容的 PR 需要额外说明：
   - 配置字段（新增/默认值/校验）→ 同步更新 `docs/deployment/configuration.md` 与 `deploy/config.example.toml`；
   - HTTP 端点或字段 → 同步更新 `docs/architecture/web-api.md` 与 `docs/api/`；
   - 协议行为 → 同步更新 `docs/protocols/` 对应条目。
5. 至少一位维护者 review；CI 全绿后 squash merge。

## 6. 文档改动

- 文档都放在 `docs/`，按主题分目录（`getting-started` / `deployment` / `api` / `architecture` /
  `protocols` / `operations`）。新增页面要在同目录 `index.md` 里登记。
- 相对链接必须能解析（CI 会跑链接检查：`node .github/scripts/check-links.mjs`）。
- 面向使用者的文档**不要写内部项目语言**（里程碑编号、内部角色、一次性运维记录放 `docs/internal/`）。

## 7. 协作与行为准则

- 参与本项目即表示同意 [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)；
- 提问前先看 [SUPPORT.md](SUPPORT.md)，bug / 功能请求请使用
  [issue 模板](.github/ISSUE_TEMPLATE/)；
- 安全问题按 [SECURITY.md](SECURITY.md) 私密报告，**不要**开公开 issue；
- 文档站可本地预览：`make docs-install && make docs-serve`。

## 相关阅读

- [项目总览](README.md)
- [架构设计](docs/architecture/index.md)
- [安全策略](SECURITY.md)

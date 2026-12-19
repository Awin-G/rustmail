# 发布流程

本文是维护者的发布清单。版本号遵循 [语义化版本](https://semver.org/lang/zh-CN/)，
变更记录遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)。
所有工作分支从 `main` 切出，发布以 `vX.Y.Z` 标签触发 CI 自动构建。

## 0. 发布前检查

```bash
git switch main && git pull --ff-only
make check        # fmt + clippy + test + doc
make web          # 前端单测、构建与体积预算（面板会内嵌进发布二进制）
cargo deny check  # 许可证 / RustSec 公告
```

- [ ] `CHANGELOG.md` 顶部有本次版本条目（新增 / 变更 / 修复 / 安全 / 破坏性变更）。
- [ ] `Cargo.toml` 的 `[workspace.package] version` 与标签一致。
- [ ] 涉及配置字段、API、协议行为的变更已同步 `docs/` 与 `deploy/config.example.toml`。
- [ ] 安全修复没有在发布前公开细节（见 `SECURITY.md` 的协调披露流程）。

## 1. 更新版本与变更记录

```bash
# 1) 改 workspace 版本（所有 crate 继承）
$EDITOR Cargo.toml
cargo update --workspace     # 同步 Cargo.lock 中的 workspace 版本

# 2) 在 CHANGELOG.md 写入版本段落，日期用 UTC
$EDITOR CHANGELOG.md
```

提交示例：

```text
chore(release): 0.2.0
```

## 2. 打标签并推送

```bash
git tag -s v0.2.0 -m "rustmail 0.2.0"
git push origin main --tags
```

标签必须匹配 `v*`，`.github/workflows/release.yml` 才会启动。

## 3. CI 自动完成的事

1. 安装 Rust stable（含两架构标准库）与 zig；
2. `cd web && npm ci && npm test && npm run build && npm run size`（把真实面板产物嵌入二进制）；
3. 矩阵构建 `x86_64` 与 `aarch64`：`./deploy/build-for-prod.sh --arch <arch>` 用 zig 编译
   `<arch>-linux-gnu.2.31`，并校验 ELF 架构与 GLIBC 符号上限（≤ 2.31）；
   x86_64 job 额外跑 `cargo test --workspace --locked`；
4. 每个架构打包 `rustmail-X.Y.Z-<arch>-linux-gnu.tar.gz`（二进制、README、LICENSE、
   CHANGELOG、配置示例、systemd 单元、nginx 模板、`deploy/install.sh` 0755、
   可选 fail2ban 模板）；
   > 待补：`DEPENDENCIES.md` 与第三方许可证文本尚未打进发布包，见 `DEPENDENCIES.md` 末节。
5. `publish` job 汇总两个架构的 `SHA256SUMS-<arch>` 为 `SHA256SUMS`，`sha256sum -c`
   二次校验后创建 GitHub Release 并挂上产物；
6. `.github/workflows/docker.yml` 在同一个 tag 上构建并推送 `ghcr.io/awin-g/rustmail`
   （amd64 + arm64；首次发布后需在 Packages 设置里把包可见性设为 Public）。

## 4. 发布后验证

下载产物并在**干净的 Linux 环境**中验证：

```bash
V=0.2.0
for ARCH in x86_64 aarch64; do
  curl -LO "https://github.com/awin-g/rustmail/releases/download/v${V}/rustmail-${V}-${ARCH}-linux-gnu.tar.gz"
done
curl -LO "https://github.com/awin-g/rustmail/releases/download/v${V}/SHA256SUMS"
sha256sum -c SHA256SUMS
tar xzf rustmail-${V}-x86_64-linux-gnu.tar.gz
./rustmail-${V}-x86_64-linux-gnu/bin/rustmail --version                 # rustmail 0.2.0
./rustmail-${V}-x86_64-linux-gnu/bin/rustmail --check-config \
  --config rustmail-${V}-x86_64-linux-gnu/deploy/config.example.toml
readelf -V ./rustmail-${V}-x86_64-linux-gnu/bin/rustmail \
  | grep -oP 'GLIBC_\K[0-9]+\.[0-9]+' | sort -Vu | tail -1             # ≤ 2.31
# aarch64 包在 arm64 主机上同样跑 --version；发布后另核对 install.sh 自动选包
```

- [ ] 在 `docs/deployment/install.md` 的路径上走一遍安装与首次启动。
- [ ] 升级路径按 `docs/deployment/upgrade.md` 验证（含回滚）。
- [ ] 发布说明中列出配置/数据格式的兼容性变化。

## 5. 公开仓库前的脱敏检查

本仓库同时保存开发过程记录与生产部署配置。首次公开（或每次把仓库同步到公共托管）前
**不要手工逐项改仓库**，跑工具链：

```bash
scripts/publish/prepare-public-tree.sh            # 导出 → 排除 → 脱敏 → 门禁 → tar.gz
scripts/publish/check-public.sh --tree target/publish/public-tree   # 单独复跑门禁
scripts/publish/scan-sensitive.sh                 # 只看命中明细（工作区 + 历史）
```

细节与取舍见 `scripts/publish/README.md`，本次扫描结论见 `PUBLISH-SCAN.md`（两者均不发布）。

人工逐项确认（工具覆盖不到的）：

- [ ] **内部路径不发布**：`docs/internal/`（决策日志、线上 IP、真实域名、审计原始数据）与
      `deploy/production/`（真实主机名与生产参数）已在 `scripts/publish/exclude-paths.txt` 中排除；
      私有运维记录应迁往私有仓库保存。
- [ ] **历史**：`docs/plans/`、`docs/reports/`、`docs/DELIVERY.md` 等 26 个**已删除**的历史路径
      同样含真实 IP/账号，只排除当前目录不够。默认方案是「全新历史」
      （`scripts/publish/history-scheme-a-orphan.sh`，只产一个 `rustmail 0.1.0` 提交）；
      要保留历史则用 `history-scheme-b-filter-repo.sh` 并补全路径清单。
- [ ] **提交作者身份**：历史作者邮箱挂在真实域名下，会随任何推送公开；
      方案 A 用通用身份重建，方案 B 用 mailmap 重写。
- [ ] **截图**（`docs/assets/screenshots/`）是在真实运行实例上截的，必须用 demo 数据重出：
      `scripts/publish/shoot-screenshots.mjs`；第三方 Webmail（Roundcube）截图建议直接删除。
- [ ] 检查 `benches/results/` 的 summary 是否已去掉本机绝对路径（脱敏脚本会处理）。
- [ ] **`docs/operations/security-audit.md`** 中未修复项（H-5、H-6、M-2、M-6…M-11）的披露时机：
      修复并发布后再公开，或公开时只保留已修复章节。
- [ ] 确认 `SECURITY.md` 的漏洞报告渠道可用（当前写「见仓库主页」，建议给占位邮箱并标注发布前替换）。
- [ ] 仓库设置：开启 secret scanning / push protection / private vulnerability reporting，
      保护 `main` 与 `v*` 标签（清单见 `scripts/publish/README.md` 末节）。

本仓库**没有**提交过私钥、证书、数据库或 `.env`（工作区与全部历史均已确认），
这一项无需做历史清理。

## 6. 不发布的产物

- 本仓库的 crate 均为 `publish = false`，**不发布到 crates.io**；发布物只有 GitHub Release
  里的 Linux 二进制与源码标签。
- 不提交 `web/dist`、`target/`、证书或私钥；发布包在 CI 里临时生成。

# 一键安装（交互式脚本）

`deploy/install.sh` 把「从空服务器到服务跑起来 + 打印 DNS 配置清单」压成一条交互式命令：
每一步先解释做什么、为什么、会影响什么、默认值、如何回退；有默认值、非法输入重问、
系统修改前二次确认；也支持完全无人值守（CI / 批量部署）。

!!! abstract "适合谁 / 需要多久 / 前置条件"
    - **适合谁**：想在干净 Linux 上尽快跑起 rustmail、不想逐条抄安装命令的人。
    - **需要多久**：5–10 分钟操作；证书签发与 DNS 生效另算（DNS 建议 TTL 300–600 秒）。
    - **前置条件**：Ubuntu 22.04 / Debian 12（其他 systemd 发行版可用，个别步骤手工），`x86_64` 或 `aarch64`（arm64）；
      root 或 sudo；固定公网 IPv4；域名的 DNS 控制权；云厂商已放行 25 端口出站。
    - **做完的判定**：`systemctl status rustmail` 为 active，五个邮件端口在监听，
      面板能打开，最后打印的 DNS 清单已照抄并 `dig` 验证通过。

## 1. 一条命令开始

```bash
curl -fsSL https://raw.githubusercontent.com/awin-g/rustmail/main/deploy/install.sh | sudo bash
```

也可以先下载再运行（便于 `--help` 和审计脚本）：

```bash
curl -fsSLO https://raw.githubusercontent.com/awin-g/rustmail/main/deploy/install.sh
sudo bash install.sh
sudo bash install.sh --help      # 全部参数
```

脚本自己会从 GitHub Release 下载并校验（SHA256）rustmail 二进制：按 `uname -m` 自动选择
`rustmail-<版本>-x86_64-linux-gnu.tar.gz` 或 `rustmail-<版本>-aarch64-linux-gnu.tar.gz`。
``curl | bash`` 场景下没有本地仓库，发布包里的 `deploy/config.example.toml`、
`deploy/rustmail.service`、`deploy/nginx-web.conf` 会被当作模板使用。

## 2. 交互流程逐步骤说明

每一步顶部都有 `Step N/9 · 标题` 进度，下面固定五段说明（做什么 / 为什么 / 影响 / 默认值 / 回退）。
下表的「你要回答」列是实际会问到的输入。

实际观感（节选，颜色在 TTY 下为 绿✔ / 黄⚠ / 红✖ / 青ℹ，管道或 `--no-color` 时自动关闭）：

```text
────────────────────────────────────────────────────────────────
Step 2/9 · 域名与主机名
────────────────────────────────────────────────────────────────
ℹ 这一步做什么：确定邮件主域名、邮件主机名（MX 指向的名字），以及是否启用 BYOD/第二个域。
ℹ 为什么需要它：hostname 与 domains 会写进配置、证书、systemd 与 DNS 清单……
ℹ 默认值：主域名无默认值；主机名默认 mail.<主域>；BYOD 默认关闭；第二个域默认不启用。
  主邮件域（如 example.com） example.com
  邮件主机名/MX 目标（默认 mail.<主域>） [默认: mail.example.com]
  是否启用 BYOD（用户自带域名，用户自助提交、管理员审批）？ [y/N]
✔ 主域：example.com
✔ 主机名：mail.example.com
```

非法输入会提示原因并重新询问（无人值守模式下直接报错退出）：

```text
  主邮件域（如 example.com） bad_domain
⚠ 域名格式不正确：bad_domain（示例 example.com，不能带协议/路径/空格）
  主邮件域（如 example.com） example.com
```

### Step 1/9 环境检查

| 检查项 | 说明 | 不通过时 |
|---|---|---|
| root | 安装需要 root；`--prefix` 测试模式除外 | 直接退出，提示用 sudo |
| systemd | 服务单元依赖 systemd | 直接退出（容器里可用 `--prefix` 做测试） |
| 发行版 / 架构 | 官方发布包支持 `x86_64` 与 `aarch64`（arm64），Step 6 按 `uname -m` 自动选包；其他架构需 `--binary` 指定自编译产物 | 非 x86_64/aarch64 会在下载步骤报错并提示 `--binary` |
| 内存 / 磁盘 | 建议 ≥ 512 MiB 内存、≥ 1 GiB 可用磁盘 | 只警告 |
| 端口占用 | 25/465/587/993/995/80/443 是否被占用 | 警告并给出 `ss`/`lsof` 查占用的命令 |
| 出站 25 | 连一下 `gmail-smtp-in.l.google.com:25` | 警告：云厂商可能封 25，需开工单 |
| 已有安装 | 检测 `/opt/rustmail`、systemd 单元、`rustmail` 用户、非空数据目录 | 交互询问「修复 / 覆盖 / 退出」 |

### Step 2/9 域名与主机名

| 输入 | 默认值 | 说明 |
|---|---|---|
| 主邮件域 | 无（必填） | 如 `example.com`；写进 `server.domains` 与 MX/SPF/DKIM 记录 |
| 邮件主机名 | `mail.<主域>` | MX 目标、客户端连接地址、面板地址都用它 |
| 启用 BYOD | 否 | 用户自带域名（提交 → TXT 验证 → 管理员审批） |
| 第二个域 | 不启用 | 双域部署：同一账号两个域都能收信 |

### Step 3/9 TLS 证书

| 选项 | 默认 | 说明 |
|---|---|---|
| `acme.sh` | ✅ | 进入后选 DNS-01（推荐，需 DNS API 凭据）或 HTTP-01（需 80 端口） |
| 已有证书 | | 填 `fullchain.pem` 与私钥路径；会检查服务用户是否可读、SAN 是否含主机名 |
| 自签证书 | | **仅测试**；客户端会提示不受信任 |

DNS-01 支持的凭据（acme.sh 环境变量，脚本只会临时 export，不写日志）：

| 服务商 | `--acme-dns` | 环境变量 |
|---|---|---|
| Cloudflare | `dns_cf` | `CF_Token` |
| DNSPod / 腾讯云 | `dns_dp` | `DP_Id`、`DP_Key` |
| 阿里云 | `dns_ali` | `Ali_Key`、`Ali_Secret` |
| 其他 | `dns_xxx` | 按 acme.sh 文档自行 export |

证书会一次覆盖 `hostname`、各收件域、`mta-sts.<域>`、`mta-sts.<hostname>`，并安装到
`/etc/rustmail/tls/{fullchain.pem,privkey.pem}`；续期由 acme.sh 的 cron 驱动，
续期成功后自动 `systemctl reload rustmail`（装了 nginx 也会 reload）。

### Step 4/9 管理员账号

| 输入 | 默认值 | 规则 |
|---|---|---|
| 用户名 | `admin` | 小写字母 / 数字 / `.` `_` `-`，不能以 `.` 开头、不能含 `..` |
| 密码 | 手动输入或随机 | 输入两次且不回显；8..=128 字节；直接回车 = 随机生成 24 位 |

随机密码**只显示一次**（在创建管理员时），不写日志、不进命令行参数。
脚本用 `user add` 的 stdin 方式传密码，避免 `--password` 留在 shell 历史里。

### Step 5/9 安装位置与内存预算

| 路径 | 权限/属主 |
|---|---|
| `/opt/rustmail/bin/rustmail` | `0755 root:root` |
| `/etc/rustmail/{config.toml,tls/,dkim/}` | `0700 rustmail:rustmail`（配置 `0640`） |
| `/var/lib/rustmail` | `0700 rustmail:rustmail` |
| `/var/spool/rustmail` | `0700 rustmail:rustmail` |
| `/var/mail` | `0755 rustmail:rustmail` |

同时询问内存软/硬上限：默认 `100` / `140` MiB（硬上限不能超过 150，必须大于软上限）。
这一步会创建 `rustmail` 系统用户（nologin）与上述目录，重复执行会修正权限。

### Step 6/9 下载并安装二进制

- 默认从 GitHub Release 下载 `rustmail-<版本>-<arch>-linux-gnu.tar.gz`（`<arch>` 为 `x86_64` 或 `aarch64`，由 `uname -m` 自动判定；`arm64` 视作 `aarch64`）**并校验 SHA256**；
- 安装前打印下载地址并确认；覆盖旧二进制前先备份；
- 用 `rustmail --version` 自检版本与发布包一致；
- 可选：`--release <版本>` 固定版本（仍按当前架构选包）、`--release-base <URL>` 换镜像（镜像需同时托管两种架构的 tarball 与合并后的 `SHA256SUMS`）、`--binary <文件>` 用本地构建（任意架构，需与本机匹配）；
- 不支持的架构（非 `x86_64`/`aarch64`）会在此步报错并提示改用 `--binary`；
- 修复模式下若已有二进制且没有显式指定版本，会直接沿用。

### Step 7/9 生成配置

以 `deploy/config.example.toml` 为模板，逐项写入：

| 段落 | 写入内容 |
|---|---|
| `[server]` | `hostname`、`domains`、`data_dir`、`maildir_base`、`spool_dir` |
| `[tls]` | 证书与私钥路径 |
| `[memory]` | `soft_limit_mib`、`hard_limit_mib` |
| `[mailauth]` | `enabled = true` + 每域 `[[mailauth.dkim_keys]]` |
| `[notify]` | `admin_account`（兜底收件账号 = 管理员名） |
| `[byod]` | `enabled`（按 Step 2 的选择） |

监听端口、`[limits]`、`[storage]`、`[queue]` 等其余字段保留模板默认值，**不改配置结构**。
修复模式不覆盖已有配置；覆盖模式会先备份到 `/etc/rustmail/backup-<时间戳>/`。

### Step 8/9 生成 DKIM 密钥

每个收件域生成一把 RSA-2048 私钥（`/etc/rustmail/dkim/<域>.<selector>.pem`，`0600`，
selector 默认 `default`），并算出对应公钥。已有密钥直接复用，不覆盖。
修复模式下若现有配置 `[mailauth] enabled = false`，脚本不会生成无人引用的密钥，只提示如何启用。

### Step 9/9 启动服务与收尾

1. 准备证书（acme.sh 签发 / 复用已有 / 自签）；
2. 渲染并安装 `systemd` 单元，`systemctl daemon-reload`；
3. **先跑** `--check-config --check-paths`，失败即中止并回滚；
4. `systemctl enable --now rustmail`，等待 `/api/health` 返回 200；
5. 创建管理员账号（已存在则跳过，不重置密码）；
6. 可选安装/配置 nginx 面板反代（模板按域名与证书路径替换，`nginx -t` 通过才 reload）；
7. 打印 ufw / firewalld 放行命令（只打印，不自动改防火墙）；
8. 启动后自检：`/api/me` 应为 401（未登录）、五个邮件端口在监听、面板 HTTPS 可访问；
9. 打印**安装摘要 + DNS 配置清单 + 下一步**。

## 3. 最后会打印的 DNS 清单

脚本最后按你的实际域名、公钥和公网 IP 生成清单（下面是 `example.com` 的示例）：

| 类型 | 主机名 | 值（示例） | 用途 |
|---|---|---|---|
| A | `mail.example.com` | `<服务器公网 IPv4>` | MX 目标、客户端与面板地址 |
| AAAA | `mail.example.com` | `<IPv6，可选>` | 有 IPv6 才加 |
| MX | `example.com` | `10 mail.example.com.` | 声明入站邮件投递到这台服务器 |
| MX | `mail.example.com` | `10 mail.example.com.` | `mail.` 域本身也是收件域时同样要配 |
| TXT | `example.com` | `"v=spf1 mx -all"` | SPF：本域发信主机就是 MX 指向的主机 |
| TXT | `default._domainkey.example.com` | `"v=DKIM1; k=rsa; p=<公钥>"` | DKIM 出站签名公钥 |
| TXT | `_dmarc.example.com` | `"v=DMARC1; p=none; rua=mailto:postmaster@example.com"` | DMARC 策略与报告（先观察） |

可选（要启用 MTA-STS / TLS-RPT 再配；脚本默认不打开 `[mta_sts]` 段）：

| 类型 | 主机名 | 值（示例） |
|---|---|---|
| TXT | `_mta-sts.example.com` | `"v=STSv1; id=<32 位十六进制>"` |
| A | `mta-sts.example.com` | `<服务器公网 IPv4>` |
| TXT | `_smtp._tls.example.com` | `"v=TLSRPTv1; rua=mailto:tlsrpt@example.com"` |

`server.domains` 里的**每个域**都要各自配一套 MX / SPF / DKIM / DMARC；
多域时脚本会把每个域的记录都打印出来。

### 3.1 必须去商家面板做的两件事

- **PTR（反向解析）**：在 VPS 商家控制台把 `<公网 IP>` 的反解指向 `mail.example.com`，
  脚本无法替你设置；外发信誉依赖它。
- **25 端口解封**：很多云厂商默认封禁出站 25。提交工单解封后，用下面的命令验证：
  ```bash
  timeout 5 bash -c 'exec 3<>/dev/tcp/gmail-smtp-in.l.google.com/25' && echo "25 OK"
  ```

### 3.2 DNS 生效后验证

```bash
dig +short A mail.example.com
dig +short MX example.com
dig +short TXT example.com
dig +short TXT default._domainkey.example.com
dig +short TXT _dmarc.example.com
dig -x <服务器公网 IP> +short          # 期望输出 mail.example.com.

# 外部验证：把邮件发到 check-auth@verifier.port25.com，
# 看 Authentication-Results 里 spf=pass dkim=pass dmarc=pass
```

### 3.3 连客户端

全部就绪后按 [客户端配置（桌面与手机）](../tutorials/client-setup.md) 连接：

- 收信：IMAPS `mail.example.com:993`（SSL/TLS）
- 发信：SMTP `mail.example.com:465`（SSL/TLS）或 `587`（STARTTLS）

## 4. 参数表

| 参数 | 说明 |
|---|---|
| `--domain <域>` | 主邮件域（无人值守必填） |
| `--second-domain <域>` | 第二个邮件域 |
| `--mail-hostname <主机名>` | 邮件主机名 / MX 目标（默认 `mail.<域>`） |
| `--byod` / `--no-byod` | 是否启用 BYOD |
| `--tls <acme\|existing\|selfsigned>` | TLS 方式（默认 `acme`） |
| `--tls-cert <路径>` / `--tls-key <路径>` | 已有证书（`--tls existing` 时必填） |
| `--acme-method <dns\|http>` | ACME 验证方式（默认 `dns`） |
| `--acme-dns <dnsapi>` | acme.sh DNS API 名（默认 `dns_cf`） |
| `--acme-email <邮箱>` | ACME 账户邮箱（默认 `admin@<域>`） |
| `--admin-user <名>` | 管理员用户名（默认 `admin`） |
| `--admin-password <密码>` | 管理员密码（会进 shell 历史，不推荐） |
| `--generate-password` | 随机生成 24 位密码，只显示一次 |
| `--memory-soft <MiB>` / `--memory-hard <MiB>` | 内存软/硬上限（默认 `100` / `140`） |
| `--dkim-selector <名>` | DKIM selector（默认 `default`） |
| `--nginx` / `--no-nginx` | 强制安装 / 跳过 nginx 面板反代 |
| `--public-ip <IPv4>` / `--ipv6 <IPv6>` | 手工指定公网地址（DNS 清单用；默认自动探测） |
| `--binary <文件>` | 使用本地二进制（任意架构，需与当前机器匹配），不下载发布包 |
| `--release <版本>` | 指定发布版本（如 `0.2.0`；默认最新；仍按当前架构自动选包） |
| `--release-base <URL>` | 发布包下载前缀（镜像 / 自建 Gitea；需同时托管两种架构的 tarball 与合并后的 `SHA256SUMS`） |
| `--prefix <目录>` | 安装根目录前缀（**测试用**，不碰系统服务，不需要 root） |
| `--skip-systemd` | 跳过 systemctl 调用（测试用） |
| `--dry-run` | 只打印计划，不写文件、不下载、不改系统 |
| `--yes` | 所有确认自动同意 |
| `--non-interactive` | 无人值守：取值来自参数/默认值，非法直接退出 |
| `--no-color` | 关闭彩色输出（非 TTY 时自动关闭） |
| `--repair` / `--overwrite` | 已有安装时直接选修复 / 覆盖 |
| `--uninstall` | 卸载（默认保留配置与数据） |
| `--purge` | 配合 `--uninstall`：连配置与数据一起删除 |
| `--log-file <路径>` | 安装日志路径（默认 `/var/log/rustmail-install.log`） |
| `-h, --help` / `-V, --version` | 帮助 / 脚本版本 |

## 5. 无人值守 / CI 示例

```bash
# 完全非交互：DNS-01（Cloudflare）+ 随机管理员密码
export CF_Token="<cloudflare token>"
sudo -E bash install.sh --non-interactive --yes \
  --domain example.com \
  --tls acme --acme-method dns --acme-dns dns_cf \
  --admin-user admin --generate-password
```

```bash
# 用已有证书 + 指定密码 + 跳过 nginx
sudo bash install.sh --non-interactive --yes \
  --domain example.com --mail-hostname mail.example.com \
  --tls existing \
  --tls-cert /etc/letsencrypt/live/mail.example.com/fullchain.pem \
  --tls-key  /etc/letsencrypt/live/mail.example.com/privkey.pem \
  --admin-user admin --admin-password '<强密码>' --no-nginx
```

提示：

- 无人值守模式**不会**替你猜主域名，`--domain` 必填；
- `--yes` 只是自动同意确认，取值仍然来自参数/默认值；
- 密码走 `--admin-password` 会留在 shell 历史与进程参数里，CI 里建议用
  `--generate-password` 并从日志抓取一次（或改为装完后用面板改密）。

## 6. 本地试跑 / 离线安装（不碰系统服务）

用 `--prefix` 把整个安装根目录挪到临时目录，配合 `--binary` 与自签证书，
可以在一台机器上完整演练「目录 + 配置 + DKIM + check-config + 创建管理员」：

```bash
cargo build --release -p rustmail

bash install.sh --prefix /tmp/rustmail-test --yes --non-interactive \
  --binary target/release/rustmail \
  --tls selfsigned --domain example.com \
  --admin-user admin --generate-password
```

`--prefix` 模式会：

- 把所有路径改成 `<prefix>/opt/rustmail`、`<prefix>/etc/rustmail` 等；
- 跳过系统用户创建、`systemctl`、nginx 安装与 reload；
- **不支持** acme.sh 自动签发（会提示改用 `--tls selfsigned` 或 `--tls existing`）；
- 仍然写配置、生成 DKIM、跑 `--check-config`、创建管理员（数据都在前缀目录里）。

只预览计划不落盘：

```bash
bash install.sh --dry-run --yes --domain example.com --tls selfsigned
```

## 7. 幂等：重复执行会怎样

再次运行脚本时会检测已有安装（二进制 / 配置 / systemd 单元 / `rustmail` 用户 / 非空数据目录），
然后让你选择：

| 选择 | 行为 |
|---|---|
| **修复**（默认） | 保留配置、数据、DKIM 密钥与管理员密码；只补齐缺失组件、修正权限、重装单元 |
| **覆盖** | 先把配置备份到 `/etc/rustmail/backup-<时间戳>/`，再按本次输入重写配置；数据与邮件保留 |
| **退出** | 不做任何修改 |

无人值守模式下默认按「修复」继续；要覆盖请显式加 `--overwrite`。
升级版本用 `--release <新版本>`（发布包会重新下载并校验）。

## 8. 失败、回滚与日志

- **日志**：`/var/log/rustmail-install.log`（权限 `0600`，密码等敏感值不会写入；
  `--admin-password` 在命令行参数日志里会打码成 `***`）。
- **失败位置**：错误信息会给出失败步骤、命令、退出码和日志路径。
- **自动回滚**：写 unit / 启动服务失败时，脚本会停止并禁用本次启动的服务、删除本次写入的
  unit、恢复被覆盖的文件；**配置、DKIM 密钥、证书与邮件数据保留**，方便排查。
- **手动回滚**：`sudo bash install.sh --uninstall`（默认保留配置与数据）。

常见失败：

| 现象 | 原因 / 处理 |
|---|---|
| `--check-config` 失败 | 证书路径不可读、DKIM 私钥缺失、内存上限越界；按提示修文件后重跑 |
| `systemctl start` 失败、报 `226/NAMESPACE` | `ReadWritePaths` 目录不存在或权限不对；重跑脚本选修复 |
| 健康检查 30 秒没 200 | 看 `journalctl -u rustmail -n 80`：证书、端口占用、配置项 |
| acme.sh 签发失败 | DNS API 凭据错误、域名未解析到本机、80 不通、Let's Encrypt 频率限制 |
| 面板打不开 | nginx 未装/未 reload、443 被占、证书域名不匹配；见 [反向代理](reverse-proxy.md) |

## 8.5 已验证的环境

| 场景 | 结果 |
|---|---|
| Ubuntu 22.04 + systemd（容器内全新安装） | 安装 exit 0、`systemctl is-active` 为 active、`/api/health` 200、管理员创建成功、DKIM 0600、配置 0640 |
| 同一环境 `--repair` 重跑 | exit 0，服务保持 active，配置与 DKIM 未被改写 |
| 同一环境 `--uninstall` | exit 0，服务停止并禁用，`/opt/rustmail` 删除，配置与数据保留 |
| Ubuntu 20.04（真实 VPS）`--dry-run` | exit 0，完整 9 步计划与 DNS 清单 |
| 脱离仓库单独运行（`/tmp/install.sh`） | 自动使用脚本内置模板，流程不中断 |
| 最小化镜像缺 `openssl` | Step 1 检测到并提示/安装依赖，不再在 DKIM 步骤才失败 |
| aarch64 发布包构建（x86_64 主机交叉编译） | 本机 `zig` + `--arch aarch64` 构建成功；`file` 显示 ARM aarch64；最高 `GLIBC_2.30`；qemu-aarch64 下 `--version`（`rustmail 0.1.2`）与 `--check-config` 均退出码 0 |
| `install.sh` 架构选包（`aarch64` / `x86_64` / 其他） | 用 fake `uname` + `--dry-run` 验证：aarch64 拼出 `rustmail-0.1.2-aarch64-linux-gnu.tar.gz`、x86_64 拼出旧命名、riscv64 在 Step 6 报错并提示 `--binary` |
| `install.sh` 本地 `--prefix` + `--binary`（x86_64 产物） | exit 0，二进制/配置/DKIM 权限与 `--check-config` 通过 |
| `install.sh --release` + 本地镜像（x86_64，`--prefix`） | 下载、SHA256 校验、解压、版本自检、模板读取、完整 9 步均 exit 0 |
| `install.sh` 的 aarch64 URL/解压目录/模板路径（模拟） | fake `uname` + 包名为 aarch64 的本地镜像（二进制实为 x86_64，仅验证路径）→ 解压到 `extract/rustmail-0.1.2-aarch64-linux-gnu` 并从该目录读取模板，exit 0 |

> 说明：脚本优先用发布包/仓库里的 `deploy/` 模板；找不到时（离线、只给 `--binary`、
> 或 `curl | bash` 且没网）会退回**脚本内置的同内容模板**，保证流程不中断。
> 以服务账号执行命令时优先 `sudo`，没有 `sudo` 的最小化镜像会自动退回 `runuser`。
>
> aarch64 说明：上面 aarch64 相关项只验证了二进制可运行与选包/路径逻辑；**尚未在真实 arm64
> 主机上跑过完整的一键安装**（`systemctl` 启动、端口监听、收发信）。首次由 tag 发布产出
> aarch64 包后，应在 arm64 机器上按 §2 完整走一遍并补充记录。

## 9. 卸载

```bash
# 停止服务、删除 systemd 单元与二进制，保留 /etc/rustmail 与 /var/lib/rustmail
sudo bash install.sh --uninstall

# 连配置、DKIM 私钥、用户库、出站队列一起删除（会二次确认）
sudo bash install.sh --uninstall --purge
```

`--purge` **不会**自动删除 `/var/mail`（可能与其他 MTA 共用），确认后手工处理：

```bash
sudo rm -rf /var/mail/<用户名>
```

## 10. 常见问题

??? question "为什么还要自己配 DNS？脚本不能自动加记录吗？"
    DNS 服务商千差万别，脚本只输出**可直接照抄**的清单；acme.sh 的 DNS-01 会自动加
    `_acme-challenge` 记录，但 MX/SPF/DKIM/DMARC/PTR 需要你在服务商处添加（PTR 只能在 VPS 商家面板设置）。

??? question "没有公网 IP / 在 NAT 后面能用吗？"
    可以装，但收信需要公网 25 可达。脚本会用占位符 `&lt;你的服务器公网 IPv4&gt;` 提示你替换，
    或手动传 `--public-ip <IP>`。

??? question "面板必须装 nginx 吗？"
    不是。管理 API 只监听 `127.0.0.1:8443`，可以 ssh 隧道访问：
    `ssh -L 8443:127.0.0.1:8443 <user>@<server>`，然后打开 `http://127.0.0.1:8443/`。
    装 nginx 后才有 `https://mail.example.com/` 和 MTA-STS 静态文件发布。

??? question "脚本支持 aarch64 吗？"
    支持。官方发布包同时提供 x86_64 与 aarch64（arm64）两个 tarball，Step 6 会按
    `uname -m` 自动选择并校验 SHA256，无需额外参数。其他架构（如 riscv64）没有官方包：
    请自行编译（或交叉编译）后加 `--binary <文件>` 安装；交叉构建方法见
    [构建](build.md) §4。当前 aarch64 已在本机通过 qemu 做 `--version` / `--check-config`
    验证，真实 arm64 主机的完整安装流程仍待首次发布后验证。

??? question "重复运行会不会把配置洗掉？"
    不会。检测到已有安装时默认走「修复」，配置/数据/密钥/密码都保留；只有你显式选择
    「覆盖」或 `--overwrite` 才会备份后重写配置。

## 相关阅读

- [安装与首次启动](install.md)（手工逐步版本）
- [TLS 证书与续期](tls.md)
- [DNS 记录](dns.md)
- [反向代理与 MTA-STS](reverse-proxy.md)
- [防火墙与防爆破](firewall.md)
- [备份与恢复](backup-restore.md)
- [升级与回滚](upgrade.md)
- [故障排查](troubleshooting.md)
- [客户端配置（桌面与手机）](../tutorials/client-setup.md)

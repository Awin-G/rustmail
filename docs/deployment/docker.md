# Docker 部署（官方镜像 + docker-compose）

本页说明如何用官方 Docker 镜像与仓库自带的 `docker-compose.yml` 在一台机器上跑起 rustmail：
邮件端口 25/465/587/993/995、面板（443，nginx 反代）、持久化卷、首次初始化（配置 / 自签证书 /
DKIM / 管理员）、备份、TLS、升级与已知限制。

镜像地址：`ghcr.io/awin-g/rustmail`（`linux/amd64`、`linux/arm64`；版本 tag 与 `latest`）。
仓库内文件：`Dockerfile`、`docker-compose.yml`、`docker/entrypoint.sh`、`docker/config.toml.tmpl`、
`docker/nginx-panel.conf`、`docker/env.example`、`docker/certs/`。

!!! abstract "适合谁 / 需要多久 / 前置条件"
    - **适合谁**：希望用容器隔离跑 rustmail、按镜像版本升级/回滚、不想在宿主机装 Rust 工具链的人。
    - **需要多久**：首次初始化 1–2 分钟；DNS 生效与证书签发另算（DNS 建议 TTL 300–600 秒）。
    - **前置条件**：Docker Engine 24+（实测 29.10.2；需支持容器级 `net.ipv4.ip_unprivileged_port_start`
      sysctl）与 Compose v2（实测 5.8.1）；主机 25/465/587/993/995/443 空闲；
      固定公网 IPv4；域名的 DNS 控制权；云厂商已放行 25 端口（入站与出站）。
    - **做完的判定**：`docker compose ps` 里 `rustmail` 与 `panel` 都是 `healthy`；
      五个邮件端口与 443 在宿主机监听；`https://<hostname>/api/health` 返回 `{"status":"ok",...}`；
      DNS 清单已照抄并 `dig` 验证；能收信、能用账号经 465/587 发信。
    - **不想用容器？** 单机长期托管可以直接用 [一键安装脚本](one-click.md)（systemd + 宿主机 nginx +
      acme.sh）；两种方式的取舍见 [§12](#12)。

## 1. 架构与端口

compose 由两个服务组成，**不是**一个容器塞两个进程：

| 服务 | 镜像 | 监听 | 说明 |
|---|---|---|---|
| `rustmail` | `ghcr.io/awin-g/rustmail` | 25/465/587/993/995（TLS 进程内终结）、`127.0.0.1:8443`（管理 API） | 单进程邮件服务器；非 root（uid/gid 999）运行 |
| `panel` | `nginx:1.29-alpine` | 443（TLS） | 与 `rustmail` **共享 network namespace**（`network_mode: service:rustmail`），反代 `127.0.0.1:8443`，是面板唯一对外入口 |

为什么要有 `panel`：

- 管理 API 按安全设计**只允许绑定回环地址**：`[listen] admin` 不是回环时配置校验直接拒绝
  （`crates/rustmail-core/src/config.rs`）。容器内的 `127.0.0.1:8443` 不能直接通过端口映射暴露
  ——映射到宿主机的是容器网卡地址，不是回环。因此 **8443 不要、也无法直接发布**；
  面板必须经反向代理访问，且反代入口必须是 HTTPS。
- `panel` 与 `rustmail` 共享 netns 后，nginx 可访问 `127.0.0.1:8443`；443 的端口发布写在
  `rustmail` 服务上（共享 netns 的端口只能由目标服务发布）。HTTP/1.1 长连接由
  `proxy_read_timeout 60s` 与 `proxy_http_version 1.1` 覆盖。
- 只跑邮件、不要面板：`docker compose up -d rustmail` 即可（此时 443 无进程监听）。
  想用宿主机已有的 nginx 反代面板见 [§11](#11) 的说明。

宿主机端口矩阵：

| 宿主机端口 | 容器内 | 协议 | 用途 | 谁监听 | 必须对外 |
|---|---|---|---|---|---|
| 25 | 25 | SMTP | 入站邮件（MX），明文 + STARTTLS | rustmail | 是 |
| 587 | 587 | SMTP | 客户端提交，STARTTLS + AUTH | rustmail | 是 |
| 465 | 465 | SMTPS | 客户端提交，隐式 TLS + AUTH | rustmail | 是 |
| 993 | 993 | IMAPS | 客户端收信，隐式 TLS | rustmail | 是 |
| 995 | 995 | POP3S | 客户端收信，隐式 TLS | rustmail | 是 |
| 443 | 443 | HTTPS | 管理面板 / API 反代、MTA-STS 静态 | panel（nginx） | 是（用面板时） |
| 80 | 80 | HTTP | 可选：80→443 跳转 / ACME HTTP-01（默认未发布） | panel | 否 |
| 8443 | 127.0.0.1:8443 | HTTP | 管理 API，仅容器内回环 | rustmail | **否，永不发布** |

!!! warning "面板必须 HTTPS"
    不要把 `8443:8443` 加到 `ports`：配置校验会拒绝非回环的 `admin` 监听；即使绕过校验，
    管理 API 也会明文暴露。compose 的 `panel` 已提供 443/TLS；证书默认自签，生产请导入可信证书
    （见 [§7](#7-tls)）。

## 2. 快速开始

需要仓库（compose 依赖仓库里的 `docker/nginx-panel.conf`、`docker/certs/` 与 Dockerfile 构建上下文）：

```bash
git clone https://github.com/awin-g/rustmail.git
cd rustmail

cp docker/env.example .env
$EDITOR .env            # 至少把 RUSTMAIL_DOMAIN 改成你的主域（如 example.com）

docker compose run --rm rustmail init     # 首次初始化：打印一次管理员密码 + DNS 清单
docker compose up -d --wait               # 启动；等 rustmail healthy 后 panel 自动启动
docker compose ps
```

`init` 会：生成 `/etc/rustmail/config.toml`（来自 `docker/config.toml.tmpl`）、自签证书（默认）
或导入 `docker/certs/` 的已有证书、为每个域生成 RSA-2048 DKIM 私钥、创建管理员账号、
打印 DNS 清单。**随机管理员密码只在 init 的终端输出里出现一次**，不写镜像、不写日志、不落盘。

也可以让 entrypoint 在启动时自动初始化（不先跑 `init`）：

```bash
RUSTMAIL_DOMAIN=example.com docker compose up -d --wait
# 或先在 .env 里写好 RUSTMAIL_DOMAIN，再 docker compose up -d
```

自动初始化时，若未提供 `RUSTMAIL_ADMIN_PASSWORD*`，随机密码**不打印到日志**，而是写入
数据卷的 `/var/lib/rustmail/initial-admin-password`（`0600`，属主 rustmail）：

```bash
docker compose exec rustmail cat /var/lib/rustmail/initial-admin-password
docker compose exec rustmail rm -f /var/lib/rustmail/initial-admin-password   # 查看后删除
```

推荐首次运行用显式 `init`：密码只出现在终端；且之后 `up -d` 不会重复初始化。

!!! note "GHCR 镜像尚未发布 / 离线环境"
    compose 同时写了 `image` 与 `build`：镜像不在本地时先尝试拉取 GHCR，拉取失败会回退本地
    `docker compose build`（需要网络拉 crates.io/npm 依赖，首次约 2–3 分钟，见 [§10](#10-ci)）。
    也可以显式 `docker compose build` 后再 `docker compose up -d --wait`。

后续常用命令：

```bash
docker compose logs -f rustmail          # 应用日志（JSON 行的 tracing 日志）
docker compose logs -f panel             # nginx 访问/错误日志
docker compose ps                        # 健康状态与端口
curl -fsS http://127.0.0.1:8443/api/health   # 仅在容器内可访问；见下方验证
docker compose exec rustmail curl -fsS http://127.0.0.1:8443/api/health
curl -fsSk https://mail.example.com/api/health
```

### 2.1 首次初始化后要做的三件事

1. **照抄 DNS 清单**（`init` 输出，或见 [§6](#6)），到域名服务商添加
   A / MX / SPF / DKIM / DMARC；到 VPS 控制台设置 PTR；确认 25 入站/出站未被云厂商封锁。
   DNS 细节见 [dns.md](dns.md)。
2. **保存管理员密码**（只打印一次），登录 `https://<hostname>/` 后面板；首次登录后改密：
   ```bash
   docker compose exec rustmail rustmail user passwd admin
   ```
   `docker compose exec` 不经过入口脚本，命令要写完整二进制名 `rustmail`。
3. **验证**（详见 [§9](#9)）：
   ```bash
   docker compose ps
   echo QUIT | openssl s_client -connect 127.0.0.1:993 -servername mail.example.com 2>/dev/null | openssl x509 -noout -subject -enddate
   echo QUIT | openssl s_client -connect 127.0.0.1:465 -servername mail.example.com 2>/dev/null | openssl x509 -noout -subject -enddate
   docker compose exec rustmail rustmail --check-config --check-paths
   ```

!!! tip "面板自签证书告警"
    默认 `RUSTMAIL_TLS=selfsigned`：浏览器访问 `https://<hostname>/` 会提示证书不受信任，
    这是预期行为（仅测试/内网）。生产改用 `RUSTMAIL_TLS=existing` 导入可信证书，见 [§7](#7-tls)。

## 3. compose 文件

仓库根的 `docker-compose.yml` 完整内容如下（与文件保持一致；注释说明了每个字段的用途）：

```yaml
name: rustmail

x-rustmail-env: &rustmail-env
  # ---- 首次初始化（配置缺失时由 entrypoint 使用；已有配置时忽略）----
  RUSTMAIL_DOMAIN: ${RUSTMAIL_DOMAIN:-}
  RUSTMAIL_HOSTNAME: ${RUSTMAIL_HOSTNAME:-}
  RUSTMAIL_EXTRA_DOMAINS: ${RUSTMAIL_EXTRA_DOMAINS:-}
  RUSTMAIL_TLS: ${RUSTMAIL_TLS:-selfsigned}
  RUSTMAIL_TLS_CERT: ${RUSTMAIL_TLS_CERT:-}
  RUSTMAIL_TLS_KEY: ${RUSTMAIL_TLS_KEY:-}
  RUSTMAIL_TLS_DAYS: ${RUSTMAIL_TLS_DAYS:-365}
  RUSTMAIL_ADMIN_USER: ${RUSTMAIL_ADMIN_USER:-admin}
  RUSTMAIL_ADMIN_PASSWORD: ${RUSTMAIL_ADMIN_PASSWORD:-}
  RUSTMAIL_ADMIN_PASSWORD_FILE: ${RUSTMAIL_ADMIN_PASSWORD_FILE:-}
  RUSTMAIL_DKIM_SELECTOR: ${RUSTMAIL_DKIM_SELECTOR:-default}
  RUSTMAIL_PUBLIC_IP: ${RUSTMAIL_PUBLIC_IP:-}
  # ---- 运行时 ----
  RUSTMAIL_LOG: ${RUSTMAIL_LOG:-info}

x-logging: &default-logging
  driver: json-file
  options:
    max-size: "10m"
    max-file: "5"

services:
  rustmail:
    image: ${RUSTMAIL_IMAGE:-ghcr.io/awin-g/rustmail}:${RUSTMAIL_IMAGE_TAG:-latest}
    build:
      context: .
      dockerfile: Dockerfile
      args:
        RUSTMAIL_VERSION: ${RUSTMAIL_VERSION:-dev}
    restart: unless-stopped
    stop_grace_period: 30s
    logging: *default-logging

    # 非 root（uid/gid 999）绑定 25/465/587/993/995：
    #   1) sysctl 把容器 netns 的非特权端口起点设为 0（compose 下实际生效的机制）；
    #   2) 镜像二进制带 CAP_NET_BIND_SERVICE 文件能力，供不设 sysctl 的 `docker run --cap-add` 场景。
    # 带文件能力的二进制在 cap_drop: ALL 下 execve 会 EPERM，所以必须在 cap_drop 后 cap_add 回
    # NET_BIND_SERVICE（bounding set 只保留这一项）；no-new-privileges 下文件能力不生效，低端口由
    # sysctl 放行。详见 docs/deployment/docker.md §11.1。
    sysctls:
      net.ipv4.ip_unprivileged_port_start: "0"
    cap_drop:
      - ALL
    cap_add:
      - NET_BIND_SERVICE
    security_opt:
      - no-new-privileges:true

    ports:
      - "25:25"
      - "465:465"
      - "587:587"
      - "993:993"
      - "995:995"
      - "443:443"     # 由 panel（nginx）在同一 netns 内监听
      # - "80:80"     # 可选：给 panel 增加 80 监听后启用

    volumes:
      - rustmail-config:/etc/rustmail          # 配置、TLS 证书、DKIM 私钥
      - rustmail-data:/var/lib/rustmail        # SQLite 库、spill、MTA-STS 策略
      - rustmail-spool:/var/spool/rustmail     # 出站队列
      - rustmail-mail:/var/mail                # Maildir
      - ./docker/certs:/run/rustmail-certs:ro  # 已有证书（RUSTMAIL_TLS=existing 时导入）

    environment: *rustmail-env

    healthcheck:
      test: ["CMD-SHELL", "curl -fsS http://127.0.0.1:8443/api/health >/dev/null || exit 1"]
      interval: 30s
      timeout: 5s
      start_period: 30s
      retries: 3

    mem_limit: 256m
    pids_limit: 4096

  panel:
    image: nginx:1.29-alpine
    restart: unless-stopped
    logging: *default-logging
    network_mode: "service:rustmail"
    depends_on:
      rustmail:
        condition: service_healthy
    volumes:
      - ./docker/nginx-panel.conf:/etc/nginx/conf.d/default.conf:ro
      - rustmail-config:/etc/rustmail:ro
      - rustmail-data:/var/lib/rustmail:ro
    healthcheck:
      test: ["CMD-SHELL", "wget -q --no-check-certificate -O /dev/null https://127.0.0.1/api/health || exit 1"]
      interval: 30s
      timeout: 5s
      start_period: 20s
      retries: 3

volumes:
  rustmail-config:
    name: rustmail-config
  rustmail-data:
    name: rustmail-data
  rustmail-spool:
    name: rustmail-spool
  rustmail-mail:
    name: rustmail-mail
```

校验与查看最终生效配置：

```bash
docker compose config            # 渲染合并后的 compose（校验语法与插值）
docker compose config --volumes  # 列出卷名
```

!!! note "为什么用显式卷名"
    卷名固定为 `rustmail-config` / `rustmail-data` / `rustmail-spool` / `rustmail-mail`，
    不随 compose 项目名（目录名）变化；备份/恢复命令与升级文档因此可以写确定路径。

### 3.1 镜像拉取与本地构建

- `image` 默认 `ghcr.io/awin-g/rustmail:latest`；`build` 指向仓库根 Dockerfile。
  `docker compose up -d` 在本地没有镜像时会先尝试拉取 GHCR，拉取失败则回退本地构建
  （需要能访问 crates.io / npm / Docker Hub，耗时数分钟）。
- 固定版本（推荐生产）：在 `.env` 设 `RUSTMAIL_IMAGE_TAG=0.2.0`。
- 使用本地源码构建的镜像（开发/验证）：
  ```bash
  docker compose build
  # 或：RUSTMAIL_IMAGE=ghcr.io/awin-g/rustmail RUSTMAIL_IMAGE_TAG=local docker compose up -d
  ```
- 只拉镜像不构建：`docker compose pull`（随后 `docker compose up -d`）。

### 3.2 改用宿主目录挂载（可选）

命名卷适合"开箱即用"；若你更希望直接编辑配置、用宿主机备份工具，可在仓库根加一个
`docker-compose.override.yml`（compose 会自动合并）：

```yaml
services:
  rustmail:
    volumes:
      - ./data/etc:/etc/rustmail
      - ./data/lib:/var/lib/rustmail
      - ./data/spool:/var/spool/rustmail
      - ./data/mail:/var/mail
  panel:
    volumes:
      - ./data/etc:/etc/rustmail:ro
      - ./data/lib:/var/lib/rustmail:ro
```

```bash
sudo mkdir -p data/{etc,lib,spool,mail}
sudo chown -R 999:999 data          # 容器内 rustmail 是 uid/gid 999
docker compose run --rm rustmail init
docker compose up -d --wait
```

属主必须是 `999:999`（bind mount 不会像命名卷那样继承镜像目录属主）；否则 `init` 会报
`目录不可写`。之后配置就在 `./data/etc/config.toml`，可用 `sudoedit` 直接改。

## 4. 环境变量

compose 会把 `.env` 里的值透传进容器。**这些变量只在首次初始化（配置缺失）时生效**；
已有 `/etc/rustmail/config.toml` 时不会被重写，修改 `.env` 不会改变运行配置。

| 变量 | 默认 | 说明 |
|---|---|---|
| `RUSTMAIL_DOMAIN` | 无（首次初始化必填） | 主邮件域，如 `example.com`；写进 `server.domains`、证书 SAN、DNS 清单 |
| `RUSTMAIL_HOSTNAME` | `mail.<RUSTMAIL_DOMAIN>` | 邮件主机名 / MX 目标 / 客户端连接地址 / 面板地址 |
| `RUSTMAIL_EXTRA_DOMAINS` | 空 | 逗号分隔的额外收件域（同一账号在多域下都可寻址），如 `example.net,example.org` |
| `RUSTMAIL_TLS` | `selfsigned` | `selfsigned`（仅测试）或 `existing`（从 `docker/certs/` 或 `RUSTMAIL_TLS_CERT/KEY` 导入） |
| `RUSTMAIL_TLS_CERT` | `/run/rustmail-certs/fullchain.pem` | `existing` 模式：容器内证书路径（可配合 compose secrets） |
| `RUSTMAIL_TLS_KEY` | `/run/rustmail-certs/privkey.pem` | `existing` 模式：容器内私钥路径 |
| `RUSTMAIL_TLS_DAYS` | `365` | 自签证书有效期（天） |
| `RUSTMAIL_ADMIN_USER` | `admin` | 首次创建的管理员用户名（小写字母/数字/`._-`，不以 `.` 开头、不含 `..`、≤64 字节） |
| `RUSTMAIL_ADMIN_PASSWORD` | 空（随机） | 管理员密码（8..=128 字节）；设置后使用该值且不打印；不设则随机生成（见 [§6.2](#62)） |
| `RUSTMAIL_ADMIN_PASSWORD_FILE` | 空 | 从文件读管理员密码（优先级低于 `RUSTMAIL_ADMIN_PASSWORD`）；也支持 `/run/secrets/rustmail_admin_password`；文件需对 uid 999 可读 |
| `RUSTMAIL_DKIM_SELECTOR` | `default` | DKIM selector（`<selector>._domainkey.<域>`） |
| `RUSTMAIL_PUBLIC_IP` | 空 | DNS 清单 A 记录显示的 IPv4；留空显示 `<服务器公网 IPv4>` 占位符 |
| `RUSTMAIL_LOG` | `info` | rustmail 日志级别：`error` / `warn` / `info` / `debug` |
| `RUSTMAIL_IMAGE` | `ghcr.io/awin-g/rustmail` | 镜像仓库（本地构建可设为 `rustmail`） |
| `RUSTMAIL_IMAGE_TAG` | `latest` | 镜像 tag；生产建议固定为版本号 |
| `RUSTMAIL_VERSION` | `dev` | 仅构建参数：写入 OCI `org.opencontainers.image.version` label |

不经过 `.env` 的临时覆盖示例：

```bash
RUSTMAIL_DOMAIN=example.com docker compose run --rm rustmail init
docker compose run --rm -e RUSTMAIL_ADMIN_PASSWORD='<强密码>' rustmail init
```

`docker/certs/` 里放证书文件（`RUSTMAIL_TLS=existing`）的权限要求见 `docker/certs/README.md` 与 [§7.2](#72-existing)。

!!! warning "密码与 `.env`"
    `.env` 是明文文件（已被 `.gitignore` 忽略）。生产建议用密码文件或 compose secret 挂载：

    ```bash
    printf '%s\n' '<强密码>' > admin.pass && chmod 600 admin.pass
    sudo chown 999:999 admin.pass      # 挂载进容器后由 rustmail（uid 999）读取，属主必须是 999
    docker compose run --rm -v "$PWD/admin.pass:/run/secrets/rustmail_admin_password:ro" rustmail init
    ```

    密码通过 stdin 传给 `rustmail user add`，不出现在命令行参数、镜像层与容器日志里。
    `docker inspect` 仍能看到环境变量，别把密码留在 shell 历史或 `.env` 的备份副本里。
    文件属主为其他用户且 `0600` 时，`init` 会报无法读取（与 `docker/certs/` 的权限要求相同）。

## 5. 数据卷与备份

### 5.1 卷内容

| 卷 | 容器内路径 | 内容 | 丢失后果 |
|---|---|---|---|
| `rustmail-config` | `/etc/rustmail` | `config.toml`、`tls/{fullchain.pem,privkey.pem}`、`dkim/<域>.<selector>.pem` | 配置丢失；DKIM 私钥丢失需换 selector 重发 DNS；证书可重签 |
| `rustmail-data` | `/var/lib/rustmail` | `rustmail.db`（账号/口令哈希）、`admin.db`（面板规则/域名/审计索引）、`spill/`、`mta-sts/`、`initial-admin-password`（仅自动初始化时） | 账号全丢；`mta-sts/` 可自动重建 |
| `rustmail-spool` | `/var/spool/rustmail` | 出站队列（`queue/ active/ deferred/ failed/`） | 在途邮件丢失 |
| `rustmail-mail` | `/var/mail` | 每用户 Maildir 与 `.rustmail/` 索引 | 邮件本体丢失；索引可重建 |

备份也要包括 `docker/certs/`（若使用）与 `.env`（若含配置/密码）。更细的备份对象与一致性说明见
[backup-restore.md](backup-restore.md)。

### 5.2 备份与恢复

最稳妥的是**短停机快照**（SQLite 在 WAL 模式下热拷可能不一致；停服务后整体打包最省心）：

```bash
# 1) 停应用（panel 也停，避免它继续占用网络；数据卷只读挂载到临时容器打包）
docker compose stop panel rustmail

# 2) 打包四个卷到 ./backup/
mkdir -p backup
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
docker run --rm \
  -v rustmail-config:/config:ro \
  -v rustmail-data:/data:ro \
  -v rustmail-spool:/spool:ro \
  -v rustmail-mail:/mail:ro \
  -v "$PWD/backup:/backup" \
  debian:bookworm-slim \
  tar -czf "/backup/rustmail-$STAMP.tar.gz" -C / config data spool mail

# 3) 恢复服务（等 rustmail healthy 后 panel 才会启动）
docker compose up -d --wait
```

恢复（停服务 → 解包回卷 → 启动）：

```bash
docker compose stop panel rustmail
docker run --rm \
  -v rustmail-config:/config \
  -v rustmail-data:/data \
  -v rustmail-spool:/spool \
  -v rustmail-mail:/mail \
  -v "$PWD/backup:/backup:ro" \
  debian:bookworm-slim \
  sh -c 'tar -xzf /backup/rustmail-<时间戳>.tar.gz -C /'
docker compose up -d --wait
docker compose ps
```

说明：

- 解包用 root（`docker run` 默认 root）会保留归档里的 uid/gid（`999:999`）；若归档是你自己重新打的，
  注意 `tar` 要带 `--numeric-owner` 或事后 `docker run --rm -v rustmail-config:/v --user 0 ... chown -R 999:999 /v`。
- 不要用 `docker compose down -v` 做重启/升级：`-v` 会删除上面四个卷。
- 卷的实际挂载点可用 `docker volume inspect rustmail-data --format '{{.Mountpoint}}'` 查看；
  也可用 `docker run --rm -v rustmail-data:/data:ro debian:bookworm-slim tar -C /data -cf - .` 做单卷热备
  （SQLite 建议仍走停机快照）。
- 只恢复邮件卷后索引不一致时，启动校准会尝试修正；详见 [backup-restore.md](backup-restore.md) §5。

## 6. 首次运行与初始化流程

### 6.1 初始化做了什么

`docker compose run --rm rustmail init`（或配置缺失且设置了 `RUSTMAIL_DOMAIN` 时的自动初始化）
按以下顺序执行，**幂等**：

1. 确认四个卷目录存在且可写（属主应为 uid/gid 999）；
2. 若 `/etc/rustmail/config.toml` 不存在：校验 `RUSTMAIL_DOMAIN` / `RUSTMAIL_HOSTNAME` /
   `RUSTMAIL_EXTRA_DOMAINS`，生成 `server.domains`（默认 `[<主域>, mail.<主域>]`）；已存在则回读配置，
   **不覆盖**；
3. TLS：`selfsigned` 时生成 RSA-2048 自签证书（SAN 含 `hostname`、每个域、`mta-sts.<域>`、
   `mta-sts.<hostname>`；有效期 `RUSTMAIL_TLS_DAYS`）；`existing` 时从 `docker/certs/`（或
   `RUSTMAIL_TLS_CERT/KEY`）导入并校验证书/私钥匹配、是否过期、SAN 提示；
4. DKIM：为每个域生成 RSA-2048 私钥 `/etc/rustmail/dkim/<域>.<selector>.pem`（`0600`），已有则复用；
   `[mailauth] enabled = false` 时跳过；
5. 配置缺失时用 `docker/config.toml.tmpl` 渲染 `/etc/rustmail/config.toml`（`0600`），写入
   `hostname`、`domains`、`admin_account`，并追加每域一条 `[[mailauth.dkim_keys]]`；
6. `rustmail --config /etc/rustmail/config.toml --check-config --check-paths` 校验；
7. 创建管理员账号（见 [§6.2](#62)）；
8. 打印 DNS 清单、PTR/25 端口提示与面板/客户端入口。

`init` 不需要服务在运行；它直接调用二进制的 `user add` 与 `--check-config`。

### 6.2 管理员密码怎么处理

| 场景 | 密码来源 | 行为 |
|---|---|---|
| `RUSTMAIL_ADMIN_PASSWORD` 已设置 | 环境变量 | 使用该值创建管理员；**不打印**密码（只打印"已创建"） |
| `RUSTMAIL_ADMIN_PASSWORD_FILE` 已设置 | 文件内容（去掉末尾换行） | 同上；文件不可读直接失败 |
| `/run/secrets/rustmail_admin_password` 存在且可读 | compose secret | 同上（优先级最低） |
| 均未提供，显式 `docker compose run --rm rustmail init` | 随机 24 位十六进制 | **只向当前终端打印一次**；不落盘、不写日志 |
| 均未提供，`docker compose up -d` 自动初始化 | 随机 24 位十六进制 | 不打印到日志；写入 `/var/lib/rustmail/initial-admin-password`（`0600`），日志只给路径 |

其他约束：

- 管理员已存在（用户名匹配 `user list`）时**不重置密码**；改密用
  `docker compose exec rustmail rustmail user passwd <用户名>`（交互输入）或
  `docker compose run --rm rustmail user passwd <用户名>`；
- 已存在配置且已有其它账号、但未提供密码来源时，`init` 不会凭空创建新管理员，只提示如何创建；
- 密码长度校验 8..=128 字节；校验失败时只报告长度，不打印密码；
- 口令通过 stdin 交给 `rustmail user add`，不出现在 `ps` 的命令行参数里。

### 6.3 自动初始化 vs 显式 init

| 方式 | 命令 | 适用 |
|---|---|---|
| 显式 init（推荐） | `docker compose run --rm rustmail init` → `docker compose up -d` | 首次部署；想在终端看到并保存一次性密码 |
| 自动初始化 | 设置 `RUSTMAIL_DOMAIN` 后 `docker compose up -d` | 自动化/一键脚本；密码从数据卷文件读取 |

两者产物完全一致；区别只是随机密码显示位置。自动初始化只在 `config.toml` 缺失时触发；
配置存在后不会再执行。

### 6.4 DNS 清单与后续 DNS 配置

`init` 输出的清单示例（实际以你填的域名为准）：

```text
================================================================================
 DNS 配置清单（照抄到域名服务商；主域 example.com，主机名 mail.example.com）
================================================================================
  类型   主机名                                         值
  A      mail.example.com                               203.0.113.10
  MX     example.com                                    10 mail.example.com.
  TXT    example.com                                    "v=spf1 mx -all"
  TXT    default._domainkey.example.com                "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A..."
  TXT    _dmarc.example.com                            "v=DMARC1; p=none; rua=mailto:postmaster@example.com"

[rustmail] 记录的用途与验证：
  A    mail.example.com -> 203.0.113.10：MX 目标、客户端连接地址、面板地址
  MX   <域> -> 10 mail.example.com.：声明入站邮件投递到这台服务器（末尾的点是 FQDN）
  TXT  SPF：声明本域发信主机就是 MX 指向的服务器
  TXT  DKIM：发布出站签名公钥（selector=default）；私钥在容器 /etc/rustmail/dkim/ 卷内
  TXT  DMARC：先 p=none 观察，再按需收紧
  PTR（反向解析）必须到 VPS/云厂商控制台设置：203.0.113.10 -> mail.example.com
  云厂商可能默认封 25 出站：需提交工单解封，否则外发全部失败
```

DNS 记录含义、逐条校验命令与 TTL 建议见 [dns.md](dns.md)。几个要点：

- `A` 用 `RUSTMAIL_PUBLIC_IP`（没有就手工替换占位符）；PTR 必须到 VPS 控制台设置；
- DKIM 公钥来自 `/etc/rustmail/dkim/<域>.<selector>.pem`，可在配置卷里重建公钥：
  ```bash
  docker compose exec rustmail sh -c 'openssl pkey -in /etc/rustmail/dkim/example.com.default.pem -pubout -outform DER | openssl base64 -A'
  ```
- 云厂商封 25：入站 25 被安全组挡或出站 25 被封都会导致收发失败，见 [§11](#11)；
- MTA-STS / TLS-RPT 默认未启用（`[mta_sts]` 缺省关闭）；需要时在配置里启用，并把
  `mta-sts.<域>` 的 A 记录与 `_mta-sts` TXT 加上，`panel` 的 nginx 已能静态发布策略文件
  （证书 SAN 需含 `mta-sts.<域>`，自签证书默认已包含）。

### 6.5 修改域名 / 配置

- 配置生成后**不会**随 `.env` 变化：修改 `RUSTMAIL_DOMAIN` 不会改已有配置。
- **推荐**：改用宿主目录挂载（[§3.2](#32)），之后直接 `sudoedit data/etc/config.toml`。
- 仍用命名卷时，用一个临时 helper 容器导出/写回（**不要用 `docker compose cp` 直接覆盖**：
  `docker cp` 会带上宿主文件属主（如 `1000:1000`），rustmail（999）读不到；而 compose 做了
  `cap_drop: ALL`，`docker compose exec --user 0` 也没有 `CAP_DAC_OVERRIDE`，无法 chown）：
  ```bash
  # 导出（只读挂载配置卷）
  docker run --rm -v rustmail-config:/etc/rustmail:ro debian:bookworm-slim \
    cat /etc/rustmail/config.toml > ./config.toml

  $EDITOR ./config.toml

  # 写回（helper 以 root 运行，保留 999:999 0600；配置里没有需要保留的属主信息）
  docker run --rm -v rustmail-config:/etc/rustmail \
    -v "$PWD/config.toml:/tmp/config.toml:ro" debian:bookworm-slim \
    sh -c 'cat /tmp/config.toml > /etc/rustmail/config.toml && chown 999:999 /etc/rustmail/config.toml && chmod 0600 /etc/rustmail/config.toml'

  # 校验后重建两个容器
  docker compose exec rustmail rustmail --check-config --check-paths
  docker compose up -d --force-recreate --wait
  rm -f ./config.toml
  ```
  改配置/证书后请用 `up -d --force-recreate --wait` 重建两个容器，**不要用
  `docker compose restart rustmail panel`**：`panel` 与 `rustmail` 共享 netns，并行 restart 时
  `panel` 可能因为「join 到正在重启的 rustmail netns」失败而退出（实测 Docker 29.10.2）。
- 配置与旧版本不兼容/想彻底重来：先备份，再 `docker compose down`，
  `docker volume rm rustmail-config`（会丢配置/证书/DKIM；**不要**删 data/mail 卷），重新 `init`。
  注意换了域名/证书后旧 DKIM 记录失效，需要重新发布 DNS。
- 改完配置先校验再重启：
  ```bash
  docker compose exec rustmail rustmail --check-config --check-paths
  docker compose up -d --force-recreate --wait
  ```
  `SIGHUP` 只热加载证书与 MTA-STS，不重读配置；改配置必须重启容器。

## 7. TLS 说明

### 7.1 谁终结 TLS、证书覆盖哪些名字

- **邮件端口**：25/587 用 STARTTLS，465/993/995 用隐式 TLS；TLS 在 rustmail 进程内终结（rustls）。
  证书/私钥路径固定为 `/etc/rustmail/tls/fullchain.pem` 与 `privkey.pem`（配置模板里的 `[tls]`）。
- **面板**：`panel`（nginx）在 443 终结 TLS，读取配置卷里**同一张**证书（`/etc/rustmail/tls/`）。
  因此邮件与面板共用一张证书；如果你需要两者用不同证书（例如面板走独立域名），
  需自行改 `docker/nginx-panel.conf` 的证书路径并额外挂载，属于高级用法。
- 证书必须覆盖的名字：`[server] hostname`、`[server] domains` 的每个域；若启用 MTA-STS，
  还要覆盖 `mta-sts.<域>` 与 `mta-sts.<hostname>`。自签证书的 SAN 默认全部包含。
  详见 [tls.md](tls.md)。
- 证书续期后需要让两个容器都重新加载：`docker compose up -d --force-recreate --wait`
  （`SIGHUP` 热加载只对 rustmail 进程生效，且本 compose 没有直接发信号的入口；重建容器最简单可靠。
  共享 netns 下不要用 `docker compose restart rustmail panel`，原因见 [§6.5](#65)）。

### 7.2 已有证书（`existing`）

生产环境把可信证书放到宿主机 `docker/certs/`：

```bash
# 证书：fullchain.pem（服务器证书 + 中间链）；私钥：privkey.pem
sudo chown 999:999 docker/certs/fullchain.pem docker/certs/privkey.pem
sudo chmod 0644 docker/certs/fullchain.pem
sudo chmod 0600 docker/certs/privkey.pem

# .env 里设置（或命令行传）
#   RUSTMAIL_TLS=existing
docker compose run --rm rustmail init      # 导入到配置卷 /etc/rustmail/tls/
docker compose up -d --wait
```

- 为什么属主要 `999:999`：`docker/certs` 以只读 bind mount 进容器，容器进程是 uid/gid 999；
  宿主机上 0600 且属主为你的用户时容器读不到。详见 `docker/certs/README.md`。
  不想改属主可改用 compose secrets 挂到 `/run/secrets/...` 并设置 `RUSTMAIL_TLS_CERT/KEY`。
- 证书签发可在宿主机用 acme.sh / certbot（DNS-01 或 HTTP-01），再把 fullchain 与私钥复制到
  `docker/certs/`；本 compose 不内置 ACME 客户端。签发方式见 [tls.md](tls.md) §3。
- 证书更新：覆盖 `docker/certs/` 两个文件 → `docker compose run --rm rustmail init`（会把新证书复制进卷，
  已有配置/密钥/账号不动）→ `docker compose up -d --force-recreate --wait` → 用 `openssl s_client` 复核。
  文件属主已是 `999:999` 时，普通用户 `cp` 覆盖会 `Permission denied`；用 `sudo cp` 覆盖（或
  `sudo rm` 后放入新文件并重新 `chown 999:999` + `chmod`），保持 `fullchain.pem` `0644`、`privkey.pem` `0600`。
- 自签证书（默认）：`init` 生成 365 天（`RUSTMAIL_TLS_DAYS` 可调）RSA-2048 自签证书，SAN 含
  `hostname`、各域、`mta-sts.*`；**只用于测试/内网**。客户端/浏览器需手动信任，否则会告警或拒连。

### 7.3 验证 TLS

```bash
# IMAPS 993 / SMTPS 465：隐式 TLS
echo QUIT | openssl s_client -connect 127.0.0.1:993 -servername mail.example.com 2>/dev/null \
  | openssl x509 -noout -subject -issuer -enddate -ext subjectAltName
echo QUIT | openssl s_client -connect 127.0.0.1:465 -servername mail.example.com 2>/dev/null \
  | openssl x509 -noout -subject -enddate

# 587：STARTTLS
openssl s_client -connect 127.0.0.1:587 -starttls smtp -servername mail.example.com </dev/null 2>/dev/null \
  | openssl x509 -noout -subject -enddate

# 面板 443
curl -fsSk https://mail.example.com/api/health
echo | openssl s_client -connect 127.0.0.1:443 -servername mail.example.com 2>/dev/null | openssl x509 -noout -subject -enddate
```

应用日志里出现 `SIGHUP：TLS 证书已热加载` 说明热加载成功；容器部署下改证书后执行
`docker compose up -d --force-recreate --wait` 重建两个容器即可（见 [§6.5](#65)）。

## 8. 升级与回滚

升级 = 换镜像 + 重建容器；数据在四个命名卷里，不随容器删除。

```bash
# 1) 记录当前版本与镜像 digest
docker compose exec rustmail rustmail --version
docker compose images

# 2) 备份（见 §5.2；升级前务必做）
docker compose stop panel rustmail
# ... 打包四个卷 ...
docker compose start rustmail panel

# 3) 拉新镜像（固定版本：先改 .env 的 RUSTMAIL_IMAGE_TAG=0.1.3）
docker compose pull
docker compose up -d --wait

# 4) 验证
docker compose ps
docker compose exec rustmail rustmail --version
docker compose exec rustmail rustmail --config /etc/rustmail/config.toml --check-config --check-paths
docker compose logs --tail=100 rustmail
echo QUIT | openssl s_client -connect 127.0.0.1:993 -servername mail.example.com 2>/dev/null | openssl x509 -noout -subject -enddate
```

回滚：把 `.env` 的 `RUSTMAIL_IMAGE_TAG` 改回上一版（或 `docker compose up -d` 指定旧 tag），
`docker compose pull && docker compose up -d --wait`。若新版本做过数据迁移，回滚前先确认旧镜像能读
当前数据卷（以发布说明为准）；升级前备份是唯一保险。

注意事项：

- **升级用 `docker compose pull && docker compose up -d --wait`**：换 tag 后实测 `up -d --wait` 会重建
  rustmail，并自动重建/重启依赖它的 panel（两者最终 healthy）；不需要手动 `restart`。
- 只改了证书/配置、镜像没变时，`up -d` 不会重建容器；用 `docker compose up -d --force-recreate --wait`
  （共享 netns 下不要用 `docker compose restart rustmail panel`，见 [§6.5](#65)）。
- `docker compose stop panel rustmail` 后 `docker compose start rustmail panel` 可用（实测：先起 rustmail
  等 healthy 再起 panel；备份/恢复流程即用此方式）。
- 配置中新增/改名的键以发布说明与 [configuration.md](configuration.md) 为准；旧配置缺省键使用新版本默认值，
  未知键会被 `--check-config` 拒绝（`deny_unknown_fields`）。升级后先跑 `--check-config`；
- 不要 `docker compose down -v`；`down` 不带 `-v` 是安全的；
- `docker compose up -d` 在本地已有 `latest` 镜像时**不会**自动拉新：必须显式 `docker compose pull`；
- 镜像 tag 建议固定版本（`RUSTMAIL_IMAGE_TAG=0.2.0`），回到旧版只需改 tag；
- 升级/回滚细节与版本兼容性见 [upgrade.md](upgrade.md)。

## 9. 验证与排错

### 9.1 健康检查与端口

```bash
docker compose ps                        # rustmail / panel 均 healthy
docker compose config                    # 校验 compose 语法
docker compose exec rustmail curl -fsS http://127.0.0.1:8443/api/health
docker compose exec rustmail sh -c 'cat /proc/net/tcp'   # 容器内监听（无 ss/iproute2，用 /proc）
ss -ltnp | grep -E ':(25|465|587|993|995|443)\b'          # 宿主机端口（由 docker-proxy 监听）
```

容器内 `/proc/net/tcp` 里本地地址的十六进制端口：25=`0019`、465=`01D1`、587=`024B`、
993=`03E1`、995=`03E3`、8443=`20FB`、443=`01BB`；`0A` 表示 `0.0.0.0`，`0100007F` 表示
`127.0.0.1`。`8443` 应只出现回环地址，其余五个邮件端口是 `00000000`。

### 9.2 测试账号与收信/发信链路

创建测试账号（推荐走 `docker compose run`，可用 `user add` 简写；`exec` 需写完整二进制名）：

```bash
printf 'Tester-Pass-2026\n' | docker compose run --rm -T rustmail user add tester
docker compose exec rustmail rustmail user list
```

密码经 stdin 传给 `rustmail user add`（不经过命令行参数）；`docker compose run` 默认不发布端口，
不会与正在运行的服务冲突。

下面三条命令都在容器内回环完成，**不依赖外部 DNS / 网络 / 已生效的 DNS 记录**（镜像自带 `openssl`，
没有 `nc`/`swaks`；也可以从宿主机用 `ncat`/`swaks` 连映射端口做同样的事）。

**① 587 提交（STARTTLS + AUTH PLAIN → 本地投递）**：

```bash
docker compose exec -T rustmail sh -c '
  AUTH="$(printf "\0tester\0Tester-Pass-2026" | openssl base64 -A)"
  printf "EHLO smoke\r\nAUTH PLAIN %s\r\nMAIL FROM:<tester@example.com>\r\nRCPT TO:<tester@example.com>\r\nDATA\r\nFrom: tester@example.com\r\nTo: tester@example.com\r\nSubject: docker smoke submission\r\n\r\nhello from 587\r\n.\r\nQUIT\r\n" "$AUTH" \
  | openssl s_client -quiet -starttls smtp -connect 127.0.0.1:587 -servername mail.example.com 2>/dev/null
'
```

期望结尾依次看到 `235 2.7.0 Authentication successful`、`250 2.1.0 Ok`、`250 2.1.5 Ok`、
`354 End data with <CRLF>.<CRLF>`、`250 2.0.0 Ok`、`221 2.0.0 Bye`。

!!! warning "587 必须有合法的 `From:` 头"
    提交端口会校验 `From` 头；缺少/重复/非法时在 DATA 末尾返回 `550 5.6.0 Missing or invalid From header`
    （实测）。上面的测试邮件必须带 `From:`（以及 `To:`/`Subject:` 更便于读回）。

**② 25 入站（不认证 → 本地投递）**：

```bash
docker compose exec -T rustmail sh -c '
  printf "EHLO inbound.test\r\nMAIL FROM:<>\r\nRCPT TO:<tester@example.com>\r\nDATA\r\nFrom: external@example.net\r\nTo: tester@example.com\r\nSubject: docker smoke inbound\r\n\r\nhello from 25\r\n.\r\nQUIT\r\n" \
  | openssl s_client -quiet -starttls smtp -connect 127.0.0.1:25 -servername mail.example.com 2>/dev/null
'
```

注意这里用空反向路径 `MAIL FROM:<>`：模板默认 `[mailauth] enabled = true` 且 `spf_enforce = true`，
外部发件域 SPF `fail` 时 25 会在 MAIL FROM 阶段回 `550 5.7.23`；空反向路径（退信/DSN 语义，RFC 5321 §4.5.5）
永不因 SPF 被拒，适合回环冒烟。真实外部邮件的发件域需有通过的 SPF（或 `spf_enforce = false`），见
[mail-security.md](../protocols/mail-security.md)。

**③ 确认投递到 INBOX**（Maildir 或 IMAPS 读回）：

```bash
# Maildir：tester 的 INBOX 在 /var/mail/tester/Maildir/{new,cur}
docker compose exec rustmail sh -c 'grep -rl "docker smoke" /var/mail/tester/Maildir/new /var/mail/tester/Maildir/cur 2>/dev/null'

# IMAPS 993 手工读回（2 EXISTS = 两封都在 INBOX）
docker compose exec -T rustmail sh -c '
  printf "a1 LOGIN tester Tester-Pass-2026\r\na2 SELECT INBOX\r\na3 SEARCH ALL\r\na4 LOGOUT\r\n" \
  | openssl s_client -quiet -connect 127.0.0.1:993 -servername mail.example.com 2>/dev/null \
  | grep -E "EXISTS|a2 OK|a3 OK|a4 OK"
'
```

协议细节与客户端兼容性见
[docs/getting-started/clients.md](../getting-started/clients.md) 与 `docs/protocols/smtp-core.md`。

### 9.3 常见问题

| 现象 | 可能原因 | 处理 |
|---|---|---|
| `docker compose up -d` 后 rustmail 反复重启/`unhealthy`，日志报 `未发现配置...未设置 RUSTMAIL_DOMAIN` | 没跑 init 且 `.env` 未设域名 | 设 `RUSTMAIL_DOMAIN` 或先 `docker compose run --rm rustmail init` |
| `rustmail` 反复重启；`目录不可写` / `Permission denied` | 用了 bind mount 但属主不是 999 | `sudo chown -R 999:999 data`；命名卷一般不会 |
| `docker compose up` 报端口被占用 | 宿主机已有 MTA/nginx 占 25/443 等 | 停掉冲突服务，或改 `ports` 映射（如 `2525:25`） |
| `docker compose up` 报 `sysctl` 相关错误 | Docker Engine 过旧不允许该 sysctl | 升级 Docker；或改用 `docker run --sysctl ...`/host 网络方案，见 [§11](#11) |
| `panel` 起不来/重启 | 证书缺失或 rustmail 未 healthy；nginx 配置/证书读不到 | `docker compose logs panel`；确认 `rustmail` healthy 且 `/etc/rustmail/tls/` 有证书；拥有者/权限 999/0600 |
| 浏览器打开面板证书告警 | 默认自签 | 仅测试接受；生产 `RUSTMAIL_TLS=existing` 导入可信证书 |
| `curl -k https://.../api/health` 502 | rustmail 未起/健康检查失败 | `docker compose logs rustmail`；`exec rustmail --check-config --check-paths` |
| 25 能收不能发 / 外发超时 | 云厂商封 25 出站 | 提交工单解封；用宿主机 `timeout 5 bash -c 'exec 3<>/dev/tcp/gmail-smtp-in.l.google.com/25'` 验证 |
| 客户端认证失败 | 密码错误/账号锁定/未用 TLS | 确认用 465/993 或 587 STARTTLS；查 `docker compose logs rustmail` 中认证失败行；`user passwd` 重置 |
| 面板 403（登录后写操作） | 反代 `Host`/`X-Forwarded-For` 被改 | 保持 `docker/nginx-panel.conf` 的 `Host $host` 与 `X-Forwarded-For $remote_addr` 覆盖写法 |
| `init` 报 `RUSTMAIL_TLS=existing，但找不到证书` | `docker/certs/` 为空或权限不可读 | 放 `fullchain.pem` + `privkey.pem`；属主/权限见 `docker/certs/README.md` |
| `docker compose exec rustmail user ...` 报找不到命令 | `exec` 不经过入口脚本 | 写完整二进制名：`docker compose exec rustmail rustmail user ...`，或改用 `docker compose run --rm rustmail user ...` |

更多系统级排错（证书、队列、内存水位、DNS）见 [troubleshooting.md](troubleshooting.md) 与
[firewall.md](firewall.md)。容器日志查看：

```bash
docker compose logs -f --tail=100 rustmail
docker compose logs -f --tail=100 panel
docker compose exec rustmail rustmail --check-config --check-paths
```

## 10. 镜像与 CI 发布

- 镜像：`ghcr.io/awin-g/rustmail`，多架构 `linux/amd64` + `linux/arm64`（buildx manifest）。
- 标签规则（`.github/workflows/docker.yml`）：
  - tag `v0.2.0` → `0.2.0`、`0.2`、`latest`、`sha-<短哈希>`；
  - `workflow_dispatch` 手工触发 → 默认构建 amd64 + arm64 并推送；分支构建打分支名 tag + `latest` + `sha-...`；
    可选只构 amd64、或关闭推送只验证构建。
- 触发：push tag `v*` 或手动 `workflow_dispatch`；权限 `GITHUB_TOKEN` + `packages: write`。
- arm64 通过 QEMU 用户态模拟构建（Rust release 编译约 20–40 分钟）；如遇超时/不稳定，
  手工触发时选 `linux/amd64`，或把 workflow 里 `PLATFORMS` 默认值改为 `linux/amd64`。
  本地 `docker build` 默认用本机架构（原生构建，不模拟）。
- 首次发布后到仓库 **Packages** 页面把 `rustmail` 包可见性设为 Public（否则 `docker compose pull`
  需要先 `docker login ghcr.io`）。

本地构建与检查：

```bash
docker build -t ghcr.io/awin-g/rustmail:local .
docker image ls ghcr.io/awin-g/rustmail
docker history ghcr.io/awin-g/rustmail:local | head
```

实测体积（2026-12，amd64）：`rustmail` 运行时镜像约 **128 MB**（`127,691,154` 字节，`docker image ls`
显示 `128MB`），其中 Debian 12 slim 基础约 75 MB、`rustmail` 二进制约 19 MB（已 strip）、
`ca-certificates`/`tini`/`curl`/`openssl`/`libcap2-bin` 约 20 MB；`panel` 用 `nginx:1.29-alpine`
约 62 MB。一次从零构建（不含拉基础镜像）在本机约 2–3 分钟（前端 `npm ci`+build 约 15 秒、
Rust release 编译约 1 分 40 秒、运行时 apt 约 20 秒）；重复构建复用 BuildKit cache 只需数秒。

构建细节：builder 阶段用 `rust:1.100-bookworm` + `node:24-bookworm-slim` 构建前端并
`cargo build --release --locked -p rustmail`（`CARGO_PROFILE_RELEASE_STRIP=symbols` 去掉符号）；
运行时 `debian:bookworm-slim`（glibc 2.36，与 builder 同发行版，**不需要** `deploy/build-for-prod.sh`
的 zig/glibc 2.31 交叉构建），只装 `ca-certificates`、`tini`、`curl`、`openssl`、`libcap2-bin`，
以 `rustmail`（uid/gid 999）运行，`tini` 作 PID 1。`.dockerignore` 排除 `target`、`web/node_modules`、
`web/dist`、`.env`、`docker/certs`、`*.pem` 等，证书/密钥不会进镜像。

## 11. 限制与已知问题

### 11.1 非 root 与低端口

- 容器进程以 `rustmail`（uid/gid 999）运行，不是 root。
- **25/465/587/993/995 是特权端口**。compose 用 `sysctls: net.ipv4.ip_unprivileged_port_start=0`
  把容器 netns 的非特权端口起点降到 0；这是本 compose 实际采用的机制（Docker 29.10.2 实测）。
- **只靠 `cap_add: NET_BIND_SERVICE` 不够**：Docker 不会把有效能力/ambient 能力给到 `USER` 非 root
  的进程（实测：`--cap-add NET_BIND_SERVICE` 下 `CapEff=0`，绑定 25 仍 `Permission denied`）。
- 镜像给二进制设置了文件能力 `CAP_NET_BIND_SERVICE`（`setcap`），但**带文件能力的二进制在
  `cap_drop: ALL` 下 execve 会直接 EPERM**（bounding set 缺该能力；实测 `Operation not permitted`）。
  因此 compose 的配置是四件套：
  `sysctls: ip_unprivileged_port_start=0`（实际放行低端口）+ `cap_drop: [ALL]` +
  `cap_add: [NET_BIND_SERVICE]`（只让 setcap 二进制能执行，bounding set 只保留这一项）+
  `no-new-privileges:true`（此时文件能力不生效，低端口完全由 sysctl 放行）。
- 不经过 compose 的 `docker run` 两种情况（都在本地实测过）：
  ```bash
  docker run --rm --sysctl net.ipv4.ip_unprivileged_port_start=0 ...   # 推荐：与 compose 一致
  # 或（sysctl 保持默认 1024，靠文件能力；实测进程 CapEff=0x400，5 个低端口均成功绑定）：
  docker run --rm --cap-add NET_BIND_SERVICE ...
  ```
  第二种方式需要 Docker 的默认 bounding set 含 `NET_BIND_SERVICE`（默认即包含；不要同时加
  `--cap-drop=ALL` 而不 `--cap-add`）。
- 若宿主机的 Docker 过旧、拒绝设置该 sysctl，`compose up` 会直接报错；请升级 Docker，
  或改用 `docker run --cap-add NET_BIND_SERVICE`（需自行处理 nginx 面板反代）。
- **rootless Docker 不在支持范围**：rootless 模式下端口映射（<1024）依赖 rootlesskit/host 的
  `ip_unprivileged_port_start`，容器内 sysctl 与低端口绑定在部分内核/rootlesskit 版本上不生效；
  且 uid 映射后文件属主 999 的行为不同。需要 rootless 时请自行验证，或改用一键安装脚本 /
  宿主机端口转发（`iptables`/`socat`）方案。本页未在 rootless 下实测。
- **已有宿主机 nginx**：本 compose 的 `panel` 依赖与 rustmail 共享 netns 才能访问
  `127.0.0.1:8443`；不能直接把 `panel` 接到宿主机 nginx。若坚持用宿主机 nginx 反代面板，
  需让 rustmail 以 `network_mode: host` 运行（此时 8443 是宿主机回环，低端口依赖镜像文件能力或
  宿主机 `net.ipv4.ip_unprivileged_port_start`；**不要**在 host netns 下设置该 sysctl，会改宿主机全局值），
  并自行处理 443/25 等端口；这种组合超出本 compose 默认配置。长期托管建议直接用
  [一键安装脚本](one-click.md)。

### 11.2 云厂商与网络

- **25 端口**：多数云厂商默认封 25（入站或出站，或两者）。需要提交工单解封；出站被封时外发全部失败，
  入站被封时外部邮件无法投递。只在宿主机安全组/防火墙放行 25 不够，云控制台安全组也要放行。
- 入站/出站 25 的验证与防火墙规则见 [firewall.md](firewall.md)；DNS/PTR 见 [dns.md](dns.md)。
- 容器默认只监听 IPv4（配置模板 `0.0.0.0`）；需要 IPv6 收发时自行修改配置为 `[::]` 并确保
  Docker 网络启用 IPv6、DNS 有 AAAA、PTR 正确。
- 时区：容器内时间取宿主机时钟（UTC 存储）；DKIM 签名与 TLS 校验依赖时钟准确，宿主机需开 NTP。

### 11.3 功能边界

- 模板默认 `[mailauth] enabled = true` + `spf_enforce = true`：入站 25 的 `MAIL FROM` 域 SPF `fail`
  会在 MAIL FROM 阶段回 `550 5.7.23`（RFC 7208 §8.4 / RFC 7372 §3）；测试时用空反向路径 `MAIL FROM:<>`
  或把 `spf_enforce` 改为 `false`（只记录）。587 提交端口要求邮件带合法 `From:` 头（缺失时
  `550 5.6.0`）。见 [§9.2](#92) 与 [mail-security.md](../protocols/mail-security.md)。
- 不内置 ACME：证书需在宿主机签发后放到 `docker/certs/`；自签证书仅测试。
- 不内置 MTA-STS/TLS-RPT 自动配置：`[mta_sts]` 默认关闭；启用后 nginx 已能发布策略文件，
  但 DNS 记录、证书 SAN 需要你自己配。
- 不内置 BYOD 审批 UI 之外的额外配置：`[byod]` 默认关闭；打开后按 [byod.md](byod.md) 使用。
- 不内置 `fail2ban`：容器部署没有 journald 集成；宿主机侧可基于 `docker logs` 或
  nginx 访问日志自建封禁，应用本身有登录限速与账号锁定（`[auth]`）。需要开箱即用的防爆破时
  一键安装脚本更合适。
- 邮件数据与账号都在卷里，`docker compose down -v` 会**永久删除**；升级/重启请用 `down`（不带 `-v`）。
- `RUSTMAIL_ADMIN_PASSWORD` 等环境变量会出现在 `docker inspect`；敏感值请用密码文件/secret。
- 面板与邮件端口共用同一张证书（见 [§7.1](#71-tls)）。
- 镜像内没有 `ss`、`nc`、`sqlite3`、`vim` 等调试工具；需要时用 `docker compose exec rustmail sh`
  或临时 `docker run --rm --volumes-from ...` 挂载排查。`/proc/net/tcp` 可查监听端口。
- 仅支持 `linux/amd64` 与 `linux/arm64`；其他架构需自行构建。
- `mem_limit: 256m` 是兜底（应用层 `[memory] hard_limit_mib=140`）；大邮件/高并发遇到 OOM 时
  调高 compose 的 `mem_limit` 并同步 `[memory]`，参考 [memory-budget](../architecture/memory-budget.md)。

## 12. 与一键安装脚本的取舍

| 维度 | 一键安装脚本（`deploy/install.sh`） | Docker compose（本页） |
|---|---|---|
| 适用场景 | 单台专用 VPS 长期托管 | 容器化部署、多实例、需要镜像版本回滚、开发/测试环境 |
| 宿主依赖 | systemd、bash/curl/openssl、可选 nginx/acme.sh/fail2ban | 仅 Docker Engine + Compose |
| 邮件端口 | 宿主机直接监听（非 root + `CAP_NET_BIND_SERVICE`） | 容器发布（非 root + sysctl 降特权端口起点） |
| TLS | 脚本引导 acme.sh / 已有 / 自签 | 自签或导入 `docker/certs/`；ACME 在宿主机签发后导入 |
| 面板 | 宿主机 nginx 反代 8443 | `panel`（nginx sidecar）反代 8443，对外 443 |
| 防爆破 | 可选安装 fail2ban | 不内置；依赖应用限速/宿主机日志方案 |
| 配置位置 | `/etc/rustmail/config.toml`（宿主机） | `rustmail-config` 卷（或 bind mount 到 `./data/etc`） |
| 升级 | 替换二进制 + restart | 换镜像 tag + `pull` + `up -d` |
| 备份 | 直接 rsync/tar 宿主机目录 | 打包命名卷（或改用 bind mount） |
| 首次体验 | 交互式 9 步，自动生成配置/DKIM/证书/DNS 清单 | `init`（或环境变量自动初始化）+ DNS 清单 |
| 已有宿主机 nginx/网站 | 可与面板共存（按 vhost 配置） | 默认占 443；改用 host 网络需自行调整（见 §11.1） |
| 与外发/入站 25 | 都需要云厂商放行 25 | 同左 |

选择建议：

- 只是在一台 VPS 上长期跑一个邮件域、希望少一层容器网络、要开箱即用的 acme.sh + fail2ban：
  用 [一键安装](one-click.md)。
- 想要镜像化交付、按 tag 快速升级/回滚、隔离依赖、或开发/测试多套实例：用本页的 compose。
- 两者都不要把 8443 暴露公网；都可以在宿主机上继续用 fail2ban/云防火墙加固。

## 相关阅读

- [部署总览](index.md)
- [系统要求](requirements.md)
- [配置参考](configuration.md)
- [证书与 TLS](tls.md)
- [反向代理与 MTA-STS](reverse-proxy.md)
- [DNS 记录](dns.md)
- [防火墙与防爆破](firewall.md)
- [备份与恢复](backup-restore.md)
- [升级与回滚](upgrade.md)
- [排错](troubleshooting.md)
- [一键安装（交互式脚本）](one-click.md)
- [客户端配置](../getting-started/clients.md)
- [架构总览](../architecture/overview.md)

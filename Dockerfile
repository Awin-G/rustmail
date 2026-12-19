# syntax=docker/dockerfile:1
#
# rustmail 官方容器镜像（多阶段构建）
#
# 阶段：
#   web     —— Node 构建管理面板前端，产物 web/dist 在编译期内嵌进二进制
#   builder —— Rust 1.100 构建 `rustmail`（与运行时同属 Debian 12/bookworm，普通 release 构建即可，
#              不需要 deploy/build-for-prod.sh 的 zig/glibc 2.31 交叉编译）
#   runtime —— debian:bookworm-slim，非 root（uid/gid 999）运行，仅保留运行时必需的少量工具
#
# 构建：
#   docker build -t rustmail:local .
# 单独 docker run（仅邮件端口；面板 443 由 docker-compose.yml 的 panel/nginx sidecar 提供；
# 低端口需要 sysctl 或文件能力，详见 docs/deployment/docker.md）：
#   docker run --rm --sysctl net.ipv4.ip_unprivileged_port_start=0 \
#     -p 25:25 -p 465:465 -p 587:587 -p 993:993 -p 995:995 \
#     -v rustmail-config:/etc/rustmail -v rustmail-data:/var/lib/rustmail \
#     -v rustmail-spool:/var/spool/rustmail -v rustmail-mail:/var/mail \
#     -e RUSTMAIL_DOMAIN=example.com rustmail:local

ARG RUST_VERSION=1.100
ARG NODE_VERSION=24
ARG DEBIAN_RELEASE=bookworm

# ---------------------------------------------------------------------------
# 1) 前端：web/dist（Vite 产物，被 crates/rustmail-web/build.rs 内嵌）
# ---------------------------------------------------------------------------
FROM node:${NODE_VERSION}-${DEBIAN_RELEASE}-slim AS web

WORKDIR /src/web

# 先只拷依赖清单，利用层缓存；package-lock.json 变化时才重新 npm ci
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund

COPY web/ ./
RUN npm run build \
    && test -f dist/index.html

# ---------------------------------------------------------------------------
# 2) Rust 构建：release 二进制（含内嵌前端）
# ---------------------------------------------------------------------------
FROM rust:${RUST_VERSION}-${DEBIAN_RELEASE} AS builder

# C 依赖：rusqlite（bundled SQLite）、mimalloc、aws-lc-sys 需要 C 编译器（基础镜像已带）
# 与 cmake / pkg-config。rust 官方镜像基于 buildpack-deps，gcc/make 已就绪。
RUN apt-get update \
    && apt-get install -y --no-install-recommends cmake pkg-config \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src

# 不复制 rust-toolchain.toml：镜像里固定装的就是 RUST_VERSION（1.100），避免 rustup 去下载 "stable"。
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY --from=web /src/web/dist ./web/dist

# BuildKit 缓存：cargo registry 与 target 在重复构建间复用（不进入最终镜像）。
# strip=symbols 减小二进制；语义与仓库 release profile 一致（lto=thin, codegen-units=1）。
ENV CARGO_PROFILE_RELEASE_STRIP=symbols \
    CARGO_INCREMENTAL=0 \
    CARGO_NET_RETRY=5
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/src/target,sharing=locked \
    mkdir -p /out \
    && cargo build --release --locked -p rustmail \
    && install -m 0755 target/release/rustmail /out/rustmail

# ---------------------------------------------------------------------------
# 3) 运行时：最小 Debian + 非 root rustmail
# ---------------------------------------------------------------------------
FROM debian:${DEBIAN_RELEASE}-slim AS runtime

ARG RUSTMAIL_VERSION=dev
ARG RUSTMAIL_UID=999
ARG RUSTMAIL_GID=999

LABEL org.opencontainers.image.title="rustmail" \
      org.opencontainers.image.description="单进程、内存可控的 Rust 邮件服务器：SMTP / IMAP / POP3 + 内嵌 Web 管理面板" \
      org.opencontainers.image.source="https://github.com/awin-g/rustmail" \
      org.opencontainers.image.url="https://github.com/awin-g/rustmail" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${RUSTMAIL_VERSION}"

# 运行时工具（刻意保持最少）：
#   ca-certificates  出站 TLS 校验证书链（SPF/DKIM/DMARC 的 DNS、出站投递）
#   tini             PID 1：转发信号 + 回收僵尸进程
#   curl             HEALTHCHECK（/api/health）
#   openssl         首次初始化：自签证书、DKIM 密钥、证书/密钥校验
#   libcap2-bin     构建期 setcap；运行时保留 getcap 便于排查能力（体积极小）
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        tini \
        curl \
        openssl \
        libcap2-bin \
    && rm -rf /var/lib/apt/lists/*

# 非 root 服务账号（固定 uid/gid，便于宿主机排查卷属主）
RUN groupadd --system --gid "${RUSTMAIL_GID}" rustmail \
    && useradd --system --uid "${RUSTMAIL_UID}" --gid rustmail \
        --home-dir /var/lib/rustmail --no-create-home --shell /usr/sbin/nologin rustmail \
    && install -d -o rustmail -g rustmail -m 0700 \
        /etc/rustmail /etc/rustmail/tls /etc/rustmail/dkim \
        /var/lib/rustmail /var/spool/rustmail \
    && install -d -o rustmail -g rustmail -m 0755 /var/mail

# 二进制 + 入口脚本 + 配置模板
COPY --from=builder /out/rustmail /usr/local/bin/rustmail
COPY docker/entrypoint.sh /usr/local/bin/rustmail-entrypoint
COPY docker/config.toml.tmpl /usr/local/share/rustmail/config.toml.tmpl
RUN chmod 0755 /usr/local/bin/rustmail-entrypoint \
    && chmod 0644 /usr/local/share/rustmail/config.toml.tmpl

# 低端口（25/465/587/993/995）的非 root 路径（两条都实测过）：
#   1) compose：`sysctls: net.ipv4.ip_unprivileged_port_start=0` 放行低端口；并 `cap_add: NET_BIND_SERVICE`
#      —— 二进制带文件能力时 bounding set 必须保留该能力，否则 execve 直接 EPERM（cap_drop: ALL 下实测）。
#   2) docker run：`--sysctl net.ipv4.ip_unprivileged_port_start=0`（推荐）或 `--cap-add NET_BIND_SERVICE`
#      —— 后者的文件能力对非 root 进程生效（实测 CapEff=0x400，5 个低端口均成功绑定）。
#   注意：Docker 的 `--cap-add` 本身不会把有效能力给到非 root 进程（CapEff=0），单靠它无法绑低端口。
RUN setcap cap_net_bind_service=+ep /usr/local/bin/rustmail

# 运行期环境：进程内硬/软内存上限由配置控制；限制 glibc arena 防止 argon2 工作集残留
ENV MALLOC_ARENA_MAX=2 \
    RUSTMAIL_LOG=info

USER rustmail

# 8443 是容器内回环上的管理 API（不对外发布）；443 由 docker-compose 的 panel（nginx）提供
EXPOSE 25 465 587 993 995 8443

# 配置（config.toml / tls / dkim）、数据（SQLite、MTA-STS）、出站队列、Maildir
VOLUME ["/etc/rustmail", "/var/lib/rustmail", "/var/spool/rustmail", "/var/mail"]

# 健康检查：直接打回环管理 API；绑定 127.0.0.1:8443，不依赖 nginx
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8443/api/health || exit 1

# tini 作为 PID 1；入口脚本默认 `serve`（必要时按环境变量自动初始化后 exec rustmail），
# 也支持 `init` / `user ...` / `rustmail ...` 等子命令（见 docker/entrypoint.sh）。
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/rustmail-entrypoint"]
CMD ["serve"]

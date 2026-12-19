# docker/certs —— 已有 TLS 证书的挂载点（可选）

`RUSTMAIL_TLS=existing` 时，`docker compose run --rm rustmail init` 会从这个目录导入证书，
复制到配置卷的 `/etc/rustmail/tls/`（邮件端口与 panel 共用同一张证书）：

| 文件 | 内容 | 建议权限 |
|---|---|---|
| `fullchain.pem` | 服务器证书 + 中间证书链（PEM） | `0644` |
| `privkey.pem` | 私钥（PEM；RSA / ECDSA 均可） | `0600`（属主需为容器内 uid/gid 999） |

**权限要点**：该目录以只读方式挂载进容器（`/run/rustmail-certs`），而容器进程是
非 root 的 `rustmail`（uid/gid 999）。宿主机上属主/权限必须让 uid 999 能读，否则 init 会报
`无法读取`/`Permission denied`。两种做法任选：

```bash
# 做法 A（推荐，私钥仍为 0600）：把属主改成容器 uid/gid 999
sudo chown 999:999 docker/certs/fullchain.pem docker/certs/privkey.pem
sudo chmod 0644 docker/certs/fullchain.pem
sudo chmod 0600 docker/certs/privkey.pem

# 做法 B（简单，但本机其他用户也能读私钥）：放开读权限
chmod 0644 docker/certs/fullchain.pem docker/certs/privkey.pem
```

如果不想改宿主机文件属主，也可以用 compose secrets/override 把证书挂到容器内其它路径，
并设置 `RUSTMAIL_TLS_CERT` / `RUSTMAIL_TLS_KEY` 指向它们（例如 `/run/secrets/...`），
`init` 同样会复制到配置卷。

证书更新流程：

```bash
# 1) 覆盖 docker/certs/{fullchain.pem,privkey.pem}。属主为 999:999 时普通用户 cp 会
#    Permission denied，请用 sudo cp（或 sudo rm 后放入新文件再 chown 999:999 / chmod）
sudo cp /path/to/new/fullchain.pem docker/certs/fullchain.pem
sudo cp /path/to/new/privkey.pem   docker/certs/privkey.pem
sudo chown 999:999 docker/certs/fullchain.pem docker/certs/privkey.pem
sudo chmod 0644 docker/certs/fullchain.pem
sudo chmod 0600 docker/certs/privkey.pem
# 2) 重新导入（幂等；已有配置/密钥/账号不动）
docker compose run --rm rustmail init
# 3) 重建两个容器使新证书生效（共享 netns 下不要用 `docker compose restart rustmail panel`：
#    panel 可能有 join 到正在重启的 rustmail netns 失败而退出）
docker compose up -d --force-recreate --wait
# 4) 验证服务端实际出示的证书
echo QUIT | openssl s_client -connect 127.0.0.1:993 -servername mail.example.com 2>/dev/null | openssl x509 -noout -subject -enddate
```

本目录下的 `*.pem` / `*.key` 已被 `.gitignore` 与 `.dockerignore` 排除：不会提交、也不会打进镜像。
`init` 还会校验证书与私钥是否匹配、是否过期、SAN 是否直接包含主机名（通配符证书只告警）。

# 第三方依赖与许可证

本文件记录 rustmail 的依赖许可证情况，供发布与合规检查使用。
**只统计第三方 crate**；rustmail 自身的 11 个 workspace crate 均为 MIT（见 `LICENSE`）。

## 结论

- `cargo deny check licenses` → **通过**（`deny.toml` 的 allow 列表内，无例外项）。
- 依赖图里**没有任何 copyleft（GPL/LGPL/AGPL/MPL）许可**，全部是宽松许可。
- 许可证最复杂的是 TLS/加密栈与 SQLite 绑定这三处，见下面「需要注意的项」。

## 许可证分布

统计命令：`cargo deny list`（目标 `x86_64-unknown-linux-gnu`，共 **243** 个依赖包；
`Cargo.lock` 里另有若干未进入该目标图的平台相关包，总计 320 条记录）。
同一个 crate 可能出现在多行（双许可，如 `Apache-2.0 OR MIT`）。

| 许可证 | crate 数 | 典型依赖 |
|---|---:|---|
| MIT | 214 | tokio、axum、hyper、serde、tracing、rusqlite、mimalloc |
| Apache-2.0 | 167 | rustls、hickory-resolver、regex、toml、aws-lc-rs |
| Unicode-3.0 | 19 | icu_* / yoke / zerovec（idna → URL 解析用） |
| ISC | 6 | rustls、rustls-webpki、untrusted、aws-lc-* |
| BSD-3-Clause | 5 | aws-lc-sys、curve25519-dalek、ed25519-dalek、matchit、subtle |
| Unlicense | 3 | aho-corasick、byteorder、memchr（同时是 MIT） |
| BSL-1.0 | 2 | ryu、xxhash-rust |
| MIT-0 | 2 | aws-lc-sys、dunce |
| Zlib | 2 | foldhash、tinyvec |
| BSD-2-Clause | 1 | zerocopy |
| CC0-1.0 | 1 | dunce |

允许列表（`deny.toml`）：

```
MIT  Apache-2.0  BSD-2-Clause  BSD-3-Clause  ISC  Unicode-3.0
Zlib  CC0-1.0  Unlicense  BSL-1.0
```

新增依赖若使用列表之外的许可证，`cargo deny check` 会让 CI 失败，需要在 `deny.toml`
里显式评估后再加。

## 需要注意的项

1. **aws-lc-rs / aws-lc-sys**（Apache-2.0 + ISC + BSD-3-Clause + MIT-0）：
   rustls 的默认加密后端，内含 BoringSSL 派生的 C 代码。分发二进制时需保留其许可证与
   上游 NOTICE（`cargo about` 或 `cargo deny` 可导出）。
2. **rusqlite / libsqlite3-sys**（MIT + SQLite 本身是 Public Domain）：
   存储层用 bundled SQLite；SQLite 无许可证文本强制要求，但建议在发布产物里注明版本。
3. **hickory-resolver**（MIT/Apache-2.0）：DNS 解析，SPF/DKIM/MTA-STS 校验依赖它。
4. **mimalloc**（MIT）：分配器；`mimalloc` crate 与 libmimalloc-sys 双许可 MIT。
5. **Unicode-3.0 组**：来自 IDN 处理（`idna` → `icu_*`），只用于域名归一化。

## 发布时要带的合规文件

源码发布（GitHub tag / 源码 tar.gz）自带 `LICENSE`，无需额外文件。

二进制发布（`rustmail-vX.Y.Z-x86_64-linux-gnu.tar.gz`，见 `RELEASING.md` §3）应包含：

- `LICENSE`（rustmail 自身 MIT）
- `DEPENDENCIES.md`（本文件）
- Apache-2.0 组件的许可证文本（至少 rustls、hickory、aws-lc-rs）；
  上游如带 `NOTICE` 也需一并保留

> 目前 release 工作流只打包 `LICENSE` + `CHANGELOG.md`。若要正式对外发布二进制，
> 建议在 `.github/workflows/release.yml` 的打包步骤里补 `DEPENDENCIES.md`
> 与一份 `THIRD-PARTY-LICENSES.md`（用 `cargo about generate` 或
> `cargo deny check licenses` 的输出整理）。

## 重新生成

```bash
cargo deny check licenses      # 只看是否通过
cargo deny list                # 按许可证分组列出 crate
cargo deny check               # 完整检查：licenses + advisories + bans + sources
```

CI 覆盖：`.github/workflows/ci.yml` 的 `deny` job（每个 PR）、
`.github/workflows/security.yml`（每周定时跑 advisories）。

## 这个 PR 做了什么

<!-- 一两句话说明动机与改动范围 -->

## 影响面

- [ ] 协议行为（SMTP / IMAP / POP3）
- [ ] 配置字段（新增 / 改默认值 / 改校验）
- [ ] 管理 API（端点、字段、错误码）
- [ ] 存储格式或索引
- [ ] 部署 / systemd / 脚本
- [ ] 仅文档

## 验证

<!-- 贴命令与结果摘要，例如 -->

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

- 协议改动：是否附裸 TCP 字节断言测试
- 存储/队列改动：是否跑过 `bash benches/crash_test.sh`
- 性能改动：`benches/run_all.sh` 前后同机对比数据
- 配置/API 改动：是否同步更新 `docs/deployment/configuration.md`、`docs/api/`、`docs/architecture/web-api.md`

## 兼容性

<!-- 是否会破坏现有部署：配置不兼容、数据格式变化、客户端行为变化 -->

## 清单

- [ ] 提交信息符合 Conventional Commits（`feat(scope): ...`）
- [ ] `make check` 通过（fmt / clippy / test / rustdoc）
- [ ] 未提交密钥、证书、用户数据、`web/dist` 产物
- [ ] 文档链接可解析（`node .github/scripts/check-links.mjs`），文档站可构建（`make docs`）
- [ ] 同意并遵守 [CODE_OF_CONDUCT.md](../CODE_OF_CONDUCT.md)

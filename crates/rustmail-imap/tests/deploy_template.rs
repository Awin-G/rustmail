//! 部署模板回归断言（安全审计 D-1）。
//!
//! nginx 模板若用 `$proxy_add_x_forwarded_for` 追加 XFF，应用对回环对端又信任
//! XFF **首项**（`rustmail-web/src/reqctx.rs`），外部请求自带的 XFF 就能成为首项，
//! 绕过 `/api/login` 的 (用户名, IP) 锁定并伪造审计 IP。
//!
//! 这里用 Rust 测试兜住 `deploy/nginx-web.conf`，保证 `cargo test --workspace`
//! 能发现模板回归；同一断言的可执行版本是 `deploy/check-web-config.sh`
//! （不依赖 cargo，可在发布前置步骤单独跑）。

use std::path::PathBuf;

fn nginx_template() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../deploy/nginx-web.conf")
}

/// 去掉整行注释与行尾 ` #...` 注释，只看生效指令。
fn active_lines(text: &str) -> Vec<&str> {
    text.lines()
        .filter_map(|line| {
            let trimmed = line.trim_start();
            if trimmed.starts_with('#') {
                return None;
            }
            let end = line.find(" #").unwrap_or(line.len());
            let active = &line[..end];
            if active.trim().is_empty() {
                None
            } else {
                Some(active)
            }
        })
        .collect()
}

#[test]
fn nginx_template_overrides_forwarded_for() {
    let path = nginx_template();
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("读取 {} 失败: {error}", path.display()));
    let active = active_lines(&text);

    assert!(
        active
            .iter()
            .any(|line| line.trim() == "proxy_set_header X-Forwarded-For $remote_addr;"),
        "deploy/nginx-web.conf 必须覆盖 X-Forwarded-For $remote_addr（审计 D-1）"
    );
    assert!(
        !active
            .iter()
            .any(|line| line.contains("$proxy_add_x_forwarded_for")),
        "deploy/nginx-web.conf 不得使用 $proxy_add_x_forwarded_for（会追加外部 XFF）"
    );
    assert!(
        active
            .iter()
            .any(|line| line.trim() == "proxy_set_header X-Real-IP $remote_addr;"),
        "deploy/nginx-web.conf 必须覆盖 X-Real-IP $remote_addr"
    );
    assert!(
        active
            .iter()
            .any(|line| line.trim() == "proxy_pass http://127.0.0.1:8443;"),
        "管理面板应反代到回环地址 127.0.0.1:8443"
    );
}

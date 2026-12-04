//! CLI 验收：`rustmail user login-name <list|add|remove> <主名> [新名]`。
//!
//! 用真实二进制 + 临时配置跑端到端流程（不 mock）：
//! 建账号 → add → list（主名排第一）→ 登录名生效 → remove → 地址失效；
//! 错误路径（超上限 / 重名 / 删主名 / 非法字符 / 主名不存在）必须退出码非 0
//! 且 stderr 信息明确。

use std::path::PathBuf;
use std::process::{Command, Output};

use rustmail_auth::{AuthOutcome, UserStore};
use rustmail_core::AuthConfig;

/// 真实二进制路径（cargo 为集成测试注入）。
const BIN: &str = env!("CARGO_BIN_EXE_rustmail");
const PASSWORD: &str = "test-password-123";

struct Fixture {
    /// 持有临时目录，Drop 时清理。
    _dir: tempfile::TempDir,
    root: PathBuf,
    config: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("创建临时目录");
        let root = dir.path().to_path_buf();
        let data_dir = root.join("data");
        let maildir = root.join("mail");
        let spool = root.join("spool");
        std::fs::create_dir_all(&data_dir).unwrap();
        let config = root.join("config.toml");
        std::fs::write(
            &config,
            format!(
                r#"[server]
hostname = "mail.example.test"
domains = ["example.test"]
data_dir = "{data}"
maildir_base = "{maildir}"
spool_dir = "{spool}"

[listen]
smtp = "127.0.0.1:2525"
submission = "127.0.0.1:2587"
submissions = "127.0.0.1:2465"
imaps = "127.0.0.1:2993"
pop3s = "127.0.0.1:2995"
admin = "127.0.0.1:28443"

[tls]
cert = "{root}/cert.pem"
key = "{root}/key.pem"
"#,
                data = data_dir.display(),
                maildir = maildir.display(),
                spool = spool.display(),
                root = root.display(),
            ),
        )
        .unwrap();
        Self {
            _dir: dir,
            root,
            config,
        }
    }

    fn db(&self) -> PathBuf {
        self.root.join("data").join("rustmail.db")
    }

    fn store(&self) -> UserStore {
        UserStore::open_with(self.db(), &AuthConfig::default()).expect("打开用户库")
    }

    fn create_user(&self, name: &str) {
        self.store().create_user(name, PASSWORD).expect("建账号");
    }

    /// 跑 `rustmail user login-name <args...> --config <临时配置>`。
    fn run(&self, args: &[&str]) -> Output {
        Command::new(BIN)
            .args(["user", "login-name"])
            .args(args)
            .arg("--config")
            .arg(&self.config)
            .output()
            .expect("运行 rustmail 二进制失败")
    }
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn assert_failed_with(output: &Output, needle: &str) {
    assert!(
        !output.status.success(),
        "命令应失败但退出码为 0；stdout={:?}",
        stdout(output)
    );
    let text = format!("{}{}", stderr(output), stdout(output));
    assert!(
        text.contains(needle),
        "错误信息应包含 {needle:?}，实际: {text:?}"
    );
}

#[test]
fn add_list_and_remove_round_trip() {
    let fixture = Fixture::new();
    fixture.create_user("alice");

    let out = fixture.run(&["add", "alice", "alice-alt"]);
    assert!(out.status.success(), "add 应成功: {}", stderr(&out));
    assert!(stdout(&out).contains("已添加登录名: alice-alt -> alice"));

    // 新名立刻能认证，且返回主名。
    assert_eq!(
        match fixture.store().authenticate("alice-alt", PASSWORD).unwrap() {
            AuthOutcome::Ok { username, .. } => username,
            other => panic!("登录名应能认证: {other:?}"),
        },
        "alice"
    );

    let out = fixture.run(&["list", "alice"]);
    assert!(out.status.success(), "list 应成功: {}", stderr(&out));
    let text = stdout(&out);
    let primary_at = text.find("1. alice").expect("主名应排第一");
    let login_at = text.find("2. alice-alt").expect("新增名应排第二");
    assert!(primary_at < login_at, "主名必须排第一: {text}");
    assert!(text.contains("主名（不可改不可删）"), "{text}");
    assert!(text.contains("新增名（可删）"), "{text}");

    let out = fixture.run(&["remove", "alice", "alice-alt"]);
    assert!(out.status.success(), "remove 应成功: {}", stderr(&out));
    assert!(stdout(&out).contains("已删除登录名: alice-alt"));

    // 删除后地址立即失效。
    assert!(matches!(
        fixture.store().authenticate("alice-alt", PASSWORD).unwrap(),
        AuthOutcome::BadCredentials
    ));
    let names = fixture.store().list_login_names("alice").unwrap();
    assert_eq!(names, vec!["alice".to_string()]);

    // 主名始终可用。
    assert!(matches!(
        fixture.store().authenticate("alice", PASSWORD).unwrap(),
        AuthOutcome::Ok { .. }
    ));
}

#[test]
fn adding_beyond_default_limit_fails() {
    let fixture = Fixture::new();
    fixture.create_user("alice");
    let out = fixture.run(&["add", "alice", "alice-alt"]);
    assert!(out.status.success(), "{}", stderr(&out));

    // 默认上限 2（含主名）：第二个新增名必须被拒绝。
    let out = fixture.run(&["add", "alice", "alice-alt2"]);
    assert_failed_with(&out, "上限");
}

#[test]
fn duplicate_login_name_fails() {
    let fixture = Fixture::new();
    fixture.create_user("alice");
    assert!(fixture.run(&["add", "alice", "alice-alt"]).status.success());
    let out = fixture.run(&["add", "alice", "alice-alt"]);
    assert_failed_with(&out, "登录名已存在");
}

#[test]
fn removing_primary_name_fails() {
    let fixture = Fixture::new();
    fixture.create_user("alice");
    let out = fixture.run(&["remove", "alice", "alice"]);
    assert_failed_with(&out, "主登录名不可删除");
    // 主名仍然在。
    assert_eq!(
        fixture.store().list_login_names("alice").unwrap(),
        vec!["alice".to_string()]
    );
}

#[test]
fn invalid_new_name_fails() {
    let fixture = Fixture::new();
    fixture.create_user("alice");
    for bad in ["Alice", "with space", "a@b"] {
        let out = fixture.run(&["add", "alice", bad]);
        assert_failed_with(&out, "登录名不合法");
    }
}

#[test]
fn unknown_primary_fails() {
    let fixture = Fixture::new();
    let out = fixture.run(&["add", "nobody", "nobody-alt"]);
    assert_failed_with(&out, "用户不存在");
    let out = fixture.run(&["list", "nobody"]);
    assert_failed_with(&out, "用户不存在");
    let out = fixture.run(&["remove", "nobody", "nobody-alt"]);
    assert_failed_with(&out, "用户不存在");
}

#[test]
fn unknown_login_name_subcommand_fails() {
    let fixture = Fixture::new();
    fixture.create_user("alice");
    let out = fixture.run(&["rename", "alice", "alice-alt"]);
    assert_failed_with(&out, "list / add / remove");
}

#[test]
fn missing_arguments_fail_with_usage() {
    let fixture = Fixture::new();
    fixture.create_user("alice");
    for args in [
        vec!["add", "alice"],
        vec!["list"],
        vec!["remove", "alice"],
        vec![],
    ] {
        let out = fixture.run(&args);
        assert_failed_with(&out, "用法: rustmail user login-name");
    }
}

#[test]
fn login_name_is_scoped_to_the_primary_account() {
    let fixture = Fixture::new();
    fixture.create_user("alice");
    fixture.create_user("bob");
    assert!(fixture.run(&["add", "bob", "bob-alt"]).status.success());
    // 拿 alice 的主名当参数删 bob 的登录名：应失败，且 bob 的登录名仍有效。
    let out = fixture.run(&["remove", "alice", "bob-alt"]);
    assert_failed_with(&out, "没有这个登录名");
    assert_eq!(
        fixture.store().resolve_login("bob-alt").unwrap(),
        Some("bob".to_string())
    );
}

#[test]
fn config_rejects_out_of_range_max_login_names() {
    let fixture = Fixture::new();
    fixture.create_user("alice");
    // 上限 11 超出 1..=10：配置校验必须拒绝启动（错误信息指名该字段）。
    let mut text = std::fs::read_to_string(&fixture.config).unwrap();
    text.push_str("\n[auth]\nmax_login_names = 11\n");
    std::fs::write(&fixture.config, text).unwrap();
    let out = fixture.run(&["list", "alice"]);
    assert_failed_with(&out, "max_login_names");

    // 0 同样非法。
    let text = std::fs::read_to_string(&fixture.config).unwrap();
    let text = text.replace("max_login_names = 11", "max_login_names = 0");
    std::fs::write(&fixture.config, text).unwrap();
    let out = fixture.run(&["list", "alice"]);
    assert_failed_with(&out, "max_login_names");
}

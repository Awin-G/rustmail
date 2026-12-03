//! CLI 验收：`rustmail user repair-mailboxes [--user <用户名>]`。
//!
//! 用真实二进制 + 临时配置跑端到端流程（不 mock）：
//! 导入账号（Maildir 已存在、无默认邮箱）→ 补建 → 幂等重跑 → `--user` 单用户 → 错误路径。

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use rustmail_auth::UserStore;
use rustmail_core::AuthConfig;

/// 真实二进制路径（cargo 为集成测试注入）。
const BIN: &str = env!("CARGO_BIN_EXE_rustmail");

const DEFAULTS: [&str; 5] = ["Sent", "Drafts", "Trash", "Junk", "Archive"];

struct Fixture {
    /// 持有临时目录，Drop 时清理。
    _dir: tempfile::TempDir,
    root: PathBuf,
    config: PathBuf,
    maildir: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("创建临时目录");
        let root = dir.path().to_path_buf();
        let data_dir = root.join("data");
        let maildir = root.join("mail");
        let spool = root.join("spool");
        fs::create_dir_all(&data_dir).unwrap();
        let config = root.join("config.toml");
        fs::write(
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
            maildir,
        }
    }

    /// 建账号（真实 `UserStore`，与生产 `user add` 同路径）。
    fn create_user(&self, name: &str) {
        let store = UserStore::open_with(
            self.root.join("data").join("rustmail.db"),
            &AuthConfig::default(),
        )
        .expect("打开用户库");
        store
            .create_user(name, "test-password-123")
            .expect("创建账号");
    }

    /// 模拟"旧库导入"：Maildir 根目录已存在（只有 INBOX 结构），没有默认邮箱。
    fn imported_layout(&self, name: &str) {
        let maildir = self.maildir.join(name).join("Maildir");
        for sub in ["cur", "new", "tmp"] {
            fs::create_dir_all(maildir.join(sub)).expect("创建导入账号 Maildir");
        }
    }

    fn user_maildir(&self, name: &str) -> PathBuf {
        self.maildir.join(name).join("Maildir")
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(BIN)
            .arg("user")
            .arg("repair-mailboxes")
            .args(args)
            .arg("--config")
            .arg(&self.config)
            .output()
            .expect("运行 rustmail CLI")
    }
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn assert_default_dirs_exist(maildir: &Path) {
    for name in DEFAULTS {
        for sub in ["cur", "new", "tmp"] {
            let dir = maildir.join(format!(".{name}")).join(sub);
            assert!(dir.is_dir(), "{} 应存在", dir.display());
        }
    }
}

// ---------------------------------------------------------------- 1. 补建 + 幂等

#[test]
fn repairs_imported_user_and_is_idempotent() {
    let fixture = Fixture::new();
    fixture.create_user("alice");
    fixture.imported_layout("alice");
    let maildir = fixture.user_maildir("alice");
    assert!(!maildir.join(".Junk").exists(), "夹具：导入账号不应有 Junk");

    let first = fixture.run(&[]);
    assert!(first.status.success(), "stderr: {}", stderr(&first));
    let text = stdout(&first);
    assert!(text.contains("用户 alice:"), "{text}");
    assert!(text.contains("+ Junk (\\Junk) 新建"), "{text}");
    assert!(text.contains("新建 5"), "{text}");
    assert_default_dirs_exist(&maildir);

    let second = fixture.run(&[]);
    assert!(second.status.success(), "stderr: {}", stderr(&second));
    let text = stdout(&second);
    assert!(text.contains("已存在，跳过"), "{text}");
    assert!(text.contains("新建 0，补属性 0，跳过 5"), "{text}");
}

// ---------------------------------------------------------------- 2. --user 单用户

#[test]
fn user_flag_repairs_only_that_account() {
    let fixture = Fixture::new();
    fixture.create_user("alice");
    fixture.create_user("bob");
    fixture.imported_layout("alice");
    fixture.imported_layout("bob");

    let output = fixture.run(&["--user", "alice"]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("用户 alice:"), "{text}");
    assert!(
        !text.contains("用户 bob:"),
        "--user 只应处理指定账号: {text}"
    );
    assert_default_dirs_exist(&fixture.user_maildir("alice"));
    assert!(
        !fixture.user_maildir("bob").join(".Junk").exists(),
        "未指定的账号不应被补建"
    );

    // 不带 --user 时处理全部账号。
    let all = fixture.run(&[]);
    assert!(all.status.success(), "stderr: {}", stderr(&all));
    let text = stdout(&all);
    assert!(
        text.contains("用户 alice:") && text.contains("用户 bob:"),
        "{text}"
    );
    assert_default_dirs_exist(&fixture.user_maildir("bob"));
}

// ---------------------------------------------------------------- 3. 错误路径

#[test]
fn unknown_user_and_unknown_argument_fail_clearly() {
    let fixture = Fixture::new();
    fixture.create_user("alice");
    fixture.imported_layout("alice");

    let missing = fixture.run(&["--user", "ghost"]);
    assert!(!missing.status.success(), "不存在的账号必须失败");
    assert!(
        stderr(&missing).contains("用户不存在: ghost"),
        "{}",
        stderr(&missing)
    );

    let unknown = fixture.run(&["--all"]);
    assert!(!unknown.status.success());
    assert!(
        stderr(&unknown).contains("未知参数: --all"),
        "{}",
        stderr(&unknown)
    );

    // 失败的调用不能留下半成品：alice 的默认邮箱仍未被创建。
    assert!(!fixture.user_maildir("alice").join(".Junk").exists());
}

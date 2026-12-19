use super::*;

const MINIMAL: &str = r#"
[server]
hostname = "mail.example.com"
domains = ["example.com", "mail.example.com"]
data_dir = "/var/lib/rustmail"
maildir_base = "/var/mail"
spool_dir = "/var/spool/rustmail"

[listen]
smtp = "0.0.0.0:25"
submission = "0.0.0.0:587"
submissions = "0.0.0.0:465"
imaps = "0.0.0.0:993"
pop3s = "0.0.0.0:995"
admin = "127.0.0.1:8443"

[tls]
cert = "/etc/rustmail/tls/fullchain.pem"
key = "/etc/rustmail/tls/privkey.pem"
"#;

#[test]
fn minimal_config_uses_defaults() {
    let c = Config::from_toml(MINIMAL).unwrap();
    assert_eq!(c.limits.max_message_size, 50 * 1024 * 1024);
    assert_eq!(c.memory.soft_limit_mib, 100);
    assert_eq!(c.queue.retry_intervals_secs.len(), 3);
    assert_eq!(c.server.domains.len(), 2);
}

#[test]
fn domains_are_normalized_and_deduped() {
    let text = MINIMAL.replace(
        r#"domains = ["example.com", "mail.example.com"]"#,
        r#"domains = ["Example.COM", "mail.example.com", "example.com."]"#,
    );
    let c = Config::from_toml(&text).unwrap();
    assert_eq!(c.server.domains, vec!["example.com", "mail.example.com"]);
}

#[test]
fn rejects_admin_on_public_addr() {
    let text = MINIMAL.replace(r#"admin = "127.0.0.1:8443""#, r#"admin = "0.0.0.0:8443""#);
    assert!(Config::from_toml(&text).is_err());
}

#[test]
fn rejects_memory_above_cap() {
    let text = format!("{MINIMAL}\n[memory]\nsoft_limit_mib = 100\nhard_limit_mib = 200\n");
    let err = Config::from_toml(&text).unwrap_err().to_string();
    assert!(err.contains("150"), "错误信息应提到 150MB 红线: {err}");
}

#[test]
fn rejects_soft_not_less_than_hard() {
    let text = format!("{MINIMAL}\n[memory]\nsoft_limit_mib = 140\nhard_limit_mib = 140\n");
    assert!(Config::from_toml(&text).is_err());
}

#[test]
fn rejects_oversize_message_limit() {
    let text = format!("{MINIMAL}\n[limits]\nmax_message_size = 200000000\n");
    assert!(Config::from_toml(&text).is_err());
}

#[test]
fn rejects_unsorted_retry() {
    let text = format!("{MINIMAL}\n[queue]\nretry_intervals_secs = [900, 300]\n");
    assert!(Config::from_toml(&text).is_err());
}

#[test]
fn mta_sts_validation() {
    let bad_mode = format!(
        "{MINIMAL}\n[mta_sts]\nenabled = true\nmx = [\"mail.example.com\"]\nmode = \"bogus\"\n"
    );
    assert!(Config::from_toml(&bad_mode).is_err());
    let no_mx = format!("{MINIMAL}\n[mta_sts]\nenabled = true\n");
    assert!(Config::from_toml(&no_mx).is_err());
    let good = format!(
        "{MINIMAL}\n[mta_sts]\nenabled = true\nmode = \"testing\"\nmx = [\"mail.example.com\"]\n"
    );
    let c = Config::from_toml(&good).unwrap();
    assert!(c.mta_sts.enabled);
    assert_eq!(c.mta_sts.mode, "testing");
}

#[test]
fn rejects_unknown_field() {
    let text = format!("{MINIMAL}\n[server]\nsurprise = 1\n");
    assert!(Config::from_toml(&text).is_err());
}

// ---- [mailauth]（SPF/DKIM/DMARC 接入的配置面）----

/// 临时密钥文件：用于满足"启用时密钥必须存在"的启动校验。
struct TempKey(std::path::PathBuf);

impl TempKey {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "rustmail-config-test-{}-{tag}.pem",
            std::process::id()
        ));
        std::fs::write(&path, b"not-a-real-key").unwrap();
        Self(path)
    }

    fn path(&self) -> String {
        self.0.display().to_string()
    }
}

impl Drop for TempKey {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn mailauth_section(key_line: &str) -> String {
    format!(
        "{MINIMAL}\n[mailauth]\nenabled = true\nspf_enforce = true\ndmarc_enforce = false\ndkim_verify = true\n[[mailauth.dkim_keys]]\n{key_line}\n"
    )
}

#[test]
fn mailauth_defaults_disabled_and_compatible() {
    let c = Config::from_toml(MINIMAL).unwrap();
    assert!(!c.mailauth.enabled, "缺省必须关闭以兼容现有部署");
    assert!(c.mailauth.spf_enforce);
    assert!(!c.mailauth.dmarc_enforce, "MVP 默认只记录 DMARC");
    assert!(c.mailauth.dkim_verify);
    assert!(c.mailauth.dkim_keys.is_empty());
}

#[test]
fn mailauth_parses_documented_example() {
    let key = TempKey::new("parsed");
    let text = mailauth_section(&format!(
        "domain = \"example.com\"\nselector = \"default\"\nprivate_key_path = \"{}\"",
        key.path()
    ));
    let c = Config::from_toml(&text).unwrap();
    assert!(c.mailauth.enabled);
    assert_eq!(c.mailauth.dkim_keys.len(), 1);
    assert_eq!(c.mailauth.dkim_keys[0].domain, "example.com");
    assert_eq!(c.mailauth.dkim_keys[0].selector, "default");
    assert_eq!(c.mailauth.dkim_keys[0].private_key_path, key.0);
}

#[test]
fn mailauth_normalizes_key_domain_and_selector() {
    let key = TempKey::new("normalize");
    let text = mailauth_section(&format!(
        "domain = \"Example.COM.\"\nselector = \"  default  \"\nprivate_key_path = \"{}\"",
        key.path()
    ));
    let c = Config::from_toml(&text).unwrap();
    assert_eq!(c.mailauth.dkim_keys[0].domain, "example.com");
    assert_eq!(c.mailauth.dkim_keys[0].selector, "default");
}

#[test]
fn mailauth_enabled_rejects_missing_key_file() {
    let text = mailauth_section(
        "domain = \"example.com\"\nselector = \"default\"\nprivate_key_path = \"/nonexistent/rustmail/dkim.pem\"",
    );
    let err = Config::from_toml(&text).unwrap_err().to_string();
    assert!(
        err.contains("私钥文件不存在"),
        "错误信息应指明缺失文件: {err}"
    );
}

#[test]
fn mailauth_disabled_ignores_missing_key_file() {
    let text = format!(
        "{MINIMAL}\n[mailauth]\nenabled = false\n[[mailauth.dkim_keys]]\ndomain = \"example.com\"\nselector = \"default\"\nprivate_key_path = \"/nonexistent/rustmail/dkim.pem\"\n"
    );
    let c = Config::from_toml(&text).expect("关闭时密钥不存在不得阻止启动");
    assert!(!c.mailauth.enabled);
}

#[test]
fn mailauth_rejects_unknown_signing_domain() {
    let key = TempKey::new("unknown-domain");
    let text = mailauth_section(&format!(
        "domain = \"example.org\"\nselector = \"default\"\nprivate_key_path = \"{}\"",
        key.path()
    ));
    let err = Config::from_toml(&text).unwrap_err().to_string();
    assert!(
        err.contains("server.domains"),
        "错误信息应指明域不在已知域内: {err}"
    );
}

#[test]
fn mailauth_rejects_empty_key_path_and_selector() {
    let key = TempKey::new("empty-path");
    let empty_path = mailauth_section(
        "domain = \"example.com\"\nselector = \"default\"\nprivate_key_path = \"\"",
    );
    assert!(Config::from_toml(&empty_path).is_err());
    let empty_selector = mailauth_section(&format!(
        "domain = \"example.com\"\nselector = \"\"\nprivate_key_path = \"{}\"",
        key.path()
    ));
    assert!(Config::from_toml(&empty_selector).is_err());
}

#[test]
fn mailauth_rejects_duplicate_domain_selector() {
    let key = TempKey::new("duplicate");
    let line = format!(
        "domain = \"example.com\"\nselector = \"default\"\nprivate_key_path = \"{}\"",
        key.path()
    );
    let text = format!(
        "{MINIMAL}\n[mailauth]\nenabled = true\n[[mailauth.dkim_keys]]\n{line}\n[[mailauth.dkim_keys]]\n{line}\n"
    );
    assert!(Config::from_toml(&text).is_err());
}

#[test]
fn mailauth_rejects_unknown_field() {
    let text = format!("{MINIMAL}\n[mailauth]\nenabled = true\nsurprise = 1\n");
    assert!(Config::from_toml(&text).is_err());
}

// ---- [notify]（入站拒收通知的配置面）----

#[test]
fn notify_defaults_are_enabled_and_bounded() {
    let c = Config::from_toml(MINIMAL).unwrap();
    assert!(c.notify.enabled, "缺省开启");
    assert_eq!(c.notify.max_per_hour, 10);
    assert_eq!(c.notify.cooldown_secs, 60);
    assert!(!c.notify.notify_admin, "缺省不打扰管理员");
    assert!(
        !c.notify.notify_temp_failures,
        "缺省不通知 4xx（避免与 DSN delayed 重复）"
    );
    assert_eq!(
        c.notify.admin_account, "postmaster",
        "兜底账号缺省必须是 postmaster（向后兼容）"
    );
}

#[test]
fn notify_parses_documented_section() {
    let text = format!(
        "{MINIMAL}\n[notify]\nenabled = true\nmax_per_hour = 0\ncooldown_secs = 0\nnotify_admin = true\nnotify_temp_failures = true\nadmin_account = \"Admin\"\n"
    );
    let c = Config::from_toml(&text).unwrap();
    assert!(c.notify.enabled);
    assert_eq!(c.notify.max_per_hour, 0, "0 = 不限");
    assert_eq!(c.notify.cooldown_secs, 0);
    assert!(c.notify.notify_admin);
    assert!(c.notify.notify_temp_failures);
    assert_eq!(
        c.notify.admin_account, "admin",
        "兜底账号按账号规范统一小写"
    );
}

#[test]
fn notify_admin_account_rejects_empty_too_long_and_invalid() {
    let empty = format!("{MINIMAL}\n[notify]\nadmin_account = \"\"\n");
    let err = Config::from_toml(&empty).unwrap_err().to_string();
    assert!(
        err.contains("notify.admin_account"),
        "错误要定位字段: {err}"
    );

    let too_long = format!(
        "{MINIMAL}\n[notify]\nadmin_account = \"{}\"\n",
        "a".repeat(65)
    );
    let err = Config::from_toml(&too_long).unwrap_err().to_string();
    assert!(err.contains("64"), "错误要说明字节上限: {err}");

    for invalid in ["ad min", "admin@example.com", "admin/ops", "运维"] {
        let text = format!("{MINIMAL}\n[notify]\nadmin_account = \"{invalid}\"\n");
        let err = Config::from_toml(&text)
            .expect_err(&format!("{invalid:?} 应被拒绝"))
            .to_string();
        assert!(
            err.contains("notify.admin_account"),
            "错误要定位字段: {err}"
        );
    }

    // 合法字符组合（字母/数字/._-）必须接受。
    let ok = format!("{MINIMAL}\n[notify]\nadmin_account = \"ops.team-1_a\"\n");
    let c = Config::from_toml(&ok).expect("合法账号名应通过");
    assert_eq!(c.notify.admin_account, "ops.team-1_a");
}

#[test]
fn notify_rejects_negative_values() {
    let negative = format!("{MINIMAL}\n[notify]\nmax_per_hour = -1\n");
    assert!(
        Config::from_toml(&negative).is_err(),
        "负数必须在反序列化阶段就被拒绝"
    );
    let negative_cooldown = format!("{MINIMAL}\n[notify]\ncooldown_secs = -30\n");
    assert!(Config::from_toml(&negative_cooldown).is_err());
}

#[test]
fn notify_rejects_out_of_range_values() {
    let rate = format!("{MINIMAL}\n[notify]\nmax_per_hour = 5000\n");
    let err = Config::from_toml(&rate).unwrap_err().to_string();
    assert!(
        err.contains("notify.max_per_hour"),
        "错误信息要定位到字段: {err}"
    );
    let cooldown = format!("{MINIMAL}\n[notify]\ncooldown_secs = 100000\n");
    let err = Config::from_toml(&cooldown).unwrap_err().to_string();
    assert!(
        err.contains("notify.cooldown_secs"),
        "错误信息要定位到字段: {err}"
    );
}

#[test]
fn notify_rejects_unknown_field() {
    let text = format!("{MINIMAL}\n[notify]\nenabled = true\nsurprise = 1\n");
    assert!(Config::from_toml(&text).is_err());
}

// ---- [auth]（锁定策略 / 密码历史）----

#[test]
fn auth_defaults_are_documented_values() {
    let c = Config::from_toml(MINIMAL).unwrap();
    assert_eq!(c.auth.password_history_len, DEFAULT_PASSWORD_HISTORY_LEN);
    assert_eq!(c.auth.password_history_len, 10);
    assert_eq!(c.auth.max_failed_attempts, DEFAULT_MAX_FAILED_ATTEMPTS);
    assert_eq!(c.auth.max_failed_attempts, 20);
    assert_eq!(c.auth.lockout_secs, DEFAULT_LOCKOUT_SECS);
    assert_eq!(c.auth.lockout_secs, 900);
    // 必须与 rustmail-auth 的默认值常量一致（那边有对应的一致性测试）。
    assert_eq!(DEFAULT_MAX_FAILED_ATTEMPTS, 20);
    assert_eq!(DEFAULT_LOCKOUT_SECS, 900);
}

#[test]
fn auth_parses_documented_section() {
    let text = format!(
        "{MINIMAL}\n[auth]\nargon2_memory_kib = 8192\nargon2_iterations = 1\nargon2_parallelism = 1\n\
         legacy_bcrypt = false\npassword_history_len = 3\nmax_failed_attempts = 5\nlockout_secs = 60\n"
    );
    let c = Config::from_toml(&text).unwrap();
    assert_eq!(c.auth.password_history_len, 3);
    assert_eq!(c.auth.max_failed_attempts, 5);
    assert_eq!(c.auth.lockout_secs, 60);
    assert!(!c.auth.legacy_bcrypt);
}

#[test]
fn auth_history_len_zero_disables_history() {
    let text = format!("{MINIMAL}\n[auth]\npassword_history_len = 0\n");
    let c = Config::from_toml(&text).unwrap();
    assert_eq!(c.auth.password_history_len, 0, "0 = 关闭密码历史，必须允许");
}

#[test]
fn auth_rejects_history_len_above_cap() {
    // 安全审计 A-2：上限从 1000 收紧到 20（比对次数另有 2 条的硬预算）。
    let at_cap = format!("{MINIMAL}\n[auth]\npassword_history_len = 20\n");
    let config = Config::from_toml(&at_cap).expect("20 是允许的上限");
    assert_eq!(config.auth.password_history_len, 20);

    let text = format!("{MINIMAL}\n[auth]\npassword_history_len = 21\n");
    let err = Config::from_toml(&text).unwrap_err().to_string();
    assert!(
        err.contains("password_history_len"),
        "错误要定位字段: {err}"
    );
}

#[test]
fn auth_rejects_out_of_range_lockout_policy() {
    for (key, value) in [
        ("max_failed_attempts", "0"),
        ("max_failed_attempts", "1001"),
        ("lockout_secs", "0"),
        ("lockout_secs", "2592001"),
    ] {
        let text = format!("{MINIMAL}\n[auth]\n{key} = {value}\n");
        let err = Config::from_toml(&text)
            .err()
            .unwrap_or_else(|| panic!("{key}={value} 应被拒绝"))
            .to_string();
        assert!(
            err.contains(&format!("auth.{key}")),
            "错误要定位到 auth.{key}: {err}"
        );
    }
}

#[test]
fn auth_rejects_negative_values() {
    for key in [
        "password_history_len",
        "max_failed_attempts",
        "lockout_secs",
    ] {
        let text = format!("{MINIMAL}\n[auth]\n{key} = -1\n");
        assert!(
            Config::from_toml(&text).is_err(),
            "{key} 负数必须在反序列化阶段被拒绝"
        );
    }
}

#[test]
fn auth_rejects_unknown_field() {
    let text = format!("{MINIMAL}\n[auth]\nsurprise = 1\n");
    assert!(Config::from_toml(&text).is_err());
}

// ---------------------------------------------------------------------------
// BYOD（自带域名）
// ---------------------------------------------------------------------------

#[test]
fn byod_defaults_to_disabled() {
    let c = Config::from_toml(MINIMAL).unwrap();
    assert!(!c.byod.enabled, "默认必须关闭（部署时显式打开）");
    assert_eq!(c.byod.max_domains_per_user, 1);
    assert_eq!(c.byod.verify_txt_prefix, "_rustmail-verify");
}

#[test]
fn byod_section_is_parsed() {
    let text = format!(
        "{MINIMAL}\n[byod]\nenabled = true\nmax_domains_per_user = 3\nverify_txt_prefix = \"_verify-x\"\n"
    );
    let c = Config::from_toml(&text).unwrap();
    assert!(c.byod.enabled);
    assert_eq!(c.byod.max_domains_per_user, 3);
    assert_eq!(c.byod.verify_txt_prefix, "_verify-x");
}

#[test]
fn byod_prefix_is_trimmed() {
    let text = format!("{MINIMAL}\n[byod]\nverify_txt_prefix = \"  _rustmail-verify  \"\n");
    let c = Config::from_toml(&text).unwrap();
    assert_eq!(c.byod.verify_txt_prefix, "_rustmail-verify");
}

#[test]
fn byod_rejects_out_of_range_values() {
    for (key, value) in [
        ("max_domains_per_user", "0"),
        ("max_domains_per_user", "11"),
        ("verify_txt_prefix", "\"\""),
        ("verify_txt_prefix", "\"has space\""),
        ("verify_txt_prefix", "\"dots.not.allowed\""),
    ] {
        let text = format!("{MINIMAL}\n[byod]\n{key} = {value}\n");
        let err = Config::from_toml(&text)
            .err()
            .unwrap_or_else(|| panic!("{key}={value} 应被拒绝"))
            .to_string();
        assert!(
            err.contains(&format!("byod.{key}")),
            "错误要定位到 byod.{key}: {err}"
        );
    }
}

#[test]
fn byod_rejects_unknown_field() {
    let text = format!("{MINIMAL}\n[byod]\nsurprise = 1\n");
    assert!(Config::from_toml(&text).is_err());
}

// ---- IMAP 外置字面量（spill）全局预算与目录（安全审计 B-2 接线） ----

#[test]
fn spill_defaults_to_data_dir_and_512_mib() {
    let c = Config::from_toml(MINIMAL).unwrap();
    assert_eq!(c.limits.spill_budget_mib, 512);
    assert_eq!(c.spill_budget_bytes(), 512 * 1024 * 1024);
    assert!(c.limits.spill_dir.is_none());
    assert_eq!(
        c.spill_dir(),
        c.server.data_dir.join("spill"),
        "未配置时落盘目录 = <data_dir>/spill（不与系统 /tmp 抢空间）"
    );
}

#[test]
fn spill_config_is_overridable() {
    let text = format!(
        "{MINIMAL}\n[limits]\nspill_budget_mib = 2048\nspill_dir = \"/srv/rustmail-spill\"\n"
    );
    let c = Config::from_toml(&text).unwrap();
    assert_eq!(c.spill_budget_bytes(), 2048 * 1024 * 1024);
    assert_eq!(
        c.spill_dir(),
        std::path::PathBuf::from("/srv/rustmail-spill")
    );
}

#[test]
fn rejects_bad_spill_budget_and_empty_dir() {
    for (key, value) in [
        ("spill_budget_mib", "0"),
        ("spill_budget_mib", "65537"),
        ("spill_dir", "\"\""),
    ] {
        let text = format!("{MINIMAL}\n[limits]\n{key} = {value}\n");
        let err = Config::from_toml(&text)
            .err()
            .unwrap_or_else(|| panic!("{key}={value} 应被拒绝"))
            .to_string();
        assert!(
            err.contains(&format!("limits.{key}")),
            "错误要定位到 limits.{key}: {err}"
        );
    }
}

// ---- 0.2 安全收口配置：per-IP 连接上限 / RCPT 探测窗口 / spool 磁盘上限 ----

#[test]
fn limits_02_security_defaults() {
    let c = Config::from_toml(MINIMAL).unwrap();
    assert_eq!(c.limits.max_connections_per_ip, 64);
    assert_eq!(c.limits.rcpt_probe_threshold, 10);
    assert_eq!(c.limits.rcpt_probe_window_secs, 300);
    assert_eq!(c.limits.max_spool_mib, 2048);
    assert_eq!(c.limits.max_connections, 2048);
}

#[test]
fn limits_02_security_overrides_parse() {
    let text = format!(
        "{MINIMAL}\n[limits]\nmax_connections = 100\nmax_connections_per_ip = 100\nrcpt_probe_threshold = 25\nrcpt_probe_window_secs = 60\nmax_spool_mib = 4096\n"
    );
    let c = Config::from_toml(&text).unwrap();
    assert_eq!(c.limits.max_connections_per_ip, 100);
    assert_eq!(c.limits.rcpt_probe_threshold, 25);
    assert_eq!(c.limits.rcpt_probe_window_secs, 60);
    assert_eq!(c.limits.max_spool_mib, 4096);
}

#[test]
fn limits_02_rejects_per_ip_zero_or_above_global() {
    let zero = format!("{MINIMAL}\n[limits]\nmax_connections_per_ip = 0\n");
    let err = Config::from_toml(&zero).unwrap_err().to_string();
    assert!(err.contains("limits.max_connections_per_ip"), "{err}");

    let above = format!("{MINIMAL}\n[limits]\nmax_connections = 32\nmax_connections_per_ip = 64\n");
    let err = Config::from_toml(&above).unwrap_err().to_string();
    assert!(err.contains("limits.max_connections_per_ip"), "{err}");

    let equal = format!("{MINIMAL}\n[limits]\nmax_connections = 32\nmax_connections_per_ip = 32\n");
    assert!(
        Config::from_toml(&equal).is_ok(),
        "等于 max_connections 合法"
    );
}

#[test]
fn limits_02_rejects_bad_rcpt_probe_threshold() {
    for value in ["0", "1001"] {
        let text = format!("{MINIMAL}\n[limits]\nrcpt_probe_threshold = {value}\n");
        let err = Config::from_toml(&text).unwrap_err().to_string();
        assert!(
            err.contains("limits.rcpt_probe_threshold"),
            "{value}: {err}"
        );
    }
    let ok = format!("{MINIMAL}\n[limits]\nrcpt_probe_threshold = 1000\n");
    assert!(Config::from_toml(&ok).is_ok());
}

#[test]
fn limits_02_rejects_bad_rcpt_probe_window() {
    for value in ["0", "86401"] {
        let text = format!("{MINIMAL}\n[limits]\nrcpt_probe_window_secs = {value}\n");
        let err = Config::from_toml(&text).unwrap_err().to_string();
        assert!(
            err.contains("limits.rcpt_probe_window_secs"),
            "{value}: {err}"
        );
    }
    let ok = format!("{MINIMAL}\n[limits]\nrcpt_probe_window_secs = 86400\n");
    assert!(Config::from_toml(&ok).is_ok());
}

#[test]
fn limits_02_rejects_bad_spool_limit() {
    for value in ["0", "65537"] {
        let text = format!("{MINIMAL}\n[limits]\nmax_spool_mib = {value}\n");
        let err = Config::from_toml(&text).unwrap_err().to_string();
        assert!(err.contains("limits.max_spool_mib"), "{value}: {err}");
    }
    let ok = format!("{MINIMAL}\n[limits]\nmax_spool_mib = 65536\n");
    assert!(Config::from_toml(&ok).is_ok());
}

// ---- 部署模板与 0.2 安全收口配置保持一致（安全审计 M-2/M-3/M-8）----

fn deploy_config_path(tag: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../deploy")
        .join(tag)
}

fn deploy_config(tag: &str) -> String {
    let path = deploy_config_path(tag);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("读取 {} 失败: {err}", path.display()))
}

#[test]
fn deploy_config_templates_carry_02_security_limits() {
    for (tag, defaults) in [
        (
            "config.example.toml",
            [
                ("max_connections_per_ip", "64"),
                ("rcpt_probe_threshold", "10"),
                ("rcpt_probe_window_secs", "300"),
                ("max_spool_mib", "2048"),
            ],
        ),
        (
            "production/config.toml",
            [
                ("max_connections_per_ip", "64"),
                ("rcpt_probe_threshold", "10"),
                ("rcpt_probe_window_secs", "300"),
                ("max_spool_mib", "2048"),
            ],
        ),
    ] {
        // 公开仓库的发布树不包含 deploy/production/（生产模板只存在于私有仓库），
        // 公开 CI 里跳过该模板的一致性检查；私有仓库中文件存在时照常校验。
        if tag.starts_with("production/") && !deploy_config_path(tag).exists() {
            continue;
        }
        let text = deploy_config(tag);
        for (key, value) in defaults {
            let expected = format!("{key} = {value}");
            assert!(
                text.lines()
                    .any(|line| line.trim_start().starts_with(&expected)),
                "deploy/{tag} 必须显式包含 `{expected}`（与默认值一致，避免模板漂移）"
            );
        }
    }
}

#[test]
fn deploy_example_config_parses_with_02_security_defaults() {
    let text = deploy_config("config.example.toml");
    let cfg = Config::from_toml(&text).expect("deploy/config.example.toml 必须能通过加载校验");
    assert_eq!(cfg.limits.max_connections_per_ip, 64);
    assert_eq!(cfg.limits.rcpt_probe_threshold, 10);
    assert_eq!(cfg.limits.rcpt_probe_window_secs, 300);
    assert_eq!(cfg.limits.max_spool_mib, 2048);
    assert!(cfg.limits.max_connections_per_ip <= cfg.limits.max_connections);
}

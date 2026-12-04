//! RFC 8461 MTA-STS 发布侧测试：策略文本字节、`id` 语义、TXT 记录建议、
//! `[mta_sts]` 配置解析与校验。
//!
//! 断言分两类：
//!
//! 1. **字节精确**：`render()` 的输出逐字节比对（CRLF、字段顺序、MX 顺序），因为这份文本
//!    会被原样写进 `/.well-known/mta-sts.txt` 并被所有对端解析；
//! 2. **语义**：`id` 随内容变化而变/不变则不变、禁用时返回 `None`、非法配置有类型化错误。

use rustmail_mailauth::mta_sts::{self, DEFAULT_MAX_AGE, MAX_AGE_MAX, MAX_AGE_MIN};
use rustmail_mailauth::{
    MtaStsConfig, MtaStsError, MtaStsMode, MtaStsPolicy, MtaStsSettings, StsVersion,
};

/// 仓库当前发布策略（`docs/protocols/mail-security.md` §5.3）。
const MX_PATTERNS: [&str; 2] = ["mail.example.com", "*.example.com"];

fn policy(mode: MtaStsMode, mx: &[&str], max_age: u32) -> MtaStsPolicy {
    MtaStsPolicy::new(
        mode,
        mx.iter().map(|pattern| pattern.to_string()).collect(),
        max_age,
    )
    .expect("测试策略应当合法")
}

fn enabled_config() -> MtaStsConfig {
    MtaStsConfig {
        enabled: true,
        mode: "enforce".to_string(),
        max_age: DEFAULT_MAX_AGE,
        rua: None,
        mx: MX_PATTERNS
            .iter()
            .map(|pattern| pattern.to_string())
            .collect(),
    }
}

// ---- 1. render()：字节精确 ----

#[test]
fn render_is_byte_exact_with_crlf_terminated_lines() {
    let policy = policy(MtaStsMode::Enforce, &MX_PATTERNS, DEFAULT_MAX_AGE);
    let expected = concat!(
        "version: STSv1\r\n",
        "mode: enforce\r\n",
        "mx: mail.example.com\r\n",
        "mx: *.example.com\r\n",
        "max_age: 604800\r\n",
    );
    assert_eq!(policy.render(), expected);
    assert_eq!(policy.render().as_bytes(), expected.as_bytes());

    // 每一行、包括最后一行，都以 CRLF 结尾；文本里不允许出现裸 LF/CR。
    let text = policy.render();
    assert!(text.ends_with("\r\n"), "策略文本必须以 CRLF 结尾");
    let without_crlf = text.replace("\r\n", "");
    assert!(!without_crlf.contains('\n'), "不允许裸 LF");
    assert!(!without_crlf.contains('\r'), "不允许裸 CR");
    assert!(!text.starts_with('\u{feff}'), "不允许 BOM");
}

#[test]
fn render_covers_all_three_modes() {
    for (mode, line) in [
        (MtaStsMode::Enforce, "mode: enforce\r\n"),
        (MtaStsMode::Testing, "mode: testing\r\n"),
        (MtaStsMode::None, "mode: none\r\n"),
    ] {
        let policy = policy(mode, &["mail.example.com"], DEFAULT_MAX_AGE);
        assert!(policy.render().contains(line), "缺少 {line:?}");
        assert_eq!(policy.mode(), mode);
    }
    // 三种模式渲染出的文本互不相同（否则 id 无法区分策略）。
    let enforce = policy(MtaStsMode::Enforce, &["mail.example.com"], DEFAULT_MAX_AGE).render();
    let testing = policy(MtaStsMode::Testing, &["mail.example.com"], DEFAULT_MAX_AGE).render();
    let none = policy(MtaStsMode::None, &["mail.example.com"], DEFAULT_MAX_AGE).render();
    assert_ne!(enforce, testing);
    assert_ne!(testing, none);
    assert_ne!(enforce, none);
}

#[test]
fn render_max_age_boundaries() {
    // RFC 8461 §3.2 允许 0（"非负整数"），发布侧下限在 settings 上检查。
    let zero = policy(MtaStsMode::Testing, &["mail.example.com"], 0);
    assert!(zero.render().ends_with("max_age: 0\r\n"));

    let max = policy(MtaStsMode::Enforce, &["mail.example.com"], MAX_AGE_MAX);
    assert!(
        max.render()
            .contains(&format!("\r\nmax_age: {MAX_AGE_MAX}\r\n"))
    );
    assert_eq!(max.max_age(), MAX_AGE_MAX);

    // 超过 RFC 上限：有类型错误，不会渲染出非法策略。
    let error = MtaStsPolicy::new(
        MtaStsMode::Enforce,
        vec!["mail.example.com".to_string()],
        MAX_AGE_MAX + 1,
    )
    .unwrap_err();
    assert_eq!(
        error,
        MtaStsError::MaxAgeTooLarge {
            value: MAX_AGE_MAX + 1,
            max: MAX_AGE_MAX,
        }
    );
}

#[test]
fn render_preserves_mx_order_across_calls() {
    let policy = policy(
        MtaStsMode::Enforce,
        &["b.example.org", "a.example.org"],
        DEFAULT_MAX_AGE,
    );
    assert_eq!(
        policy.render(),
        concat!(
            "version: STSv1\r\n",
            "mode: enforce\r\n",
            "mx: b.example.org\r\n",
            "mx: a.example.org\r\n",
            "max_age: 604800\r\n",
        )
    );
    assert_eq!(
        policy.render(),
        policy.render(),
        "同一策略必须渲染出相同字节"
    );
}

// ---- 2. 构造校验：mx / max_age ----

#[test]
fn new_rejects_empty_mx() {
    assert_eq!(
        MtaStsPolicy::new(MtaStsMode::Enforce, Vec::new(), DEFAULT_MAX_AGE),
        Err(MtaStsError::EmptyMx)
    );
}

#[test]
fn new_normalizes_mx_patterns_and_accepts_wildcard_prefix() {
    let policy = MtaStsPolicy::new(
        MtaStsMode::Enforce,
        vec![
            " MAIL.Example.COM. ".to_string(),
            "*.Example.com".to_string(),
        ],
        DEFAULT_MAX_AGE,
    )
    .expect("大小写/末尾点/首尾空白都应被规范化");
    assert_eq!(policy.mx(), ["mail.example.com", "*.example.com"]);
}

#[test]
fn new_rejects_invalid_mx_patterns() {
    let invalid_patterns = [
        "localhost",             // 单标签域
        "mail host.example.org", // 含空格
        "*",                     // 通配符不完整
        "*.",                    // 通配符后为空
        "*.example",             // 通配符后是单标签域
        "foo.*.example.org",     // 通配符不在最左
        "mäil.example.org",      // 非 ASCII（未做 A-label 转换）
        "",
    ];
    for pattern in invalid_patterns {
        let error = MtaStsPolicy::new(
            MtaStsMode::Enforce,
            vec![pattern.to_string()],
            DEFAULT_MAX_AGE,
        )
        .unwrap_err();
        assert!(
            matches!(error, MtaStsError::InvalidMx { index: 0, .. }),
            "{pattern:?} 应被拒绝，实际得到 {error:?}"
        );
    }

    // 超过 DNS presentation 长度上限 253。
    let long = format!("{}.example.org", "a".repeat(250));
    let error = MtaStsPolicy::new(MtaStsMode::Enforce, vec![long], DEFAULT_MAX_AGE).unwrap_err();
    assert!(matches!(error, MtaStsError::InvalidMx { .. }));
}

#[test]
fn new_rejects_duplicate_mx_after_normalization() {
    let error = MtaStsPolicy::new(
        MtaStsMode::Enforce,
        vec![
            "mail.example.com".to_string(),
            "MAIL.EXAMPLE.COM.".to_string(),
        ],
        DEFAULT_MAX_AGE,
    )
    .unwrap_err();
    assert_eq!(
        error,
        MtaStsError::DuplicateMx {
            pattern: "mail.example.com".to_string()
        }
    );
}

#[test]
fn new_rejects_too_many_mx_patterns() {
    let patterns: Vec<String> = (0..=mta_sts::MAX_MX_PATTERNS)
        .map(|index| format!("mx{index}.example.org"))
        .collect();
    let error = MtaStsPolicy::new(MtaStsMode::Enforce, patterns, DEFAULT_MAX_AGE).unwrap_err();
    assert_eq!(
        error,
        MtaStsError::TooManyMx {
            count: mta_sts::MAX_MX_PATTERNS + 1,
            max: mta_sts::MAX_MX_PATTERNS,
        }
    );
}

#[test]
fn version_is_fixed_to_stsv1() {
    assert_eq!(StsVersion::parse("STSv1"), Some(StsVersion::Stsv1));
    assert_eq!(StsVersion::parse("stsv1"), None, "版本串必须精确匹配");
    assert_eq!(StsVersion::parse("STSv2"), None);
    assert_eq!(StsVersion::Stsv1.as_str(), "STSv1");
    let policy = policy(MtaStsMode::Enforce, &["mail.example.com"], DEFAULT_MAX_AGE);
    assert_eq!(policy.version(), StsVersion::Stsv1);
}

// ---- 3. policy_id() ----

#[test]
fn policy_id_is_sha256_prefix_in_32_hex_chars() {
    let base = policy(MtaStsMode::Enforce, &MX_PATTERNS, DEFAULT_MAX_AGE);
    // 期望值由独立实现（python hashlib）对 render() 字节计算，防止"实现改了就一起改"。
    assert_eq!(base.policy_id(), "1286be29e71e0c9df86f61482309dd4d");
    assert_eq!(base.policy_id().len(), 32);
    assert!(
        base.policy_id()
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric()),
        "RFC 8461 §3.1 要求 id 只含 ALPHA/DIGIT"
    );
    assert_eq!(base.policy_id(), base.policy_id(), "id 必须确定");

    let testing = policy(MtaStsMode::Testing, &["mail.example.com"], 0);
    assert_eq!(testing.policy_id(), "3f14da45b54f13fdcd3d562ecd3ee8be");
}

#[test]
fn policy_id_changes_whenever_content_changes() {
    let base = policy(MtaStsMode::Enforce, &MX_PATTERNS, DEFAULT_MAX_AGE);
    let other_mode = policy(MtaStsMode::Testing, &MX_PATTERNS, DEFAULT_MAX_AGE);
    let other_age = policy(MtaStsMode::Enforce, &MX_PATTERNS, DEFAULT_MAX_AGE + 1);
    let other_mx = policy(
        MtaStsMode::Enforce,
        &["mail.example.com", "*.example.org"],
        DEFAULT_MAX_AGE,
    );
    let reordered = policy(
        MtaStsMode::Enforce,
        &["*.example.com", "mail.example.com"],
        DEFAULT_MAX_AGE,
    );

    let ids = [
        base.policy_id(),
        other_mode.policy_id(),
        other_age.policy_id(),
        other_mx.policy_id(),
        reordered.policy_id(),
    ];
    for (index, left) in ids.iter().enumerate() {
        for right in ids.iter().skip(index + 1) {
            assert_ne!(left, right, "策略内容变化必须导致 id 变化");
        }
    }

    // 内容相同 ⇒ id 相同（避免无意义地让对端缓存失效）。
    let same = policy(
        MtaStsMode::Enforce,
        &["MAIL.EXAMPLE.COM", "*.Example.com"],
        DEFAULT_MAX_AGE,
    );
    assert_eq!(same.policy_id(), base.policy_id());
}

// ---- 4. DNS 记录建议 ----

#[test]
fn mta_sts_txt_record_matches_rfc8461_format() {
    let policy = policy(MtaStsMode::Enforce, &MX_PATTERNS, DEFAULT_MAX_AGE);
    let record =
        mta_sts::mta_sts_txt_record("Example.COM.", &policy.policy_id()).expect("记录应合法");
    assert_eq!(
        record,
        "_mta-sts.example.com. IN TXT \"v=STSv1; id=1286be29e71e0c9df86f61482309dd4d\""
    );
}

#[test]
fn mta_sts_txt_record_rejects_invalid_policy_id() {
    let too_long = "a".repeat(33);
    let invalid_ids = ["", "abc-def", "abc_def", "id with space", too_long.as_str()];
    for policy_id in invalid_ids {
        let error = mta_sts::mta_sts_txt_record("example.com", policy_id).unwrap_err();
        assert!(
            matches!(error, MtaStsError::InvalidPolicyId(_)),
            "{policy_id:?} 应被拒绝为非法 id，实际得到 {error:?}"
        );
    }
    // 32 个字符正好在上限内。
    assert!(mta_sts::mta_sts_txt_record("example.com", &"a".repeat(32)).is_ok());
}

#[test]
fn mta_sts_txt_record_rejects_invalid_domain() {
    for domain in ["", "localhost", "bad domain", "foo..example.org"] {
        let error = mta_sts::mta_sts_txt_record(domain, "abc123").unwrap_err();
        assert!(
            matches!(error, MtaStsError::InvalidDomain(_)),
            "{domain:?} 应被拒绝为非法域名，实际得到 {error:?}"
        );
    }
}

#[test]
fn tls_rpt_record_matches_rfc8460_format() {
    assert_eq!(
        mta_sts::tls_rpt_record("example.com", "mailto:tlsrpt@example.com").unwrap(),
        "_smtp._tls.example.com. IN TXT \"v=TLSRPTv1; rua=mailto:tlsrpt@example.com\""
    );
    assert_eq!(
        mta_sts::tls_rpt_record("Example.COM.", "https://tlsrpt.example.org/v1/report").unwrap(),
        "_smtp._tls.example.com. IN TXT \"v=TLSRPTv1; rua=https://tlsrpt.example.org/v1/report\""
    );
}

#[test]
fn tls_rpt_record_rejects_invalid_rua() {
    let invalid = [
        "ftp://example.org/report", // 只允许 mailto/https（RFC 8460 §3）
        "mailto:",                  // 缺地址
        "mailto:@example.org",      // 缺 local part
        "https://",                 // 空 authority
        "tlsrpt@example.org",       // 没有 scheme
        "mailto:a@b mailto:c@d",    // 含空白
        "mailto:a@b,mailto:c@d",    // 逗号（单条记录只放一个 URI）
        "",
    ];
    for rua in invalid {
        let error = mta_sts::tls_rpt_record("example.com", rua).unwrap_err();
        assert!(
            matches!(error, MtaStsError::InvalidTlsRptUri(_)),
            "{rua:?} 应被拒绝，实际得到 {error:?}"
        );
    }
}

#[test]
fn policy_url_is_https_well_known() {
    assert_eq!(
        mta_sts::policy_url("Example.COM.").unwrap(),
        "https://mta-sts.example.com/.well-known/mta-sts.txt"
    );
    assert_eq!(
        mta_sts::POLICY_PATH,
        "/.well-known/mta-sts.txt",
        "RFC 8461 §3.2 固定路径"
    );
    assert!(matches!(
        mta_sts::policy_url("localhost").unwrap_err(),
        MtaStsError::InvalidDomain(_)
    ));
}

// ---- 5. [mta_sts] 配置：默认关闭、校验、发布产物 ----

#[test]
fn default_config_is_disabled_and_returns_none() {
    let config = MtaStsConfig::default();
    assert!(!config.enabled);
    assert_eq!(config.mode, "enforce");
    assert_eq!(config.max_age, DEFAULT_MAX_AGE);
    assert!(config.rua.is_none());
    assert!(config.mx.is_empty());

    let settings = MtaStsSettings::from_config(&config).expect("默认配置必须可用");
    assert!(!settings.is_enabled());
    assert!(settings.policy().is_none());
    assert!(settings.publication().is_none(), "禁用时必须返回 None");
    assert_eq!(settings, MtaStsSettings::disabled());
    assert_eq!(settings, MtaStsSettings::default());
}

#[test]
fn disabled_config_ignores_other_fields() {
    // 模板预置了错误字段也不得阻止启动（与 rustmail-core 的 [mailauth] 行为一致）。
    let config = MtaStsConfig {
        enabled: false,
        mode: "not-a-mode".to_string(),
        max_age: 1,
        rua: Some("not-a-uri".to_string()),
        mx: Vec::new(),
    };
    let settings = MtaStsSettings::from_config(&config).expect("禁用时不得校验其余字段");
    assert!(!settings.is_enabled());
    assert!(settings.publication().is_none());
    assert_eq!(settings.tls_rpt_record("example.com").unwrap(), None);
}

#[test]
fn enabled_config_produces_publication() {
    let settings = MtaStsSettings::from_config(&enabled_config()).expect("配置应合法");
    assert!(settings.is_enabled());
    let publication = settings.publication().expect("启用时必须产出策略");
    assert_eq!(publication.policy.mode(), MtaStsMode::Enforce);
    assert_eq!(publication.policy.max_age(), DEFAULT_MAX_AGE);
    assert_eq!(
        publication.policy.mx(),
        ["mail.example.com", "*.example.com"]
    );
    assert_eq!(
        publication.text,
        concat!(
            "version: STSv1\r\n",
            "mode: enforce\r\n",
            "mx: mail.example.com\r\n",
            "mx: *.example.com\r\n",
            "max_age: 604800\r\n",
        )
    );
    assert_eq!(publication.id, publication.policy.policy_id());
    assert_eq!(
        publication.txt_record("mail.example.com").unwrap(),
        format!(
            "_mta-sts.mail.example.com. IN TXT \"v=STSv1; id={}\"",
            publication.id
        )
    );
}

#[test]
fn settings_accepts_mode_case_insensitively() {
    for (raw, expected) in [
        ("ENFORCE", MtaStsMode::Enforce),
        ("Testing", MtaStsMode::Testing),
        ("none", MtaStsMode::None),
    ] {
        let config = MtaStsConfig {
            mode: raw.to_string(),
            ..enabled_config()
        };
        let settings = MtaStsSettings::from_config(&config).expect("mode 大小写不敏感");
        assert_eq!(settings.policy().unwrap().mode(), expected);
    }
}

#[test]
fn settings_rejects_invalid_mode() {
    let config = MtaStsConfig {
        mode: "paranoid".to_string(),
        ..enabled_config()
    };
    assert_eq!(
        MtaStsSettings::from_config(&config).unwrap_err(),
        MtaStsError::InvalidMode("paranoid".to_string())
    );
}

#[test]
fn settings_rejects_empty_mx_when_enabled() {
    let config = MtaStsConfig {
        mx: Vec::new(),
        ..enabled_config()
    };
    assert_eq!(
        MtaStsSettings::from_config(&config).unwrap_err(),
        MtaStsError::EmptyMx
    );
}

#[test]
fn settings_enforces_max_age_bounds() {
    let config = MtaStsConfig {
        max_age: MAX_AGE_MIN - 1,
        ..enabled_config()
    };
    assert_eq!(
        MtaStsSettings::from_config(&config).unwrap_err(),
        MtaStsError::MaxAgeTooSmall {
            value: MAX_AGE_MIN - 1,
            min: MAX_AGE_MIN,
        }
    );

    // 下界与 RFC 上限都接受。
    for max_age in [MAX_AGE_MIN, MAX_AGE_MAX] {
        let config = MtaStsConfig {
            max_age,
            ..enabled_config()
        };
        let settings = MtaStsSettings::from_config(&config).expect("边界值应合法");
        assert_eq!(settings.policy().unwrap().max_age(), max_age);
    }

    let config = MtaStsConfig {
        max_age: MAX_AGE_MAX + 1,
        ..enabled_config()
    };
    assert_eq!(
        MtaStsSettings::from_config(&config).unwrap_err(),
        MtaStsError::MaxAgeTooLarge {
            value: MAX_AGE_MAX + 1,
            max: MAX_AGE_MAX,
        }
    );
}

#[test]
fn settings_rejects_invalid_rua_when_enabled() {
    for rua in ["not-a-uri", ""] {
        let config = MtaStsConfig {
            rua: Some(rua.to_string()),
            ..enabled_config()
        };
        let error = MtaStsSettings::from_config(&config).unwrap_err();
        assert!(
            matches!(error, MtaStsError::InvalidTlsRptUri(_)),
            "rua {rua:?} 应被拒绝，实际得到 {error:?}"
        );
    }
}

#[test]
fn settings_tls_rpt_record_requires_rua() {
    let without_rua = MtaStsSettings::from_config(&enabled_config()).unwrap();
    assert_eq!(without_rua.tls_rpt_record("example.com").unwrap(), None);

    let config = MtaStsConfig {
        rua: Some("mailto:tlsrpt@example.com".to_string()),
        ..enabled_config()
    };
    let with_rua = MtaStsSettings::from_config(&config).unwrap();
    assert_eq!(
        with_rua.tls_rpt_record("example.com").unwrap(),
        Some(
            "_smtp._tls.example.com. IN TXT \"v=TLSRPTv1; rua=mailto:tlsrpt@example.com\""
                .to_string()
        )
    );
    // 非法域名仍然报错（记录建议 API 不吞错误）。
    assert!(with_rua.tls_rpt_record("localhost").is_err());
}

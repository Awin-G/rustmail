//! 规则模型 / 字符串映射 / 校验闸门测试。

mod common;

use rustmail_filters::rule::{
    Action, ActionKind, CaseSensitivity, Condition, Field, MAX_NAME_CHARS, MAX_PATTERN_BYTES,
    MAX_PRIORITY, MAX_VALUE_BYTES, Op, Rule, RuleError,
};

fn valid_rule() -> Rule {
    common::rule(
        "f_1",
        "alice",
        10,
        "subject",
        "contains",
        "spam",
        "move:Junk",
    )
}

#[test]
fn field_parse_covers_all_kinds() {
    assert_eq!(Field::parse("from").unwrap(), Field::From);
    assert_eq!(Field::parse("to").unwrap(), Field::To);
    assert_eq!(Field::parse("subject").unwrap(), Field::Subject);
    assert_eq!(Field::parse("body").unwrap(), Field::Body);
    assert_eq!(Field::parse("size").unwrap(), Field::Size);
    assert_eq!(
        Field::parse("attachment-name").unwrap(),
        Field::AttachmentName
    );
    assert_eq!(
        Field::parse("attachment_name").unwrap(),
        Field::AttachmentName
    );
    assert_eq!(
        Field::parse("header:X-Spam").unwrap(),
        Field::Header("x-spam".to_string())
    );
    assert_eq!(Field::parse("header:X-Spam").unwrap().kind(), "header");
    assert_eq!(
        Field::parse("header:X-Spam").unwrap().describe(),
        "header:x-spam"
    );
    assert_eq!(Field::parse("size").unwrap().kind(), "size");
}

#[test]
fn field_parse_rejects_plain_header_and_unknown() {
    assert!(matches!(
        Field::parse("header").unwrap_err(),
        RuleError::InvalidHeaderName(_)
    ));
    assert!(matches!(
        Field::parse("nonsense").unwrap_err(),
        RuleError::UnknownField(_)
    ));
    assert!(matches!(
        Field::parse("header:bad name").unwrap_err(),
        RuleError::InvalidHeaderName(_)
    ));
    assert!(matches!(
        Field::parse("header:a:b").unwrap_err(),
        RuleError::InvalidHeaderName(_)
    ));
}

#[test]
fn op_parse_accepts_web_api_aliases() {
    assert_eq!(Op::parse("contains").unwrap(), Op::Contains);
    assert_eq!(Op::parse("equals").unwrap(), Op::Equals);
    assert_eq!(Op::parse("starts_with").unwrap(), Op::Prefix);
    assert_eq!(Op::parse("prefix").unwrap(), Op::Prefix);
    assert_eq!(Op::parse("suffix").unwrap(), Op::Suffix);
    assert_eq!(Op::parse("regex").unwrap(), Op::Regex);
    assert_eq!(Op::parse("matches-glob").unwrap(), Op::MatchesGlob);
    assert_eq!(Op::parse("glob").unwrap(), Op::MatchesGlob);
    assert_eq!(Op::parse("gt").unwrap(), Op::Gt);
    assert_eq!(Op::parse("lt").unwrap(), Op::Lt);
    assert_eq!(Op::parse("ge").unwrap(), Op::Ge);
    assert_eq!(Op::parse("le").unwrap(), Op::Le);
    assert!(matches!(
        Op::parse("nope").unwrap_err(),
        RuleError::UnknownOp(_)
    ));
}

#[test]
fn op_roundtrip_and_properties() {
    for op in [
        Op::Contains,
        Op::Equals,
        Op::Prefix,
        Op::Suffix,
        Op::Regex,
        Op::MatchesGlob,
        Op::Gt,
        Op::Lt,
        Op::Ge,
        Op::Le,
    ] {
        assert_eq!(Op::parse(op.as_str()).unwrap(), op);
        assert_eq!(op.to_string(), op.as_str());
    }
    assert!(Op::Gt.is_numeric());
    assert!(!Op::Contains.is_numeric());
    assert!(Op::Regex.is_pattern());
    assert!(Op::MatchesGlob.is_pattern());
    assert!(!Op::Contains.is_pattern());
}

#[test]
fn action_parse_all_forms() {
    assert_eq!(
        Action::parse("move:Junk").unwrap(),
        Action::Move("Junk".to_string())
    );
    assert_eq!(
        Action::parse("copy:Archive").unwrap(),
        Action::Copy("Archive".to_string())
    );
    assert_eq!(Action::parse("mark-read").unwrap(), Action::MarkRead);
    assert_eq!(
        Action::parse("add-flag:\\Flagged").unwrap(),
        Action::AddFlag("\\Flagged".to_string())
    );
    assert_eq!(Action::parse("discard").unwrap(), Action::Discard);
    assert_eq!(
        Action::parse("forward:ops@example.org").unwrap(),
        Action::Forward("ops@example.org".to_string())
    );
    assert_eq!(
        Action::parse("redirect:ops@example.org").unwrap(),
        Action::Redirect("ops@example.org".to_string())
    );
    assert_eq!(Action::parse("keep").unwrap(), Action::Keep);
    assert_eq!(
        Action::parse("  move: Junk ").unwrap(),
        Action::Move("Junk".into())
    );
}

#[test]
fn action_parse_rejects_missing_target() {
    for raw in ["move", "copy", "add-flag", "forward", "redirect"] {
        assert!(
            matches!(Action::parse(raw).unwrap_err(), RuleError::MissingTarget(_)),
            "{raw} 应当缺少 target"
        );
    }
}

#[test]
fn action_parse_rejects_unexpected_target() {
    for raw in ["mark-read:Junk", "discard:Junk", "keep:Junk"] {
        assert!(matches!(
            Action::parse(raw).unwrap_err(),
            RuleError::UnexpectedTarget(_)
        ));
    }
    assert!(matches!(
        Action::parse("bogus").unwrap_err(),
        RuleError::UnknownAction(_)
    ));
}

#[test]
fn action_from_admin_maps_web_api_actions() {
    assert_eq!(
        Action::from_admin("move", Some("Junk")).unwrap(),
        Action::Move("Junk".to_string())
    );
    assert_eq!(
        Action::from_admin("tag", Some("\\Flagged")).unwrap(),
        Action::AddFlag("\\Flagged".to_string())
    );
    assert_eq!(
        Action::from_admin("forward", Some("ops@example.org")).unwrap(),
        Action::Forward("ops@example.org".to_string())
    );
    assert_eq!(
        Action::from_admin("discard", None).unwrap(),
        Action::Discard
    );
    // 管理库 schema 里 move 的 target 为空 → 坏规则
    assert!(matches!(
        Action::from_admin("move", None).unwrap_err(),
        RuleError::MissingTarget(_)
    ));
    assert!(matches!(
        Action::from_admin("nope", None).unwrap_err(),
        RuleError::UnknownAction(_)
    ));
    // 扩展动作也能从行里映射
    assert_eq!(
        Action::from_admin("copy", Some("Archive")).unwrap(),
        Action::Copy("Archive".to_string())
    );
}

#[test]
fn action_kind_and_display_roundtrip() {
    for raw in [
        "move:Junk",
        "copy:Archive",
        "mark-read",
        "add-flag:\\Seen",
        "discard",
        "forward:ops@example.org",
        "redirect:ops@example.org",
        "keep",
    ] {
        let action = Action::parse(raw).unwrap();
        let rendered = action.to_string();
        assert_eq!(Action::parse(&rendered).unwrap(), action, "roundtrip {raw}");
        assert_eq!(
            ActionKind::parse(action.kind().as_str()),
            Some(action.kind())
        );
    }
    assert!(Action::parse("discard").unwrap().is_terminal());
    assert!(Action::parse("redirect:a@b.c").unwrap().is_terminal());
    assert!(!Action::parse("forward:a@b.c").unwrap().is_terminal());
    assert!(Action::parse("forward:a@b.c").unwrap().is_forwarding());
    assert!(!Action::parse("keep").unwrap().is_forwarding());
}

#[test]
fn case_sensitivity_defaults_to_insensitive() {
    assert_eq!(
        Condition::new(Field::Subject, Op::Contains, "x").case,
        CaseSensitivity::Insensitive
    );
    assert!(CaseSensitivity::default().is_insensitive());
    assert_eq!(
        CaseSensitivity::parse(""),
        Some(CaseSensitivity::Insensitive)
    );
    assert_eq!(
        CaseSensitivity::parse("SENSITIVE"),
        Some(CaseSensitivity::Sensitive)
    );
    assert_eq!(CaseSensitivity::parse("nope"), None);
    assert_eq!(CaseSensitivity::Sensitive.as_str(), "sensitive");
}

#[test]
fn condition_value_limits() {
    let long_text = "a".repeat(MAX_VALUE_BYTES + 1);
    let err = Condition::new(Field::Subject, Op::Contains, long_text)
        .validate()
        .unwrap_err();
    assert!(matches!(err, RuleError::ValueTooLong { .. }));

    // 模式类操作符放宽到 1024
    let long_pattern = "a".repeat(MAX_PATTERN_BYTES + 1);
    let err = Condition::new(Field::Subject, Op::Regex, long_pattern)
        .validate()
        .unwrap_err();
    assert!(matches!(err, RuleError::ValueTooLong { .. }));

    // 1024 的正则模式本身合法（编译期再由 limits 决定）
    let ok_pattern = "a".repeat(MAX_PATTERN_BYTES);
    assert!(
        Condition::new(Field::Subject, Op::Regex, ok_pattern)
            .validate()
            .is_ok()
    );
}

#[test]
fn condition_rejects_empty_and_control_characters() {
    assert!(matches!(
        Condition::new(Field::Subject, Op::Contains, "")
            .validate()
            .unwrap_err(),
        RuleError::EmptyValue
    ));
    assert!(matches!(
        Condition::new(Field::Subject, Op::Contains, "a\u{7}b")
            .validate()
            .unwrap_err(),
        RuleError::ControlCharacter
    ));
}

#[test]
fn condition_field_op_compatibility() {
    // size 只接受数值比较 + equals
    assert!(
        Condition::new(Field::Size, Op::Gt, "1024")
            .validate()
            .is_ok()
    );
    assert!(
        Condition::new(Field::Size, Op::Equals, "1024")
            .validate()
            .is_ok()
    );
    assert!(matches!(
        Condition::new(Field::Size, Op::Contains, "1024")
            .validate()
            .unwrap_err(),
        RuleError::OpFieldMismatch { .. }
    ));
    assert!(matches!(
        Condition::new(Field::Size, Op::Gt, "not-a-number")
            .validate()
            .unwrap_err(),
        RuleError::InvalidSize(_)
    ));
    // 文本字段不接受数值比较
    assert!(matches!(
        Condition::new(Field::Subject, Op::Gt, "10")
            .validate()
            .unwrap_err(),
        RuleError::OpFieldMismatch { .. }
    ));
    // body 不接受 glob
    assert!(matches!(
        Condition::new(Field::Body, Op::MatchesGlob, "*.pdf")
            .validate()
            .unwrap_err(),
        RuleError::OpFieldMismatch { .. }
    ));
    // body 接受 regex / contains / prefix / equals / suffix
    for op in [Op::Contains, Op::Regex, Op::Prefix, Op::Equals, Op::Suffix] {
        assert!(Condition::new(Field::Body, op, "x").validate().is_ok());
    }
}

#[test]
fn rule_validate_rejects_bad_identity_and_priority() {
    let mut rule = valid_rule();
    rule.id = String::new();
    assert!(matches!(
        rule.validate().unwrap_err(),
        RuleError::InvalidId(_)
    ));

    let mut rule = valid_rule();
    rule.user = String::new();
    assert!(matches!(
        rule.validate().unwrap_err(),
        RuleError::InvalidUser(_)
    ));

    let mut rule = valid_rule();
    rule.name = "n".repeat(MAX_NAME_CHARS + 1);
    assert!(matches!(
        rule.validate().unwrap_err(),
        RuleError::InvalidName(_)
    ));

    let mut rule = valid_rule();
    rule.name = String::new();
    assert!(matches!(
        rule.validate().unwrap_err(),
        RuleError::InvalidName(_)
    ));

    let mut rule = valid_rule();
    rule.priority = MAX_PRIORITY + 1;
    assert!(matches!(
        rule.validate().unwrap_err(),
        RuleError::InvalidPriority(_)
    ));

    // 边界值合法
    let mut rule = valid_rule();
    rule.priority = MAX_PRIORITY;
    assert!(rule.validate().is_ok());
}

#[test]
fn rule_new_defaults_and_builders() {
    let rule = valid_rule();
    assert!(rule.enabled);
    assert_eq!(rule.name, "f_1");
    assert_eq!(rule.priority, 10);
    let rule = rule.with_name("反垃圾").with_enabled(false);
    assert_eq!(rule.name, "反垃圾");
    assert!(!rule.enabled);
    assert!(rule.validate().is_ok());
}

#[test]
fn mailbox_validation() {
    use rustmail_filters::rule::validate_mailbox;
    assert!(validate_mailbox("Junk").is_ok());
    assert!(validate_mailbox("Archive.2026").is_ok());
    for bad in ["", "Junk/Sub", ".Hidden", "Junk..Sub", "a\\b", "bad\nname"] {
        assert!(validate_mailbox(bad).is_err(), "{bad:?} 应当非法");
    }
    assert!(validate_mailbox(&"a".repeat(300)).is_err());
}

#[test]
fn flag_validation() {
    use rustmail_filters::rule::validate_flag;
    for ok in [
        "\\Seen",
        "\\flagged",
        "\\Draft",
        "$Junk",
        "custom_flag",
        "a.b+c",
    ] {
        assert!(validate_flag(ok).is_ok(), "{ok:?} 应当合法");
    }
    for bad in [
        "",
        "\\Bogus",
        "with space",
        "paren(",
        "star*",
        &"x".repeat(70),
    ] {
        assert!(validate_flag(bad).is_err(), "{bad:?} 应当非法");
    }
}

#[test]
fn address_validation() {
    use rustmail_filters::rule::validate_address;
    for ok in [
        "ops@example.org",
        "a.b+c@mail.example.org",
        "user@localhost",
    ] {
        assert!(validate_address(ok).is_ok(), "{ok:?} 应当合法");
    }
    for bad in [
        "",
        "no-at-sign",
        "@example.org",
        "user@",
        "user@@example.org",
        "user@example..org",
        ".user@example.org",
        "user @example.org",
        "a b@example.org",
        "user@example.org\n",
        "<user@example.org>",
    ] {
        assert!(validate_address(bad).is_err(), "{bad:?} 应当非法");
    }
}

#[test]
fn rule_validate_covers_action_targets() {
    let mut rule = valid_rule();
    rule.action = Action::Move("a/b".to_string());
    assert!(matches!(
        rule.validate().unwrap_err(),
        RuleError::InvalidMailbox(_)
    ));

    let mut rule = valid_rule();
    rule.action = Action::AddFlag("\\Bogus".to_string());
    assert!(matches!(
        rule.validate().unwrap_err(),
        RuleError::InvalidFlag(_)
    ));

    let mut rule = valid_rule();
    rule.action = Action::Forward("nope".to_string());
    assert!(matches!(
        rule.validate().unwrap_err(),
        RuleError::InvalidAddress(_)
    ));

    let mut rule = valid_rule();
    rule.condition = Condition::new(Field::Size, Op::Gt, "oops");
    assert!(matches!(
        rule.validate().unwrap_err(),
        RuleError::InvalidSize(_)
    ));
}

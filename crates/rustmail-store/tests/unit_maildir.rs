//! 文件名解析 / 邮箱名规范化的单元级验收（原 `maildir.rs` 内嵌测试，拆分以满足
//! 单文件 ≤900 行纪律）。

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustmail_store::Flags;
use rustmail_store::maildir::{
    FilenameContext, canonical_filename, mailbox_disk_name, mailbox_name_from_disk,
    normalize_mailbox_name, parse_filename, validate_user, with_flags,
};

fn at(secs: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(secs)
}

#[test]
fn canonical_name_is_parseable() {
    let ctx = FilenameContext {
        host: "mail.example".to_string(),
        pid: 42,
        now: at(1_700_000_000),
        seq: 3,
    };
    let name = canonical_filename(7, 123, Flags::SEEN | Flags::FLAGGED, &ctx, false);
    assert!(name.starts_with("7.1700000000.M0P42Q3.mail.example,S=123:2,"));
    let parsed = parse_filename(&name);
    assert_eq!(parsed.uid, Some(7));
    assert_eq!(parsed.size, Some(123));
    assert_eq!(parsed.flags, Flags::SEEN | Flags::FLAGGED);
    assert!(parsed.has_info);
    assert_eq!(parsed.canonical_uid(), Some(7));
}

#[test]
fn new_file_has_no_info_but_is_canonical() {
    let ctx = FilenameContext {
        host: "mail.example".to_string(),
        pid: 1,
        now: at(1_700_000_000),
        seq: 1,
    };
    let name = canonical_filename(9, 5, Flags::SEEN, &ctx, true);
    assert!(!name.contains(":2,"));
    let parsed = parse_filename(&name);
    assert_eq!(parsed.canonical_uid(), Some(9));
    assert!(!parsed.has_info);
    assert_eq!(parsed.flags, Flags::empty());
}

#[test]
fn external_names_are_not_canonical() {
    // Python stdlib Maildir 风格：首段是 Unix 秒，不是本系统 UID。
    let cur = parse_filename("1700000000.M123P4.mail.example:2,S");
    assert!(cur.canonical_uid().is_none(), "外部文件名不能恢复 UID");
    assert_eq!(cur.flags, Flags::SEEN);
    assert!(cur.has_info);

    let new = parse_filename("1700000000.M123P4.mail.example");
    assert!(new.canonical_uid().is_none());
    assert!(!new.has_info);
}

#[test]
fn flag_rewrite_only_touches_info() {
    let ctx = FilenameContext {
        host: "h".to_string(),
        pid: 1,
        now: at(1_700_000_000),
        seq: 2,
    };
    let name = canonical_filename(3, 10, Flags::empty(), &ctx, false);
    let seen = with_flags(&name, Flags::SEEN, false);
    assert_eq!(seen, format!("{}:2,S", name.trim_end_matches(":2,")));
    let unflag = with_flags(&seen, Flags::empty(), false);
    assert!(unflag.ends_with(":2,"));
    assert_eq!(parse_filename(&unflag).size, Some(10));
    assert_eq!(
        with_flags(&unflag, Flags::SEEN, true),
        &unflag[..unflag.len() - 3]
    );
}

#[test]
fn mailbox_names_are_normalized() {
    assert_eq!(normalize_mailbox_name("inbox").unwrap(), "INBOX");
    assert_eq!(normalize_mailbox_name("INBOX/Sent").unwrap(), "Sent");
    assert_eq!(normalize_mailbox_name("Foo/Bar").unwrap(), "Foo/Bar");
    for bad in [
        "", "..", "../etc", "/abs", "a//b", "a/", ".hidden", "a.b", "a:b", "a*b", "a%b", "a\\b",
    ] {
        assert!(normalize_mailbox_name(bad).is_err(), "{bad:?} 应被拒绝");
    }
}

#[test]
fn user_names_are_validated() {
    assert!(validate_user("alice").is_ok());
    assert!(validate_user("user.name").is_ok());
    for bad in ["", ".", "..", "../etc", "a/b", "a b", ".hidden"] {
        assert!(validate_user(bad).is_err(), "{bad:?} 应被拒绝");
    }
}

#[test]
fn disk_name_roundtrip() {
    assert_eq!(mailbox_disk_name("INBOX"), "");
    assert_eq!(mailbox_disk_name("Foo/Bar"), ".Foo.Bar");
    assert_eq!(
        mailbox_name_from_disk(".Foo.Bar").as_deref(),
        Some("Foo/Bar")
    );
    assert_eq!(mailbox_name_from_disk(".Sent").as_deref(), Some("Sent"));
    assert!(mailbox_name_from_disk("cur").is_none());
    assert!(mailbox_name_from_disk(".foo.").is_none());
}

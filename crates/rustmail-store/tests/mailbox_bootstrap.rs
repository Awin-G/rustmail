//! 导入账号默认邮箱补建验收：`Store::ensure_default_mailboxes` /
//! `StoreRegistry::ensure_default_mailboxes`。
//!
//! 背景（2026-12-02）：从旧库**导入**的账号只搬了邮件，没走 `create_user` 的初始化
//! 路径，因此缺 `Sent/Drafts/Trash/Junk/Archive`，客户端看不到"已发送/垃圾箱"，
//! `\Junk` 特殊用途也失效。补建必须**幂等**且**绝不改动已有邮件/UID/UIDVALIDITY**。
//!
//! 对应 `docs/architecture/storage.md` §2.1。

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use rustmail_store::{
    DEFAULT_MAILBOXES, DefaultMailboxOutcome, Flags, INBOX, Store, StoreError, StoreOptions,
    StoreRegistry,
};

const DEFAULTS: [&str; 5] = ["Sent", "Drafts", "Trash", "Junk", "Archive"];

// ---------------------------------------------------------------- 夹具

/// 模拟"旧库导入"的账号：Maildir 根目录（含 `cur/new/tmp`）已存在，但没有默认邮箱。
///
/// `Store::open` 只在根目录**不存在**时初始化默认邮箱，因此这里先手工造目录，
/// 打开后状态与导入账号一致。
fn imported_user(base: &Path) -> Store {
    let maildir = base.join("alice").join("Maildir");
    for sub in ["cur", "new", "tmp"] {
        fs::create_dir_all(maildir.join(sub)).expect("创建导入账号的 Maildir");
    }
    let store = Store::open(base, "alice").expect("打开导入账号");
    assert!(
        store.index().mailbox_by_name("Junk").unwrap().is_none(),
        "导入账号不应有默认邮箱（夹具前提）"
    );
    store
}

fn mailbox_meta(store: &Store, name: &str) -> rustmail_store::MailboxMeta {
    store
        .index()
        .mailbox_by_name(name)
        .unwrap()
        .unwrap_or_else(|| panic!("邮箱 {name} 应存在"))
}

fn message_count(store: &Store, mailbox: &str) -> u32 {
    store.status(mailbox).unwrap().1.messages
}

fn mailbox_names(store: &Store) -> Vec<String> {
    store
        .index()
        .mailboxes()
        .unwrap()
        .into_iter()
        .map(|meta| meta.name)
        .collect()
}

fn inbox_files(store: &Store) -> Vec<String> {
    let paths = store.mailbox_paths(INBOX).unwrap();
    let mut names = Vec::new();
    for dir in [paths.cur, paths.new] {
        for entry in fs::read_dir(dir).unwrap() {
            names.push(entry.unwrap().file_name().to_string_lossy().into_owned());
        }
    }
    names.sort();
    names
}

// ---------------------------------------------------------------- 1. 新用户回归

#[test]
fn fresh_user_still_gets_all_default_mailboxes() {
    let (_dir, store) = common::temp_store();
    assert!(store.index().mailbox_by_name(INBOX).unwrap().is_some());
    for (name, special_use) in DEFAULT_MAILBOXES {
        let meta = mailbox_meta(&store, name);
        assert_eq!(
            meta.special_use.as_deref(),
            Some(*special_use),
            "{name} 的 SPECIAL-USE 必须初始化"
        );
        let paths = store.mailbox_paths(name).unwrap();
        for dir in [paths.cur, paths.new, paths.tmp] {
            assert!(dir.is_dir(), "{} 应存在", dir.display());
        }
    }
}

// ---------------------------------------------------------------- 2. 导入账号补建

#[test]
fn imported_user_is_repaired_and_inbox_untouched() {
    let dir = tempfile::tempdir().unwrap();
    let store = imported_user(dir.path());
    for seed in 0..3u8 {
        store.append(INBOX, &common::payload(96, seed)).unwrap();
    }
    let before_count = message_count(&store, INBOX);
    let before_meta = mailbox_meta(&store, INBOX);
    let before_files = inbox_files(&store);
    assert_eq!(before_count, 3);

    let report = store.ensure_default_mailboxes().expect("补建默认邮箱");

    assert_eq!(report.created().count(), DEFAULTS.len(), "{report:?}");
    for name in DEFAULTS {
        let meta = mailbox_meta(&store, name);
        assert!(
            meta.special_use.is_some(),
            "{name} 补建后必须有 SPECIAL-USE"
        );
    }
    assert_eq!(
        message_count(&store, INBOX),
        before_count,
        "INBOX 邮件数不能变"
    );
    assert_eq!(inbox_files(&store), before_files, "INBOX 文件名/内容不能动");
    let after_meta = mailbox_meta(&store, INBOX);
    assert_eq!(after_meta.uidvalidity, before_meta.uidvalidity);
    assert_eq!(after_meta.uidnext, before_meta.uidnext);
}

// ---------------------------------------------------------------- 3. 幂等

#[test]
fn repair_is_idempotent() {
    let dir = tempfile::tempdir().unwrap();
    let store = imported_user(dir.path());
    store.append(INBOX, &common::payload(64, 1)).unwrap();

    let first = store.ensure_default_mailboxes().unwrap();
    assert_eq!(first.created().count(), DEFAULTS.len());
    let names_after_first = mailbox_names(&store);
    let count_after_first = message_count(&store, INBOX);

    let second = store.ensure_default_mailboxes().expect("重复调用不能报错");
    assert!(second.is_noop(), "第二次调用应全部已存在: {second:?}");
    assert_eq!(second.created().count(), 0);
    assert_eq!(second.existing().count(), DEFAULTS.len());
    assert_eq!(mailbox_names(&store), names_after_first, "不能重复建邮箱");
    assert_eq!(message_count(&store, INBOX), count_after_first);
}

// ---------------------------------------------------------------- 4. 手工同名邮箱

#[test]
fn existing_manual_junk_is_not_overwritten() {
    let dir = tempfile::tempdir().unwrap();
    let store = imported_user(dir.path());
    store.create_mailbox("Junk", None).unwrap();
    store.append("Junk", &common::payload(80, 7)).unwrap();
    let before = mailbox_meta(&store, "Junk");
    assert!(before.special_use.is_none());

    let report = store.ensure_default_mailboxes().unwrap();

    let after = mailbox_meta(&store, "Junk");
    assert_eq!(after.id, before.id, "邮箱行不能被重建");
    assert_eq!(after.uidvalidity, before.uidvalidity, "UIDVALIDITY 不能变");
    assert_eq!(after.uidnext, before.uidnext, "UIDNEXT 不能变");
    assert_eq!(message_count(&store, "Junk"), 1, "已有邮件不能丢");
    assert_eq!(
        after.special_use.as_deref(),
        Some("\\Junk"),
        "缺属性时只补 SPECIAL-USE"
    );
    let junk = report
        .entries
        .iter()
        .find(|entry| entry.name == "Junk")
        .unwrap();
    assert_eq!(junk.outcome, DefaultMailboxOutcome::SpecialUseFilled);
}

#[test]
fn existing_special_use_is_never_overwritten() {
    let dir = tempfile::tempdir().unwrap();
    let store = imported_user(dir.path());
    store.create_mailbox("Archive", Some("\\All")).unwrap();

    store.ensure_default_mailboxes().unwrap();

    let meta = mailbox_meta(&store, "Archive");
    assert_eq!(
        meta.special_use.as_deref(),
        Some("\\All"),
        "已有属性（\\All）不能被默认值覆盖"
    );
}

// ---------------------------------------------------------------- 5. UID 稳定性

#[test]
fn repair_preserves_uidvalidity_and_uidnext() {
    let dir = tempfile::tempdir().unwrap();
    let store = imported_user(dir.path());
    let stored = store.append(INBOX, &common::payload(100, 2)).unwrap();
    let before = mailbox_meta(&store, INBOX);
    assert_eq!(before.uidnext, stored.uid + 1);

    store.ensure_default_mailboxes().unwrap();

    let after = mailbox_meta(&store, INBOX);
    assert_eq!(after.uidvalidity, before.uidvalidity);
    assert_eq!(after.uidnext, before.uidnext);
    for name in DEFAULTS {
        let meta = mailbox_meta(&store, name);
        assert_eq!(meta.uidnext, 1, "新补建的空邮箱 UIDNEXT 从 1 开始");
        // 每个邮箱独立 UIDVALIDITY（创建时刻派生），只要求非 0 且不因补建而重置 INBOX。
        assert_ne!(meta.uidvalidity, 0);
    }

    // 补建后继续投递：UID 必须接着分配，不能回到 1。
    let next = store.append(INBOX, &common::payload(100, 3)).unwrap();
    assert_eq!(next.uid, stored.uid + 1, "UID 序列不能被补建打断");
}

// ---------------------------------------------------------------- 6. 报告内容

#[test]
fn report_marks_created_and_skipped() {
    let dir = tempfile::tempdir().unwrap();
    let store = imported_user(dir.path());
    store.create_mailbox("Sent", Some("\\Sent")).unwrap();

    let report = store.ensure_default_mailboxes().unwrap();
    assert_eq!(report.user, "alice");
    assert_eq!(report.entries.len(), DEFAULTS.len());
    let outcome = |name: &str| {
        report
            .entries
            .iter()
            .find(|entry| entry.name == name)
            .unwrap()
            .outcome
    };
    assert_eq!(outcome("Sent"), DefaultMailboxOutcome::Existing);
    for name in ["Drafts", "Trash", "Junk", "Archive"] {
        assert_eq!(outcome(name), DefaultMailboxOutcome::Created);
    }
    assert_eq!(report.created().count(), 4);
    assert_eq!(report.existing().count(), 1);
    assert!(!report.is_noop());
}

// ---------------------------------------------------------------- 7. 目录与权限

#[test]
fn repair_creates_maildir_directories_with_0700() {
    let dir = tempfile::tempdir().unwrap();
    let store = imported_user(dir.path());
    store.ensure_default_mailboxes().unwrap();

    for name in DEFAULTS {
        let paths = store.mailbox_paths(name).unwrap();
        for path in [&paths.root, &paths.cur, &paths.new, &paths.tmp] {
            assert!(path.is_dir(), "{} 应为目录", path.display());
            let mode = fs::metadata(path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "{} 权限应为 0700", path.display());
        }
    }
}

#[test]
fn disk_only_default_mailbox_is_adopted_without_touching_mail() {
    let dir = tempfile::tempdir().unwrap();
    let store = imported_user(dir.path());
    // 外部工具已经建过 .Junk 目录并塞了一封邮件，但索引里没有它。
    let junk = store.mailbox_paths("Junk").unwrap();
    for sub in [&junk.cur, &junk.new, &junk.tmp] {
        fs::create_dir_all(sub).unwrap();
    }
    let existing = junk.cur.join("1.1700000000.M1P1Q1.host,S=4:2,");
    fs::write(&existing, b"mail").unwrap();

    let report = store.ensure_default_mailboxes().unwrap();

    assert_eq!(
        mailbox_meta(&store, "Junk").special_use.as_deref(),
        Some("\\Junk")
    );
    assert!(
        report
            .entries
            .iter()
            .any(|entry| entry.name == "Junk" && entry.outcome == DefaultMailboxOutcome::Created),
        "缺索引行应报告 Created"
    );
    assert!(existing.exists(), "已有邮件文件不能被补建清理");
}

// ---------------------------------------------------------------- 8. 失败要明确

#[test]
fn repair_reports_clear_error_when_mailbox_path_is_blocked() {
    let dir = tempfile::tempdir().unwrap();
    let store = imported_user(dir.path());
    // 用普通文件占住 `.Junk`，`mkdir` 会失败。
    let blocked = dir.path().join("alice").join("Maildir").join(".Junk");
    fs::write(&blocked, b"not a mailbox").unwrap();

    let error = store.ensure_default_mailboxes().unwrap_err();
    match &error {
        StoreError::Io { path, .. } => {
            assert!(
                path.to_string_lossy().contains(".Junk"),
                "错误必须带出错路径: {error}"
            );
        }
        other => panic!("应为带路径的 IO 错误，实际: {other:?}"),
    }
    assert!(
        error.to_string().to_lowercase().contains("not a directory"),
        "错误文案应说明不是目录: {error}"
    );
}

#[test]
fn registry_keeps_repairing_other_users_after_one_failure() {
    let dir = tempfile::tempdir().unwrap();
    // `broken` 是个文件而不是目录：打开 Store 就会失败。
    fs::write(dir.path().join("broken"), b"not a user dir").unwrap();
    let maildir = dir.path().join("alice").join("Maildir");
    for sub in ["cur", "new", "tmp"] {
        fs::create_dir_all(maildir.join(sub)).unwrap();
    }
    let registry = StoreRegistry::new(dir.path(), StoreOptions::default());

    let results = registry.ensure_default_mailboxes(&["broken".to_string(), "alice".to_string()]);

    assert_eq!(results.len(), 2);
    let (broken_user, broken_result) = &results[0];
    assert_eq!(broken_user, "broken");
    let error = broken_result.as_ref().unwrap_err();
    assert!(
        error.to_string().contains("broken"),
        "错误必须能定位用户/路径: {error}"
    );
    let (alice_user, alice_result) = &results[1];
    assert_eq!(alice_user, "alice");
    assert_eq!(
        alice_result.as_ref().unwrap().created().count(),
        DEFAULTS.len()
    );
}

// ---------------------------------------------------------------- 9. 空邮箱可用

#[test]
fn repaired_mailboxes_are_usable_for_append_and_flags() {
    let dir = tempfile::tempdir().unwrap();
    let store = imported_user(dir.path());
    store.ensure_default_mailboxes().unwrap();

    let stored = store
        .append_with(
            "Junk",
            &common::payload(64, 9),
            Flags::SEEN,
            1_700_000_000,
            None,
        )
        .unwrap();
    assert_eq!(stored.uid, 1);
    assert!(stored.flags.contains(Flags::SEEN));
    assert_eq!(message_count(&store, "Junk"), 1);
    // 已补建的邮箱可以被 SELECT（\Recent 认领路径正常）。
    let selected = store.open_selected("Junk").unwrap();
    assert_eq!(selected.uids, vec![1]);
}

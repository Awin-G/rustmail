//! 认证成本加固回归（安全审计 A-2 / A-5 / A-7）：
//!
//! - A-2：历史密码比对**有界**（`HISTORY_VERIFY_BUDGET`），单次失败最多
//!   `1 + budget` 次 argon2id；用 `PasswordHasher::verify_calls` 计数断言
//!   （比墙钟时间稳定，不受机器负载影响）；
//! - A-2 / A-7：未知 / 禁用 / 锁定 / 误密码四条分支各付**一次** dummy 校验，
//!   不再出现"禁用账号 0 次、未知账号 1 次"的可区分时序；
//! - A-5：`create_user` 与 `add_login_name` 在同一命名空间上互斥，新建账号不能
//!   抢占他人的附加登录名；并发建号 + 加登录名只有一个赢。

mod common;

use std::sync::{Arc, Barrier};
use std::thread;

use common::{config_with_history, config_with_policy, fast_config, lock_state, open_with};
use rustmail_auth::{AuthError, AuthOutcome, HISTORY_VERIFY_BUDGET, NewUser, UserStore};

const P0: &str = "password zero 0";
const P1: &str = "password one 11";
const P2: &str = "password two 22";
const P3: &str = "password three 3";
const WRONG: &str = "definitely not the password";

fn open(
    dir: &tempfile::TempDir,
    name: &str,
    config: &rustmail_core::AuthConfig,
) -> (UserStore, std::path::PathBuf) {
    let db = dir.path().join(name);
    (open_with(&db, config), db)
}

// ---------------------------------------------------------------------------
// A-2：历史比对的 argon2id 次数有界
// ---------------------------------------------------------------------------

#[test]
fn history_verification_budget_bounds_argon2_cost() {
    // (历史保留条数, 期望的校验次数)：当前密码 1 次 + 最多 budget 条历史。
    //
    // 旧实现按 `password_history_len` 逐条比对：hist=10 时一次错密码 = 11 次 argon2id
    // （审计实测 4.20 s vs 未知账号 0.38 s）。这里固定改 10 次密码，让两种实现的
    // 差异可以只靠**校验次数**看出来（不依赖墙钟时间）。
    let cases = [
        (0u32, 1u64),
        (2, 1 + u64::from(HISTORY_VERIFY_BUDGET)),
        (10, 1 + u64::from(HISTORY_VERIFY_BUDGET)),
        (20, 1 + u64::from(HISTORY_VERIFY_BUDGET)),
    ];
    for (history_len, expected) in cases {
        let dir = tempfile::tempdir().unwrap();
        let (store, _db) = open(&dir, "rustmail.db", &config_with_history(history_len));
        store.create_user("alice", P0).unwrap();
        for round in 0..10 {
            let password = format!("password version {round:02}");
            store.set_password("alice", &password).unwrap();
        }
        let before = store.hasher().verify_calls();
        assert_eq!(
            store.authenticate("alice", WRONG).unwrap(),
            AuthOutcome::BadCredentials,
            "history_len={history_len}"
        );
        let delta = store.hasher().verify_calls() - before;
        assert_eq!(
            delta, expected,
            "history_len={history_len} 的校验次数必须是有界的 {expected}，实际 {delta}"
        );
        // 关键契约：绝不再出现 1 + history_len（上限曾是 1+1000）的放大。
        assert!(
            delta <= 1 + u64::from(HISTORY_VERIFY_BUDGET),
            "单次失败最多 1 + {HISTORY_VERIFY_BUDGET} 次校验，实际 {delta}"
        );
    }
}

#[test]
fn unknown_disabled_locked_and_wrong_all_pay_one_dummy() {
    // 四条"不能登录"的分支必须付同样的 1 次校验成本（A-2 / A-7 等时）。
    //
    // - 未知用户：dummy；
    // - 禁用：dummy；
    // - 锁定：dummy；
    // - 已知用户但密码错（无历史）：真实校验 1 次。
    let dir = tempfile::tempdir().unwrap();
    let (store, db) = open(&dir, "rustmail.db", &config_with_history(0));
    store.create_user("alice", P0).unwrap();
    store.create_user("bob", P0).unwrap();
    store.set_disabled("bob", true).unwrap();

    let measure = |f: &dyn Fn()| -> u64 {
        let before = store.hasher().verify_calls();
        f();
        store.hasher().verify_calls() - before
    };

    assert_eq!(
        measure(&|| {
            assert_eq!(
                store.authenticate("ghost", WRONG).unwrap(),
                AuthOutcome::BadCredentials
            );
        }),
        1,
        "未知用户必须跑 1 次 dummy"
    );
    assert_eq!(
        measure(&|| {
            assert_eq!(
                store.authenticate("bob", WRONG).unwrap(),
                AuthOutcome::Disabled
            );
        }),
        1,
        "禁用账号也必须跑 1 次 dummy（旧实现 0 次 → 可区分）"
    );
    assert_eq!(
        measure(&|| {
            assert_eq!(
                store.authenticate("alice", WRONG).unwrap(),
                AuthOutcome::BadCredentials
            );
        }),
        1,
        "已知用户误密码（无历史）也是 1 次"
    );

    // 把 alice 打到锁定（阈值 1，用独立配置的库），锁定分支同样 1 次。
    let dir2 = tempfile::tempdir().unwrap();
    let (locked, db2) = open(&dir2, "rustmail.db", &config_with_policy(0, 1, 900));
    locked.create_user("carol", P0).unwrap();
    // 阈值 1：第一次错密码就上锁（结论直接是 Locked）。
    assert!(matches!(
        locked.authenticate("carol", WRONG).unwrap(),
        AuthOutcome::Locked { .. }
    ));
    assert_eq!(lock_state(&db2, "carol").0, 1);
    assert_eq!(measure_locked(&locked), 1, "锁定账号也必须跑 1 次 dummy");
    assert!(matches!(
        locked.authenticate("carol", P0).unwrap(),
        AuthOutcome::Locked { .. }
    ));
    let _ = db;
}

fn measure_locked(store: &UserStore) -> u64 {
    let before = store.hasher().verify_calls();
    let outcome = store.authenticate("carol", P0).unwrap();
    assert!(
        matches!(outcome, AuthOutcome::Locked { .. }),
        "实际 {outcome:?}"
    );
    store.hasher().verify_calls() - before
}

#[test]
fn password_older_than_budget_counts_as_normal_failure() {
    // 有界预算的**行为代价**（刻意取舍，不是 bug）：超过 budget 次改密之前的
    // 密码不再被识别为"旧密码"，按普通错误密码计数（达到阈值会锁号）。
    let dir = tempfile::tempdir().unwrap();
    let (store, db) = open(&dir, "rustmail.db", &config_with_history(10));
    store.create_user("dave", P0).unwrap();
    for password in [P1, P2, P3] {
        store.set_password("dave", password).unwrap();
    }

    // 上一版（P2）在预算内 → 旧密码，不计失败。
    assert_eq!(
        store.authenticate("dave", P2).unwrap(),
        AuthOutcome::StalePassword
    );
    assert_eq!(lock_state(&db, "dave"), (0, None));

    // 上上版（P1，第 2 条历史）仍在预算内。
    assert_eq!(
        store.authenticate("dave", P1).unwrap(),
        AuthOutcome::StalePassword
    );

    // P0 已被挤出预算 → 普通失败计数 +1。
    assert_eq!(
        store.authenticate("dave", P0).unwrap(),
        AuthOutcome::BadCredentials
    );
    assert_eq!(lock_state(&db, "dave").0, 1);
}

// ---------------------------------------------------------------------------
// A-5：跨表登录名冲突
// ---------------------------------------------------------------------------

#[test]
fn create_user_cannot_steal_existing_login_name() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_with(&dir.path().join("rustmail.db"), &fast_config());
    store.create_user("alice", P0).unwrap();
    store.add_login_name("alice", "alice-alt").unwrap();

    let err = store
        .create_user("alice-alt", "brand new password")
        .expect_err("新建账号不得抢占已有登录名");
    assert!(
        matches!(&err, AuthError::UserExists(name) if name == "alice-alt"),
        "必须是 UserExists，实际 {err:?}"
    );

    // 原账号的登录名与认证行为不受影响。
    assert_eq!(
        store.list_login_names("alice").unwrap(),
        vec!["alice".to_string(), "alice-alt".to_string()]
    );
    assert!(matches!(
        store.authenticate("alice-alt", P0).unwrap(),
        AuthOutcome::Ok { .. }
    ));
    // 新账号没有被创建：用新账号的密码登录同样失败。
    assert!(store.find("alice-alt").unwrap().is_none());
    assert_eq!(
        store
            .authenticate("alice-alt", "brand new password")
            .unwrap(),
        AuthOutcome::BadCredentials,
        "新密码只存在于被拒绝的建号请求里，不能变成有效凭据"
    );
}

#[test]
fn concurrent_create_user_and_add_login_name_only_one_wins() {
    // 建号与加登录名并发竞争同一个名字：IMMEDIATE 事务串行化后只能有一个成功。
    for round in 0..5u32 {
        let dir = tempfile::tempdir().unwrap();
        let (store, _db) = open(&dir, "rustmail.db", &fast_config());
        store.create_user("alice", P0).unwrap();
        let store = Arc::new(store);
        let name = format!("shared-{round}");
        let barrier = Arc::new(Barrier::new(2));

        let create = {
            let store = Arc::clone(&store);
            let name = name.clone();
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                barrier.wait();
                store
                    .create_user_full(&NewUser::new(&name, "password 1234"))
                    .map(|_| ())
            })
        };
        let add = {
            let store = Arc::clone(&store);
            let name = name.clone();
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                barrier.wait();
                store
                    .add_login_name("alice", &name)
                    .map_err(|e| e.to_string())
            })
        };

        let created = create.join().expect("建号线程不得 panic");
        let added = add.join().expect("加登录名线程不得 panic");
        assert!(
            created.is_ok() ^ added.is_ok(),
            "必须恰好一个成功：create={created:?} add={added:?}"
        );
        // 无论谁赢，最终这个名字只属于一个命名空间。
        let user_exists = store.find(&name).unwrap().is_some();
        let login_exists = store
            .list_login_names("alice")
            .unwrap()
            .iter()
            .any(|n| n == &name);
        assert!(
            user_exists ^ login_exists,
            "名字不能同时存在于两张表：user_exists={user_exists} login_exists={login_exists}"
        );
    }
}

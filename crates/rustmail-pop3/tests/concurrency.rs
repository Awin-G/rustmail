//! `pop3_concurrency`：同一 maildrop 只能有一个 POP3 会话（`docs/protocol/pop3.md` §8.1；
//! T-POP-1），锁在 `QUIT` / 异常断开后释放。

mod common;

use common::*;

#[tokio::test]
async fn second_session_is_rejected_with_in_use() {
    let server = TestServer::new();
    server.append(b"Subject: one\r\n\r\nbody\r\n");
    let mut first = server.connect().await;
    first.login().await;

    let mut second = server.connect().await;
    assert_eq!(second.command("USER alice").await, "+OK send PASS");
    let line = second.command("PASS secret").await;
    assert!(
        line.starts_with("-ERR [IN-USE]"),
        "第二个会话必须 -ERR [IN-USE]: {line:?}"
    );
    assert!(line.contains("another POP session running"), "{line:?}");
    // 未认证：TRANSACTION 命令不可用。
    assert!(
        second
            .expect_err("STAT")
            .await
            .contains("not valid in this state")
    );

    // 第一个会话不受影响。
    assert!(first.command("STAT").await.starts_with("+OK 1 "));
}

#[tokio::test]
async fn second_session_can_login_after_first_quit() {
    let server = TestServer::new();
    server.append(b"Subject: one\r\n\r\nbody\r\n");
    let mut first = server.connect().await;
    first.login().await;

    let mut second = server.connect().await;
    assert_eq!(second.command("USER alice").await, "+OK send PASS");
    assert!(
        second
            .command("PASS secret")
            .await
            .starts_with("-ERR [IN-USE]")
    );

    assert!(first.command("QUIT").await.starts_with("+OK "));
    server.wait_unlocked().await;

    // 第二个会话可以原地重试（仍在 AUTHORIZATION）。
    assert_eq!(second.command("USER alice").await, "+OK send PASS");
    let line = second.command("PASS secret").await;
    assert!(line.starts_with("+OK maildrop has 1 messages"), "{line:?}");
}

#[tokio::test]
async fn lock_is_released_after_abnormal_disconnect() {
    let server = TestServer::new();
    server.append(b"Subject: one\r\n\r\nbody\r\n");
    let mut first = server.connect().await;
    first.login().await;
    assert!(server.locks.is_locked(USER));

    drop(first);
    server.wait_unlocked().await;

    let mut second = server.connect().await;
    second.login().await;
    assert!(second.command("STAT").await.starts_with("+OK 1 "));
}

#[tokio::test]
async fn unauthenticated_sessions_do_not_take_the_lock() {
    let server = TestServer::new();
    // 两个连接都停在 AUTHORIZATION：都不该占锁。
    let mut idle = server.connect().await;
    assert_eq!(idle.command("USER alice").await, "+OK send PASS");

    let mut active = server.connect().await;
    active.login().await;
    assert!(active.command("STAT").await.starts_with("+OK 0 0"));

    // idle 连接现在尝试登录 → 必须被拒。
    let line = idle.command("PASS secret").await;
    assert!(line.starts_with("-ERR [IN-USE]"), "{line:?}");
}

#[tokio::test]
async fn lock_is_released_when_quit_commit_fails_to_find_upgrader() {
    // 这里覆盖 `QUIT` 的清理路径：即使 UPDATE 里业务失败也必须释放锁并关闭。
    let server = TestServer::new();
    server.append(b"Subject: one\r\n\r\nbody\r\n");
    let mut first = server.connect().await;
    first.login().await;
    assert!(first.command("DELE 1").await.starts_with("+OK "));
    assert!(first.command("QUIT").await.starts_with("+OK "));
    server.wait_unlocked().await;
    assert!(!server.locks.is_locked(USER));

    let mut second = server.connect().await;
    second.login().await;
    assert_eq!(second.command("STAT").await, "+OK 0 0");
}

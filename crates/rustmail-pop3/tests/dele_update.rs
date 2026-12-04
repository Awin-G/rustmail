//! `pop3_dele` / `pop3_update`：`DELE` 只标记、`RSET` 撤销、`QUIT` 提交删除、
//! 异常断开不丢信（`docs/protocol/pop3.md` §5.7–§5.9、§7；T-DEL-1..3）。

mod common;

use common::*;

fn messages() -> [&'static [u8]; 3] {
    [
        b"Subject: one\r\n\r\none body\r\n",
        b"Subject: two\r\n\r\ntwo body\r\n",
        b"Subject: three\r\n\r\nthree body\r\n",
    ]
}

fn seed(server: &TestServer) {
    for message in messages() {
        server.append(message);
    }
}

#[tokio::test]
async fn dele_only_marks_and_updates_counts() {
    let server = TestServer::new();
    seed(&server);
    let mut client = server.connect().await;
    client.login().await;
    let total: usize = messages().iter().map(|message| message.len()).sum();
    assert_eq!(client.command("STAT").await, format!("+OK 3 {total}"));

    assert!(
        client
            .command("DELE 2")
            .await
            .starts_with("+OK message 2 deleted")
    );
    let remaining = total - messages()[1].len();
    assert_eq!(client.command("STAT").await, format!("+OK 2 {remaining}"));
    assert!(client.command("DELE 2").await.starts_with("-ERR"));
    assert!(client.command("DELE 2").await.contains("already deleted"));
}

#[tokio::test]
async fn rset_clears_all_deletion_marks() {
    let server = TestServer::new();
    seed(&server);
    let mut client = server.connect().await;
    client.login().await;
    let total: usize = messages().iter().map(|message| message.len()).sum();
    assert!(client.command("DELE 1").await.starts_with("+OK "));
    assert!(client.command("DELE 3").await.starts_with("+OK "));
    assert!(client.command("STAT").await.starts_with("+OK 1 "));
    let line = client.command("RSET").await;
    assert_eq!(
        line,
        format!("+OK maildrop has 3 messages ({total} octets)")
    );
    assert_eq!(client.command("STAT").await, format!("+OK 3 {total}"));
    assert!(client.command("RETR 1").await.starts_with("+OK "));
    while client.read_line().await != "." {}
}

#[tokio::test]
async fn quit_commits_deletion_and_relogin_sees_remaining() {
    let server = TestServer::new();
    seed(&server);
    let mut client = server.connect().await;
    client.login().await;
    assert!(client.command("DELE 1").await.starts_with("+OK "));
    assert!(client.command("DELE 3").await.starts_with("+OK "));
    assert_eq!(
        client.command("QUIT").await,
        "+OK rustmail POP3 server signing off"
    );
    client.expect_closed().await;
    server.wait_unlocked().await;

    let mut second = server.connect().await;
    second.login().await;
    assert_eq!(
        second.command("STAT").await,
        format!("+OK 1 {}", messages()[1].len()),
        "QUIT 只应删除被 DELE 标记的邮件"
    );
    assert_eq!(
        second.command("RETR 1").await,
        format!("+OK {} octets", messages()[1].len())
    );
    assert_eq!(second.read_line().await, "Subject: two");
}

#[tokio::test]
async fn quit_deletes_only_marked_messages() {
    let server = TestServer::new();
    seed(&server);
    let mut client = server.connect().await;
    client.login().await;
    assert!(client.command("DELE 2").await.starts_with("+OK "));
    assert!(client.command("QUIT").await.starts_with("+OK "));
    server.wait_unlocked().await;

    let mut second = server.connect().await;
    second.login().await;
    let lines = second.command_multiline("LIST").await;
    assert_eq!(lines.len(), 2);
    // 新会话的快照按剩余邮件重新密集编号 1..n（POP3 标准行为）。
    assert_eq!(lines[0], format!("1 {}", messages()[0].len()));
    assert_eq!(lines[1], format!("2 {}", messages()[2].len()));
    assert_eq!(
        second.command("RETR 1").await,
        format!("+OK {} octets", messages()[0].len())
    );
    assert_eq!(second.read_line().await, "Subject: one");
    while second.read_line().await != "." {}
    assert_eq!(
        second.command("RETR 2").await,
        format!("+OK {} octets", messages()[2].len())
    );
    assert_eq!(second.read_line().await, "Subject: three");
    while second.read_line().await != "." {}
    assert!(second.expect_err("RETR 3").await.starts_with("-ERR"));
}

#[tokio::test]
async fn abnormal_disconnect_does_not_delete_mail() {
    let server = TestServer::new();
    seed(&server);
    let mut client = server.connect().await;
    client.login().await;
    assert!(client.command("DELE 1").await.starts_with("+OK "));
    assert!(client.command("DELE 2").await.starts_with("+OK "));
    // 不发 QUIT，直接断链（等价于 RST / 进程崩溃）。
    drop(client);
    server.wait_unlocked().await;

    let mut second = server.connect().await;
    second.login().await;
    let total: usize = messages().iter().map(|message| message.len()).sum();
    assert_eq!(
        second.command("STAT").await,
        format!("+OK 3 {total}"),
        "未进入 UPDATE 不得删除任何邮件（P1）"
    );
}

#[tokio::test]
async fn quit_without_deletions_keeps_everything() {
    let server = TestServer::new();
    seed(&server);
    let mut client = server.connect().await;
    client.login().await;
    assert!(client.command("QUIT").await.starts_with("+OK "));
    server.wait_unlocked().await;

    let mut second = server.connect().await;
    second.login().await;
    assert!(second.command("STAT").await.starts_with("+OK 3 "));
}

#[tokio::test]
async fn rset_then_quit_does_not_delete() {
    let server = TestServer::new();
    seed(&server);
    let mut client = server.connect().await;
    client.login().await;
    assert!(client.command("DELE 1").await.starts_with("+OK "));
    assert!(client.command("RSET").await.starts_with("+OK "));
    assert!(client.command("QUIT").await.starts_with("+OK "));
    server.wait_unlocked().await;

    let mut second = server.connect().await;
    second.login().await;
    assert!(second.command("STAT").await.starts_with("+OK 3 "));
}

#[tokio::test]
async fn quit_releases_exclusive_lock() {
    let server = TestServer::new();
    seed(&server);
    let mut first = server.connect().await;
    first.login().await;
    assert!(first.command("QUIT").await.starts_with("+OK "));
    server.wait_unlocked().await;

    let mut second = server.connect().await;
    second.login().await;
    assert!(second.command("STAT").await.starts_with("+OK 3 "));
}

#[tokio::test]
async fn delete_after_external_deletion_is_skipped_safely() {
    let server = TestServer::new();
    let uid = server.append(messages()[0]);
    server.append(messages()[1]);
    let mut client = server.connect().await;
    client.login().await;
    assert!(client.command("DELE 1").await.starts_with("+OK "));

    // 外部已经删掉 uid=1，QUIT 提交时必须幂等跳过。
    let store = server.store();
    tokio::task::spawn_blocking(move || store.expunge("INBOX", &[uid]))
        .await
        .expect("expunge 任务")
        .expect("expunge");

    assert!(client.command("QUIT").await.starts_with("+OK "));
    server.wait_unlocked().await;
    let mut second = server.connect().await;
    second.login().await;
    assert_eq!(
        second.command("STAT").await,
        format!("+OK 1 {}", messages()[1].len())
    );
}

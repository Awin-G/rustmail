//! `pop3_stat_list` / `pop3_uidl`：计数、多行列表、UIDL 取值策略
//! （`docs/protocol/pop3.md` §5.4、§5.5、§5.11、§6；T-SYN-1、T-UIDL-1..3）。

mod common;

use common::*;

fn three_messages() -> (TestServer, Vec<Vec<u8>>) {
    let server = TestServer::new();
    let messages = vec![
        b"Subject: one\r\n\r\nfirst body\r\n".to_vec(),
        b"Subject: two\r\n\r\nsecond body line\r\n".to_vec(),
        b"Subject: three\r\n\r\nthird\r\n".to_vec(),
    ];
    for message in &messages {
        server.append(message);
    }
    (server, messages)
}

#[tokio::test]
async fn stat_reports_count_and_total_octets() {
    let (server, messages) = three_messages();
    let total: usize = messages.iter().map(Vec::len).sum();
    let mut client = server.connect().await;
    client.login().await;
    assert_eq!(client.command("STAT").await, format!("+OK 3 {total}"));
    // NOOP 不得改变任何计数。
    assert_eq!(client.command("NOOP").await, "+OK OK");
    assert_eq!(client.command("STAT").await, format!("+OK 3 {total}"));
}

#[tokio::test]
async fn list_without_argument_returns_every_message() {
    let (server, messages) = three_messages();
    let total: usize = messages.iter().map(Vec::len).sum();
    let mut client = server.connect().await;
    client.login().await;
    let lines = client.command_multiline("LIST").await;
    assert_eq!(lines.len(), 3, "LIST 行数应等于邮件数: {lines:?}");
    let mut sum = 0usize;
    for (index, line) in lines.iter().enumerate() {
        let parts: Vec<&str> = line.split(' ').collect();
        assert_eq!(parts.len(), 2, "LIST 行格式必须是 'msg size': {line:?}");
        assert_eq!(parts[0], (index + 1).to_string());
        let size: usize = parts[1].parse().expect("size 是数字");
        assert_eq!(size, messages[index].len());
        sum += size;
    }
    assert_eq!(sum, total);
}

#[tokio::test]
async fn list_single_message_returns_one_line() {
    let (server, messages) = three_messages();
    let mut client = server.connect().await;
    client.login().await;
    assert_eq!(
        client.command("LIST 2").await,
        format!("+OK 2 {}", messages[1].len())
    );
    assert_eq!(
        client.command("LIST 3").await,
        format!("+OK 3 {}", messages[2].len())
    );
}

#[tokio::test]
async fn list_and_uidl_out_of_range_return_err() {
    let (server, _) = three_messages();
    let mut client = server.connect().await;
    client.login().await;
    for command in ["LIST 0", "LIST 4", "LIST 99", "UIDL 4", "UIDL 99"] {
        assert!(client.expect_err(command).await.starts_with("-ERR"));
    }
    // 连接保持，编号仍可用。
    assert!(client.command("LIST 1").await.starts_with("+OK 1 "));
}

#[tokio::test]
async fn list_excludes_deleted_messages() {
    let (server, messages) = three_messages();
    let total: usize = messages.iter().map(Vec::len).sum();
    let mut client = server.connect().await;
    client.login().await;
    assert!(
        client
            .command("DELE 1")
            .await
            .starts_with("+OK message 1 deleted")
    );
    let lines = client.command_multiline("LIST").await;
    assert_eq!(lines.len(), 2, "DELE 后 LIST 少一封: {lines:?}");
    assert!(lines.iter().all(|line| !line.starts_with("1 ")));
    let remaining = total - messages[0].len();
    assert_eq!(client.command("STAT").await, format!("+OK 2 {remaining}"));
    assert!(client.expect_err("LIST 1").await.starts_with("-ERR"));
}

#[tokio::test]
async fn uidl_format_is_uidvalidity_dot_uid() {
    let (server, _) = three_messages();
    let mut client = server.connect().await;
    client.login().await;
    let lines = client.command_multiline("UIDL").await;
    assert_eq!(lines.len(), 3);
    let mut uids = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        let parts: Vec<&str> = line.split(' ').collect();
        assert_eq!(
            parts.len(),
            2,
            "UIDL 行格式必须是 'msg unique-id': {line:?}"
        );
        assert_eq!(parts[0], (index + 1).to_string());
        let unique_id = parts[1];
        assert!(
            unique_id.bytes().all(|byte| (0x21..=0x7e).contains(&byte)),
            "UIDL 必须是可打印 ASCII: {unique_id:?}"
        );
        assert!(unique_id.len() <= 70, "UIDL 长度上限 70: {unique_id:?}");
        let (uidvalidity, uid) = unique_id
            .split_once('.')
            .expect("UIDL 必须是 uidvalidity.uid");
        assert!(uidvalidity.parse::<u32>().is_ok());
        assert!(uid.parse::<u32>().is_ok());
        uids.push(uid.to_string());
    }
    assert_eq!(
        uids,
        vec!["1".to_string(), "2".to_string(), "3".to_string()]
    );
}

#[tokio::test]
async fn uidl_single_message_returns_one_line() {
    let (server, _) = three_messages();
    let mut client = server.connect().await;
    client.login().await;
    let line = client.command("UIDL 2").await;
    assert!(line.starts_with("+OK 2 "), "{line:?}");
    let unique_id = line.trim_start_matches("+OK 2 ");
    assert!(unique_id.ends_with(".2"), "第二封的 UID 应是 2: {line:?}");
}

#[tokio::test]
async fn uidl_is_persistent_across_sessions() {
    let (server, _) = three_messages();
    let mut first = server.connect().await;
    first.login().await;
    let before = first.command_multiline("UIDL").await;
    assert!(first.command("QUIT").await.starts_with("+OK "));
    server.wait_unlocked().await;

    let mut second = server.connect().await;
    second.login().await;
    let after = second.command_multiline("UIDL").await;
    assert_eq!(
        before, after,
        "UIDL 跨会话必须稳定（docs/protocol/pop3.md §6）"
    );
}

#[tokio::test]
async fn uidl_after_delete_disappears_and_rset_restores_it() {
    let (server, _) = three_messages();
    let mut client = server.connect().await;
    client.login().await;
    assert!(client.command("DELE 2").await.starts_with("+OK "));
    let lines = client.command_multiline("UIDL").await;
    assert_eq!(lines.len(), 2);
    assert!(lines.iter().all(|line| !line.starts_with("2 ")));
    assert!(client.expect_err("UIDL 2").await.starts_with("-ERR"));

    assert!(
        client
            .command("RSET")
            .await
            .starts_with("+OK maildrop has 3 messages")
    );
    let lines = client.command_multiline("UIDL").await;
    assert_eq!(lines.len(), 3, "RSET 后 UIDL 恢复: {lines:?}");
}

#[tokio::test]
async fn stat_octets_match_list_octets_sum() {
    // T-SYN-1：STAT 的 octets 总和 == 所有 LIST 行 octets 之和。
    let (server, _) = three_messages();
    let mut client = server.connect().await;
    client.login().await;
    let stat = client.command("STAT").await;
    let stat_total: u64 = stat
        .trim_start_matches("+OK ")
        .split(' ')
        .nth(1)
        .and_then(|value| value.parse().ok())
        .expect("STAT 第二个数字是总字节");
    let lines = client.command_multiline("LIST").await;
    let list_total: u64 = lines
        .iter()
        .map(|line| line.rsplit(' ').next().unwrap().parse::<u64>().unwrap())
        .sum();
    assert_eq!(stat_total, list_total);
}

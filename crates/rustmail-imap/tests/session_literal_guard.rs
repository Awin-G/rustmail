//! IMAP 字面量资源防护（审计 B-1/B-2，协议级）：
//!
//! - 未认证阶段不得按声明长度预分配大字面量缓冲（`{1048576}` 一个字节都不发也被拒）；
//! - 未认证阶段只接受 LOGIN 这种小字面量（兼容性回归）；
//! - 认证后的 APPEND 大字面量仍走外置 spill（流式、不整封进内存）。
//!
//! 断言全部对着裸字节行（`AGENTS.md` §5.2）。

mod support;

use support::{Client, TestServer};

/// 真实 TCP 形态（不是 duplex）：未认证连接发 1 MiB 同步字面量头，
/// 必须在 continuation 之前拒绝并断开（审计 B-1 PoC 的线上形态）。
#[tokio::test]
async fn pre_auth_literal_over_tcp_is_rejected_before_continuation() {
    use rustmail_imap::serve::Server;
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::watch;

    let server = TestServer::new();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("addr");
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let imap = Server::new(server.context());
    let handle = tokio::spawn(async move { imap.run(listener, shutdown_rx).await });

    let stream = TcpStream::connect(address).await.expect("connect");
    let mut client = Client::new(stream);
    assert!(client.read_line().await.starts_with("* OK"));
    client.send_raw(b"a1 LOGIN {1048576}\r\n").await;
    let first = client.read_line().await;
    assert!(
        first.starts_with("a1 NO [TOOBIG]"),
        "裸 TCP：未认证大字面量必须 NO [TOOBIG]: {first:?}"
    );
    let bye = client.read_line().await;
    assert!(bye.starts_with("* BYE"), "{bye:?}");
    client.expect_closed().await;
    drop(handle);
}

/// B-1 根因：`begin_literal` 在读任何字节之前就 `BytesMut::with_capacity(1 MiB)`。
/// 未认证连接声明 1 MiB 同步字面量 → 必须在发 continuation 之前就拒绝并断开。
#[tokio::test]
async fn pre_auth_literal_is_rejected_before_continuation() {
    let server = TestServer::new();
    let mut client = server.connect().await;

    // 同步字面量：旧实现会先回 `+ Ready for literal data` 再按 1 MiB 预分配。
    client.send_raw(b"a1 LOGIN {1048576}\r\n").await;
    let first = client.read_line().await;
    assert!(
        first.starts_with("a1 NO") || first.starts_with("a1 BAD"),
        "未认证大字面量必须在 continuation 之前被拒绝，实际: {first:?}"
    );
    assert!(
        !first.starts_with('+'),
        "不得为未认证的大字面量发 continuation: {first:?}"
    );
    let bye = client.read_line().await;
    assert!(bye.starts_with("* BYE"), "拒绝后必须 BYE 断开: {bye:?}");
    client.expect_closed().await;
}

/// 兼容性：LOGIN 用两个字面量（`{5}` / `{6}`）仍必须成功。
#[tokio::test]
async fn pre_auth_small_literal_login_still_works() {
    let server = TestServer::new();
    let mut client = server.connect().await;

    client.send_raw(b"a1 LOGIN {5}\r\n").await;
    assert!(client.read_line().await.starts_with("+ "));
    client.send_raw(b"alice {6}\r\n").await;
    assert!(client.read_line().await.starts_with("+ "));
    client.send_raw(b"secret\r\n").await;
    client.read_until_tagged("a1").await.assert_tagged("a1 OK");
}

/// B-2 修复的正面约束：认证后 APPEND 大邮件（> 内联阈值）仍必须落盘成功。
#[tokio::test]
async fn authenticated_append_large_literal_still_succeeds() {
    // 用临时目录而不是系统 /tmp（任务要求并发测试别写满 /tmp）。
    let spill_dir = tempfile::tempdir().expect("临时目录");
    let server = TestServer::with_config(ServerConfig {
        spill_dir: Some(spill_dir.path().to_path_buf()),
        ..ServerConfig::default()
    });
    let mut client = server.connect().await;
    client.login().await;

    let mut message = b"From: big@example.com\r\nSubject: big\r\n\r\n".to_vec();
    message.extend(std::iter::repeat_n(b'x', 300 * 1024));
    message.extend_from_slice(b"\r\n");

    client
        .send_raw(format!("a1 APPEND INBOX {{{}}}\r\n", message.len()).as_bytes())
        .await;
    assert!(client.read_line().await.starts_with("+ "));
    client.send_raw(&message).await;
    client.send_raw(b"\r\n").await;
    client.read_until_tagged("a1").await.assert_tagged("a1 OK");

    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    let fetch = client.command("a2", "FETCH 1 RFC822.SIZE").await;
    assert!(
        fetch
            .text()
            .contains(&format!("RFC822.SIZE {}", message.len())),
        "{fetch:?}"
    );
}

// ---------------------------------------------------------------------------
// B-2：外置字面量的认证门槛、APPEND 预检与全局磁盘预算
// ---------------------------------------------------------------------------

use std::sync::Arc;
use std::time::Duration;

use rustmail_imap::session::{ServerConfig, SpillBudget};

fn spill_server(
    dir: &tempfile::TempDir,
    spill_budget: u64,
    append_limit: u64,
) -> (TestServer, Arc<SpillBudget>) {
    let budget = Arc::new(SpillBudget::new(spill_budget));
    let server = TestServer::with_config(ServerConfig {
        append_limit,
        spill_dir: Some(dir.path().to_path_buf()),
        spill_budget: Arc::clone(&budget),
        ..ServerConfig::default()
    });
    (server, budget)
}

fn spill_files(dir: &tempfile::TempDir) -> usize {
    std::fs::read_dir(dir.path())
        .expect("读 spill 目录")
        .count()
}

async fn wait_spill_empty(dir: &tempfile::TempDir, budget: &Arc<SpillBudget>) {
    for _ in 0..200 {
        // 文件删除与预算归还都发生在命令收尾，等待两者都稳定。
        if spill_files(dir) == 0 && budget.reserved() == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!(
        "spill 收尾未完成：文件 {} 个，预算占用 {} 字节",
        spill_files(dir),
        budget.reserved()
    );
}

/// 未认证阶段用 LITERAL+（审计 PoC 的原始载荷）声明 1 MiB：必须立即拒绝、不落盘。
#[tokio::test]
async fn pre_auth_literal_plus_is_rejected_without_spill() {
    let dir = tempfile::tempdir().expect("临时目录");
    let (server, budget) = spill_server(&dir, 8 * 1024 * 1024, 50 * 1024 * 1024);
    let mut client = server.connect().await;

    client.send_raw(b"a1 LOGIN {1048576+}\r\n").await;
    let first = client.read_line().await;
    assert!(
        first.starts_with("a1 NO [TOOBIG]"),
        "未认证 LITERAL+ 大字面量必须 NO [TOOBIG]: {first:?}"
    );
    let bye = client.read_line().await;
    assert!(bye.starts_with("* BYE"), "拒绝后必须 BYE: {bye:?}");
    client.expect_closed().await;
    assert_eq!(spill_files(&dir), 0, "未认证阶段不得落盘");
    assert_eq!(budget.reserved(), 0);
}

/// APPEND 声明长度超过 `append_limit`：在 continuation / 落盘之前拒绝。
#[tokio::test]
async fn append_over_limit_is_rejected_before_spill() {
    let dir = tempfile::tempdir().expect("临时目录");
    let (server, budget) = spill_server(&dir, 8 * 1024 * 1024, 100_000);
    let mut client = server.connect().await;
    client.login().await;

    client.send_raw(b"a1 APPEND INBOX {200000}\r\n").await;
    let first = client.read_line().await;
    assert!(
        first.starts_with("a1 NO [TOOBIG]"),
        "APPEND 超限必须在 continuation 前拒绝: {first:?}"
    );
    let bye = client.read_line().await;
    assert!(bye.starts_with("* BYE"), "{bye:?}");
    client.expect_closed().await;
    assert_eq!(spill_files(&dir), 0, "超限 APPEND 不得创建临时文件");
    assert_eq!(budget.reserved(), 0);
}

/// 非 APPEND 命令的大字面量不允许外置落盘（认证后也一样）。
#[tokio::test]
async fn non_append_large_literal_is_rejected_without_spill() {
    let dir = tempfile::tempdir().expect("临时目录");
    let (server, budget) = spill_server(&dir, 8 * 1024 * 1024, 50 * 1024 * 1024);
    let mut client = server.connect().await;
    client.login().await;

    client.send_raw(b"a1 CREATE {100000}\r\n").await;
    let first = client.read_line().await;
    assert!(
        first.starts_with("a1 NO [TOOBIG]"),
        "非 APPEND 大字面量必须拒绝: {first:?}"
    );
    let bye = client.read_line().await;
    assert!(bye.starts_with("* BYE"), "{bye:?}");
    client.expect_closed().await;
    assert_eq!(spill_files(&dir), 0);
    assert_eq!(budget.reserved(), 0);
}

/// 全局 spill 预算跨连接记账：第一个连接占住预算时，第二个必须被拒；归还后可复用。
#[tokio::test]
async fn spill_budget_is_enforced_across_connections() {
    let dir = tempfile::tempdir().expect("临时目录");
    let (server, budget) = spill_server(&dir, 128 * 1024, 50 * 1024 * 1024);

    // 连接 1 先占到 continuation，但不发数据（预算保持预留）。
    let mut first = server.connect().await;
    first.login().await;
    first.send_raw(b"a1 APPEND INBOX {102400}\r\n").await;
    assert!(first.read_line().await.starts_with("+ "));
    assert_eq!(budget.reserved(), 102400, "外置字面量必须预留全局预算");

    // 连接 2 再要 100 KiB：超出 128 KiB 全局预算 → 拒绝且不落盘。
    let mut second = server.connect().await;
    second.login().await;
    second.send_raw(b"a2 APPEND INBOX {102400}\r\n").await;
    let first_line = second.read_line().await;
    assert!(
        first_line.starts_with("a2 NO [TOOBIG]"),
        "超过全局 spill 预算必须拒绝: {first_line:?}"
    );
    let bye = second.read_line().await;
    assert!(bye.starts_with("* BYE"), "{bye:?}");
    second.expect_closed().await;
    assert_eq!(spill_files(&dir), 0, "被预算拒绝的连接不得落盘");

    // 连接 1 继续发完：成功落盘并清理，预算归还。
    let payload = vec![b'x'; 102400];
    first.send_raw(&payload).await;
    first.send_raw(b"\r\n").await;
    first.read_until_tagged("a1").await.assert_tagged("a1 OK");
    wait_spill_empty(&dir, &budget).await;
    assert_eq!(budget.reserved(), 0, "sink 析构必须归还预算");
}

/// 预算内的连续 APPEND 每次都能成功（预算正确归还，不会越用越少）。
#[tokio::test]
async fn spill_budget_is_released_between_commands() {
    let dir = tempfile::tempdir().expect("临时目录");
    let (server, budget) = spill_server(&dir, 1024 * 1024, 50 * 1024 * 1024);
    let mut client = server.connect().await;
    client.login().await;

    for round in 0..2 {
        let mut message = format!("Subject: round-{round}\r\n\r\n").into_bytes();
        message.extend(std::iter::repeat_n(b'y', 200 * 1024));
        message.extend_from_slice(b"\r\n");
        let tag = format!("a{}", round + 1);
        client
            .send_raw(format!("{tag} APPEND INBOX {{{}}}\r\n", message.len()).as_bytes())
            .await;
        assert!(client.read_line().await.starts_with("+ "));
        client.send_raw(&message).await;
        client.send_raw(b"\r\n").await;
        client
            .read_until_tagged(&tag)
            .await
            .assert_tagged(&format!("{tag} OK"));
        wait_spill_empty(&dir, &budget).await;
        assert_eq!(budget.reserved(), 0, "第 {round} 轮预算未归还");
    }
}

/// `limits.per_connection_memory_kib` → 内联字面量上限（预算真正参与推导）。
#[test]
fn per_connection_memory_budget_derives_inline_limits() {
    let default_limits = ServerConfig::default().parser_config().limits;
    assert_eq!(default_limits.max_inline_literal_len, 64 * 1024);
    assert_eq!(default_limits.max_inline_literal_total, 128 * 1024);

    let small = ServerConfig {
        per_connection_memory_kib: 128,
        ..ServerConfig::default()
    }
    .parser_config()
    .limits;
    assert_eq!(small.max_inline_literal_len, 28 * 1024);
    assert_eq!(small.max_inline_literal_total, 56 * 1024);
    assert!(
        small.max_inline_literal_total
            + rustmail_imap::limits::READ_BUFFER_MAX
            + small.max_line_len
            <= 128 * 1024,
        "推导出的上限必须落在单连接预算内"
    );
}

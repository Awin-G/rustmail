//! 基础命令 / 状态机 / 应答字节序（`imap-core.md` §2、§3、§7.1–§7.6）。

mod support;

use support::{TestServer, USER};

#[tokio::test]
async fn greeting_has_capability_and_crlf() {
    let server = TestServer::new();
    let mut client = server.connect_raw().await;
    let bytes = client.read_raw_chunk().await;
    let text = String::from_utf8_lossy(&bytes);
    assert!(text.starts_with("* OK [CAPABILITY "), "greeting = {text:?}");
    assert!(text.contains("IMAP4rev1"), "greeting = {text:?}");
    assert!(text.ends_with("\r\n"), "必须以 CRLF 结尾: {text:?}");
}

#[tokio::test]
async fn capability_lists_imap4rev1_and_extensions() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    let output = client.command("a1", "CAPABILITY").await;
    output.assert_tagged("a1 OK");
    let line = output
        .lines
        .iter()
        .find(|line| line.starts_with("* CAPABILITY "))
        .expect("必须回 * CAPABILITY");
    for capability in [
        "IMAP4rev1",
        "LITERAL+",
        "IDLE",
        "NAMESPACE",
        "UIDPLUS",
        "UNSELECT",
        "MOVE",
        "IDLE",
    ] {
        assert!(line.contains(capability), "缺少能力 {capability}: {line}");
    }
    assert!(
        !line.contains("LOGINDISABLED"),
        "默认配置允许明文登录: {line}"
    );
}

#[tokio::test]
async fn noop_ok_any_state() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.command("a1", "NOOP").await.assert_tagged("a1 OK");
}

#[tokio::test]
async fn logout_sends_bye_before_tagged_ok() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.send_line("a1 LOGOUT").await;
    let bye = client.read_line().await;
    assert!(bye.starts_with("* BYE"), "先 BYE: {bye:?}");
    let tagged = client.read_line().await;
    assert!(tagged.starts_with("a1 OK"), "后 tagged OK: {tagged:?}");
}

#[tokio::test]
async fn unknown_command_returns_bad_and_connection_survives() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    let output = client.command("a1", "XFOO").await;
    output.assert_tagged("a1 BAD");
    client.command("a2", "NOOP").await.assert_tagged("a2 OK");
}

#[tokio::test]
async fn empty_line_returns_bad_and_connection_survives() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.send_line("").await;
    let line = client.read_line().await;
    assert!(line.starts_with("* BAD"), "空行 → BAD: {line:?}");
    client.command("a1", "NOOP").await.assert_tagged("a1 OK");
}

#[tokio::test]
async fn pipelined_commands_are_answered_in_order() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.send_raw(b"a1 NOOP\r\na2 NOOP\r\n").await;
    let first = client.read_until_tagged("a1").await;
    assert!(first.tagged.starts_with("a1 OK"), "{first:?}");
    let second = client.read_until_tagged("a2").await;
    assert!(second.tagged.starts_with("a2 OK"), "{second:?}");
}

#[tokio::test]
async fn select_before_login_is_bad() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    let output = client.command("a1", "SELECT INBOX").await;
    output.assert_tagged("a1 BAD");
    assert!(
        output.tagged.contains("not valid in this state"),
        "{output:?}"
    );
}

#[tokio::test]
async fn fetch_before_select_is_bad() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    let output = client.command("a1", "FETCH 1 FLAGS").await;
    output.assert_tagged("a1 BAD");
}

#[tokio::test]
async fn id_exchange_works_without_authentication() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    let output = client.command("a1", "ID NIL").await;
    output.assert_tagged("a1 OK");
    assert!(
        output.lines.iter().any(|line| line.starts_with("* ID (")),
        "{output:?}"
    );
    // `ID ()` 也必须接受（RFC 2971 §3）。
    client.command("a2", "ID ()").await.assert_tagged("a2 OK");
}

#[tokio::test]
async fn namespace_reports_personal_namespace() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    let output = client.command("a1", "NAMESPACE").await;
    output.assert_tagged("a1 OK");
    assert!(
        output
            .lines
            .iter()
            .any(|line| line == "* NAMESPACE ((\"\" \"/\")) NIL NIL"),
        "{output:?}"
    );
}

#[tokio::test]
async fn enable_reports_only_effective_extensions() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    let output = client.command("a1", "ENABLE QRESYNC CONDSTORE").await;
    output.assert_tagged("a1 OK");
    assert!(
        output
            .lines
            .iter()
            .any(|line| line == "* ENABLED QRESYNC CONDSTORE"),
        "只列真正生效的扩展: {output:?}"
    );
    // 未实现的扩展不 `BAD`、也不出现在 `* ENABLED`（RFC 5161 §3.1）。
    let unknown = client.command("a2", "ENABLE FOO").await;
    unknown.assert_tagged("a2 OK");
    assert!(
        unknown.lines.iter().any(|line| line == "* ENABLED"),
        "未知扩展必须回空 ENABLED: {unknown:?}"
    );
}

#[tokio::test]
async fn compress_is_explicitly_unsupported() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    let output = client.command("a1", "COMPRESS DEFLATE").await;
    output.assert_tagged("a1 NO");
    assert!(output.tagged.contains("[CANNOT]"), "{output:?}");
}

#[tokio::test]
async fn starttls_without_upgrader_is_bad() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    let output = client.command("a1", "STARTTLS").await;
    output.assert_tagged("a1 BAD");
    assert!(output.tagged.contains("unsupported"), "{output:?}");
}

#[tokio::test]
async fn login_then_logout_keeps_ordering() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    let login = client.command("a1", &format!("LOGIN {USER} secret")).await;
    login.assert_tagged("a1 OK");
    client.send_line("a2 LOGOUT").await;
    assert!(client.read_line().await.starts_with("* BYE"));
    assert!(client.read_line().await.starts_with("a2 OK"));
}

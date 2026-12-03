//! `BODYSTRUCTURE` 单 part 扩展字段顺序的协议级验收（`RFC 3501 §7.4.2`）。
//!
//! 回归点：单 part 的扩展字段为
//! `body-ext-1part = body-fld-md5 [SP body-fld-dsp [SP body-fld-lang [SP body-fld-loc]]]`，
//! 即 `md5` 必须排在 `disposition` **之前**。Roundcube 等客户端按字段位置取值，
//! 顺序错位会把 `disposition` 当成 `md5`、把 `md5` 当成 `language`，导致
//! `text/*` 附件被当成正文重复渲染。
//!
//! 所有断言都对着 `FETCH` 应答的**裸字节行**（`AGENTS.md` §5.2）。

mod support;

use support::TestServer;

/// 单 part `text/plain`，无 `Content-Disposition`、无 language/location。
const PLAIN: &[u8] = b"From: alice@example.com\r\n\
Subject: plain\r\n\
MIME-Version: 1.0\r\n\
Content-Type: text/plain; charset=UTF-8\r\n\
\r\n\
hello\r\n";

/// 单 part `text/plain` + `Content-Disposition: attachment`（Roundcube 场景）。
const ATTACHMENT: &[u8] = b"From: alice@example.com\r\n\
Subject: attachment\r\n\
MIME-Version: 1.0\r\n\
Content-Type: text/plain; charset=UTF-8\r\n\
Content-Disposition: attachment; filename=\"report.txt\"\r\n\
\r\n\
attached\r\n";

/// 单 part `text/plain` 只带 `Content-Language`：没有 disposition 时，
/// md5 位必须是 lines 之后的第一个 `NIL`，language 不能前移。
const PLAIN_WITH_LANGUAGE: &[u8] = b"From: alice@example.com\r\n\
Subject: plain-language\r\n\
MIME-Version: 1.0\r\n\
Content-Type: text/plain; charset=UTF-8\r\n\
Content-Language: en-US\r\n\
\r\n\
hello\r\n";

/// 非文本单 part：没有 `body-fld-lines`，`md5` 紧跟 `size`。
const PDF: &[u8] = b"From: alice@example.com\r\n\
Subject: pdf\r\n\
MIME-Version: 1.0\r\n\
Content-Type: application/pdf\r\n\
Content-Language: en-US\r\n\
Content-Location: /docs/a.pdf\r\n\
\r\n\
%PDF-1.4\r\n";

/// multipart 回归：外层没有 md5 字段；子 part 扩展字段全 NIL 时输出与修复前一致。
const MULTIPART: &[u8] = b"From: alice@example.com\r\n\
Subject: multi\r\n\
MIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=\"b\"\r\n\
\r\n\
--b\r\n\
Content-Type: text/plain\r\n\
\r\n\
one\r\n\
--b\r\n\
Content-Type: text/plain\r\n\
\r\n\
two\r\n\
--b--\r\n";

/// 把应答行里 `BODYSTRUCTURE` 的顶层 list 拆成字段。
///
/// 只做测试侧的结构切分：处理引号转义与嵌套括号，不调用被测内部函数。
fn bodystructure_fields(line: &str) -> Vec<String> {
    let start = line
        .find("BODYSTRUCTURE (")
        .expect("应答行必须包含 BODYSTRUCTURE")
        + "BODYSTRUCTURE ".len();
    let bytes = line.as_bytes();
    assert_eq!(bytes[start], b'(', "BODYSTRUCTURE 后必须是 list: {line}");

    let mut fields = Vec::new();
    let mut depth = 0usize;
    let mut quoted = false;
    let mut escaped = false;
    let mut field_start = start + 1;
    let mut index = start;
    while index < bytes.len() {
        let byte = bytes[index];
        if escaped {
            escaped = false;
            index += 1;
            continue;
        }
        match byte {
            b'\\' if quoted => escaped = true,
            b'"' => quoted = !quoted,
            b'(' if !quoted => depth += 1,
            b')' if !quoted => {
                depth -= 1;
                if depth == 0 {
                    if index > field_start {
                        fields.push(line[field_start..index].to_string());
                    }
                    return fields;
                }
            }
            b' ' if !quoted && depth == 1 => {
                fields.push(line[field_start..index].to_string());
                field_start = index + 1;
            }
            _ => {}
        }
        index += 1;
    }
    panic!("BODYSTRUCTURE list 未闭合: {line}");
}

/// 投递一封邮件、SELECT、`FETCH 1 BODYSTRUCTURE`，返回唯一的 untagged 应答行。
async fn fetch_bodystructure(message: &[u8]) -> String {
    let server = TestServer::new();
    server.append("INBOX", message);
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    let output = client.command("a1", "FETCH 1 BODYSTRUCTURE").await;
    output.assert_tagged("a1 OK");
    assert_eq!(output.lines.len(), 1, "只应有一条 FETCH 应答: {output:?}");
    output.lines[0].clone()
}

#[tokio::test]
async fn singlepart_text_md5_slot_follows_lines_and_precedes_disposition() {
    let line = fetch_bodystructure(PLAIN).await;
    // 1 part、无 disposition：lines 之后依次是 md5 / dsp / lang / loc，全部 NIL。
    assert_eq!(
        line,
        "* 1 FETCH (BODYSTRUCTURE (\"TEXT\" \"PLAIN\" (\"charset\" \"UTF-8\") \
         NIL NIL \"7BIT\" 7 1 NIL NIL NIL NIL))",
        "{line}"
    );

    // 只有 language 时，md5 位（第 9 个字段）必须是 NIL，language 是第 11 个字段；
    // 若顺序错成 dsp→lang→loc→md5，这里会读成 `NIL "en-US" NIL NIL`。
    let line = fetch_bodystructure(PLAIN_WITH_LANGUAGE).await;
    assert_eq!(
        line,
        "* 1 FETCH (BODYSTRUCTURE (\"TEXT\" \"PLAIN\" (\"charset\" \"UTF-8\") \
         NIL NIL \"7BIT\" 7 1 NIL NIL \"en-US\" NIL))",
        "{line}"
    );
}

#[tokio::test]
async fn singlepart_attachment_has_nil_md5_before_disposition() {
    let line = fetch_bodystructure(ATTACHMENT).await;
    assert_eq!(
        line,
        "* 1 FETCH (BODYSTRUCTURE (\"TEXT\" \"PLAIN\" (\"charset\" \"UTF-8\") \
         NIL NIL \"7BIT\" 10 1 NIL (\"attachment\" (\"filename\" \"report.txt\")) \
         NIL NIL))",
        "{line}"
    );

    // 按客户端视角逐字段断言：第 9 个扩展字段是 md5（NIL），第 10 个才是 disposition。
    let fields = bodystructure_fields(&line);
    assert_eq!(fields.len(), 12, "单 part text 应有 12 个字段: {fields:?}");
    assert_eq!(fields[6], "10", "第 7 个字段是 size: {fields:?}");
    assert_eq!(fields[7], "1", "第 8 个字段是 lines: {fields:?}");
    assert_eq!(fields[8], "NIL", "第 9 个字段必须是 md5=NIL: {fields:?}");
    assert_eq!(
        fields[9], "(\"attachment\" (\"filename\" \"report.txt\"))",
        "第 10 个字段才是 disposition: {fields:?}"
    );
    assert_eq!(fields[10], "NIL", "第 11 个字段是 language: {fields:?}");
    assert_eq!(fields[11], "NIL", "第 12 个字段是 location: {fields:?}");
}

#[tokio::test]
async fn singlepart_non_text_md5_follows_size() {
    let line = fetch_bodystructure(PDF).await;
    assert_eq!(
        line,
        "* 1 FETCH (BODYSTRUCTURE (\"APPLICATION\" \"PDF\" NIL NIL NIL \"7BIT\" \
         10 NIL NIL \"en-US\" \"/docs/a.pdf\"))",
        "{line}"
    );

    let fields = bodystructure_fields(&line);
    assert_eq!(fields.len(), 11, "非文本单 part 应有 11 个字段: {fields:?}");
    assert_eq!(fields[6], "10", "第 7 个字段是 size: {fields:?}");
    assert_eq!(
        fields[7], "NIL",
        "非文本无 lines，第 8 个字段必须是 md5=NIL: {fields:?}"
    );
    assert_eq!(fields[8], "NIL", "第 9 个字段是 disposition: {fields:?}");
    assert_eq!(
        fields[9], "\"en-US\"",
        "第 10 个字段是 language: {fields:?}"
    );
    assert_eq!(
        fields[10], "\"/docs/a.pdf\"",
        "第 11 个字段是 location: {fields:?}"
    );
}

#[tokio::test]
async fn multipart_bodystructure_wrapper_is_unchanged() {
    let line = fetch_bodystructure(MULTIPART).await;
    // 外层 multipart 扩展字段是 `params dsp lang loc`，没有 md5；
    // 子 part 的扩展字段全 NIL，修复前后逐字节一致。
    assert_eq!(
        line,
        "* 1 FETCH (BODYSTRUCTURE ((\"TEXT\" \"PLAIN\" NIL NIL NIL \"7BIT\" 3 1 \
         NIL NIL NIL NIL) (\"TEXT\" \"PLAIN\" NIL NIL NIL \"7BIT\" 3 1 \
         NIL NIL NIL NIL) \"MIXED\" (\"boundary\" \"b\") NIL NIL NIL))",
        "{line}"
    );
}

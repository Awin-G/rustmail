//! 退信（DSN）生成与防回环（`docs/protocol/smtp-extensions.md` §8.5、§8.6）。
//!
//! 硬性规则：
//! - 退信信封发件人**恒为** `<>`（RFC 5321 §4.5.5、RFC 3461 §6.1）；
//! - 顶层 `multipart/report; report-type=delivery-status`（RFC 3462 §2、RFC 3461 §6.2）；
//! - `message/delivery-status` 逐失败收件人一段，字段用 RFC 3463 状态码；
//! - 生成器所有行**严格 CRLF**（RFC 5321 §2.3.8），不用平台换行；
//! - 带 `X-Rustmail-Bounce` 深度头；`bounce_depth >= max_bounce_depth` 或原发件人为空
//!   → **不再生成退信**（double-bounce 抑制，RFC 5321 §4.5.5 / §6.1）；
//! - 只回原消息头部（RFC 3461 §6.2 允许大消息只回头部），上限 [`DEFAULT_MAX_ORIGINAL_BYTES`]，
//!   保证退信生成本身内存有界。
//!
//! 本域发件人短路（不走出站队列，直接 store 投递）由 worker 负责路由；
//! 本模块只定义“退信消息”与抑制判定。

use std::path::Path;

use time::OffsetDateTime;

use crate::outbound::client::RecipientFailure;
use crate::outbound::queue::{QueueEntry, QueueStore};

/// 默认最大退信深度：第一代退信（depth=1）投递失败不再产生第二代。
pub const DEFAULT_MAX_BOUNCE_DEPTH: u32 = 1;
/// 回附原消息的上限（RFC 3461 §6.2：超过实现指定长度时只回头部）。
pub const DEFAULT_MAX_ORIGINAL_BYTES: usize = 64 * 1024;
/// `X-Rustmail-Bounce` 头的名字（本系统生成退信的深度标记）。
pub const BOUNCE_HEADER: &str = "X-Rustmail-Bounce";

/// 不生成退信的原因（进 `bounce_total{reason}` 指标）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BounceSuppressed {
    /// 原消息 reverse-path 为空：RFC 5321 §4.5.5 规定不得回复。
    NullSender,
    /// 原消息本身是退信且深度已达上限：防双退信风暴。
    MaxDepth,
    /// 没有可报告的永久失败收件人。
    NoFailures,
}

impl BounceSuppressed {
    pub fn reason(self) -> &'static str {
        match self {
            Self::NullSender => "null_sender",
            Self::MaxDepth => "max_depth",
            Self::NoFailures => "no_failures",
        }
    }
}

/// 退信生成配置。
#[derive(Debug, Clone)]
pub struct BounceConfig {
    /// 本机 canonical 主机名（`Reporting-MTA` 与 `From:` 域名）。
    pub hostname: String,
    /// 最大退信深度（`docs/protocol/smtp-extensions.md` §8.6）。
    pub max_bounce_depth: u32,
    /// 回附原消息的最大字节数。
    pub max_original_bytes: usize,
}

impl BounceConfig {
    pub fn new(hostname: impl Into<String>) -> Self {
        Self {
            hostname: hostname.into(),
            max_bounce_depth: DEFAULT_MAX_BOUNCE_DEPTH,
            max_original_bytes: DEFAULT_MAX_ORIGINAL_BYTES,
        }
    }
}

/// 一个失败收件人的 DSN 记录（`message/delivery-status` 的一段）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BounceRecipient {
    pub final_recipient: String,
    /// RFC 3463 状态码，例如 `5.1.1` / `4.4.7`。
    pub status: String,
    /// `Diagnostic-Code: smtp; ...` 的文本（不含前缀）。
    pub diagnostic: String,
    pub remote_mta: Option<String>,
    /// 原 `RCPT` 的 `ORCPT`（RFC 3461 §6.3 (d)，没有则不下去）。
    pub original_recipient: Option<String>,
}

impl BounceRecipient {
    pub fn from_failure(failure: &RecipientFailure, remote_mta: Option<&str>) -> Self {
        Self {
            final_recipient: failure.recipient.clone(),
            status: failure.status_or_default(),
            diagnostic: format!("{} {}", failure.code, failure.text.trim()),
            remote_mta: remote_mta.map(str::to_string),
            original_recipient: None,
        }
    }

    /// 过期放弃（RFC 3463 §3.5 `X.4.7 Delivery time expired`）。
    pub fn expired(recipient: &str, last_error: Option<&str>) -> Self {
        Self {
            final_recipient: recipient.to_string(),
            status: "4.4.7".to_string(),
            diagnostic: last_error.unwrap_or("delivery time expired").to_string(),
            remote_mta: None,
            original_recipient: None,
        }
    }
}

/// 生成好的退信消息（尚未入队；路由由 worker 决定）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BounceMessage {
    /// 退信收件人（原信封发件人，已去尖括号）。
    pub recipient: String,
    /// 退信信封发件人：恒为 `<>`。
    pub envelope_from: String,
    pub depth: u32,
    pub original_id: String,
    /// 完整正文（严格 CRLF；上限由配置约束，内存有界）。
    pub body: Vec<u8>,
}

impl BounceMessage {
    /// 构造退信队列项（`mail_from` 恒 `<>`、`is_dsn = true`、深度递增）。
    pub fn queue_entry(&self, id: impl Into<String>, created_at: i64, size: u64) -> QueueEntry {
        let mut entry = QueueEntry::new(
            id,
            self.envelope_from.clone(),
            [self.recipient.clone()],
            size,
            created_at,
        );
        entry.bounce_depth = self.depth;
        entry.is_dsn = true;
        entry
    }

    /// 把退信发布进 `queue/`（仍走 outbound 队列，便于重试与审计）。
    pub fn enqueue(&self, store: &QueueStore, id: &str, created_at: i64) -> std::io::Result<()> {
        let entry = self.queue_entry(id, created_at, self.body.len() as u64);
        store.publish(&entry, &self.body)?;
        Ok(())
    }
}

/// 是否允许生成退信（`smtp-extensions.md` §8.6 的两条抑制）。
pub fn suppression(original: &QueueEntry, max_bounce_depth: u32) -> Result<(), BounceSuppressed> {
    if original.is_null_sender() {
        return Err(BounceSuppressed::NullSender);
    }
    if original.bounce_depth >= max_bounce_depth {
        return Err(BounceSuppressed::MaxDepth);
    }
    Ok(())
}

/// 生成退信正文；被抑制时返回 [`BounceSuppressed`]。
///
/// `original_headers` 由调用方从原消息文件流式截取（最多
/// [`BounceConfig::max_original_bytes`]），本函数不再读盘。
pub fn generate(
    config: &BounceConfig,
    original: &QueueEntry,
    recipients: &[BounceRecipient],
    original_headers: &[u8],
    now: i64,
) -> Result<BounceMessage, BounceSuppressed> {
    suppression(original, config.max_bounce_depth)?;
    if recipients.is_empty() {
        return Err(BounceSuppressed::NoFailures);
    }
    let sender = original
        .sender_address()
        .ok_or(BounceSuppressed::NullSender)?;
    let host = sanitize(&config.hostname);
    let boundary = sanitize(&format!(
        "Rustmail-Bounce-{}-{}",
        sanitize(&original.id),
        now
    ));
    let depth = original.bounce_depth.saturating_add(1);
    let date = format_date(now);
    let message_id = format!("<{}.{}.bounce@{}>", sanitize(&original.id), now, host);

    let mut body = Vec::with_capacity(8 * 1024);
    push(
        &mut body,
        &format!("From: Mail Delivery System <MAILER-DAEMON@{host}>\r\n"),
    );
    push(&mut body, &format!("To: <{}>\r\n", sanitize(sender)));
    push(
        &mut body,
        "Subject: Undelivered Mail Returned to Sender\r\n",
    );
    push(&mut body, &format!("Date: {date}\r\n"));
    push(&mut body, &format!("Message-ID: {message_id}\r\n"));
    push(&mut body, "Auto-Submitted: auto-replied\r\n");
    push(&mut body, "Precedence: bulk\r\n");
    push(&mut body, "MIME-Version: 1.0\r\n");
    push(
        &mut body,
        &format!(
            "Content-Type: multipart/report; report-type=delivery-status; boundary=\"{boundary}\"\r\n"
        ),
    );
    // 深度头放在 MIME 头之后、正文之前，便于入站侧流式扫描（§8.6 自环检测）。
    push(
        &mut body,
        &format!(
            "{BOUNCE_HEADER}: v=1; depth={depth}; original-id={}\r\n",
            sanitize(&original.id)
        ),
    );
    push(&mut body, "\r\n");

    // 第 1 部分：人类可读说明。
    push(&mut body, &format!("--{boundary}\r\n"));
    push(&mut body, "Content-Type: text/plain; charset=utf-8\r\n");
    push(&mut body, "Content-Transfer-Encoding: 8bit\r\n");
    push(&mut body, "\r\n");
    push(
        &mut body,
        &format!(
            "This is the mail system at host {host}.\r\n\r\n\
             Your message could not be delivered to one or more recipients.\r\n\
             The reason is given below.  This is a permanent error; the message\r\n\
             will not be retried.\r\n"
        ),
    );

    // 第 2 部分：machine-readable delivery-status（RFC 3461 §6.3）。
    push(&mut body, &format!("--{boundary}\r\n"));
    push(&mut body, "Content-Type: message/delivery-status\r\n");
    push(&mut body, "\r\n");
    push(&mut body, &format!("Reporting-MTA: dns; {host}\r\n"));
    for recipient in recipients {
        push(&mut body, "\r\n");
        if let Some(original_recipient) = recipient.original_recipient.as_ref() {
            push(
                &mut body,
                &format!("Original-Recipient: {}\r\n", sanitize(original_recipient)),
            );
        }
        push(
            &mut body,
            &format!(
                "Final-Recipient: rfc822; {}\r\n",
                sanitize(&recipient.final_recipient)
            ),
        );
        push(&mut body, "Action: failed\r\n");
        push(
            &mut body,
            &format!("Status: {}\r\n", sanitize(&recipient.status)),
        );
        if let Some(remote_mta) = recipient.remote_mta.as_ref() {
            push(
                &mut body,
                &format!("Remote-MTA: dns; {}\r\n", sanitize(remote_mta)),
            );
        }
        push(
            &mut body,
            &format!(
                "Diagnostic-Code: smtp; {}\r\n",
                sanitize(&recipient.diagnostic)
            ),
        );
    }

    // 第 3 部分：原消息头部（超过上限时只回头部，RFC 3461 §6.2）。
    push(&mut body, &format!("--{boundary}\r\n"));
    push(&mut body, "Content-Type: text/rfc822-headers\r\n");
    push(&mut body, "\r\n");
    let headers = truncate_headers(original_headers, config.max_original_bytes);
    body.extend_from_slice(headers);
    if !headers.ends_with(b"\r\n") && !headers.is_empty() {
        push(&mut body, "\r\n");
    }
    push(&mut body, &format!("--{boundary}--\r\n"));

    Ok(BounceMessage {
        recipient: sender.to_string(),
        envelope_from: "<>".to_string(),
        depth,
        original_id: original.id.clone(),
        body,
    })
}

/// 从入站头块里解析 `X-Rustmail-Bounce: ... depth=N ...`（防回环检测用）。
pub fn parse_bounce_depth(headers: &[u8]) -> Option<u32> {
    for line in headers.split(|&byte| byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let Some(colon) = line.iter().position(|&byte| byte == b':') else {
            continue;
        };
        let name = std::str::from_utf8(&line[..colon]).ok()?.trim();
        if !name.eq_ignore_ascii_case(BOUNCE_HEADER) {
            continue;
        }
        let value = std::str::from_utf8(&line[colon + 1..]).ok()?;
        for token in value.split([';', ' ', ',']) {
            let token = token.trim();
            if let Some(depth) = token.strip_prefix("depth=") {
                return depth.trim().parse().ok();
            }
        }
    }
    None
}

/// 截断原消息头部到 `limit` 字节，且只切在 CRLF 边界（不产生半行）。
pub(super) fn truncate_headers(headers: &[u8], limit: usize) -> &[u8] {
    let end = headers.len().min(limit);
    let slice = &headers[..end];
    // 找到最后一个完整行结束（包括空行 = 头块结束）的位置。
    if end == headers.len() {
        return slice;
    }
    match slice.windows(2).rposition(|window| window == b"\r\n") {
        Some(position) => &headers[..position + 2],
        None => &[],
    }
}

pub(super) fn push(body: &mut Vec<u8>, text: &str) {
    body.extend_from_slice(text.as_bytes());
}

/// 头值/地址清洗：不允许 CR/LF/控制字符进入生成器（外部输入不可信）。
pub(super) fn sanitize(value: &str) -> String {
    value
        .chars()
        .filter(|character| !character.is_control())
        .collect::<String>()
        .trim()
        .to_string()
}

/// RFC 5322 §3.3 固定格式日期（不依赖 `time` 的 formatting feature）。
pub(super) fn format_date(now: i64) -> String {
    const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let Ok(time) = OffsetDateTime::from_unix_timestamp(now) else {
        return "Thu, 01 Jan 1970 00:00:00 +0000".to_string();
    };
    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} +0000",
        WEEKDAYS[usize::from(time.weekday().number_days_from_sunday())],
        time.day(),
        MONTHS[usize::from(u8::from(time.month())) - 1],
        time.year(),
        time.hour(),
        time.minute(),
        time.second()
    )
}

/// 读取原消息头部（流式，最多 `limit` 字节）供 DSN 回附。
pub async fn read_original_headers(path: &Path, limit: usize) -> std::io::Result<Vec<u8>> {
    use tokio::io::AsyncReadExt;
    let mut file = tokio::fs::File::open(path).await?;
    let mut buffer = vec![0u8; limit.clamp(1, DEFAULT_MAX_ORIGINAL_BYTES)];
    let mut read = 0usize;
    while read < buffer.len() {
        let n = file.read(&mut buffer[read..]).await?;
        if n == 0 {
            break;
        }
        read += n;
    }
    buffer.truncate(read);
    Ok(buffer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbound::queue::QueueEntry;

    fn original() -> QueueEntry {
        QueueEntry::new(
            "20261202T000000Z-0001-dead",
            "<alice@example.com>",
            ["bob@example.com"],
            4096,
            1_000,
        )
    }

    fn failure() -> BounceRecipient {
        BounceRecipient {
            final_recipient: "bob@example.com".to_string(),
            status: "5.1.1".to_string(),
            diagnostic: "550 5.1.1 no such user".to_string(),
            remote_mta: Some("mx.example.com".to_string()),
            original_recipient: None,
        }
    }

    #[test]
    fn bounce_is_multipart_report_with_empty_envelope_and_depth_header() {
        let config = BounceConfig::new("mail.example.com");
        let bounce = generate(
            &config,
            &original(),
            &[failure()],
            b"From: alice@example.com\r\nSubject: hi\r\n\r\nbody\r\n",
            2_000,
        )
        .expect("应生成退信");
        assert_eq!(bounce.envelope_from, "<>");
        assert_eq!(bounce.recipient, "alice@example.com");
        assert_eq!(bounce.depth, 1);
        let text = String::from_utf8(bounce.body.clone()).expect("DSN 必须是 UTF-8/ASCII");
        assert!(text.contains("multipart/report; report-type=delivery-status"));
        assert!(text.contains("Content-Type: message/delivery-status"));
        assert!(text.contains("Content-Type: text/rfc822-headers"));
        assert!(text.contains("Reporting-MTA: dns; mail.example.com"));
        assert!(text.contains("Final-Recipient: rfc822; bob@example.com"));
        assert!(text.contains("Action: failed"));
        assert!(text.contains("Status: 5.1.1"));
        assert!(text.contains("Remote-MTA: dns; mx.example.com"));
        assert!(text.contains("Diagnostic-Code: smtp; 550 5.1.1 no such user"));
        assert!(
            text.contains(
                "X-Rustmail-Bounce: v=1; depth=1; original-id=20261202T000000Z-0001-dead"
            )
        );
        // 严格 CRLF：任何裸 LF 前面必须紧跟 CR。
        let bytes = bounce.body.as_slice();
        for (index, &byte) in bytes.iter().enumerate() {
            if byte == b'\n' {
                assert!(
                    index > 0 && bytes[index - 1] == b'\r',
                    "第 {index} 字节是裸 LF"
                );
            }
        }
        assert!(text.ends_with("--\r\n") || text.contains("--\r\n"));
        assert!(
            text.contains("Content-Type: text/rfc822-headers\r\n\r\nFrom: alice@example.com\r\n")
        );
    }

    #[test]
    fn null_sender_suppresses_bounce() {
        let mut entry = original();
        entry.mail_from = "<>".into();
        let config = BounceConfig::new("mail.example.com");
        let error = generate(&config, &entry, &[failure()], b"", 2_000).unwrap_err();
        assert_eq!(error, BounceSuppressed::NullSender);
        assert_eq!(error.reason(), "null_sender");
    }

    #[test]
    fn max_depth_suppresses_second_generation_bounce() {
        let mut entry = original();
        entry.bounce_depth = 1;
        let config = BounceConfig::new("mail.example.com");
        let error = generate(&config, &entry, &[failure()], b"", 2_000).unwrap_err();
        assert_eq!(error, BounceSuppressed::MaxDepth);

        // 自定义更深的策略允许第二代。
        let mut deep = BounceConfig::new("mail.example.com");
        deep.max_bounce_depth = 2;
        let bounce = generate(&deep, &entry, &[failure()], b"", 2_000).unwrap();
        assert_eq!(bounce.depth, 2);
    }

    #[test]
    fn no_failures_means_no_bounce() {
        let config = BounceConfig::new("mail.example.com");
        assert_eq!(
            generate(&config, &original(), &[], b"", 2_000).unwrap_err(),
            BounceSuppressed::NoFailures
        );
    }

    #[test]
    fn bounce_depth_parsing_works_for_generated_header() {
        let config = BounceConfig::new("mail.example.com");
        let bounce = generate(&config, &original(), &[failure()], b"", 2_000).unwrap();
        assert_eq!(parse_bounce_depth(&bounce.body), Some(1));
        assert_eq!(
            parse_bounce_depth(
                b"Subject: x\r\nX-Rustmail-Bounce: v=1; original-id=a; depth=3\r\n\r\n"
            ),
            Some(3)
        );
        assert_eq!(parse_bounce_depth(b"Subject: x\r\n\r\n"), None);
    }

    #[test]
    fn original_headers_are_truncated_on_line_boundaries() {
        let headers = b"Header-One: a\r\nHeader-Two: b\r\nHeader-Three: c\r\n\r\nbody";
        assert_eq!(
            truncate_headers(headers, 15),
            b"Header-One: a\r\n",
            "必须切在完整行边界"
        );
        assert_eq!(truncate_headers(headers, headers.len() + 10), headers);
        assert_eq!(truncate_headers(headers, 3), b"");
    }

    #[test]
    fn dsn_recipient_records_map_from_client_failures() {
        let failure = RecipientFailure {
            recipient: "bob@example.com".to_string(),
            code: 550,
            status: None,
            text: "no such user".to_string(),
        };
        let record = BounceRecipient::from_failure(&failure, Some("mx.example.com"));
        assert_eq!(record.status, "5.0.0");
        assert_eq!(record.diagnostic, "550 no such user");
        assert_eq!(record.remote_mta.as_deref(), Some("mx.example.com"));

        let expired = BounceRecipient::expired("bob@example.com", Some("timed out"));
        assert_eq!(expired.status, "4.4.7");
    }

    #[test]
    fn header_injection_in_addresses_is_neutralised() {
        let mut entry = original();
        entry.mail_from = "<alice@example.com\r\nBcc: evil@example.com>".into();
        let config = BounceConfig::new("mail.example.com");
        let bounce = generate(&config, &entry, &[failure()], b"", 2_000).unwrap();
        let text = String::from_utf8(bounce.body).unwrap();
        assert!(!text.contains("\r\nBcc:"), "头注入必须被清洗: {text}");
        assert!(text.contains("To: <alice@example.comBcc: evil@example.com>"));
    }

    #[tokio::test]
    async fn read_original_headers_is_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("message.eml");
        tokio::fs::write(&path, vec![b'a'; 1000]).await.unwrap();
        let headers = read_original_headers(&path, 128).await.unwrap();
        assert_eq!(headers.len(), 128);
    }
}

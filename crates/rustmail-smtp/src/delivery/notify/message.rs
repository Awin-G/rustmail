//! 通知邮件的渲染：头块、正文、RFC 2047 主题编码，以及被拒邮件的“自动生成物”探针。
//!
//! 产物是**完整的一封邮件字节**（含 `Return-Path:` / `Received:`，严格 CRLF），
//! 由 [`super::state::NotifyState::deliver`] 直接写进收件人 Maildir 的 INBOX。
//!
//! 约束（`docs/architecture/notifications.md` §3）：
//! - 正文纯文本、UTF-8、8bit，不含堆栈、不含服务器内部路径；
//! - 主题 `[rustmail] 投递被拒：<原因摘要>`，非 ASCII 部分按 RFC 2047 编码；
//! - 必带头：`Auto-Submitted: auto-generated`、`X-Rustmail-Notification: inbound-reject`、
//!   唯一的 `Message-ID`；
//! - 所有外部输入先经 [`received::sanitize`] 折掉控制字符，防止头部/正文注入。

use time::OffsetDateTime;

use crate::delivery::received;

use super::RejectionNotice;

/// 头块探针上限：只缓存正文前的 [`HEADER_PROBE_BYTES`] 字节（`Auto-Submitted` 等标记
/// 按 RFC 5322 §3.6 必须出现在头块里，8 KiB 足够容纳畸形长头）。
pub(super) const HEADER_PROBE_BYTES: usize = 8 * 1024;

/// 通知邮件头里的标记（防环用；本系统生成的通知再被拒时不再通知）。
pub(super) const NOTIFICATION_HEADER: &str = "X-Rustmail-Notification";
/// `X-Rustmail-Notification` 的取值。
pub(super) const NOTIFICATION_MARK: &str = "inbound-reject";

/// 流式头块探针：判断被拒邮件本身是不是自动生成物（DSN / 通知 / 自动回复）。
#[derive(Debug, Default, Clone)]
pub(crate) struct HeaderProbe {
    buffer: Vec<u8>,
    sealed: bool,
}

impl HeaderProbe {
    /// 喂入一个正文块（DATA/BDAT 都按块调用）；满了或头块结束就封口。
    pub(crate) fn feed(&mut self, chunk: &[u8]) {
        if self.sealed {
            return;
        }
        let room = HEADER_PROBE_BYTES.saturating_sub(self.buffer.len());
        let take = chunk.len().min(room);
        self.buffer.extend_from_slice(&chunk[..take]);
        if self.buffer.len() >= HEADER_PROBE_BYTES || header_block_ends(&self.buffer) {
            self.sealed = true;
        }
    }

    /// 被拒邮件是否已经是自动生成物（Linux 上的“空信封 + 自动头”双保险之一）。
    pub(crate) fn is_auto_generated(&self) -> bool {
        header_marks_auto_generated(&self.buffer)
    }
}

/// 头块是否已结束（空行）。
fn header_block_ends(buffer: &[u8]) -> bool {
    if buffer.starts_with(b"\r\n") || buffer.starts_with(b"\n") {
        return true;
    }
    buffer.windows(4).any(|window| window == b"\r\n\r\n")
        || buffer.windows(2).any(|window| window == b"\n\n")
}

/// 头块里是否有“自动生成物”标记（只看头块，遇空行即停）。
///
/// 命中任一条即视为 DSN/通知/自动回复：
/// - `Auto-Submitted:` 且取值不是 `no`（RFC 3834 §5）；
/// - 本系统的 `X-Rustmail-Notification` / `X-Rustmail-DSN` / `X-Rustmail-Bounce`；
/// - `Content-Type: multipart/report`（RFC 3462 的机器可读报告，退信/延迟通知）。
fn header_marks_auto_generated(headers: &[u8]) -> bool {
    for line in headers.split(|byte| *byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            break;
        }
        let Some(colon) = line.iter().position(|byte| *byte == b':') else {
            continue;
        };
        let Ok(name) = std::str::from_utf8(&line[..colon]) else {
            continue;
        };
        let name = name.trim();
        let value = std::str::from_utf8(&line[colon + 1..])
            .unwrap_or_default()
            .trim();
        let auto_submitted =
            name.eq_ignore_ascii_case("Auto-Submitted") && !value.eq_ignore_ascii_case("no");
        let rustmail_marker = name.eq_ignore_ascii_case(NOTIFICATION_HEADER)
            || name.eq_ignore_ascii_case("X-Rustmail-DSN")
            || name.eq_ignore_ascii_case("X-Rustmail-Bounce");
        let report = name.eq_ignore_ascii_case("Content-Type")
            && value.to_ascii_lowercase().contains("multipart/report");
        if auto_submitted || rustmail_marker || report {
            return true;
        }
    }
    false
}

/// 渲染一封通知邮件的完整字节。
pub(super) struct MessageInput<'a> {
    /// 本机 canonical 主机名（`postmaster@<hostname>` 与 `Received:` 用）。
    pub hostname: &'a str,
    /// 收件地址（`To:` 与 `Received: ... for`）。
    pub to: &'a str,
    /// 本条通知的唯一 ID（`Message-ID` / `Received: ... id` / 日志 grep 用）。
    pub id: &'a str,
    /// 拒收事实。
    pub notice: &'a RejectionNotice,
    /// 当前 UTC 时间。
    pub now: OffsetDateTime,
    /// 服务器本地时区偏移（`None` = 只用 UTC）。
    pub local_offset_secs: Option<i32>,
    /// 是否走“通知管理员”兜底（正文会多一行说明）。
    pub admin: bool,
}

pub(super) fn render(input: &MessageInput<'_>) -> Vec<u8> {
    let hostname = received::sanitize(input.hostname);
    let to = received::sanitize(input.to);
    let sender = format!("postmaster@{hostname}");
    let date = received::rfc5322_date(input.now);
    let mut out = String::with_capacity(1536);

    // ---- 头块（顺序：Return-Path → Received → Date/From/To/Subject/Message-ID → 标记）----
    out.push_str(&format!("Return-Path: <{sender}>\r\n"));
    out.push_str(&format!(
        "Received: by {hostname} with ESMTP id {} for <{to}>; {date}\r\n",
        received::sanitize(input.id)
    ));
    out.push_str(&format!("Date: {date}\r\n"));
    out.push_str(&format!("From: {sender}\r\n"));
    out.push_str(&format!("To: <{to}>\r\n"));
    out.push_str(&format!(
        "Subject: [rustmail] {}\r\n",
        encode_rfc2047(&format!(
            "投递被拒：{}",
            received::sanitize(input.notice.reason.summary())
        ))
    ));
    out.push_str(&format!(
        "Message-ID: <{}@{}>\r\n",
        received::sanitize(input.id),
        hostname
    ));
    out.push_str("Auto-Submitted: auto-generated\r\n");
    out.push_str(&format!("{NOTIFICATION_HEADER}: {NOTIFICATION_MARK}\r\n"));
    out.push_str("MIME-Version: 1.0\r\n");
    out.push_str("Content-Type: text/plain; charset=\"UTF-8\"\r\n");
    out.push_str("Content-Transfer-Encoding: 8bit\r\n");
    out.push_str("\r\n");
    out.push_str(&render_body(input));
    out.into_bytes()
}

fn render_body(input: &MessageInput<'_>) -> String {
    let notice = input.notice;
    let utc = format_utc(input.now);
    let local = input
        .local_offset_secs
        .map(|offset| {
            format!(
                "{}（UTC {utc}）",
                format_local(input.now, i64::from(offset))
            )
        })
        .unwrap_or_else(|| format!("{utc}（UTC；服务器本地时区不可用）"));
    let peer = notice
        .peer
        .map(|peer| received::sanitize(&peer.ip().to_string()))
        .unwrap_or_else(|| "unknown".to_string());
    let helo = notice
        .helo
        .as_deref()
        .map(received::sanitize)
        .unwrap_or_else(|| "unknown".to_string());
    let from = if notice.reverse_path.is_empty() {
        "<>".to_string()
    } else {
        format!("<{}>", received::sanitize(&notice.reverse_path))
    };
    let recipients = if notice.recipients.is_empty() {
        "（无：拒收发生在收件人被确认之前）".to_string()
    } else {
        notice
            .recipients
            .iter()
            .map(|(_, address)| format!("<{}>", received::sanitize(address)))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let enhanced = notice
        .enhanced
        .as_deref()
        .map(|enhanced| format!(" {enhanced}"))
        .unwrap_or_default();
    let stage = notice.stage.label();
    let reason = received::sanitize(notice.reason.summary());
    let journal_since = format_journal_utc(input.now);
    let id = received::sanitize(&notice.conversation_id);
    let hostname = received::sanitize(input.hostname);
    let mut body = String::with_capacity(1024);
    body.push_str("这是一封由 rustmail 自动生成的通知：一封发往你邮箱的入站邮件被拒收，\r\n");
    body.push_str("因此它不会出现在你的收件箱里。本通知只描述协议事实，不含堆栈或服务器路径。\r\n");
    if input.admin {
        body.push_str("\r\n本通知投递给管理员：拒收发生在确定收件人之前，或收件人邮箱不可用。\r\n");
    }
    body.push_str("\r\n");
    body.push_str(&format!("时间：{local}\r\n"));
    body.push_str(&format!("阶段：{stage}\r\n"));
    body.push_str(&format!("原因：{reason}\r\n"));
    body.push_str(&format!("SMTP 应答：{}{enhanced}\r\n", notice.reply_code));
    body.push_str(&format!("对端 IP：{peer}\r\n"));
    body.push_str(&format!("对端 HELO：{helo}\r\n"));
    body.push_str(&format!("MAIL FROM：{from}\r\n"));
    body.push_str(&format!("RCPT TO：{recipients}\r\n"));
    body.push_str(&format!("消息 ID：{id}\r\n"));
    body.push_str("\r\n查看详细日志：\r\n");
    body.push_str(&format!(
        "  journalctl -u rustmail --since '{journal_since}' | grep '{id}'\r\n"
    ));
    body.push_str(&format!(
        "或在管理面板「审计日志」按时间筛选：https://{hostname}/ （登录后）\r\n"
    ));
    body.push_str("\r\n-- \r\nrustmail 自动通知（inbound-reject）\r\n");
    body
}

/// `YYYY-MM-DD HH:MM:SS +HH:MM`（固定格式，不用时区名）。
fn format_local(now: OffsetDateTime, offset_secs: i64) -> String {
    let shifted = now + time::Duration::seconds(offset_secs);
    let sign = if offset_secs < 0 { '-' } else { '+' };
    let abs = offset_secs.abs();
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} {sign}{:02}:{:02}",
        shifted.year(),
        u8::from(shifted.month()),
        shifted.day(),
        shifted.hour(),
        shifted.minute(),
        shifted.second(),
        abs / 3600,
        (abs % 3600) / 60,
    )
}

/// `YYYY-MM-DDTHH:MM:SSZ`（journalctl `--since` 用）。
fn format_utc(now: OffsetDateTime) -> String {
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    )
}

/// journalctl 的时间参数（与 [`format_utc`] 相同，保留独立函数以明确语义）。
fn format_journal_utc(now: OffsetDateTime) -> String {
    format_utc(now)
}

/// RFC 2047 编码：非 ASCII 主题按 base64 encoded-word 折行（每词 ≤ 45 字节原文）。
fn encode_rfc2047(text: &str) -> String {
    use base64::Engine as _;
    const CHUNK: usize = 45;
    if text.is_ascii() {
        return text.to_string();
    }
    let engine = base64::engine::general_purpose::STANDARD;
    let mut words: Vec<String> = Vec::new();
    let mut start = 0;
    while start < text.len() {
        let mut end = (start + CHUNK).min(text.len());
        while end > start && !text.is_char_boundary(end) {
            end -= 1;
        }
        let encoded = engine.encode(&text.as_bytes()[start..end]);
        words.push(format!("=?UTF-8?B?{encoded}?="));
        start = end;
    }
    words.join("\r\n ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc2047_round_trips_non_ascii_subject() {
        use base64::Engine as _;
        let encoded = encode_rfc2047("投递被拒：邮件超过本站允许的单封大小上限");
        assert!(encoded.starts_with("=?UTF-8?B?"), "{encoded}");
        let mut decoded = String::new();
        for word in encoded.split("\r\n ") {
            let body = word
                .strip_prefix("=?UTF-8?B?")
                .and_then(|rest| rest.strip_suffix("?="))
                .expect("必须是 base64 encoded-word");
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(body)
                .expect("合法 base64");
            decoded.push_str(&String::from_utf8(bytes).unwrap());
        }
        assert_eq!(decoded, "投递被拒：邮件超过本站允许的单封大小上限");
    }

    #[test]
    fn header_probe_seals_after_blank_line() {
        let mut probe = HeaderProbe::default();
        probe.feed(b"Subject: x\r\nAuto-Submitted: auto-generated\r\n\r\nbody");
        assert!(probe.is_auto_generated());
        probe.feed(b"X-Rustmail-Notification: inbound-reject\r\n\r\n");
        // 已封口：正文里的同名文本不算头。
        assert!(probe.is_auto_generated());
    }

    #[test]
    fn header_probe_ignores_body_only_markers() {
        let mut probe = HeaderProbe::default();
        probe.feed(b"Subject: x\r\n\r\nAuto-Submitted: auto-generated\r\n");
        assert!(!probe.is_auto_generated(), "正文里的标记不参与防环判定");
    }

    #[test]
    fn header_probe_accepts_split_header_blocks() {
        let mut probe = HeaderProbe::default();
        probe.feed(b"Subject: x\r\nX-Rustm");
        assert!(!probe.is_auto_generated());
        probe.feed(b"ail-DSN: delayed\r\n\r\n");
        assert!(probe.is_auto_generated());
    }
}

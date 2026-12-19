//! SMTP 应答构造与 DATA 阶段的点透明处理。
//!
//! **多行应答的终止行必须是 `<code> `（空格）而不是 `<code>-`**，这是旧系统让客户端
//! 挂死的根因（`docs/protocol/smtp-core.md` §4.1、§2.2.1）。[`Reply`] 在编码时统一
//! 决定分隔符：只有最后一行用空格，其余行用 `-`，任何构造路径都无法绕过。
//!
//! 所有生成字节一律以 `\r\n` 结尾（RFC 5321 §2.3.8）。

use std::borrow::Cow;

use bytes::{BufMut, BytesMut};

/// 单条应答行最大长度（含 CRLF，RFC 5321 §4.5.3.1.5）。
pub const MAX_REPLY_LINE: usize = 512;

/// RFC 3463 增强状态码 `class.subject.detail`。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnhancedStatus {
    class: u8,
    subject: u8,
    detail: u8,
}

impl EnhancedStatus {
    pub const fn new(class: u8, subject: u8, detail: u8) -> Self {
        Self {
            class,
            subject,
            detail,
        }
    }

    pub const fn class(self) -> u8 {
        self.class
    }

    /// 线上文本形式，例如 `2.1.0`。
    pub fn as_str(self) -> String {
        format!("{}.{}.{}", self.class, self.subject, self.detail)
    }

    // 本项目应答码总表（docs/protocol/smtp-core.md §4.2）用到的增强码。
    pub const OK: Self = Self::new(2, 0, 0);
    pub const MAIL_OK: Self = Self::new(2, 1, 0);
    pub const RCPT_OK: Self = Self::new(2, 1, 5);
    pub const AUTH_OK: Self = Self::new(2, 7, 0);

    pub const BAD_SEQUENCE: Self = Self::new(5, 5, 1);
    pub const SYNTAX: Self = Self::new(5, 5, 2);
    pub const INVALID_PARAMETER: Self = Self::new(5, 5, 4);
    pub const NOT_IMPLEMENTED: Self = Self::new(5, 5, 1);
    pub const AUTH_LINE_TOO_LONG: Self = Self::new(5, 5, 6);

    pub const TOO_MANY_RECIPIENTS: Self = Self::new(4, 5, 3);
    /// `X.2.2 Mailbox full`（RFC 3463 §3.3）：配额不足（smtp-core §4.2 的 `452 4.2.2`）。
    pub const MAILBOX_FULL: Self = Self::new(4, 2, 2);
    pub const MESSAGE_TOO_BIG: Self = Self::new(5, 3, 4);
    pub const CONTENT_REJECTED: Self = Self::new(5, 6, 0);
    pub const SMTPUTF8_MAIL: Self = Self::new(5, 6, 7);
    pub const SMTPUTF8_RCPT: Self = Self::new(5, 6, 7);

    pub const AUTH_REQUIRED: Self = Self::new(5, 7, 0);
    pub const AUTH_FAILED: Self = Self::new(5, 7, 8);
    pub const AUTH_TEMP: Self = Self::new(4, 7, 0);
    pub const TLS_UNAVAILABLE: Self = Self::new(4, 7, 0);
    pub const TOO_MANY_ERRORS: Self = Self::new(4, 7, 0);

    pub const SPF_REJECT: Self = Self::new(5, 7, 23);
    /// SPF 临时失败：`4.7.24`（RFC 7372 §3，取代 RFC 7208 §8.6 的 `4.4.3`）。
    pub const SPF_TEMP: Self = Self::new(4, 7, 24);
    /// 策略拒绝：`5.7.1`（RFC 3463 §3.8；DMARC `p=reject` 用）。
    pub const POLICY_REJECTION: Self = Self::new(5, 7, 1);

    pub const MAILBOX_UNAVAILABLE: Self = Self::new(5, 1, 1);
    pub const RELAY_DENIED: Self = Self::new(5, 7, 1);

    pub const SERVICE_UNAVAILABLE: Self = Self::new(4, 3, 0);
    /// `X.3.1`：优雅关停中（smtp-core §11.2 的 `421 4.3.1`）。
    pub const SERVICE_SHUTDOWN: Self = Self::new(4, 3, 1);
    /// `X.3.1 Mail system full`（RFC 3463 §3.3）：spool 磁盘上限（安全审计 M-8 的 `452 4.3.1`）。
    pub const MAIL_SYSTEM_FULL: Self = Self::new(4, 3, 1);
    /// 临时策略限速（安全审计 M-3 的 RCPT 探测限速 `450 4.7.1`）。
    pub const TEMP_POLICY: Self = Self::new(4, 7, 1);
    /// 单 IP 连接数超限（安全审计 M-2 的 `421 4.7.0`）。
    pub const CONNECTION_LIMIT: Self = Self::new(4, 7, 0);
    pub const LOCAL_ERROR: Self = Self::new(4, 3, 0);
}

impl std::fmt::Display for EnhancedStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.class, self.subject, self.detail)
    }
}

/// 一条 SMTP 应答（单行或多行）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    code: u16,
    enhanced: Option<EnhancedStatus>,
    lines: Vec<String>,
}

impl Reply {
    /// 构造单行应答。
    ///
    /// `3xx`（334/354）按 RFC 2034 §4 不带增强码，即使调用方传了也会被丢弃。
    pub fn single(code: u16, enhanced: Option<EnhancedStatus>, text: impl Into<String>) -> Self {
        Self::multiline(code, enhanced, [text.into()])
    }

    /// 构造多行应答。最后一行的分隔符由编码器强制写成空格。
    pub fn multiline<I, S>(code: u16, enhanced: Option<EnhancedStatus>, lines: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        assert!((200..=599).contains(&code), "非法 SMTP 应答码: {code}");
        let mut lines: Vec<String> = lines.into_iter().map(Into::into).collect();
        if lines.is_empty() {
            lines.push(String::new());
        }
        // RFC 2034 §4：3xx 不带增强码；class 必须与应答码首位一致。
        let enhanced = enhanced.filter(|e| code / 100 != 3 && u16::from(e.class()) == code / 100);
        Self {
            code,
            enhanced,
            lines,
        }
    }

    pub fn code(&self) -> u16 {
        self.code
    }

    pub fn is_multiline(&self) -> bool {
        self.lines.len() > 1
    }

    /// 是否携带增强状态码。
    pub fn enhanced(&self) -> Option<EnhancedStatus> {
        self.enhanced
    }

    /// 编码为线格式字节（严格 CRLF；长文本按 512 octets/行截断）。
    pub fn as_bytes(&self) -> Vec<u8> {
        let mut out = BytesMut::with_capacity(64);
        self.encode_into(&mut out);
        out.to_vec()
    }

    /// 追加编码到输出缓冲（会话的 PIPELINING 应答缓冲用它）。
    pub fn encode_into(&self, out: &mut BytesMut) {
        let total = self.lines.len();
        for (idx, text) in self.lines.iter().enumerate() {
            let last = idx + 1 == total;
            // 终止行必须用空格；这是本模块最核心的不变量。
            let separator = if last { b' ' } else { b'-' };
            out.put_slice(self.code.to_string().as_bytes());
            out.put_u8(separator);

            let mut budget = MAX_REPLY_LINE - 2 /* CRLF */ - 3 /* code */ - 1 /* sep */;
            if let Some(enhanced) = self.enhanced {
                let text_status = enhanced.as_str();
                budget -= text_status.len() + 1;
                out.put_slice(text_status.as_bytes());
                out.put_u8(b' ');
            }
            out.put_slice(truncate_utf8(&sanitize_text(text), budget).as_bytes());
            out.put_slice(b"\r\n");
        }
    }
}

/// 应答文本不得含裸 CR/LF（防止业务层把外部输入拼进应答造成协议注入）。
fn sanitize_text(text: &str) -> Cow<'_, str> {
    if text.contains(['\r', '\n']) {
        let joined = text.replace("\r\n", " ");
        Cow::Owned(joined.replace(['\r', '\n'], " "))
    } else {
        Cow::Borrowed(text)
    }
}

/// 按 UTF-8 字符边界截断到 `max` 字节以内。
fn truncate_utf8(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// DATA 发送侧点透明：以 `.` 开头的行前再加一个 `.`（RFC 5321 §4.5.2）。
///
/// 输入是不含行终止符的正文行；不修改以其他字符开头的行。
pub fn dot_stuff_line(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + usize::from(payload.starts_with(b".")));
    if payload.starts_with(b".") {
        out.push(b'.');
    }
    out.extend_from_slice(payload);
    out
}

/// DATA 接收侧点透明：以 `.` 开头的行去掉第一个 `.`（RFC 5321 §4.5.2）。
///
/// 只去一个点；`..hello` → `.hello`，`...hello` → `..hello`。
pub fn dot_unstuff_line(payload: &[u8]) -> &[u8] {
    match payload.strip_prefix(b".") {
        Some(rest) => rest,
        None => payload,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_line_reply_uses_space_and_crlf() {
        let r = Reply::single(250, Some(EnhancedStatus::OK), "Ok");
        assert_eq!(r.as_bytes(), b"250 2.0.0 Ok\r\n");
    }

    #[test]
    fn multiline_reply_terminates_with_space_not_dash() {
        let r = Reply::multiline(
            250,
            None,
            ["mail.example.test", "PIPELINING", "SIZE 52428800", "HELP"],
        );
        let bytes = r.as_bytes();
        assert!(
            bytes.ends_with(b"250 HELP\r\n"),
            "末行必须是 `250 ` 空格形式: {bytes:?}"
        );
        let text = String::from_utf8(bytes).unwrap();
        let lines: Vec<&str> = text.split("\r\n").filter(|l| !l.is_empty()).collect();
        assert_eq!(lines.len(), 4);
        for line in &lines[..lines.len() - 1] {
            assert!(line.starts_with("250-"), "非末行必须是 `250-`: {line:?}");
        }
        assert!(lines.last().unwrap().starts_with("250 "));
        // 锁死"客户端挂死"根因：带空格形式的终止行有且只有 1 条，且是最后一条。
        assert_eq!(
            lines.iter().filter(|line| line.starts_with("250 ")).count(),
            1,
            "多行应答只能有一个 `250 ` 终止行: {lines:?}"
        );
        assert!(!lines.last().unwrap().starts_with("250-"));
    }

    #[test]
    fn enhanced_status_on_every_multiline_line() {
        let r = Reply::multiline(214, Some(EnhancedStatus::OK), ["命令列表", "HELO", "MAIL"]);
        let text = String::from_utf8(r.as_bytes()).unwrap();
        let lines: Vec<&str> = text.split("\r\n").filter(|l| !l.is_empty()).collect();
        assert_eq!(lines[0], "214-2.0.0 命令列表");
        assert_eq!(lines[1], "214-2.0.0 HELO");
        assert_eq!(lines[2], "214 2.0.0 MAIL");
    }

    #[test]
    fn three_xx_never_carries_enhanced_status() {
        let r = Reply::single(334, Some(EnhancedStatus::OK), "VXNlcm5hbWU6");
        assert_eq!(r.as_bytes(), b"334 VXNlcm5hbWU6\r\n");
        let empty = Reply::single(334, None, "");
        assert_eq!(empty.as_bytes(), b"334 \r\n");
    }

    #[test]
    fn generated_lines_never_exceed_512_octets() {
        let long = "A".repeat(2000);
        let r = Reply::multiline(214, Some(EnhancedStatus::OK), [long.clone(), long]);
        for line in r.as_bytes().split_inclusive(|&b| b == b'\n') {
            assert!(line.len() <= MAX_REPLY_LINE, "应答行超长: {}", line.len());
            assert!(line.ends_with(b"\r\n"));
        }
    }

    #[test]
    fn replies_never_contain_bare_lf() {
        let r = Reply::multiline(250, None, ["a", "b"]);
        let bytes = r.as_bytes();
        for (idx, &b) in bytes.iter().enumerate() {
            if b == b'\n' {
                assert!(idx > 0 && bytes[idx - 1] == b'\r', "出现裸 LF: {bytes:?}");
            }
        }
    }

    #[test]
    fn reply_text_cannot_inject_extra_lines() {
        let r = Reply::single(250, Some(EnhancedStatus::OK), "ok\r\n250-injected");
        let bytes = r.as_bytes();
        assert_eq!(bytes.iter().filter(|&&b| b == b'\n').count(), 1);
        assert_eq!(bytes, b"250 2.0.0 ok 250-injected\r\n");
    }

    #[test]
    fn dot_stuff_unstuff_roundtrip() {
        assert_eq!(dot_stuff_line(b".hello"), b"..hello");
        assert_eq!(dot_stuff_line(b"hello"), b"hello");
        assert_eq!(dot_stuff_line(b""), b"");

        assert_eq!(dot_unstuff_line(b"..hello"), b".hello");
        assert_eq!(dot_unstuff_line(b"...hello"), b"..hello");
        assert_eq!(dot_unstuff_line(b"hello"), b"hello");
        assert_eq!(dot_unstuff_line(b""), b"");
    }
}

//! SMTP 应答线级解析与 `EHLO` 能力（[`super::client`] 的子模块，拆分以避免单文件过长）。

use tokio::io::{AsyncBufReadExt, BufReader};

use super::client::{
    ClientError, MAX_REPLY_BYTES, MAX_REPLY_LINE, MAX_REPLY_LINES, RecipientFailure,
};
use crate::wire::BoxStream;

/// 对端能力（`EHLO` 应答）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Capabilities {
    pub size: Option<u64>,
    pub eight_bit_mime: bool,
    pub starttls: bool,
    pub chunking: bool,
    pub dsn: bool,
    pub smtp_utf8: bool,
}

impl Capabilities {
    pub(super) fn parse(lines: &[String]) -> Self {
        let mut caps = Self::default();
        // 第 1 行是服务器欢迎语，扩展从第 2 行开始。
        for line in lines.iter().skip(1) {
            let mut parts = line.split_whitespace();
            let Some(name) = parts.next() else {
                continue;
            };
            match name.to_ascii_uppercase().as_str() {
                "SIZE" => caps.size = parts.next().and_then(|value| value.parse().ok()),
                "8BITMIME" => caps.eight_bit_mime = true,
                "STARTTLS" => caps.starttls = true,
                "CHUNKING" => caps.chunking = true,
                "DSN" => caps.dsn = true,
                "SMTPUTF8" => caps.smtp_utf8 = true,
                _ => {}
            }
        }
        caps
    }
}

/// 单条 SMTP 应答（多行应答的行文本已合并到 `lines`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SmtpReply {
    pub(super) code: u16,
    pub(super) status: Option<String>,
    pub(super) text: String,
    pub(super) lines: Vec<String>,
}

impl SmtpReply {
    pub(super) fn is_positive(&self) -> bool {
        (200..300).contains(&self.code)
    }

    pub(super) fn is_temporary(&self) -> bool {
        (400..500).contains(&self.code)
    }

    pub(super) fn is_permanent(&self) -> bool {
        (500..600).contains(&self.code)
    }

    pub(super) fn to_failure(&self, recipient: &str) -> RecipientFailure {
        RecipientFailure {
            recipient: recipient.to_string(),
            code: self.code,
            status: self.status.clone(),
            text: self.text.clone(),
        }
    }
}

/// 读一条（可能多行的）应答；每行都受 [`MAX_REPLY_LINE`] 与 [`MAX_REPLY_LINES`] 约束。
pub(super) async fn read_reply(
    reader: &mut BufReader<BoxStream>,
) -> Result<SmtpReply, ClientError> {
    let mut lines = Vec::new();
    let mut code = 0u16;
    let mut status = None;
    let mut texts = Vec::new();
    let mut total_bytes = 0usize;
    loop {
        let raw = match read_line(reader).await? {
            Some(line) => line,
            None => {
                return Err(ClientError::Protocol(
                    "对端在应答过程中关闭连接".to_string(),
                ));
            }
        };
        let (line_code, separator, text) = parse_reply_line(&raw)?;
        if lines.is_empty() {
            code = line_code;
        } else if code != line_code {
            return Err(ClientError::Protocol(format!(
                "多行应答的应答码不一致: {code} vs {line_code}"
            )));
        }
        if status.is_none() {
            let (parsed, _) = split_status(&text);
            status = parsed;
        }
        total_bytes = total_bytes.saturating_add(text.len());
        if total_bytes > MAX_REPLY_BYTES {
            return Err(ClientError::Protocol("应答总字节数超过上限".to_string()));
        }
        lines.push(text.clone());
        texts.push(text);
        if separator == b' ' {
            break;
        }
        if lines.len() >= MAX_REPLY_LINES {
            return Err(ClientError::Protocol("应答行数超过上限".to_string()));
        }
    }
    Ok(SmtpReply {
        code,
        status,
        text: texts.join(" "),
        lines,
    })
}

/// 读一行（不含 CRLF），带行长上限；`None` 表示 EOF。
async fn read_line(reader: &mut BufReader<BoxStream>) -> Result<Option<String>, ClientError> {
    let mut line = Vec::with_capacity(128);
    loop {
        let available = reader.fill_buf().await.map_err(ClientError::Io)?;
        if available.is_empty() {
            if line.is_empty() {
                return Ok(None);
            }
            return Err(ClientError::Protocol("对端在行中间关闭".to_string()));
        }
        let newline = available.iter().position(|&byte| byte == b'\n');
        let take = newline
            .map(|position| position + 1)
            .unwrap_or(available.len());
        if line.len() + take > MAX_REPLY_LINE {
            return Err(ClientError::Protocol("应答行超过上限".to_string()));
        }
        line.extend_from_slice(&available[..take]);
        let terminated = newline.is_some();
        reader.consume(take);
        if terminated {
            break;
        }
    }
    if line.last() == Some(&b'\n') {
        line.pop();
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    String::from_utf8(line)
        .map(Some)
        .map_err(|_| ClientError::Protocol("应答不是合法 UTF-8".to_string()))
}

fn parse_reply_line(line: &str) -> Result<(u16, u8, String), ClientError> {
    let bytes = line.as_bytes();
    if bytes.len() < 4 || !bytes[..3].iter().all(u8::is_ascii_digit) {
        return Err(ClientError::Protocol(format!("应答行不合法: {line:?}")));
    }
    let code = (u16::from(bytes[0] - b'0') * 100)
        + (u16::from(bytes[1] - b'0') * 10)
        + u16::from(bytes[2] - b'0');
    let separator = bytes[3];
    if separator != b' ' && separator != b'-' {
        return Err(ClientError::Protocol(format!(
            "应答行分隔符不合法: {line:?}"
        )));
    }
    Ok((code, separator, line[4..].to_string()))
}

/// 从应答文本里拆出 RFC 3463 增强状态码（例如 `2.1.0 ...`）。
fn split_status(text: &str) -> (Option<String>, String) {
    let mut parts = text.splitn(2, ' ');
    let first = parts.next().unwrap_or_default();
    let rest = parts.next().unwrap_or_default().trim_start().to_string();
    if is_enhanced_status(first) {
        (Some(first.to_string()), rest)
    } else {
        (None, text.trim_start().to_string())
    }
}

fn is_enhanced_status(token: &str) -> bool {
    let mut parts = token.split('.');
    let Some(class) = parts.next() else {
        return false;
    };
    let Some(subject) = parts.next() else {
        return false;
    };
    let Some(detail) = parts.next() else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    let valid = |part: &str| {
        (1..=3).contains(&part.len()) && part.bytes().all(|byte| byte.is_ascii_digit())
    };
    class.len() == 1
        && class.bytes().all(|byte| byte.is_ascii_digit())
        && valid(subject)
        && valid(detail)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reply_parsing_handles_multiline_and_enhanced_status() {
        assert!(is_enhanced_status("2.1.0"));
        assert!(is_enhanced_status("5.1.1"));
        assert!(!is_enhanced_status("2.1"));
        assert!(!is_enhanced_status("2.1.0.1"));
        assert!(!is_enhanced_status("abc"));
        assert_eq!(
            split_status("2.1.0 Ok"),
            (Some("2.1.0".to_string()), "Ok".to_string())
        );
        assert_eq!(split_status("Ok no code"), (None, "Ok no code".to_string()));
        let (code, sep, text) = parse_reply_line("250-PIPELINING").unwrap();
        assert_eq!((code, sep), (250, b'-'));
        assert_eq!(text, "PIPELINING");
        assert!(parse_reply_line("bad").is_err());
        assert!(parse_reply_line("250X nope").is_err());
    }
    #[test]
    fn capabilities_parse_ignores_first_greeting_line() {
        let lines = vec![
            "mail.example.com greets you".to_string(),
            "SIZE 52428800".to_string(),
            "8BITMIME".to_string(),
            "STARTTLS".to_string(),
            "CHUNKING".to_string(),
            "DSN".to_string(),
            "SMTPUTF8".to_string(),
        ];
        let caps = Capabilities::parse(&lines);
        assert_eq!(caps.size, Some(52_428_800));
        assert!(
            caps.eight_bit_mime && caps.starttls && caps.chunking && caps.dsn && caps.smtp_utf8
        );
    }
    #[test]
    fn reply_failure_classification_matches_status_codes() {
        let temp = SmtpReply {
            code: 451,
            status: Some("4.7.1".into()),
            text: "try later".into(),
            lines: vec!["try later".into()],
        };
        assert!(temp.is_temporary() && !temp.is_permanent());
        assert_eq!(temp.to_failure("a@b.c").status_or_default(), "4.7.1");
        let permanent = SmtpReply {
            code: 550,
            status: None,
            text: "no such user".into(),
            lines: vec![],
        };
        assert!(permanent.is_permanent());
        assert_eq!(permanent.to_failure("a@b.c").status_or_default(), "5.0.0");
        assert_eq!(
            permanent.to_failure("a@b.c").diagnostic(),
            "smtp; 550 no such user"
        );
    }
}

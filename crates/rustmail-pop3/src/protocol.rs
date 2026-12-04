//! POP3 命令解析与应答格式化（`RFC 1939 §3`、`RFC 2449 §4/§5/§8`）。
//!
//! 本模块**不碰 IO**：输入是一条去掉 CRLF 的命令行（`&[u8]`），输出是写进应答
//! 缓冲的字节。这样解析与应答都能脱离网络单测。
//!
//! # 命令
//!
//! - 关键字与数字参数**大小写不敏感**（`RFC 1939 §3`）：`retr 1` 与 `RETR 1` 等价，
//!   `USER` 名本身不折叠（用户名大小写敏感）；
//! - 单行上限 [`MAX_LINE_BYTES`]（512 octets，含 CRLF；`docs/protocol/pop3.md` §10），
//!   超限由 [`crate::transport::Io`] 在读取层判 `TooLong`，解析层再兜底一次；
//! - 参数按单个 ASCII 空格分隔，连续空格视为一个；`PASS` 例外（口令可含空格），
//!   取命令字之后的整段（去掉前导空格）；
//! - 邮件编号必须是 1 起的十进制 `u32`（0 与溢出都是 [`ParseError::InvalidNumber`]）。
//!
//! # 应答
//!
//! - 状态词**必须大写**：`+OK` / `-ERR`（`RFC 1939 §3`）；
//! - 首行 ≤ 512 octets（含 CRLF）：超长文本在格式化时截断，绝不截断状态词；
//! - RESP-CODE 紧跟状态词与一个空格（`RFC 2449 §8`，如 `-ERR [IN-USE] ...`）；
//! - 多行应答以单独一行 `.` 结束；内容行以 `.` 开头时前置一个 `.`
//!   （dot-stuffing，`RFC 1939 §3`），由 [`DotStuffer`] 流式完成。

use std::fmt::Write as _;

use crate::error::ParseError;

/// 单行命令/应答上限（octets，含 CRLF；`RFC 1939 §3`、`docs/protocol/pop3.md` §10）。
pub const MAX_LINE_BYTES: usize = 512;
/// 命令行载荷上限（不含 CRLF）。
pub const MAX_LINE_PAYLOAD: usize = MAX_LINE_BYTES - 2;
/// `USER` 名长度上限（`docs/protocol/pop3.md` §10）。
pub const MAX_USERNAME_BYTES: usize = 40;
/// `PASS` 参数长度上限（`docs/protocol/pop3.md` §10）。
pub const MAX_PASSWORD_BYTES: usize = 128;

/// 一条已解析的命令（借用命令行缓冲，零拷贝）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command<'a> {
    /// `USER name`（`RFC 1939 §4`）：只记录用户名，不校验。
    User(&'a [u8]),
    /// `PASS string`（`RFC 1939 §4`）：口令可含空格。
    Pass(&'a [u8]),
    /// `AUTH <mech> [initial-response]`（`RFC 5034 §4`）。
    Auth {
        mechanism: &'a [u8],
        initial: Option<&'a [u8]>,
    },
    /// `CAPA`（`RFC 2449 §5`）。
    Capa,
    /// `STLS`（`RFC 2595 §4`）。
    Stls,
    /// `STAT`（`RFC 1939 §5`）。
    Stat,
    /// `LIST [msg]`（`RFC 1939 §5`）。
    List(Option<u32>),
    /// `UIDL [msg]`（`RFC 1939 §7`）。
    Uidl(Option<u32>),
    /// `RETR msg`（`RFC 1939 §5`）。
    Retr(u32),
    /// `TOP msg n`（`RFC 1939 §7`）。
    Top { message: u32, lines: u32 },
    /// `DELE msg`（`RFC 1939 §5`）。
    Dele(u32),
    /// `NOOP`（`RFC 1939 §5`）。
    Noop,
    /// `RSET`（`RFC 1939 §5`）。
    Rset,
    /// `QUIT`（`RFC 1939 §4/§6`）。
    Quit,
}

impl Command<'_> {
    /// 命令字（大写作答/日志用）。
    pub fn name(&self) -> &'static str {
        match self {
            Self::User(_) => "USER",
            Self::Pass(_) => "PASS",
            Self::Auth { .. } => "AUTH",
            Self::Capa => "CAPA",
            Self::Stls => "STLS",
            Self::Stat => "STAT",
            Self::List(_) => "LIST",
            Self::Uidl(_) => "UIDL",
            Self::Retr(_) => "RETR",
            Self::Top { .. } => "TOP",
            Self::Dele(_) => "DELE",
            Self::Noop => "NOOP",
            Self::Rset => "RSET",
            Self::Quit => "QUIT",
        }
    }
}

/// 回答码（`RFC 2449 §8`）；文本固定，便于客户端分支。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseCode {
    /// `[AUTH]`：认证相关失败（`RFC 2449 §8.1.4`）。
    Auth,
    /// `[IN-USE]`：maildrop 已被其他会话锁定（`RFC 2449 §8.1.2`）。
    InUse,
    /// `[SYS/TEMP]`：临时资源问题（`RFC 2449 §8.1.5`）。
    SysTemp,
    /// `[SYS/PERM]`：永久资源问题（`RFC 2449 §8.1.5`）。
    SysPerm,
}

impl ResponseCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auth => "[AUTH]",
            Self::InUse => "[IN-USE]",
            Self::SysTemp => "[SYS/TEMP]",
            Self::SysPerm => "[SYS/PERM]",
        }
    }
}

/// 解析一条命令行（`line` 不含 CRLF）。
pub fn parse_line(line: &[u8]) -> Result<Command<'_>, ParseError> {
    if line.len() > MAX_LINE_PAYLOAD {
        return Err(ParseError::LineTooLong {
            actual: line.len() + 2,
            limit: MAX_LINE_BYTES,
        });
    }
    if line.is_empty() {
        return Err(ParseError::Empty);
    }
    if line.iter().any(|byte| *byte < 0x20 || *byte == 0x7f) {
        return Err(ParseError::InvalidCharacter);
    }
    let (name, rest) = match line.iter().position(|byte| *byte == b' ') {
        Some(index) => (&line[..index], &line[index + 1..]),
        None => (line, &line[line.len()..]),
    };
    match name.to_ascii_uppercase().as_slice() {
        b"USER" => parse_user(rest),
        b"PASS" => parse_pass(rest),
        b"AUTH" => parse_auth(rest),
        b"CAPA" => parse_no_args(rest, "CAPA", Command::Capa),
        b"STLS" => parse_no_args(rest, "STLS", Command::Stls),
        b"STAT" => parse_no_args(rest, "STAT", Command::Stat),
        b"NOOP" => parse_no_args(rest, "NOOP", Command::Noop),
        b"RSET" => parse_no_args(rest, "RSET", Command::Rset),
        b"QUIT" => parse_no_args(rest, "QUIT", Command::Quit),
        b"LIST" => Ok(Command::List(optional_number(rest, "LIST")?)),
        b"UIDL" => Ok(Command::Uidl(optional_number(rest, "UIDL")?)),
        b"RETR" => Ok(Command::Retr(required_number(rest, "RETR")?)),
        b"DELE" => Ok(Command::Dele(required_number(rest, "DELE")?)),
        b"TOP" => {
            let (first, remainder) =
                token(rest).ok_or(ParseError::MissingArgument { command: "TOP" })?;
            let message = number("TOP", first)?;
            let (second, remainder) =
                token(remainder).ok_or(ParseError::MissingArgument { command: "TOP" })?;
            // TOP 的行数允许 0（RFC 1939 §7："TOP msg 0" 只给头部）。
            let lines = count("TOP", second)?;
            no_more_tokens(remainder, "TOP")?;
            Ok(Command::Top { message, lines })
        }
        _ => Err(ParseError::UnknownCommand),
    }
}

fn parse_user(rest: &[u8]) -> Result<Command<'_>, ParseError> {
    let (name, remainder) = token(rest).ok_or(ParseError::MissingArgument { command: "USER" })?;
    no_more_tokens(remainder, "USER")?;
    if name.len() > MAX_USERNAME_BYTES || !name.iter().all(|byte| (0x21..=0x7e).contains(byte)) {
        return Err(ParseError::InvalidUsername);
    }
    Ok(Command::User(name))
}

fn parse_pass(rest: &[u8]) -> Result<Command<'_>, ParseError> {
    // 口令可以包含空格（RFC 1939 §4 "any characters"），取命令字之后的整段。
    let password = rest.trim_ascii_start();
    if password.len() > MAX_PASSWORD_BYTES {
        return Err(ParseError::PasswordTooLong {
            limit: MAX_PASSWORD_BYTES,
        });
    }
    Ok(Command::Pass(password))
}

fn parse_auth(rest: &[u8]) -> Result<Command<'_>, ParseError> {
    let (mechanism, remainder) =
        token(rest).ok_or(ParseError::MissingArgument { command: "AUTH" })?;
    if mechanism.is_empty() {
        return Err(ParseError::MissingArgument { command: "AUTH" });
    }
    let initial = match token(remainder) {
        Some((value, tail)) => {
            no_more_tokens(tail, "AUTH")?;
            Some(value)
        }
        None => None,
    };
    Ok(Command::Auth { mechanism, initial })
}

fn parse_no_args<'a>(
    rest: &[u8],
    name: &'static str,
    command: Command<'a>,
) -> Result<Command<'a>, ParseError> {
    no_more_tokens(rest, name)?;
    Ok(command)
}

fn optional_number(rest: &[u8], command: &'static str) -> Result<Option<u32>, ParseError> {
    match token(rest) {
        Some((value, remainder)) => {
            no_more_tokens(remainder, command)?;
            Ok(Some(number(command, value)?))
        }
        None => Ok(None),
    }
}

fn required_number(rest: &[u8], command: &'static str) -> Result<u32, ParseError> {
    let (value, remainder) = token(rest).ok_or(ParseError::MissingArgument { command })?;
    no_more_tokens(remainder, command)?;
    number(command, value)
}

/// 取下一个参数：跳过前导空格；返回 `(参数, 剩余)`。
fn token(input: &[u8]) -> Option<(&[u8], &[u8])> {
    let trimmed = input.trim_ascii_start();
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.iter().position(|byte| *byte == b' ') {
        Some(index) => Some((&trimmed[..index], &trimmed[index + 1..])),
        None => Some((trimmed, &trimmed[trimmed.len()..])),
    }
}

/// 剩余部分不允许再有参数。
fn no_more_tokens(input: &[u8], command: &'static str) -> Result<(), ParseError> {
    if token(input).is_some() {
        return Err(ParseError::TooManyArguments { command });
    }
    Ok(())
}

/// 解析邮件编号：1 起十进制 `u32`。
fn number(command: &'static str, value: &[u8]) -> Result<u32, ParseError> {
    let parsed = count(command, value)?;
    if parsed == 0 {
        return Err(ParseError::InvalidNumber { command });
    }
    Ok(parsed)
}

/// 解析非负计数（`TOP` 的正文行数允许 0）：十进制 `u32`，不接受符号。
fn count(command: &'static str, value: &[u8]) -> Result<u32, ParseError> {
    if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
        return Err(ParseError::InvalidNumber { command });
    }
    let mut parsed: u32 = 0;
    for digit in value {
        parsed = parsed
            .checked_mul(10)
            .and_then(|current| current.checked_add(u32::from(*digit - b'0')))
            .ok_or(ParseError::InvalidNumber { command })?;
    }
    Ok(parsed)
}

/// 追加一条单行应答（首行超长时截断文本，绝不截断状态词，`RFC 1939 §3`）。
pub fn append_status(out: &mut Vec<u8>, ok: bool, code: Option<ResponseCode>, text: &str) {
    let status: &[u8] = if ok { b"+OK" } else { b"-ERR" };
    out.extend_from_slice(status);
    let mut used = status.len();
    if let Some(code) = code {
        out.push(b' ');
        out.extend_from_slice(code.as_str().as_bytes());
        used += 1 + code.as_str().len();
    }
    if !text.is_empty() {
        out.push(b' ');
        used += 1;
        let budget = MAX_LINE_BYTES.saturating_sub(2).saturating_sub(used);
        out.extend_from_slice(truncate_utf8(text, budget));
    }
    out.extend_from_slice(b"\r\n");
}

fn truncate_utf8(text: &str, budget: usize) -> &[u8] {
    let bytes = text.as_bytes();
    if bytes.len() <= budget {
        return bytes;
    }
    let mut end = budget;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &bytes[..end]
}

/// 追加一条多行应答的内容行（含 dot-stuffing，`RFC 1939 §3`）。
pub fn append_content_line(out: &mut Vec<u8>, line: &str) {
    if line.starts_with('.') {
        out.push(b'.');
    }
    out.extend_from_slice(line.as_bytes());
    out.extend_from_slice(b"\r\n");
}

/// 追加多行应答终止符 `.CRLF`。
pub fn append_multiline_end(out: &mut Vec<u8>) {
    out.extend_from_slice(b".\r\n");
}

/// 用 `write!` 拼数字文本的辅助（避免每次 `format!` 分配的模板噪音）。
pub fn push_number(output: &mut String, value: u64) {
    // `write!` 到 String 不会失败（`fmt::Write` 的实现是 infallible）。
    let _ = write!(output, "{value}");
}

/// 流式 dot-stuffing 状态机（`RFC 1939 §3`、`docs/protocol/pop3.md` §11.1）。
///
/// 只在**行首**遇到 `.` 时补一个 `.`；块边界由 [`DotStuffer::at_line_start`] 跨
/// 调用保持，因此 `\r` 在上一块、`\n` 在下一块也不会误判。
#[derive(Debug, Clone, Copy)]
pub struct DotStuffer {
    at_line_start: bool,
}

impl Default for DotStuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl DotStuffer {
    pub fn new() -> Self {
        Self {
            at_line_start: true,
        }
    }

    /// 当前是否位于行首（测试/断言用）。
    pub fn at_line_start(&self) -> bool {
        self.at_line_start
    }

    /// 处理一个数据块：写进 `out` 的是已 dot-stuffed 的字节（不含终止符）。
    pub fn write_chunk(&mut self, chunk: &[u8], out: &mut Vec<u8>) {
        let mut start = 0usize;
        for (index, byte) in chunk.iter().enumerate() {
            if *byte == b'\n' {
                self.emit(&chunk[start..=index], out);
                start = index + 1;
            }
        }
        if start < chunk.len() {
            if self.at_line_start {
                if chunk[start] == b'.' {
                    out.push(b'.');
                }
                self.at_line_start = false;
            }
            out.extend_from_slice(&chunk[start..]);
        }
    }

    fn emit(&mut self, line: &[u8], out: &mut Vec<u8>) {
        if self.at_line_start && line.first() == Some(&b'.') {
            out.push(b'.');
        }
        out.extend_from_slice(line);
        self.at_line_start = true;
    }

    /// 消息结束：畸形邮件（不以 CRLF 结尾）先补 CRLF，再写单独一行 `.`。
    pub fn finish(&mut self, out: &mut Vec<u8>) {
        if !self.at_line_start {
            out.extend_from_slice(b"\r\n");
            self.at_line_start = true;
        }
        append_multiline_end(out);
    }
}

/// 标准 base64 解码（`AUTH PLAIN` 的 SASL 数据；只用于 ≤512 字节命令行）。
pub fn decode_base64(input: &[u8]) -> Option<Vec<u8>> {
    let mut output = Vec::with_capacity(input.len() * 3 / 4 + 3);
    let mut bits: u32 = 0;
    let mut bit_count: u32 = 0;
    let mut padding = 0usize;
    for byte in input {
        let value = match byte {
            b'A'..=b'Z' => u32::from(byte - b'A'),
            b'a'..=b'z' => u32::from(byte - b'a') + 26,
            b'0'..=b'9' => u32::from(byte - b'0') + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => {
                padding += 1;
                continue;
            }
            _ => return None,
        };
        if padding > 0 {
            return None;
        }
        bits = (bits << 6) | value;
        bit_count += 6;
        if bit_count >= 8 {
            bit_count -= 8;
            output.push((bits >> bit_count) as u8);
        }
    }
    if padding > 2 {
        return None;
    }
    Some(output)
}

/// SASL `PLAIN` 的三段：`(authzid, authcid, passwd)`（`RFC 4616 §2`）。
pub type PlainCredentialParts<'a> = (Option<&'a [u8]>, &'a [u8], &'a [u8]);

/// 解析 `AUTH PLAIN` 的 `authzid NUL authcid NUL passwd`（`RFC 4616 §2`）。
pub fn parse_plain_credentials(data: &[u8]) -> Option<PlainCredentialParts<'_>> {
    let mut parts = data.split(|byte| *byte == 0);
    let authzid = parts.next()?;
    let user = parts.next()?;
    let password = parts.next()?;
    if parts.next().is_some() || user.is_empty() {
        return None;
    }
    Some(((!authzid.is_empty()).then_some(authzid), user, password))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(line: &str) -> Result<Command<'_>, ParseError> {
        parse_line(line.as_bytes())
    }

    #[test]
    fn commands_are_case_insensitive() {
        assert_eq!(parse("noop").unwrap(), Command::Noop);
        assert_eq!(parse("NoOp").unwrap(), Command::Noop);
        assert_eq!(parse("retr 7").unwrap(), Command::Retr(7));
        assert_eq!(parse("Retr 7").unwrap(), Command::Retr(7));
        assert_eq!(parse("capa").unwrap(), Command::Capa);
    }

    #[test]
    fn arguments_allow_multiple_spaces() {
        assert_eq!(
            parse("TOP  1    2").unwrap(),
            Command::Top {
                message: 1,
                lines: 2
            }
        );
        assert_eq!(parse("LIST   9").unwrap(), Command::List(Some(9)));
        assert_eq!(parse("USER    alice").unwrap(), Command::User(b"alice"));
    }

    #[test]
    fn rejects_bad_arity_and_numbers() {
        assert_eq!(
            parse("RETR").unwrap_err(),
            ParseError::MissingArgument { command: "RETR" }
        );
        assert_eq!(
            parse("TOP 1").unwrap_err(),
            ParseError::MissingArgument { command: "TOP" }
        );
        assert!(matches!(
            parse("TOP 1 2 3").unwrap_err(),
            ParseError::TooManyArguments { command: "TOP" }
        ));
        assert!(matches!(
            parse("STAT extra").unwrap_err(),
            ParseError::TooManyArguments { command: "STAT" }
        ));
        assert_eq!(
            parse("RETR x").unwrap_err(),
            ParseError::InvalidNumber { command: "RETR" }
        );
        assert_eq!(
            parse("RETR 0").unwrap_err(),
            ParseError::InvalidNumber { command: "RETR" }
        );
        assert_eq!(
            parse("RETR 99999999999999").unwrap_err(),
            ParseError::InvalidNumber { command: "RETR" }
        );
    }

    #[test]
    fn rejects_unknown_empty_and_long_lines() {
        assert_eq!(parse("").unwrap_err(), ParseError::Empty);
        assert_eq!(parse("APOP a b").unwrap_err(), ParseError::UnknownCommand);
        assert_eq!(parse("FOO").unwrap_err(), ParseError::UnknownCommand);
        let long = format!("USER {}", "a".repeat(MAX_LINE_PAYLOAD));
        assert!(matches!(
            parse_line(long.as_bytes()).unwrap_err(),
            ParseError::LineTooLong { .. }
        ));
        assert_eq!(
            parse("USER a b").unwrap_err(),
            ParseError::TooManyArguments { command: "USER" }
        );
        assert_eq!(
            parse("USER a\tb").unwrap_err(),
            ParseError::InvalidCharacter
        );
    }

    #[test]
    fn password_may_contain_spaces_and_long_names_are_rejected() {
        assert_eq!(
            parse("PASS correct horse battery").unwrap(),
            Command::Pass(b"correct horse battery")
        );
        assert_eq!(parse("PASS").unwrap(), Command::Pass(b""));
        let long_user = format!("USER {}", "u".repeat(MAX_USERNAME_BYTES + 1));
        assert_eq!(parse(&long_user).unwrap_err(), ParseError::InvalidUsername);
    }

    #[test]
    fn auth_parses_mechanism_and_initial_response() {
        assert_eq!(
            parse("AUTH PLAIN").unwrap(),
            Command::Auth {
                mechanism: b"PLAIN",
                initial: None
            }
        );
        assert_eq!(
            parse("AUTH plain AGFsaWNlAHNlY3JldA==").unwrap(),
            Command::Auth {
                mechanism: b"plain",
                initial: Some(b"AGFsaWNlAHNlY3JldA==")
            }
        );
        assert!(matches!(
            parse("AUTH").unwrap_err(),
            ParseError::MissingArgument { command: "AUTH" }
        ));
    }

    #[test]
    fn status_lines_stay_within_512_octets() {
        let mut out = Vec::new();
        append_status(&mut out, true, None, "maildrop has 1 messages (100 octets)");
        assert_eq!(
            out,
            b"+OK maildrop has 1 messages (100 octets)\r\n".to_vec()
        );

        let mut out = Vec::new();
        append_status(
            &mut out,
            false,
            Some(ResponseCode::InUse),
            &"x".repeat(2000),
        );
        assert!(out.len() <= MAX_LINE_BYTES, "首行不得超长: {}", out.len());
        assert!(out.starts_with(b"-ERR [IN-USE] "));
        assert!(out.ends_with(b"\r\n"));

        let mut out = Vec::new();
        append_status(&mut out, true, None, "");
        assert_eq!(out, b"+OK\r\n".to_vec());
    }

    #[test]
    fn content_lines_are_dot_stuffed() {
        let mut out = Vec::new();
        append_content_line(&mut out, ".hidden");
        append_content_line(&mut out, "normal");
        assert_eq!(out, b"..hidden\r\nnormal\r\n".to_vec());
    }

    #[test]
    fn dot_stuffing_works_across_chunk_boundaries() {
        let mut stuffer = DotStuffer::new();
        let mut out = Vec::new();
        // 第一块在 "\r" 处结束，第二块以 "\n." 开头：第二块的行首必须补点。
        stuffer.write_chunk(b"line1\r", &mut out);
        stuffer.write_chunk(b"\n.leading\r\n..double\r\n", &mut out);
        stuffer.write_chunk(b".tail", &mut out);
        stuffer.finish(&mut out);
        assert_eq!(
            out,
            b"line1\r\n..leading\r\n...double\r\n..tail\r\n.\r\n".to_vec()
        );
        assert!(stuffer.at_line_start());
    }

    #[test]
    fn dot_stuffing_handles_empty_lines_and_missing_trailing_crlf() {
        let mut stuffer = DotStuffer::new();
        let mut out = Vec::new();
        stuffer.write_chunk(b"\r\n\r\n.\r\n", &mut out);
        stuffer.write_chunk(b"tail-without-crlf", &mut out);
        stuffer.finish(&mut out);
        assert_eq!(out, b"\r\n\r\n..\r\ntail-without-crlf\r\n.\r\n".to_vec());
    }

    #[test]
    fn base64_and_plain_credentials() {
        assert_eq!(
            decode_base64(b"AGFsaWNlAHNlY3JldA==").as_deref(),
            Some(&b"\0alice\0secret"[..])
        );
        assert!(decode_base64(b"not base64!").is_none());
        let (authzid, user, password) = parse_plain_credentials(b"\0alice\0secret").expect("合法");
        assert!(authzid.is_none());
        assert_eq!(user, b"alice");
        assert_eq!(password, b"secret");
        assert!(parse_plain_credentials(b"alice\0secret").is_none());
        assert!(parse_plain_credentials(b"x\0alice\0a\0b").is_none());
    }
}

//! 分帧错误的应答与重同步（`imap-core.md` §14.4；`RFC 3501 §7.1.3`）。
//!
//! 生产验收教训：命令行超长时旧实现只回 untagged `* BAD`，紧接着 `* BYE protocol error`
//! 并断开——python `imaplib` 因此抛 `abort("protocol error")`，客户端连"命令超长"都
//! 看不到，也无法在同一条连接上重试。
//!
//! 本模块把分帧错误的处置统一成两条路径：
//! 1. **先回带客户端 tag 的 `BAD`**（tag 可确定时；`RFC 3501 §4.1` 要求原样回显）；
//! 2. 超长行能安全重同步（整行没有 `{`，不可能跟字面量数据）时**丢弃到 CRLF 后继续**；
//!    其它情况（裸 LF/CR、字面量相关错误、行内有 `{`）回 `* BYE` 并断开
//!    （`RFC 3501 §2.2` 允许"BAD 拒绝"或"断开"两种处置，断开用于无法重同步的情形）。

use crate::error::ParseError;
use crate::response::{FatalReason, ImapError};

use super::{Session, find_crlf, map_parse_error};

/// 丢弃超长行时的字节上限：超过则视为攻击/字节流失步，`BAD` 后断开。
pub(crate) const OVERLONG_DISCARD_LIMIT: usize = 1024 * 1024;

/// 一次分帧错误处置后的连接去向。
pub(crate) enum Disposition {
    /// 已对齐到下一条命令的起点，连接继续。
    Continue,
    /// 无法可靠重同步：`BAD` 之后发 `* BYE` 并断开。
    Close(FatalReason),
}

impl Session {
    /// 处理一次分帧错误：写 `BAD` 并决定连接去向。
    ///
    /// 返回 [`Disposition::Continue`] 表示已丢弃超长行的剩余字节、字节流重新对齐；
    /// 调用方继续读下一条命令即可。返回错误表示写应答时的 I/O 失败。
    pub(crate) async fn handle_framing_error(
        &mut self,
        error: &ParseError,
    ) -> Result<Disposition, ImapError> {
        let tag = framing_tag(
            self.framing.pending_line(),
            self.parser.config().limits.max_tag_len,
        );
        tracing::warn!(
            peer = %self.peer,
            session = self.session_id,
            error = %error,
            tag = %String::from_utf8_lossy(&tag),
            "IMAP 命令行分帧失败"
        );
        let mapped = map_parse_error(error);
        let overlong = matches!(error, ParseError::LineTooLong { .. });
        // `abandon_line` 返回该半行是否出现过 `{`：出现则后面可能有字面量字节，
        // 丢弃到 CRLF 会把字面量内容当成下一条命令，必须断开。
        let literal_risk = self.framing.abandon_line();
        self.respond_error(&tag, &mapped)
            .await
            .map_err(|error| super::fatal_io(error, "write framing error"))?;
        if overlong && !literal_risk && self.resync_overlong_line().await? {
            return Ok(Disposition::Continue);
        }
        Ok(Disposition::Close(framing_fatal(error)))
    }

    /// 超长命令行被拒后的重同步：丢弃到行尾 CRLF（最多 [`OVERLONG_DISCARD_LIMIT`] 字节）。
    ///
    /// 返回 `Ok(true)`：已对齐到下一条命令的起点，连接可以继续；
    /// `Ok(false)`：不能安全继续（丢弃过程中出现 `{`，后面可能有字面量字节；
    /// 或丢弃量超限 / 对端已关闭）。
    ///
    /// 安全性依据：字面量头语法必须以 `{` 开头（`RFC 3501 §4.3`），整行没有 `{`
    /// 就一定没有紧跟的字面量数据，因此丢弃到 CRLF 不会把字面量内容当成命令执行。
    async fn resync_overlong_line(&mut self) -> Result<bool, ImapError> {
        let mut discarded = 0usize;
        loop {
            let (found, consume, saw_brace) = {
                let buffered = self.io.buffered();
                let found = find_crlf(buffered);
                // 末尾孤立的 `\r` 留给下一批，避免把 CRLF 拆开丢弃。
                let keep = usize::from(found.is_none() && buffered.last() == Some(&b'\r'));
                let consume = match found {
                    Some(end) => end + 2,
                    None => buffered.len().saturating_sub(keep),
                };
                let saw_brace = buffered[..consume].contains(&b'{');
                (found, consume, saw_brace)
            };
            self.io.consume(consume);
            discarded = discarded.saturating_add(consume);
            if saw_brace {
                return Ok(false);
            }
            if found.is_some() {
                return Ok(true);
            }
            if discarded > OVERLONG_DISCARD_LIMIT {
                return Ok(false);
            }
            if !self.read_some().await? {
                return Ok(false);
            }
        }
    }
}

/// 分帧失败时回显客户端 tag（`RFC 3501 §4.1`：tag 必须原样回显）。
///
/// 只有首 token 是**合法 tag** 时才回显（长度 ≤ `max_tag_len`、不含
/// CTL/SP/`(){%*"\+`、不以 `*`/`+` 开头）；否则按 untagged `* BAD` 回
/// （`RFC 3501 §7.1.3`：对应命令无法确定时只能用 untagged BAD）。
fn framing_tag(line: &[u8], max_tag_len: usize) -> Vec<u8> {
    let end = line
        .iter()
        .position(|byte| *byte == b' ')
        .unwrap_or(line.len());
    let tag = &line[..end];
    let valid = !tag.is_empty()
        && tag.len() <= max_tag_len
        && !matches!(tag[0], b'*' | b'+')
        && tag.iter().all(|byte| {
            !byte.is_ascii_control()
                && !matches!(
                    byte,
                    b' ' | b'(' | b')' | b'{' | b'%' | b'*' | b'"' | b'\\' | b'+'
                )
        });
    if valid { tag.to_vec() } else { b"*".to_vec() }
}

/// 分帧错误的致命原因：决定 `BYE` 的文本与断开处置。
fn framing_fatal(error: &ParseError) -> FatalReason {
    match error {
        ParseError::LineTooLong { .. } => FatalReason::Protocol("command line too long"),
        ParseError::BareLf => FatalReason::Protocol("line ending must be CRLF (got bare LF)"),
        ParseError::BareCr => FatalReason::Protocol("line ending must be CRLF (got bare CR)"),
        ParseError::LiteralTooBig { .. } | ParseError::LiteralRejected { .. } => {
            FatalReason::TooLarge("literal")
        }
        ParseError::InlineLiteralBudgetExceeded { .. } => FatalReason::TooLarge("inline literal"),
        ParseError::LiteralPlusNotAllowed => {
            FatalReason::Protocol("non-synchronizing literal requires LITERAL+")
        }
        ParseError::Literal8NotAllowed => {
            FatalReason::Protocol("literal8 requires the BINARY extension")
        }
        _ => FatalReason::Protocol("framing error"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framing_tag_echoes_only_valid_tags() {
        assert_eq!(framing_tag(b"A1 NOOP", 64), b"A1");
        assert_eq!(framing_tag(b"a1", 64), b"a1");
        // 无 tag / 非法首 token：untagged `* BAD`。
        assert_eq!(framing_tag(b"", 64), b"*");
        assert_eq!(framing_tag(b"* NOOP", 64), b"*");
        assert_eq!(framing_tag(b"+ NOOP", 64), b"*");
        assert_eq!(framing_tag(b"(x) NOOP", 64), b"*");
        // tag 超长：不回显（避免把超长/畸形文本写回线路）。
        assert_eq!(framing_tag(b"aaaaaaaaaa NOOP", 4), b"*");
    }

    #[test]
    fn framing_fatal_texts_are_specific() {
        use crate::error::ParseError;
        assert_eq!(
            framing_fatal(&ParseError::LineTooLong {
                len: 8193,
                limit: 8192
            })
            .text(),
            "command line too long"
        );
        assert!(
            framing_fatal(&ParseError::BareLf)
                .text()
                .contains("bare LF")
        );
        assert!(
            framing_fatal(&ParseError::BareCr)
                .text()
                .contains("bare CR")
        );
        assert_eq!(
            framing_fatal(&ParseError::LiteralTooBig { len: 9, limit: 8 }).text(),
            "literal: too large"
        );
        assert_eq!(
            framing_fatal(&ParseError::LiteralRejected { len: 9, limit: 8 }).text(),
            "literal: too large"
        );
    }
}

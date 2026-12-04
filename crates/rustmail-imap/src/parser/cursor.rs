//! 命令文本游标：所有语法原语（tag / atom / astring / literal / flag / number /
//! 括号深度）都在这里实现，`args` 子模块只负责按命令组合它们。
//!
//! 游标工作在**已组装好的命令行**上（不含 CRLF），字面量本身不在文本里，
//! 而是由 [`LiteralMeta`] 按出现顺序给出：解析到 `{n}` 头时取下一个元数据，
//! 生成指向 arena 字面量段落的 [`StrRef`]（`imap-core.md` §14.2、§14.3）。

use crate::ast::{AString, Flag, StrForm, StrRef};
use crate::error::ParseError;
use crate::limits::Limits;

/// 字面量元数据：arena 段索引 + 已收长度。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LiteralMeta {
    pub(crate) seg: u16,
    pub(crate) len: u32,
}

/// 命令文本游标。
pub(crate) struct Cursor<'a> {
    input: &'a [u8],
    pos: usize,
    literals: &'a [LiteralMeta],
    next_literal: usize,
    depth: u8,
    search_keys: usize,
    limits: &'a Limits,
    literal_plus: bool,
}

impl<'a> Cursor<'a> {
    pub(crate) fn new(
        input: &'a [u8],
        literals: &'a [LiteralMeta],
        limits: &'a Limits,
        literal_plus: bool,
    ) -> Self {
        Self {
            input,
            pos: 0,
            literals,
            next_literal: 0,
            depth: 0,
            search_keys: 0,
            limits,
            literal_plus,
        }
    }

    pub(crate) const fn pos(&self) -> usize {
        self.pos
    }

    pub(crate) fn at_end(&self) -> bool {
        self.pos >= self.input.len()
    }

    pub(crate) fn peek(&self) -> Option<u8> {
        self.input.get(self.pos).copied()
    }

    pub(crate) fn bump(&mut self) {
        if self.pos < self.input.len() {
            self.pos += 1;
        }
    }

    pub(crate) fn eat(&mut self, expected: u8) -> bool {
        if self.peek() == Some(expected) {
            self.bump();
            true
        } else {
            false
        }
    }

    pub(crate) fn expect(&mut self, expected: u8) -> Result<(), ParseError> {
        if self.eat(expected) {
            Ok(())
        } else {
            Err(ParseError::UnexpectedToken { pos: self.pos })
        }
    }

    pub(crate) fn skip_spaces(&mut self) {
        while self.peek() == Some(b' ') {
            self.bump();
        }
    }

    /// 参数分隔：命令行内参数之间必须有一个或多个 SP。
    pub(crate) fn arg_start(&mut self) -> Result<(), ParseError> {
        if self.at_end() {
            return Err(ParseError::MissingArgument);
        }
        if self.peek() != Some(b' ') {
            return Err(ParseError::UnexpectedToken { pos: self.pos });
        }
        self.skip_spaces();
        if self.at_end() {
            return Err(ParseError::MissingArgument);
        }
        Ok(())
    }

    /// 命令行内从 `start` 起 `len` 字节的原始切片（越界返回空切片，不 panic）。
    pub(crate) fn bytes(&self, start: usize, len: usize) -> &'a [u8] {
        let end = start.saturating_add(len);
        self.input.get(start..end).unwrap_or(&[])
    }

    /// 段 0 上的 span。
    pub(crate) fn span(&self, start: usize, len: usize) -> StrRef {
        StrRef::new(0, start as u32, len as u32)
    }

    /// 把段 0 的 span 还原成原始字节。
    pub(crate) fn bytes_of(&self, span: StrRef) -> &'a [u8] {
        if span.segment() != 0 {
            return &[];
        }
        self.bytes(span.offset() as usize, span.len() as usize)
    }

    /// 解析 `tag`：`1*<any ASTRING-CHAR except "+">`（`imap-core.md` §4.1）。
    ///
    /// `tag` 原样保留（大小写不规范化），会话层必须原样回显。
    pub(crate) fn parse_tag(&mut self) -> Result<StrRef, ParseError> {
        let start = self.pos;
        while let Some(byte) = self.peek() {
            if byte == b' ' {
                break;
            }
            self.bump();
        }
        let len = self.pos - start;
        if len == 0 {
            return Err(ParseError::MissingTag);
        }
        let bytes = &self.input[start..self.pos];
        if bytes[0] == b'+' {
            return Err(ParseError::UnexpectedContinuation);
        }
        if bytes[0] == b'*' {
            return Err(ParseError::UntaggedResponse);
        }
        if len > self.limits.max_tag_len {
            return Err(ParseError::TagTooLong {
                len,
                limit: self.limits.max_tag_len,
            });
        }
        for (index, byte) in bytes.iter().enumerate() {
            if !is_tag_char(*byte) {
                return Err(ParseError::InvalidTag { pos: start + index });
            }
        }
        Ok(self.span(start, len))
    }

    /// 读命令名 / UID 子命令名（atom 形式）。
    pub(crate) fn take_command_name(&mut self) -> Result<&'a [u8], ParseError> {
        let start = self.pos;
        while let Some(byte) = self.peek() {
            if !is_atom_char(byte) {
                break;
            }
            self.bump();
        }
        if self.pos == start {
            return Err(if self.at_end() {
                ParseError::MissingCommand
            } else {
                ParseError::UnexpectedToken { pos: self.pos }
            });
        }
        Ok(self.bytes(start, self.pos - start))
    }

    /// 读一段 atom（至少 1 字符）。
    pub(crate) fn take_atom(&mut self) -> Result<&'a [u8], ParseError> {
        let start = self.pos;
        while let Some(byte) = self.peek() {
            if !is_atom_char(byte) {
                break;
            }
            self.bump();
        }
        if self.pos == start {
            return Err(ParseError::InvalidAtom);
        }
        Ok(self.bytes(start, self.pos - start))
    }

    /// `astring = atom / quoted / literal`（RFC 3501 §9）。
    ///
    /// `allow_nil == false` 时裸 `NIL` 报 [`ParseError::NilNotAllowed`]，
    /// 而 `"NIL"`（引号字符串）仍是长度 3 的字符串（`imap-core.md` §4.5 A1）。
    pub(crate) fn parse_astring(&mut self, allow_nil: bool) -> Result<Option<AString>, ParseError> {
        match self.peek() {
            Some(b'"') => Ok(Some(self.parse_quoted()?)),
            Some(b'{') => Ok(Some(self.parse_literal()?)),
            Some(_) => {
                let start = self.pos;
                let atom = self.take_atom()?;
                let len = atom.len();
                if atom.eq_ignore_ascii_case(b"NIL") {
                    if allow_nil {
                        Ok(None)
                    } else {
                        Err(ParseError::NilNotAllowed)
                    }
                } else {
                    Ok(Some(AString::new(self.span(start, len), StrForm::Atom)))
                }
            }
            None => Err(ParseError::MissingArgument),
        }
    }

    /// `list-mailbox = 1*list-char / string`：`LIST`/`LSUB` 的 pattern 允许 `*`/`%`
    /// 通配（`list-char = ATOM-CHAR / list-wildcards`，RFC 3501 §9）。
    pub(crate) fn parse_list_mailbox(&mut self) -> Result<AString, ParseError> {
        match self.peek() {
            Some(b'"') => self.parse_quoted(),
            Some(b'{') => self.parse_literal(),
            Some(_) => {
                let start = self.pos;
                while let Some(byte) = self.peek() {
                    if !(is_atom_char(byte) || byte == b'%' || byte == b'*') {
                        break;
                    }
                    self.bump();
                }
                if self.pos == start {
                    return Err(ParseError::InvalidAtom);
                }
                let len = self.pos - start;
                if self.bytes(start, len).eq_ignore_ascii_case(b"NIL") {
                    return Err(ParseError::NilNotAllowed);
                }
                Ok(AString::new(self.span(start, len), StrForm::Atom))
            }
            None => Err(ParseError::MissingArgument),
        }
    }

    /// 引号字符串（RFC 3501 §4.3）：内容 span 不含两侧引号，含内部反斜杠。
    pub(crate) fn parse_quoted(&mut self) -> Result<AString, ParseError> {
        self.expect(b'"')?;
        let content_start = self.pos;
        let mut escaped = false;
        loop {
            let Some(byte) = self.peek() else {
                return Err(ParseError::UnterminatedQuoted);
            };
            match byte {
                b'"' => {
                    let len = self.pos - content_start;
                    let form = StrForm::Quoted { escaped };
                    self.bump();
                    return Ok(AString::new(self.span(content_start, len), form));
                }
                b'\\' => {
                    escaped = true;
                    self.bump();
                    match self.peek() {
                        Some(b'"' | b'\\') => self.bump(),
                        Some(_) => return Err(ParseError::InvalidQuotedChar),
                        None => return Err(ParseError::UnterminatedQuoted),
                    }
                }
                b'\r' | b'\n' | 0 => return Err(ParseError::InvalidQuotedChar),
                _ => self.bump(),
            }
        }
    }

    /// 字面量 `{n}` / `{n+}`：只取框架层已收字节的元数据，不复制。
    ///
    /// 长度上限在**分配/取用之前**校验（`imap-core.md` §4.2）。
    pub(crate) fn parse_literal(&mut self) -> Result<AString, ParseError> {
        debug_assert_eq!(self.peek(), Some(b'{'));
        self.bump();
        let digits_start = self.pos;
        let mut declared: u64 = 0;
        let mut too_big = false;
        while let Some(byte) = self.peek() {
            if !byte.is_ascii_digit() {
                break;
            }
            if !too_big {
                declared = declared.saturating_mul(10) + u64::from(byte - b'0');
                if declared > self.limits.max_literal_len {
                    too_big = true;
                }
            }
            self.bump();
        }
        if self.pos == digits_start {
            return Err(ParseError::InvalidLiteralHeader);
        }
        let non_sync = self.eat(b'+');
        self.expect(b'}')?;
        if too_big || declared > self.limits.max_literal_len {
            return Err(ParseError::LiteralTooBig {
                len: declared.max(self.limits.max_literal_len + 1),
                limit: self.limits.max_literal_len,
            });
        }
        if non_sync && !self.literal_plus {
            return Err(ParseError::LiteralPlusNotAllowed);
        }
        let Some(meta) = self.literals.get(self.next_literal).copied() else {
            return Err(ParseError::MissingLiteral);
        };
        if u64::from(meta.len) != declared {
            return Err(ParseError::LiteralMismatch);
        }
        self.next_literal += 1;
        Ok(AString::new(
            StrRef::new(meta.seg, 0, meta.len),
            StrForm::Literal,
        ))
    }

    /// 无符号十进制数（允许前导零；`imap-core.md` §4.5 A11）。
    pub(crate) fn parse_number(&mut self) -> Result<u32, ParseError> {
        let start = self.pos;
        let mut value: u64 = 0;
        while let Some(byte) = self.peek() {
            if !byte.is_ascii_digit() {
                break;
            }
            value = value.saturating_mul(10) + u64::from(byte - b'0');
            self.bump();
        }
        if self.pos == start {
            return Err(ParseError::InvalidNumber);
        }
        u32::try_from(value).map_err(|_| ParseError::NumberOverflow)
    }

    /// 无符号 64-bit 十进制数（CONDSTORE 的 `mod-sequence-value`，`RFC 7162 §3.1.1`）。
    pub(crate) fn parse_u64_number(&mut self) -> Result<u64, ParseError> {
        let start = self.pos;
        let mut value: u64 = 0;
        while let Some(byte) = self.peek() {
            if !byte.is_ascii_digit() {
                break;
            }
            value = value
                .checked_mul(10)
                .and_then(|value| value.checked_add(u64::from(byte - b'0')))
                .ok_or(ParseError::NumberOverflow)?;
            self.bump();
        }
        if self.pos == start {
            return Err(ParseError::InvalidNumber);
        }
        Ok(value)
    }

    /// 非零无符号 32-bit 数（RFC 3501 §9 的 `nz-number`）。
    pub(crate) fn parse_nz_number(&mut self) -> Result<u32, ParseError> {
        match self.parse_number()? {
            0 => Err(ParseError::InvalidNumber),
            value => Ok(value),
        }
    }

    /// 单个 flag：`\` 开头为系统 flag / 未知系统 flag，否则为 keyword。
    pub(crate) fn parse_flag(&mut self) -> Result<Flag, ParseError> {
        if self.peek() == Some(b'\\') {
            let start = self.pos;
            self.bump();
            let name_start = self.pos;
            while let Some(byte) = self.peek() {
                if !is_atom_char(byte) {
                    break;
                }
                self.bump();
            }
            if self.pos == name_start {
                return Err(ParseError::InvalidFlag);
            }
            let name = self.bytes(name_start, self.pos - name_start);
            let flag = if name.eq_ignore_ascii_case(b"Seen") {
                Flag::Seen
            } else if name.eq_ignore_ascii_case(b"Answered") {
                Flag::Answered
            } else if name.eq_ignore_ascii_case(b"Flagged") {
                Flag::Flagged
            } else if name.eq_ignore_ascii_case(b"Deleted") {
                Flag::Deleted
            } else if name.eq_ignore_ascii_case(b"Draft") {
                Flag::Draft
            } else if name.eq_ignore_ascii_case(b"Recent") {
                Flag::Recent
            } else {
                Flag::OtherSystem(self.span(start, self.pos - start))
            };
            Ok(flag)
        } else {
            let start = self.pos;
            let atom = self.take_atom()?;
            Ok(Flag::Keyword(self.span(start, atom.len())))
        }
    }

    /// `flag-list = "(" [flag *(SP flag)] ")"`；空列表合法。
    pub(crate) fn parse_flag_list(&mut self) -> Result<Vec<Flag>, ParseError> {
        self.expect(b'(')?;
        self.enter_bracket()?;
        let mut flags = Vec::new();
        loop {
            if self.eat(b')') {
                self.leave_bracket();
                return Ok(flags);
            }
            flags.push(self.parse_flag()?);
            if self.eat(b')') {
                self.leave_bracket();
                return Ok(flags);
            }
            if !self.eat(b' ') {
                return Err(ParseError::UnexpectedToken { pos: self.pos });
            }
            self.skip_spaces();
        }
    }

    pub(crate) fn enter_bracket(&mut self) -> Result<(), ParseError> {
        self.depth = self.depth.saturating_add(1);
        if self.depth > self.limits.max_bracket_depth {
            return Err(ParseError::BracketDepthExceeded {
                limit: self.limits.max_bracket_depth,
            });
        }
        Ok(())
    }

    pub(crate) fn leave_bracket(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    /// `SEARCH` 键计数（防 CPU/内存放大，`imap-core.md` §13）。
    pub(crate) fn count_search_key(&mut self) -> Result<(), ParseError> {
        self.search_keys = self.search_keys.saturating_add(1);
        if self.search_keys > self.limits.max_search_keys {
            return Err(ParseError::TooManySearchKeys {
                limit: self.limits.max_search_keys,
            });
        }
        Ok(())
    }

    pub(crate) const fn limits(&self) -> &'a Limits {
        self.limits
    }

    /// 保存游标状态（用于"先试探解析、失败则回退"，例如 `SEARCH CHARSET` 探测）。
    pub(crate) fn mark(&self) -> CursorMark {
        CursorMark {
            pos: self.pos,
            next_literal: self.next_literal,
            depth: self.depth,
            search_keys: self.search_keys,
        }
    }

    /// 恢复到 [`Cursor::mark`] 保存的位置。
    pub(crate) fn restore(&mut self, mark: CursorMark) {
        self.pos = mark.pos;
        self.next_literal = mark.next_literal;
        self.depth = mark.depth;
        self.search_keys = mark.search_keys;
    }

    pub(crate) fn remaining_literals(&self) -> usize {
        self.literals.len().saturating_sub(self.next_literal)
    }

    /// 命令行末尾校验：不允许残余参数或残余字面量。
    pub(crate) fn finish(&self) -> Result<(), ParseError> {
        if !self.at_end() || self.remaining_literals() != 0 {
            return Err(ParseError::TrailingArguments);
        }
        Ok(())
    }
}

/// 游标状态快照（见 [`Cursor::mark`] / [`Cursor::restore`]）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CursorMark {
    pos: usize,
    next_literal: usize,
    depth: u8,
    search_keys: usize,
}

/// `atom` 字符集：排除 SP / CTL / `(` / `)` / `{` / `%` / `*` / `"` / `\` / `]`
/// （RFC 3501 §9：`atom-specials`；`[` 在 atom 中合法，但 `]` 不合法，
/// 这正是 `BODY[]` 必须走专门 section 解析器的原因，`imap-core.md` §4.5 A2）。
pub(crate) fn is_atom_char(byte: u8) -> bool {
    !byte.is_ascii_control()
        && !matches!(
            byte,
            b' ' | b'(' | b')' | b'{' | b'%' | b'*' | b'"' | b'\\' | b']'
        )
}

/// `tag` 字符集：ASTRING-CHAR 去掉 `+`（RFC 3501 §4.1、§9）。
fn is_tag_char(byte: u8) -> bool {
    !byte.is_ascii_control()
        && !matches!(
            byte,
            b' ' | b'(' | b')' | b'{' | b'%' | b'*' | b'"' | b'\\' | b'+'
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atom_chars_follow_rfc3501() {
        for byte in b"abcXYZ019-._~!@#$&'+=/?" {
            assert!(is_atom_char(*byte), "应接受 atom 字符 {byte:?}");
        }
        for byte in b" (){%*\"\\]\r\n\t" {
            assert!(!is_atom_char(*byte), "应拒绝 atom 字符 {byte:?}");
        }
        // `[` 在 atom 中合法（resp-specials 只有 `]`）。
        assert!(is_atom_char(b'['));
    }

    #[test]
    fn tag_chars_exclude_plus() {
        assert!(is_tag_char(b'A'));
        assert!(!is_tag_char(b'+'));
        assert!(!is_tag_char(b'{'));
    }
}

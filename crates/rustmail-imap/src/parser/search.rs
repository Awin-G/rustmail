//! `SEARCH` 键解析（RFC 3501 §6.4.4、§9；`imap-core.md` §9.1、§9.2）。
//!
//! 关键规则：
//! - `CHARSET` 只能是**第一个**关键字（A13），且只记录不解码；
//! - 键之间隐式 AND；`OR`/`NOT`/括号分组受递归深度与键数量上限约束；
//! - 裸 `sequence set` 是合法键（按 seqno 匹配），`1:*`、`*` 都能直接出现在键位置；
//! - 日期键可裸写或加引号（`date = date-text / DQUOTE date-text DQUOTE`）。

use crate::ast::{AString, ImapDate, SearchCommand, SearchKey, SequenceSet, StrForm};
use crate::error::ParseError;

use super::cursor::Cursor;
use super::datetime::parse_date_text;
use super::seqset;

/// 解析 `SEARCH` / `UID SEARCH` 的参数（游标位于命令名之后）。
pub(crate) fn parse_search(cur: &mut Cursor<'_>, uid: bool) -> Result<SearchCommand, ParseError> {
    cur.arg_start()?;
    // 只有 atom / quoted / literal 才可能是 `CHARSET`；`(` 分组与数字/`*` 开头的
    // sequence set 直接按键解析，避免把分组当 astring 探测（A13 的前提）。
    let needs_charset_probe = match cur.peek() {
        Some(b'(') | Some(b'*') | None => false,
        Some(byte) => !byte.is_ascii_digit(),
    };
    // 游标是否停在"下一个键的首字节"（回退或跳过探测时为 true）。
    let mut at_key_start = true;
    let mut charset = None;
    if needs_charset_probe {
        let mark = cur.mark();
        let first = cur.parse_astring(false)?;
        let is_charset = first.is_some_and(|string| {
            matches!(string.form(), StrForm::Atom)
                && cur.bytes_of(string.raw()).eq_ignore_ascii_case(b"CHARSET")
        });
        if is_charset {
            cur.arg_start()?;
            charset = cur.parse_astring(false)?;
            at_key_start = false;
        } else {
            cur.restore(mark);
        }
    }
    let mut keys = Vec::new();
    if at_key_start && !cur.at_end() {
        keys.push(parse_key(cur, 0)?);
    }
    while !cur.at_end() {
        cur.arg_start()?;
        keys.push(parse_key(cur, 0)?);
    }
    if keys.is_empty() {
        return Err(ParseError::MissingArgument);
    }
    Ok(SearchCommand::new(uid, charset, keys))
}

/// `SORT`/`THREAD` 的搜索条件：charset 已经单独解析过，这里只处理键序列。
pub(crate) fn parse_keys_after_charset(cur: &mut Cursor<'_>) -> Result<Vec<SearchKey>, ParseError> {
    cur.arg_start()?;
    let mut keys = vec![parse_key(cur, 0)?];
    while !cur.at_end() {
        cur.arg_start()?;
        keys.push(parse_key(cur, 0)?);
    }
    Ok(keys)
}

fn parse_key(cur: &mut Cursor<'_>, depth: u8) -> Result<SearchKey, ParseError> {
    if depth > cur.limits().max_search_recursion {
        return Err(ParseError::SearchRecursionExceeded {
            limit: cur.limits().max_search_recursion,
        });
    }
    cur.count_search_key()?;

    // 括号分组：(key key ...)，组内 AND。
    if cur.peek() == Some(b'(') {
        cur.bump();
        cur.enter_bracket()?;
        let mut group = Vec::new();
        loop {
            if cur.eat(b')') {
                cur.leave_bracket();
                return Ok(SearchKey::And(group));
            }
            if !group.is_empty() {
                if !cur.eat(b' ') {
                    return Err(ParseError::UnexpectedToken { pos: cur.pos() });
                }
                cur.skip_spaces();
                if cur.eat(b')') {
                    cur.leave_bracket();
                    return Ok(SearchKey::And(group));
                }
            }
            group.push(parse_key(cur, depth.saturating_add(1))?);
        }
    }

    // 裸 sequence set（A2 之外的歧义点：数字/`*` 开头即按 sequence set 解析）。
    if cur.peek() == Some(b'*') || cur.peek().is_some_and(|byte| byte.is_ascii_digit()) {
        return Ok(SearchKey::Sequence(seqset::parse(cur)?));
    }

    let keyword = cur.take_atom()?;
    if keyword.eq_ignore_ascii_case(b"ALL") {
        return Ok(SearchKey::All);
    }
    if keyword.eq_ignore_ascii_case(b"ANSWERED") {
        return Ok(SearchKey::Answered);
    }
    if keyword.eq_ignore_ascii_case(b"UNANSWERED") {
        return Ok(SearchKey::Unanswered);
    }
    if keyword.eq_ignore_ascii_case(b"DELETED") {
        return Ok(SearchKey::Deleted);
    }
    if keyword.eq_ignore_ascii_case(b"UNDELETED") {
        return Ok(SearchKey::Undeleted);
    }
    if keyword.eq_ignore_ascii_case(b"DRAFT") {
        return Ok(SearchKey::Draft);
    }
    if keyword.eq_ignore_ascii_case(b"UNDRAFT") {
        return Ok(SearchKey::Undraft);
    }
    if keyword.eq_ignore_ascii_case(b"FLAGGED") {
        return Ok(SearchKey::Flagged);
    }
    if keyword.eq_ignore_ascii_case(b"UNFLAGGED") {
        return Ok(SearchKey::Unflagged);
    }
    if keyword.eq_ignore_ascii_case(b"SEEN") {
        return Ok(SearchKey::Seen);
    }
    if keyword.eq_ignore_ascii_case(b"UNSEEN") {
        return Ok(SearchKey::Unseen);
    }
    if keyword.eq_ignore_ascii_case(b"NEW") {
        return Ok(SearchKey::New);
    }
    if keyword.eq_ignore_ascii_case(b"OLD") {
        return Ok(SearchKey::Old);
    }
    if keyword.eq_ignore_ascii_case(b"RECENT") {
        return Ok(SearchKey::Recent);
    }
    if keyword.eq_ignore_ascii_case(b"CHARSET") {
        // 只有首位合法，走到这里说明 CHARSET 不在首位（A13）。
        return Err(ParseError::CharsetNotFirst);
    }
    if keyword.eq_ignore_ascii_case(b"KEYWORD") {
        cur.arg_start()?;
        return Ok(SearchKey::Keyword(cur.parse_flag()?));
    }
    if keyword.eq_ignore_ascii_case(b"UNKEYWORD") {
        cur.arg_start()?;
        return Ok(SearchKey::Unkeyword(cur.parse_flag()?));
    }
    if keyword.eq_ignore_ascii_case(b"OR") {
        cur.arg_start()?;
        let left = parse_key(cur, depth.saturating_add(1))?;
        cur.arg_start()?;
        let right = parse_key(cur, depth.saturating_add(1))?;
        return Ok(SearchKey::Or(Box::new(left), Box::new(right)));
    }
    if keyword.eq_ignore_ascii_case(b"NOT") {
        cur.arg_start()?;
        return Ok(SearchKey::Not(Box::new(parse_key(
            cur,
            depth.saturating_add(1),
        )?)));
    }
    if keyword.eq_ignore_ascii_case(b"FROM") {
        cur.arg_start()?;
        return Ok(SearchKey::From(take_string(cur)?));
    }
    if keyword.eq_ignore_ascii_case(b"TO") {
        cur.arg_start()?;
        return Ok(SearchKey::To(take_string(cur)?));
    }
    if keyword.eq_ignore_ascii_case(b"CC") {
        cur.arg_start()?;
        return Ok(SearchKey::Cc(take_string(cur)?));
    }
    if keyword.eq_ignore_ascii_case(b"BCC") {
        cur.arg_start()?;
        return Ok(SearchKey::Bcc(take_string(cur)?));
    }
    if keyword.eq_ignore_ascii_case(b"SUBJECT") {
        cur.arg_start()?;
        return Ok(SearchKey::Subject(take_string(cur)?));
    }
    if keyword.eq_ignore_ascii_case(b"BODY") {
        cur.arg_start()?;
        return Ok(SearchKey::Body(take_string(cur)?));
    }
    if keyword.eq_ignore_ascii_case(b"TEXT") {
        cur.arg_start()?;
        return Ok(SearchKey::Text(take_string(cur)?));
    }
    if keyword.eq_ignore_ascii_case(b"HEADER") {
        cur.arg_start()?;
        let field = take_string(cur)?;
        cur.arg_start()?;
        let value = take_string(cur)?;
        return Ok(SearchKey::Header { field, value });
    }
    if keyword.eq_ignore_ascii_case(b"BEFORE") {
        cur.arg_start()?;
        return Ok(SearchKey::Before(parse_date(cur)?));
    }
    if keyword.eq_ignore_ascii_case(b"ON") {
        cur.arg_start()?;
        return Ok(SearchKey::On(parse_date(cur)?));
    }
    if keyword.eq_ignore_ascii_case(b"SINCE") {
        cur.arg_start()?;
        return Ok(SearchKey::Since(parse_date(cur)?));
    }
    if keyword.eq_ignore_ascii_case(b"SENTBEFORE") {
        cur.arg_start()?;
        return Ok(SearchKey::SentBefore(parse_date(cur)?));
    }
    if keyword.eq_ignore_ascii_case(b"SENTON") {
        cur.arg_start()?;
        return Ok(SearchKey::SentOn(parse_date(cur)?));
    }
    if keyword.eq_ignore_ascii_case(b"SENTSINCE") {
        cur.arg_start()?;
        return Ok(SearchKey::SentSince(parse_date(cur)?));
    }
    if keyword.eq_ignore_ascii_case(b"LARGER") {
        cur.arg_start()?;
        return Ok(SearchKey::Larger(cur.parse_number()?));
    }
    if keyword.eq_ignore_ascii_case(b"SMALLER") {
        cur.arg_start()?;
        return Ok(SearchKey::Smaller(cur.parse_number()?));
    }
    if keyword.eq_ignore_ascii_case(b"MODSEQ") {
        cur.arg_start()?;
        return Ok(SearchKey::ModSeq(cur.parse_u64_number()?));
    }
    if keyword.eq_ignore_ascii_case(b"UID") {
        cur.arg_start()?;
        let set: SequenceSet = seqset::parse(cur)?;
        return Ok(SearchKey::Uid(set));
    }
    Err(ParseError::InvalidSearchKey)
}

fn take_string(cur: &mut Cursor<'_>) -> Result<AString, ParseError> {
    cur.parse_astring(false)?.ok_or(ParseError::MissingArgument)
}

/// `date = date-text / DQUOTE date-text DQUOTE`（RFC 3501 §9）。
fn parse_date(cur: &mut Cursor<'_>) -> Result<ImapDate, ParseError> {
    let bytes = if cur.peek() == Some(b'"') {
        let quoted = cur.parse_quoted()?;
        cur.bytes_of(quoted.raw())
    } else {
        cur.take_atom()?
    };
    parse_date_text(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::Limits;

    fn parse_input(input: &[u8]) -> Result<SearchCommand, ParseError> {
        let limits = Limits::default();
        let literals: [crate::parser::cursor::LiteralMeta; 0] = [];
        // 真实分发路径里游标位于命令名之后的 SP；这里补一个前导 SP。
        let fed = [b" ".as_slice(), input].concat();
        let mut cursor = Cursor::new(&fed, &literals, &limits, false);
        let command = parse_search(&mut cursor, false)?;
        cursor.finish()?;
        Ok(command)
    }

    #[test]
    fn parses_flags_headers_and_dates() {
        let command = parse_input(b"ALL").expect("合法");
        assert_eq!(command.keys(), &[SearchKey::All]);

        let command = parse_input(b"CHARSET UTF-8 OR (SEEN) (NOT DELETED)").expect("合法");
        assert!(command.charset().is_some());
        assert_eq!(command.keys().len(), 1);

        let command = parse_input(b"HEADER X-Foo \"\" SINCE 1-Feb-1994").expect("合法");
        assert_eq!(command.keys().len(), 2);
        match &command.keys()[1] {
            SearchKey::Since(date) => {
                assert_eq!(date.day(), 1);
                assert_eq!(date.month(), 2);
                assert_eq!(date.year(), 1994);
            }
            other => panic!("日期键解析错误: {other:?}"),
        }
    }

    #[test]
    fn charset_must_be_first() {
        assert_eq!(
            parse_input(b"SEEN CHARSET UTF-8"),
            Err(ParseError::CharsetNotFirst)
        );
    }

    #[test]
    fn bare_sequence_set_is_a_key() {
        let command = parse_input(b"1:3").expect("合法");
        assert!(matches!(command.keys()[0], SearchKey::Sequence(_)));
    }

    #[test]
    fn invalid_date_is_rejected() {
        assert_eq!(
            parse_input(b"SINCE 32-Feb-1994"),
            Err(ParseError::InvalidDate)
        );
        assert_eq!(
            parse_input(b"SINCE 1-Foo-1994"),
            Err(ParseError::InvalidDate)
        );
        assert_eq!(parse_input(b"SINCE 1-Feb-94"), Err(ParseError::InvalidDate));
    }
}

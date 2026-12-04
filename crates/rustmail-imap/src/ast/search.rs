//! `SEARCH` 键（RFC 3501 §6.4.4、§9.1 键表）。
//!
//! 键与参数**借用**命令缓冲（`AString` 内部是 arena span），因此整棵搜索树不复制
//! 邮件内容，也不复制搜索串。`CHARSET` 只记录，不在此处解码——字符集支持判断
//! （`NO [BADCHARSET ...]`）是会话层的职责（`imap-core.md` §9.2）。

use crate::ast::{AString, Flag, ImapDate, SequenceSet};

/// `SEARCH` 键。
///
/// 多个键之间是 **AND**（隐式），`Or`/`Not`/`And` 表达组合与括号分组
/// （`imap-core.md` §9.1）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SearchKey {
    All,
    Answered,
    Unanswered,
    Deleted,
    Undeleted,
    Draft,
    Undraft,
    Flagged,
    Unflagged,
    Seen,
    Unseen,
    /// `\Recent && !\Seen`。
    New,
    /// `!\Recent`。
    Old,
    Recent,
    Keyword(Flag),
    Unkeyword(Flag),
    From(AString),
    To(AString),
    Cc(AString),
    Bcc(AString),
    Subject(AString),
    Before(ImapDate),
    On(ImapDate),
    Since(ImapDate),
    SentBefore(ImapDate),
    SentOn(ImapDate),
    SentSince(ImapDate),
    Larger(u32),
    Smaller(u32),
    /// `HEADER <field> <string>`；`value` 为空串时表示"存在该头字段"（`imap-core.md` §9.2）。
    Header {
        field: AString,
        value: AString,
    },
    /// 正文子串。
    Body(AString),
    /// 头 + 正文子串。
    Text(AString),
    /// CONDSTORE `MODSEQ <n>`：匹配 modseq >= n 的邮件（RFC 7162 §3.1.5）。
    ModSeq(u64),
    /// `UID <set>`。
    Uid(SequenceSet),
    /// 裸 sequence set（按 seqno 匹配）。
    Sequence(SequenceSet),
    Not(Box<SearchKey>),
    Or(Box<SearchKey>, Box<SearchKey>),
    /// 括号分组：组内 AND。
    And(Vec<SearchKey>),
}

/// 解析后的 `SEARCH` / `UID SEARCH` 命令参数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchCommand {
    /// `UID SEARCH` 时结果输出 UID（`RFC 3501 §6.4.8`）。
    uid: bool,
    /// `CHARSET <name>`；缺省按 `US-ASCII` 解释（`RFC 3501 §6.4.4`）。
    charset: Option<AString>,
    /// 键序列（AND 语义）。
    keys: Vec<SearchKey>,
}

impl SearchCommand {
    pub(crate) fn new(uid: bool, charset: Option<AString>, keys: Vec<SearchKey>) -> Self {
        Self { uid, charset, keys }
    }

    pub const fn uid(&self) -> bool {
        self.uid
    }

    pub const fn charset(&self) -> Option<AString> {
        self.charset
    }

    pub fn keys(&self) -> &[SearchKey] {
        &self.keys
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::StrRef;

    #[test]
    fn search_command_accessors() {
        let command = SearchCommand::new(
            true,
            None,
            vec![SearchKey::Header {
                field: AString::new(StrRef::new(0, 0, 7), crate::ast::StrForm::Atom),
                value: AString::new(
                    StrRef::new(0, 8, 0),
                    crate::ast::StrForm::Quoted { escaped: false },
                ),
            }],
        );
        assert!(command.uid());
        assert!(command.charset().is_none());
        assert_eq!(command.keys().len(), 1);
    }
}

//! `FETCH` 数据项（RFC 3501 §6.4.5、§8.1 数据项表、§8.2 section 语法）。
//!
//! 解析阶段只记录"请求了什么"，不读邮件：
//! - 静态项（`ENVELOPE` / `BODYSTRUCTURE` / `RFC822.SIZE`）由索引缓存提供；
//! - `BODY[...]` / `RFC822*` 需要读文件，执行层按 [`FetchSection`] 计算切片；
//! - `BODY[]` 与 `BODY.PEEK[]` 的唯一差别是隐式置 `\Seen`，在 [`FetchBodyItem::peek`]。
//!
//! 🔴 响应回显规则（§8.2）：`BODY[]<origin.octets>` 只回显 `<origin>`，不回显 octets；
//! `BODY.PEEK[...]` 的响应名仍是 `BODY[...]`。解析结果保留了 `peek` 与 `partial`，
//! 但回显由响应生成层决定（`BODY` 前缀固定，不带 `PEEK`）。

use crate::ast::AString;

/// 部分取 `<origin.octets>`（RFC 3501 §6.4.5）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Partial {
    origin: u32,
    octets: u32,
}

impl Partial {
    pub const fn new(origin: u32, octets: u32) -> Self {
        Self { origin, octets }
    }

    pub const fn origin(&self) -> u32 {
        self.origin
    }

    pub const fn octets(&self) -> u32 {
        self.octets
    }
}

/// `section-part` 之后的 `section-text`（RFC 3501 §9）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PartTail {
    /// `BODY[1]`：part 内容。
    Content,
    /// `BODY[1.MIME]`：part 的 MIME 头。
    Mime,
    /// `BODY[1.HEADER]`。
    Header,
    /// `BODY[1.TEXT]`。
    Text,
    /// `BODY[1.HEADER.FIELDS (FROM TO)]` / `HEADER.FIELDS.NOT`。
    HeaderFields { not: bool, fields: Vec<AString> },
}

/// `section` 的解析结果（`imap-core.md` §8.2 全表）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SectionSpec {
    /// `BODY[]`：整封邮件（含 header）。
    Full,
    /// `BODY[HEADER]`：header + 结尾空行。
    Header,
    /// `BODY[TEXT]`：正文（不含 header）。
    Text,
    /// `BODY[HEADER.FIELDS (...)]` / `BODY[HEADER.FIELDS.NOT (...)]`。
    HeaderFields { not: bool, fields: Vec<AString> },
    /// `BODY[1]` / `BODY[2.1]` / `BODY[3.HEADER]` / `BODY[1.MIME]` 等。
    Part { path: Vec<u32>, tail: PartTail },
}

/// `BODY[...]` 数据项；`peek` 区分 `BODY` 与 `BODY.PEEK`。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchBodyItem {
    peek: bool,
    section: FetchSection,
}

impl FetchBodyItem {
    pub(crate) fn new(peek: bool, section: FetchSection) -> Self {
        Self { peek, section }
    }

    /// `true` = `BODY.PEEK[...]`，不隐式置 `\Seen`（`imap-core.md` §4.5 A4）。
    pub const fn peek(&self) -> bool {
        self.peek
    }

    pub const fn section(&self) -> &FetchSection {
        &self.section
    }
}

/// `section` + 可选 `partial`。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchSection {
    spec: SectionSpec,
    partial: Option<Partial>,
}

impl FetchSection {
    pub(crate) fn new(spec: SectionSpec, partial: Option<Partial>) -> Self {
        Self { spec, partial }
    }

    pub const fn spec(&self) -> &SectionSpec {
        &self.spec
    }

    pub const fn partial(&self) -> Option<Partial> {
        self.partial
    }
}

/// `FETCH` 数据项全集（`imap-core.md` §8.1）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchItem {
    /// 宏 `ALL` = `(FLAGS INTERNALDATE RFC822.SIZE ENVELOPE)`。
    All,
    /// 宏 `FAST` = `(FLAGS INTERNALDATE RFC822.SIZE)`。
    Fast,
    /// 宏 `FULL` = `(FLAGS INTERNALDATE RFC822.SIZE ENVELOPE BODY)`。
    Full,
    Flags,
    Uid,
    InternalDate,
    Rfc822Size,
    Envelope,
    /// 非扩展形式的 MIME 结构（不含 disposition/language）。
    Body,
    /// 扩展形式的 MIME 结构。
    BodyStructure,
    Rfc822,
    Rfc822Header,
    Rfc822Text,
    BodySection(FetchBodyItem),
    /// `MODSEQ`（`RFC 7162 §3.1.4.1`）：CONDSTORE 的每条邮件 mod-sequence。
    ModSeq,
}

impl FetchItem {
    /// 是否为宏（宏必须单独使用，RFC 3501 §6.4.5）。
    pub const fn is_macro(&self) -> bool {
        matches!(self, Self::All | Self::Fast | Self::Full)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::StrRef;

    #[test]
    fn macros_are_flagged() {
        assert!(FetchItem::All.is_macro());
        assert!(FetchItem::Fast.is_macro());
        assert!(FetchItem::Full.is_macro());
        assert!(!FetchItem::Flags.is_macro());
        assert!(
            !FetchItem::BodySection(FetchBodyItem::new(
                true,
                FetchSection::new(SectionSpec::Full, None)
            ))
            .is_macro()
        );
    }

    #[test]
    fn partial_accessors() {
        let partial = Partial::new(0, 1024);
        assert_eq!(partial.origin(), 0);
        assert_eq!(partial.octets(), 1024);
        assert_eq!(StrRef::new(0, 0, 0).len(), 0);
    }
}

//! IMAP flags 与 Maildir `:2,<letters>` 的双向映射。
//!
//! 位定义与 `docs/architecture/storage.md` §4 的 `messages.flags` 一致：
//! `SEEN=1 ANSWERED=2 FLAGGED=4 DELETED=8 DRAFT=16 RECENT=32`。
//!
//! `\Recent` 是**会话态**而非持久 flag（`RFC 3501 §2.3.2`），数据库里不落
//! `RECENT` 位；它由 [`crate::recent`] 按 `last_seen_uid` 计算。这里保留该位只是为了
//! 让协议层能在同一个类型上表达"本次会话看到的新邮件"。

use std::fmt;

use bitflags::bitflags;

bitflags! {
    /// 邮件标志位。
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct Flags: u32 {
        /// `\Seen`
        const SEEN = 1 << 0;
        /// `\Answered`
        const ANSWERED = 1 << 1;
        /// `\Flagged`
        const FLAGGED = 1 << 2;
        /// `\Deleted`
        const DELETED = 1 << 3;
        /// `\Draft`
        const DRAFT = 1 << 4;
        /// `\Recent`（仅会话态，不持久化）
        const RECENT = 1 << 5;
    }
}

/// 可持久化的系统 flag 位掩码（不含 `\Recent`）。
pub const PERSISTENT_BITS: u32 = 0b1_1111;

/// 单个 keyword 的最大长度（字节）。RFC 3501 §9 的 atom 没有长度上限，
/// 这里按"flag 是给客户端显示的小标签"给一个工程上限（防索引被超长名字撑大）。
pub const MAX_KEYWORD_LEN: usize = 64;

/// 单封邮件允许的 keyword 数量上限（`PERMANENTFLAGS` 宣告 `\*` 后的护栏）。
pub const MAX_KEYWORDS: usize = 32;

/// 自定义 keyword 集合（RFC 3501 §2.3.2：`\` 开头的系统 flag 之外，全部是 keyword）。
///
/// 与 [`Flags`] 分离的原因：`Flags` 是 `Copy` 的位掩码，keyword 是任意字符串集合，
/// 混进位掩码会让所有调用点付出分配代价。存储层把两者分别持久化到
/// `messages.flags`（位）与 `keywords` 表（名字），对外用 [`MessageFlags`] 聚合。
///
/// 语义：**大小写不敏感**（RFC 3501 §2.3.2 flag 名不区分大小写），但保留客户端
/// 首次写入时的原始大小写用于回显。
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct Keywords {
    items: Vec<String>,
}

impl Keywords {
    /// 空集合。
    pub fn new() -> Self {
        Self::default()
    }

    /// 解析空白分隔的 keyword 列表（忽略 `\` 开头的系统 flag）；非法名字整条报错。
    pub fn parse_list(list: &str) -> std::result::Result<Self, String> {
        let mut keywords = Self::new();
        for name in list.split_whitespace() {
            if name.starts_with('\\') {
                continue;
            }
            keywords.insert(name)?;
        }
        Ok(keywords)
    }

    /// 是否包含；大小写不敏感。
    pub fn contains(&self, keyword: &str) -> bool {
        self.items
            .iter()
            .any(|candidate| candidate.eq_ignore_ascii_case(keyword))
    }

    /// 插入一个 keyword；返回 `true` 表示新增。
    ///
    /// 非法名字（空 / 超长 / 含 atom 特殊字符 / 控制字符 / 以 `\` 开头）返回 `Err`，
    /// 由协议层映射成 `NO [CANNOT]`。
    pub fn insert(&mut self, keyword: &str) -> std::result::Result<bool, String> {
        validate_keyword(keyword)?;
        if self.contains(keyword) {
            return Ok(false);
        }
        if self.items.len() >= MAX_KEYWORDS {
            return Err(format!("too many keywords (limit {MAX_KEYWORDS})"));
        }
        self.items.push(keyword.to_string());
        Ok(true)
    }

    /// 移除一个 keyword；返回 `true` 表示确实存在。
    pub fn remove(&mut self, keyword: &str) -> bool {
        match self
            .items
            .iter()
            .position(|candidate| candidate.eq_ignore_ascii_case(keyword))
        {
            Some(index) => {
                self.items.remove(index);
                true
            }
            None => false,
        }
    }

    /// 并集（保留 `self` 的原始大小写，新增项来自 `other`）。
    pub fn union(&self, other: &Self) -> Self {
        let mut merged = self.clone();
        for keyword in other.iter() {
            // 已做过校验的集合，合并时超限静默丢弃（协议层写入前已用 insert 校验）。
            let _ = merged.insert(keyword);
        }
        merged
    }

    /// 差集。
    pub fn difference(&self, other: &Self) -> Self {
        Self {
            items: self
                .items
                .iter()
                .filter(|keyword| !other.contains(keyword))
                .cloned()
                .collect(),
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = &str> {
        self.items.iter().map(String::as_str)
    }

    pub fn as_slice(&self) -> &[String] {
        &self.items
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// 生成空格分隔的 IMAP flag 列表；空集合 → 空串。
    pub fn to_imap_string(&self) -> String {
        self.items.join(" ")
    }
}

/// 系统 flag 位 + 自定义 keyword 的聚合（`FETCH`/`STORE` 的完整 flag 集合）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MessageFlags {
    pub flags: Flags,
    pub keywords: Keywords,
}

impl MessageFlags {
    pub fn new(flags: Flags, keywords: Keywords) -> Self {
        Self {
            flags: flags.persistent(),
            keywords,
        }
    }

    /// 空集合。
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.flags.is_empty() && self.keywords.is_empty()
    }

    /// 完整 IMAP flag 列表（系统 flag 在前、keyword 在后，空格分隔）。
    pub fn to_imap_string(&self) -> String {
        let mut text = self.flags.to_imap_string();
        if !self.keywords.is_empty() {
            if !text.is_empty() {
                text.push(' ');
            }
            text.push_str(&self.keywords.to_imap_string());
        }
        text
    }
}

/// 校验 keyword 名（RFC 3501 §9 的 atom 语法 + 长度上限）。
pub fn validate_keyword(keyword: &str) -> std::result::Result<(), String> {
    if keyword.is_empty() {
        return Err("keyword must not be empty".to_string());
    }
    if keyword.starts_with('\\') {
        return Err(format!("keyword must not start with backslash: {keyword}"));
    }
    if keyword.len() > MAX_KEYWORD_LEN {
        return Err(format!(
            "keyword too long ({} > {MAX_KEYWORD_LEN}): {keyword}",
            keyword.len()
        ));
    }
    if !keyword.bytes().all(|byte| {
        !byte.is_ascii_control()
            && !matches!(
                byte,
                b' ' | b'(' | b')' | b'{' | b'%' | b'*' | b'"' | b'\\' | b']'
            )
    }) {
        return Err(format!("keyword contains atom specials: {keyword}"));
    }
    Ok(())
}

impl Flags {
    /// 只有可持久化的系统 flag（去掉 `\Recent`），写索引前必须调用。
    pub fn persistent(self) -> Self {
        Self::from_bits_truncate(self.bits() & PERSISTENT_BITS)
    }

    /// 写数据库用的位掩码（不含 `\Recent`）。
    pub fn db_bits(self) -> u32 {
        self.bits() & PERSISTENT_BITS
    }

    /// 从数据库位掩码恢复；未知位截断（前向兼容未来 keyword 位）。
    pub fn from_db(bits: u32) -> Self {
        Self::from_bits_truncate(bits & PERSISTENT_BITS)
    }

    /// 是否为空（无任何系统 flag）。
    pub fn is_empty_flags(self) -> bool {
        self.bits() == 0
    }

    /// 解析 Maildir `:2,` 后的字母串；未知字母忽略（外部工具可能写扩展字母）。
    pub fn from_maildir_letters(letters: &str) -> Self {
        let mut out = Self::empty();
        for ch in letters.chars() {
            out |= match ch {
                'S' => Self::SEEN,
                'R' => Self::ANSWERED,
                'F' => Self::FLAGGED,
                'T' => Self::DELETED,
                'D' => Self::DRAFT,
                _ => Self::empty(),
            };
        }
        out
    }

    /// 生成 Maildir `:2,` 后的字母串（字母按 `DFRST` 固定顺序，空 flag → 空串）。
    pub fn to_maildir_letters(self) -> String {
        let mut out = String::with_capacity(5);
        for (flag, letter) in [
            (Self::DRAFT, 'D'),
            (Self::FLAGGED, 'F'),
            (Self::ANSWERED, 'R'),
            (Self::SEEN, 'S'),
            (Self::DELETED, 'T'),
        ] {
            if self.contains(flag) {
                out.push(letter);
            }
        }
        out
    }

    /// 单个 IMAP flag 名（大小写不敏感）→ 位。`\Recent` 也映射，由调用方决定是否剥离。
    pub fn from_imap_name(name: &str) -> Option<Self> {
        let name = name.trim();
        let eq = |lit: &str| name.eq_ignore_ascii_case(lit);
        if eq("\\Seen") {
            Some(Self::SEEN)
        } else if eq("\\Answered") {
            Some(Self::ANSWERED)
        } else if eq("\\Flagged") {
            Some(Self::FLAGGED)
        } else if eq("\\Deleted") {
            Some(Self::DELETED)
        } else if eq("\\Draft") {
            Some(Self::DRAFT)
        } else if eq("\\Recent") {
            Some(Self::RECENT)
        } else {
            None
        }
    }

    /// 解析空白分隔的 IMAP flag 列表（`\Seen \Answered`）。
    ///
    /// 只认系统 flag：非 `\` 开头的 keyword 与未知 `\Foo` 被忽略
    /// （keyword 由 [`Keywords`] 单独承载，见 [`MessageFlags`]）。
    pub fn parse_imap_list(list: &str) -> Self {
        list.split_whitespace()
            .filter_map(Self::from_imap_name)
            .fold(Self::empty(), |acc, flag| acc | flag)
    }

    /// 本 flags 的 IMAP 名字列表。
    pub fn imap_names(self) -> impl Iterator<Item = &'static str> {
        [
            (Self::SEEN, "\\Seen"),
            (Self::ANSWERED, "\\Answered"),
            (Self::FLAGGED, "\\Flagged"),
            (Self::DELETED, "\\Deleted"),
            (Self::DRAFT, "\\Draft"),
            (Self::RECENT, "\\Recent"),
        ]
        .into_iter()
        .filter_map(move |(flag, name)| self.contains(flag).then_some(name))
    }

    /// 生成空格分隔的 IMAP flag 列表；无 flag → 空串。
    pub fn to_imap_string(self) -> String {
        self.imap_names().collect::<Vec<_>>().join(" ")
    }
}

impl fmt::Display for Flags {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_empty() {
            f.write_str("()")
        } else {
            write!(f, "({})", self.to_imap_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maildir_letters_roundtrip() {
        let flags = Flags::SEEN | Flags::FLAGGED | Flags::DELETED;
        assert_eq!(flags.to_maildir_letters(), "FST");
        assert_eq!(Flags::from_maildir_letters("FST"), flags);
        assert_eq!(Flags::from_maildir_letters("SFT"), flags);
    }

    #[test]
    fn maildir_letters_ignore_unknown() {
        // 外部工具写的非法/扩展字母不能把已知 flag 弄丢，也不能 panic。
        assert_eq!(
            Flags::from_maildir_letters("SxZ!"),
            Flags::SEEN,
            "未知字母应被忽略"
        );
        assert_eq!(Flags::empty().to_maildir_letters(), "");
    }

    #[test]
    fn recent_bit_is_not_persistent() {
        let flags = Flags::SEEN | Flags::RECENT;
        assert_eq!(flags.persistent(), Flags::SEEN);
        assert_eq!(flags.db_bits(), 1);
        assert_eq!(Flags::from_db(1 | 32), Flags::SEEN);
    }

    #[test]
    fn keyword_set_is_case_insensitive_and_deduplicated() {
        let mut keywords = Keywords::new();
        assert!(keywords.insert("$Important").unwrap());
        assert!(
            !keywords.insert("$important").unwrap(),
            "大小写不同视为同一个"
        );
        assert!(keywords.contains("$IMPORTANT"));
        assert_eq!(keywords.len(), 1);
        assert_eq!(keywords.to_imap_string(), "$Important", "保留原始大小写");

        let other = Keywords::parse_list("$Important Work").unwrap();
        assert_eq!(other.len(), 2);
        let union = keywords.union(&other);
        assert_eq!(union.len(), 2);
        assert_eq!(union.difference(&other).len(), 0);
        assert!(keywords.remove("$important"));
        assert!(keywords.is_empty());
    }

    #[test]
    fn keyword_validation_rejects_atom_specials() {
        assert!(validate_keyword("Work").is_ok());
        assert!(validate_keyword("$Junk").is_ok());
        assert!(validate_keyword("a-b_c.1").is_ok());
        for bad in [
            "", "\\Seen", "a b", "a(b", "a)b", "a{b", "a%b", "a*b", "a\"b", "a]b",
        ] {
            assert!(validate_keyword(bad).is_err(), "应拒绝 keyword {bad:?}");
        }
        assert!(validate_keyword(&"x".repeat(MAX_KEYWORD_LEN + 1)).is_err());
        assert!(Keywords::parse_list("\\Seen Work").unwrap().len() == 1);
        let mut full = Keywords::new();
        for index in 0..MAX_KEYWORDS {
            full.insert(&format!("k{index}")).unwrap();
        }
        assert!(full.insert("overflow").is_err());
    }

    #[test]
    fn message_flags_combine_system_and_keywords() {
        let flags = MessageFlags::new(
            Flags::SEEN | Flags::DELETED,
            Keywords::parse_list("Work $Junk").unwrap(),
        );
        assert_eq!(flags.to_imap_string(), "\\Seen \\Deleted Work $Junk");
        assert!(!flags.is_empty());
        assert!(MessageFlags::empty().is_empty());
    }

    #[test]
    fn imap_names_and_parser() {
        let flags = Flags::SEEN | Flags::ANSWERED | Flags::RECENT;
        assert_eq!(flags.to_imap_string(), "\\Seen \\Answered \\Recent");
        assert_eq!(
            Flags::parse_imap_list("\\seen \\Answered mylabel \\Recent"),
            flags
        );
        assert_eq!(Flags::parse_imap_list("mylabel"), Flags::empty());
        assert_eq!(Flags::from_imap_name("\\Draft"), Some(Flags::DRAFT));
        assert_eq!(Flags::from_imap_name("\\Foo"), None);
    }
}

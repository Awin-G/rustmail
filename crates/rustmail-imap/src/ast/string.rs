//! 零拷贝字符串表示：`StrRef` 指向 [`CommandArena`] 中某个段落的 `(offset, len)`。
//!
//! 🔴 解析阶段只做**校验 + 定位**，禁止 `to_vec()` / `String::from_utf8`
//! （`imap-core.md` §14.2）：需要解码的语义层（例如 modified UTF-7 邮箱名）再按需
//! 用 [`AString::to_cow`] 分配一次。
//!
//! 段落设计：
//! - 段 0 固定是命令行文本（`Segment::Inline`，≤ 8 KiB）；
//! - 段 1..n 是字面量：小字面量内联为 `Segment::Inline`，大字面量只保留
//!   `Segment::External { sink, len }` 占位（字节由网络层流式写入 Maildir `tmp/`）。

use std::borrow::Cow;

use bytes::Bytes;

/// 外置字面量 sink 标识；由网络层在注册 [`crate::parser::LiteralSink`] 时分配。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SinkId(u32);

impl SinkId {
    /// 丢弃型 sink：只消费字节、不保留（用于不需要内容的场景）。
    pub const DISCARD: Self = Self(u32::MAX);

    pub const fn new(raw: u32) -> Self {
        Self(raw)
    }

    pub const fn get(self) -> u32 {
        self.0
    }
}

/// arena 中的一段字节来源。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Segment {
    /// 内联字节（命令文本或小字面量）。
    Inline(Bytes),
    /// 外置占位（大字面量已经流式写入 sink，解析器只保留元数据）。
    External { sink: SinkId, len: u64 },
}

impl Segment {
    pub fn len(&self) -> u64 {
        match self {
            Self::Inline(bytes) => bytes.len() as u64,
            Self::External { len, .. } => *len,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// 内联字节；外置段落返回 `None`（上层需走流式读取）。
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Inline(bytes) => Some(bytes.as_ref()),
            Self::External { .. } => None,
        }
    }
}

/// 一条命令持有的段落表；`StrRef` 里的段索引指向这里。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CommandArena {
    segments: Vec<Segment>,
}

impl CommandArena {
    pub fn new() -> Self {
        Self::default()
    }

    /// 追加内联段落，返回段索引；索引超过 `u16::MAX` 时返回 `None`。
    pub fn push_inline(&mut self, bytes: Bytes) -> Option<u16> {
        self.push(Segment::Inline(bytes))
    }

    /// 追加外置段落，返回段索引。
    pub fn push_external(&mut self, sink: SinkId, len: u64) -> Option<u16> {
        self.push(Segment::External { sink, len })
    }

    fn push(&mut self, segment: Segment) -> Option<u16> {
        let index = u16::try_from(self.segments.len()).ok()?;
        self.segments.push(segment);
        Some(index)
    }

    pub fn segment(&self, index: u16) -> Option<&Segment> {
        self.segments.get(usize::from(index))
    }

    /// 段索引对应的内联字节（外置段落与越界均返回 `None`）。
    pub fn inline_bytes(&self, index: u16) -> Option<&[u8]> {
        self.segment(index).and_then(Segment::as_bytes)
    }

    pub fn len(&self) -> usize {
        self.segments.len()
    }

    pub fn is_empty(&self) -> bool {
        self.segments.is_empty()
    }
}

/// 指向 arena 中一段字节的零拷贝引用。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StrRef {
    seg: u16,
    off: u32,
    len: u32,
}

impl StrRef {
    pub const fn new(seg: u16, off: u32, len: u32) -> Self {
        Self { seg, off, len }
    }

    pub const fn segment(&self) -> u16 {
        self.seg
    }

    pub const fn offset(&self) -> u32 {
        self.off
    }

    pub const fn len(&self) -> u32 {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// 解析为可读视图。段落越界或区间越界返回 [`StrView::Missing`]（不 panic）。
    pub fn resolve<'a>(&self, arena: &'a CommandArena) -> StrView<'a> {
        match arena.segment(self.seg) {
            Some(Segment::Inline(bytes)) => {
                let start = self.off as usize;
                let end = start.saturating_add(self.len as usize);
                match bytes.get(start..end) {
                    Some(slice) => StrView::Bytes(slice),
                    None => StrView::Missing,
                }
            }
            Some(Segment::External { sink, len }) => StrView::External {
                sink: *sink,
                len: *len,
            },
            None => StrView::Missing,
        }
    }
}

/// [`StrRef::resolve`] 的结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrView<'a> {
    /// 内联字节（可直接匹配、比较）。
    Bytes(&'a [u8]),
    /// 外置字面量：内容在 sink 里，需流式读取。
    External { sink: SinkId, len: u64 },
    /// arena 越界（内部错误，不应发生）。
    Missing,
}

impl<'a> StrView<'a> {
    pub fn as_bytes(&self) -> Option<&'a [u8]> {
        match self {
            Self::Bytes(bytes) => Some(bytes),
            Self::External { .. } | Self::Missing => None,
        }
    }

    pub fn len(&self) -> u64 {
        match self {
            Self::Bytes(bytes) => bytes.len() as u64,
            Self::External { len, .. } => *len,
            Self::Missing => 0,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// 字符串的书写形式（影响回显与转义处理）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrForm {
    /// 裸 atom。
    Atom,
    /// 引号字符串；`escaped` 表示内容里含 `\"` / `\\`，取值前需去转义。
    Quoted { escaped: bool },
    /// 字面量 `{n}`（内容在 arena 的字面量段落里）。
    Literal,
}

/// `astring`：atom / quoted / literal 三态（NIL 用 `Option<AString>` 表达）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AString {
    raw: StrRef,
    form: StrForm,
}

impl AString {
    pub(crate) const fn new(raw: StrRef, form: StrForm) -> Self {
        Self { raw, form }
    }

    /// 原始 span（引号字符串含内部反斜杠，不含两侧引号）。
    pub const fn raw(&self) -> StrRef {
        self.raw
    }

    pub const fn form(&self) -> StrForm {
        self.form
    }

    pub const fn is_literal(&self) -> bool {
        matches!(self.form, StrForm::Literal)
    }

    pub const fn len(&self) -> u32 {
        self.raw.len()
    }

    pub const fn is_empty(&self) -> bool {
        self.raw.is_empty()
    }

    pub fn resolve<'a>(&self, arena: &'a CommandArena) -> StrView<'a> {
        self.raw.resolve(arena)
    }

    /// 内联原始字节（引号内仍带反斜杠；外置字面量返回 `None`）。
    pub fn as_bytes<'a>(&self, arena: &'a CommandArena) -> Option<&'a [u8]> {
        self.resolve(arena).as_bytes()
    }

    /// 取语义字节：引号字符串的 `\"` / `\\` 会被展开（仅在确有转义时分配）。
    ///
    /// 外置字面量只能返回空 `Cow`——调用方应先用 [`AString::resolve`] 判断是否为
    /// [`StrView::External`] 并走流式读取。
    pub fn to_cow<'a>(&self, arena: &'a CommandArena) -> Cow<'a, [u8]> {
        match self.resolve(arena) {
            StrView::Bytes(bytes) => match self.form {
                StrForm::Quoted { escaped: true } => Cow::Owned(unescape_quoted(bytes)),
                _ => Cow::Borrowed(bytes),
            },
            StrView::External { .. } | StrView::Missing => Cow::Borrowed(&[]),
        }
    }
}

/// 展开 `quoted` 字符串里的 `\"` 与 `\\`（RFC 3501 §4.3、§4.5 A12）。
fn unescape_quoted(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut index = 0;
    while index < raw.len() {
        match raw[index] {
            b'\\' if index + 1 < raw.len() => {
                out.push(raw[index + 1]);
                index += 2;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    out
}

/// 系统 flag 与自定义 keyword（RFC 3501 §2.3.2 / §6.4.6）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flag {
    Seen,
    Answered,
    Flagged,
    Deleted,
    Draft,
    Recent,
    /// `\` 开头但未定义的 flag：RFC 3501 §2.3.2 允许服务器忽略。
    OtherSystem(StrRef),
    /// 非 `\` 开头的自定义 keyword。
    Keyword(StrRef),
}

impl Flag {
    pub const fn is_system(&self) -> bool {
        !matches!(self, Self::Keyword(_))
    }

    /// 原始 span（`OtherSystem`/`Keyword` 才有；系统 flag 返回 `None`）。
    pub const fn raw(&self) -> Option<StrRef> {
        match self {
            Self::OtherSystem(r) | Self::Keyword(r) => Some(*r),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn arena_with_inline(bytes: &'static [u8]) -> CommandArena {
        let mut arena = CommandArena::new();
        let index = arena
            .push_inline(Bytes::from_static(bytes))
            .expect("段落数不溢出");
        assert_eq!(index, 0);
        arena
    }

    #[test]
    fn resolve_spans_do_not_copy() {
        let arena = arena_with_inline(b"INBOX");
        let r = StrRef::new(0, 0, 5);
        assert_eq!(r.resolve(&arena), StrView::Bytes(b"INBOX"));
        assert_eq!(
            StrRef::new(0, 1, 3).resolve(&arena).as_bytes(),
            Some(&b"NBO"[..])
        );
        assert_eq!(StrRef::new(0, 1, 99).resolve(&arena), StrView::Missing);
        assert_eq!(StrRef::new(9, 0, 0).resolve(&arena), StrView::Missing);
    }

    #[test]
    fn external_segment_is_placeholder_only() {
        let mut arena = CommandArena::new();
        arena.push_inline(Bytes::from_static(b"cmd"));
        let index = arena
            .push_external(SinkId::new(7), 42)
            .expect("段落数不溢出");
        assert_eq!(index, 1);
        let view = StrRef::new(1, 0, 42).resolve(&arena);
        assert_eq!(
            view,
            StrView::External {
                sink: SinkId::new(7),
                len: 42
            }
        );
        assert!(view.as_bytes().is_none());
        assert_eq!(view.len(), 42);
    }

    #[test]
    fn quoted_escapes_are_expanded_lazily() {
        let arena = arena_with_inline(br#"a\"b"#);
        let astring = AString::new(StrRef::new(0, 0, 4), StrForm::Quoted { escaped: true });
        assert_eq!(astring.as_bytes(&arena), Some(&br#"a\"b"#[..]));
        assert_eq!(&*astring.to_cow(&arena), br#"a"b"#);
    }
}

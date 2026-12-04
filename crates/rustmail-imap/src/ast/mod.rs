//! 命令 AST：**零拷贝**——字符串一律是 [`StrRef`]（段落 + 偏移 + 长度），
//! `ParsedCommand` 只持有 arena（`Bytes` 引用计数切片）与命令结构本身，
//! 不复制命令输入（`imap-core.md` §14.2）。
//!
//! 模块划分：
//! - `string`：`StrRef` / `Segment` / `CommandArena` / `AString` / `Flag`
//! - `seqset`：sequence set 与归一化
//! - `fetch`：`FETCH` 数据项与 section
//! - `search`：`SEARCH` 键
//! - `command`：命令枚举（含 `UID` 开关）
//! - `date`：`date` / `date-time`

mod command;
mod date;
mod fetch;
mod search;
mod seqset;
mod string;

pub use command::{
    Command, FetchModifiers, IdFields, QResyncParams, SelectParams, SortCriterion, SortKey,
    StatusItem, StoreFlags, StoreMode, ThreadAlgorithm,
};
pub use date::{DateTime, ImapDate, month_from_name, month_name};
pub use fetch::{FetchBodyItem, FetchItem, FetchSection, PartTail, Partial, SectionSpec};
pub use search::{SearchCommand, SearchKey};
pub use seqset::{SeqEndpoint, SeqEntry, SequenceSet};
pub use string::{AString, CommandArena, Flag, Segment, SinkId, StrForm, StrRef, StrView};

use std::borrow::Cow;

/// 一次解析的完整结果：命令 + 命令 tag（原样保留，回显用）+ arena。
///
/// `tag` 不放进 [`Command`]：会话层只需要把它原样回显（RFC 3501 §4.1），
/// 与命令语义无关。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCommand {
    tag: StrRef,
    command: Command,
    arena: CommandArena,
}

impl ParsedCommand {
    pub(crate) fn new(tag: StrRef, command: Command, arena: CommandArena) -> Self {
        Self {
            tag,
            command,
            arena,
        }
    }

    /// `tag` 的 span（指向 arena 段 0）。
    pub const fn tag(&self) -> StrRef {
        self.tag
    }

    /// `tag` 原始字节（大小写不规范化，必须原样回显）。
    pub fn tag_bytes(&self) -> &[u8] {
        self.tag.resolve(&self.arena).as_bytes().unwrap_or(&[])
    }

    pub const fn command(&self) -> &Command {
        &self.command
    }

    pub const fn arena(&self) -> &CommandArena {
        &self.arena
    }

    /// 拆出命令与 arena，交给执行层（arena 必须随命令一起存活）。
    pub fn into_parts(self) -> (Command, CommandArena) {
        (self.command, self.arena)
    }

    pub fn resolve(&self, span: StrRef) -> StrView<'_> {
        span.resolve(&self.arena)
    }

    /// 内联字符串字节；外置字面量返回 `None`（走流式读取）。
    pub fn str_bytes<'a>(&'a self, string: &AString) -> Option<&'a [u8]> {
        string.as_bytes(&self.arena)
    }

    /// 语义字符串（引号转义已展开；只有确有转义时才分配）。
    pub fn str_cow<'a>(&'a self, string: &AString) -> Cow<'a, [u8]> {
        string.to_cow(&self.arena)
    }
}

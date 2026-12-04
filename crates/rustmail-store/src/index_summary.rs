//! `FETCH ENVELOPE` / `BODYSTRUCTURE` 的索引缓存（`docs/protocol/imap-extensions.md`
//! §3「`messages.summary` 缓存」）。
//!
//! 消息内容不可变（UID 固定后正文永不重写，见 `crate::lib` 不变量 1），因此渲染结果
//! 可以只算一次：第一次 `FETCH` 现场解析头部/MIME 树后把字节写入索引，之后直接复用，
//! 不再产生任何文件 IO。
//!
//! 缓存与 `modseq` **解耦**：写缓存不推进 modseq（它不是邮件状态变化），
//! 也不会因为 flag 变更（文件名 rename）而失效。

use rusqlite::params;

use crate::error::Result;
use crate::index::Index;
use crate::sql::*;

/// 一封邮件的摘要缓存（三个独立槽位，互不覆盖）。
///
/// 用字节而不是 `String`：ENVELOPE 里可能含非 UTF-8 的原始头部字节，
/// 换成 `String` 会有损（缓存值与现场渲染结果不一致）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MessageSummary {
    /// `ENVELOPE (...)` 的渲染结果。
    pub envelope: Option<Vec<u8>>,
    /// `BODY (...)`（非扩展 MIME 结构）的渲染结果。
    pub body: Option<Vec<u8>>,
    /// `BODYSTRUCTURE (...)`（扩展 MIME 结构）的渲染结果。
    pub bodystructure: Option<Vec<u8>>,
}

/// 要写入的缓存槽位。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SummaryKind {
    Envelope,
    Body,
    Bodystructure,
}

impl SummaryKind {
    fn sql(self) -> &'static str {
        match self {
            Self::Envelope => UPDATE_ENVELOPE_SUMMARY,
            Self::Body => UPDATE_BODY_SUMMARY,
            Self::Bodystructure => UPDATE_BODYSTRUCTURE_SUMMARY,
        }
    }
}

impl Index {
    /// 读摘要缓存；邮件行不存在返回 `None`，行存在但未缓存返回空 [`MessageSummary`]。
    pub fn summary(&self, mailbox_id: i64, uid: u32) -> Result<Option<MessageSummary>> {
        self.query_opt(
            SELECT_MESSAGE_SUMMARY,
            params![mailbox_id, i64::from(uid)],
            |row| {
                Ok(MessageSummary {
                    envelope: row.get(0)?,
                    body: row.get(1)?,
                    bodystructure: row.get(2)?,
                })
            },
        )
    }

    /// 写入一个缓存槽位（不推进 modseq；邮件行不存在是空操作）。
    pub fn store_summary(
        &self,
        mailbox_id: i64,
        uid: u32,
        kind: SummaryKind,
        rendered: &[u8],
    ) -> Result<()> {
        self.with_write(|conn| {
            conn.execute(kind.sql(), params![mailbox_id, i64::from(uid), rendered])?;
            Ok(())
        })
    }
}

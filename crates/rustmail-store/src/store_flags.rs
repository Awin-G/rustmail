//! flag / keyword 写入路径：系统 flag 只 rename 文件名（`:2,` info），
//! keyword 写索引 `keywords` 表；两者与 `modseq` 在同一事务内更新（CONDSTORE 要求）。
//!
//! 拆出本文件只为满足"单文件 ≤ 900 行"；这些方法仍是 [`crate::Store`] 的公开 API。

use std::fs;
use std::sync::atomic::Ordering;

use crate::error::{Result, StoreError};
use crate::flags::{Flags, Keywords};
use crate::index::MessageMeta;
use crate::lock_unpoison;
use crate::maildir::{MaildirDir, normalize_mailbox_name, with_flags};
use crate::store::{Store, StoredMessage, normalize_keywords};

impl Store {
    /// 修改 flags：只 rename 文件名（`:2,<letters>`），**绝不重写正文**。
    ///
    /// keyword 保持不变（`STORE` 只改系统 flag 时不能丢 `$Junk` 之类的标签）。
    /// flags 与 keyword 都相同则不做任何写入、不推进 modseq（幂等）。
    pub fn set_flags(&self, mailbox: &str, uid: u32, flags: Flags) -> Result<StoredMessage> {
        let mailbox = normalize_mailbox_name(mailbox)?;
        let meta = self.require_mailbox(&mailbox)?;
        let keywords = self.index.keyword_set(meta.id, uid)?;
        self.set_flags_keywords(&mailbox, uid, flags, keywords.as_slice())
    }

    /// 同时修改系统 flag 与 keyword（`STORE [+-]FLAGS` 的唯一写入口）。
    pub fn set_flags_keywords(
        &self,
        mailbox: &str,
        uid: u32,
        flags: Flags,
        keywords: &[String],
    ) -> Result<StoredMessage> {
        let keywords = normalize_keywords(keywords)?;
        let mailbox = normalize_mailbox_name(mailbox)?;
        let flags = flags.persistent();
        let _guard = lock_unpoison(&self.write_lock);
        let meta = self.require_mailbox(&mailbox)?;
        let message = self
            .index
            .message(meta.id, uid)?
            .ok_or(StoreError::MessageNotFound {
                mailbox_id: meta.id,
                uid,
            })?;
        let current_keywords = self.index.keyword_set(meta.id, uid)?;
        let mut next_keywords = Keywords::new();
        for keyword in &keywords {
            next_keywords
                .insert(keyword)
                .map_err(StoreError::InvalidKeyword)?;
        }
        let keywords_unchanged = current_keywords.difference(&next_keywords).is_empty()
            && next_keywords.difference(&current_keywords).is_empty();
        if message.flags == flags && keywords_unchanged {
            return Ok(stored_from_meta(&message));
        }
        let paths = self.layout.mailbox_paths(&mailbox)?;
        let filename = if message.flags == flags {
            message.filename.clone()
        } else {
            let (dir, current_path) = self
                .layout
                .find_message_file(&mailbox, &message.filename, uid)?
                .ok_or(StoreError::MessageNotFound {
                    mailbox_id: meta.id,
                    uid,
                })?;
            let in_new = dir == MaildirDir::New;
            let filename = with_flags(&message.filename, flags, in_new);
            let final_path = match dir {
                MaildirDir::Cur => paths.cur.join(&filename),
                MaildirDir::New => paths.new.join(&filename),
            };
            if current_path != final_path {
                fs::rename(&current_path, &final_path)
                    .map_err(|err| StoreError::io(&final_path, err))?;
                if let Some(parent) = final_path.parent() {
                    self.sync.sync_dir(parent)?;
                }
                self.metrics.flag_renames.fetch_add(1, Ordering::Relaxed);
            }
            filename
        };
        let modseq = self
            .index
            .update_flags_and_keywords(meta.id, uid, flags, &filename, &keywords)?;
        Ok(StoredMessage {
            uid,
            filename,
            size: message.size,
            internaldate: message.internaldate,
            flags,
            modseq,
        })
    }
}

fn stored_from_meta(message: &MessageMeta) -> StoredMessage {
    StoredMessage {
        uid: message.uid,
        filename: message.filename.clone(),
        size: message.size,
        internaldate: message.internaldate,
        flags: message.flags,
        modseq: message.modseq,
    }
}

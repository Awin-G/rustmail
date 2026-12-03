//! `QUOTA` 扩展：`GETQUOTAROOT` / `GETQUOTA` / `SETQUOTA`（`RFC 9208`，原 `RFC 2087`）。
//!
//! 资源模型：单用户单 `STORAGE` 资源，单位是**字节**（与 `RFC822.SIZE` 同口径），
//! 配额根统一命名为 `""`（单用户、无共享邮箱，`docs/protocol/imap-extensions.md` §2.6.3）。
//!
//! 写路径的强制校验不在这里：`APPEND`/`COPY` 由 `rustmail-store` 的事务内配额检查
//! 拒绝（`NO [OVERQUOTA]`），本模块只负责查询与设置上限。

use crate::ast::Command;
use crate::response::{BadReason, ImapError, NoReason};
use crate::session::{Outcome, Session};
use crate::utf7;

impl Session {
    /// `GETQUOTAROOT <mailbox>`（`RFC 9208 §4.2`）。
    pub(crate) async fn cmd_getquota_root(
        &mut self,
        command: &crate::ast::ParsedCommand,
        tag: &[u8],
    ) -> Result<Outcome, ImapError> {
        let Command::GetQuotaRoot { mailbox } = command.command() else {
            return Err(ImapError::Bad(BadReason::Protocol("not GETQUOTAROOT")));
        };
        let name = self.decode_mailbox(command, mailbox)?;
        let lookup = name.clone();
        let meta = self
            .store_call(move |store| store.index().mailbox_by_name(&lookup))
            .await?;
        if meta.is_none() {
            return Err(ImapError::No(NoReason::MailboxNotFound));
        }
        let snapshot = self
            .store()
            .map_err(|_| ImapError::Bad(BadReason::WrongState("not authenticated")))?
            .quota_snapshot();
        self.io.put_str("* QUOTAROOT ");
        self.io.put_quoted(&utf7::encode(&name));
        self.io.put_str(" \"\"\r\n");
        write_quota(&mut self.io, &snapshot);
        self.finish_ok(tag, None, "GETQUOTAROOT completed").await
    }

    /// `GETQUOTA <root>`（`RFC 9208 §4.2`）。
    pub(crate) async fn cmd_getquota(
        &mut self,
        command: &crate::ast::ParsedCommand,
        tag: &[u8],
    ) -> Result<Outcome, ImapError> {
        let Command::GetQuota { root } = command.command() else {
            return Err(ImapError::Bad(BadReason::Protocol("not GETQUOTA")));
        };
        let root = self.astring_bytes(command, root);
        if !root.is_empty() {
            return Err(ImapError::No(NoReason::Cannot("unknown quota root")));
        }
        let snapshot = self
            .store()
            .map_err(|_| ImapError::Bad(BadReason::WrongState("not authenticated")))?
            .quota_snapshot();
        write_quota(&mut self.io, &snapshot);
        self.finish_ok(tag, None, "GETQUOTA completed").await
    }

    /// `SETQUOTA <root> (STORAGE <limit>)`（`RFC 9208 §4.2`）。
    pub(crate) async fn cmd_setquota(
        &mut self,
        command: &crate::ast::ParsedCommand,
        tag: &[u8],
    ) -> Result<Outcome, ImapError> {
        let Command::SetQuota { root, resources } = command.command() else {
            return Err(ImapError::Bad(BadReason::Protocol("not SETQUOTA")));
        };
        let root = self.astring_bytes(command, root);
        if !root.is_empty() {
            return Err(ImapError::No(NoReason::Cannot("unknown quota root")));
        }
        let mut limit = None;
        for (resource, value) in resources {
            let name = self.astring_bytes(command, resource);
            if !name.eq_ignore_ascii_case(b"STORAGE") {
                return Err(ImapError::No(NoReason::Cannot(
                    "only STORAGE quota is supported",
                )));
            }
            limit = Some(*value);
        }
        let Some(limit) = limit else {
            return Err(ImapError::Bad(BadReason::Syntax("missing quota resource")));
        };
        let updated = self
            .store_call(move |store| store.set_quota_limit(limit))
            .await?;
        write_quota(&mut self.io, &updated);
        self.finish_ok(tag, None, "SETQUOTA completed").await
    }
}

/// `* QUOTA "" (STORAGE <usage> <limit>)`。
fn write_quota(io: &mut crate::transport::Io, snapshot: &rustmail_store::QuotaSnapshot) {
    io.put_str("* QUOTA \"\" (STORAGE ");
    io.put_u64(snapshot.usage);
    io.put_str(" ");
    io.put_u64(snapshot.limit);
    io.put_str(")\r\n");
}

//! 本域收件人短路投递：直接写 `rustmail-store`，**不**建出站 SMTP 连接。
//!
//! `docs/architecture/queue.md` §6 的自投递短路：本域收件人若绕到自己的 MX 会形成自环，
//! 因此 worker 在路由阶段就把本域地址分流到这里（[`super::partition_recipients`]）。
//!
//! 正文来自 spool 文件（含入站 `Received:`，不含 `Return-Path:`）；本实现按
//! RFC 5321 §4.4 在最终投递时前插 `Return-Path:`。

use std::io::Read;
use std::path::Path;
use std::sync::Arc;

use rustmail_store::{Flags, INBOX, StoreError, StoreOptions, StoreRegistry};

use super::LocalDeliveryError;

/// 用 `rustmail-store` 完成本域最终投递。
pub struct StoreLocalDelivery {
    stores: Arc<StoreRegistry>,
}

impl StoreLocalDelivery {
    /// `maildir_base` 与 `options` 应与入站 `DeliveryService` 使用同一套配置。
    ///
    /// 自建注册表只适合**独立进程 / 测试**；服务进程里应改用
    /// [`StoreLocalDelivery::with_stores`] 注入 `app.rs` 的进程级单例（安全审计 C-1）。
    pub fn open(maildir_base: impl Into<std::path::PathBuf>, options: StoreOptions) -> Self {
        Self {
            stores: Arc::new(StoreRegistry::new(maildir_base, options)),
        }
    }

    /// 注入进程内共享的存储注册表：出站本域投递与 IMAP/入站投递共用同一把
    /// per-user 写锁（安全审计 C-1：跨实例 `RENAME` ⊗ `APPEND` 竞态）。
    pub fn with_stores(stores: Arc<StoreRegistry>) -> Self {
        Self { stores }
    }

    /// 当前存储注册表（装配自检 / 测试用）。
    pub fn stores(&self) -> &Arc<StoreRegistry> {
        &self.stores
    }
}

impl super::LocalDelivery for StoreLocalDelivery {
    fn deliver(
        &self,
        user: &str,
        envelope_from: &str,
        message_path: &Path,
        _size: u64,
    ) -> Result<(), LocalDeliveryError> {
        let store = self.stores.get(user).map_err(|err| map_store_error(&err))?;
        let file = std::fs::File::open(message_path)
            .map_err(|err| LocalDeliveryError::Temporary(format!("打开 spool 正文失败: {err}")))?;
        let return_path = match envelope_from.trim() {
            "" | "<>" => "Return-Path: <>\r\n".to_string(),
            value => format!(
                "Return-Path: <{}>\r\n",
                value.trim_start_matches('<').trim_end_matches('>')
            ),
        };
        let reader = std::io::Cursor::new(return_path.into_bytes()).chain(file);
        let internaldate = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_secs() as i64)
            .unwrap_or(0);
        store
            .append_from_reader(INBOX, reader, Flags::empty(), internaldate)
            .map(|_| ())
            .map_err(|err| map_store_error(&err))
    }
}

/// `StoreError` → 本域投递错误：语义按能否重试分类，绝不把临时错误当永久错误退信。
fn map_store_error(err: &StoreError) -> LocalDeliveryError {
    match err {
        StoreError::OverQuota { .. } | StoreError::MessageTooLarge { .. } => {
            LocalDeliveryError::Temporary(format!("{err}"))
        }
        StoreError::InvalidUser(user) => {
            LocalDeliveryError::Permanent(format!("本域用户不存在: {user}"))
        }
        StoreError::InvalidMailboxName(name) => {
            LocalDeliveryError::Permanent(format!("非法信箱名: {name}"))
        }
        _ => LocalDeliveryError::Temporary(format!("{err}")),
    }
}

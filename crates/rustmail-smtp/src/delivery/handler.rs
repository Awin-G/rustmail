//! [`SmtpHandler`] 实现与单连接事务状态。
//!
//! 本文件是 `delivery` 模块的子模块：`DeliveryService` 的字段与路由辅助函数在父模块，
//! 这里只负责“一条连接”的状态机与协议回调。

use std::io::Read;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use async_trait::async_trait;
use rustmail_store::{Flags, INBOX, StoreError, StoredMessage};

use crate::error::SmtpError;
use crate::handler::{AuthCredentials, AuthIdentity, Envelope, SessionContext, SmtpHandler};
use crate::mailauth::SpfResult;
use crate::protocol::{AuthMechanism, MailPath, Mailbox, RcptParams};

use super::filters::FilterInput;
use super::notify::{HeaderProbe, Stage, TxFacts};
use super::{
    AuthError, DeliveryService, LookupError, MAX_AUTH_ATTEMPTS, UserRecord, authenticate,
    canonical_address, is_local_domain, map_store_error, received, spool,
};

impl DeliveryService {
    /// `DATA` 结束后的落盘：本地投递 +（可选）出站入队。
    ///
    /// 放在 handler 子模块里，因为它依赖单连接事务类型（[`Transaction`] / [`Target`]）。
    pub(super) async fn finish(
        &self,
        ctx: &SessionContext,
        mut tx: Transaction,
    ) -> Result<String, SmtpError> {
        let Some(spool) = tx.spool.take() else {
            return Err(SmtpError::Internal);
        };
        let file = match spool.finish().await {
            Ok(file) => file,
            Err(err) => {
                tracing::error!(id = %tx.id, error = %err, "spool 落盘失败");
                let error = SmtpError::Internal;
                self.notify_rejection(ctx, Stage::Data, &error, tx.facts());
                return Err(error);
            }
        };
        let path = file.path.clone();
        let size = file.size;
        let outcome = self.authenticate_and_deliver(ctx, &tx, &path, size).await;
        if outcome.is_err() {
            // 失败时不能留下半截临时文件；本地已投递的部分按 at-least-once 语义重复。
            let _ = tokio::fs::remove_file(&path).await;
        }
        outcome
    }

    /// end-of-data 认证（DKIM/DMARC + A-R/Received-SPF 前插）与出站签名，然后投递/入队。
    ///
    /// 未注入 [`crate::mailauth::MailAuth`] 时**完全不读文件**，直接走原路径
    /// （与接入前的行为、内存占用一致）。
    async fn authenticate_and_deliver(
        &self,
        ctx: &SessionContext,
        tx: &Transaction,
        path: &Path,
        received_size: u64,
    ) -> Result<String, SmtpError> {
        let Some(mailauth) = self.mailauth.as_deref().filter(|auth| auth.enabled()) else {
            return self.deliver_to_targets(ctx, tx, path, received_size).await;
        };
        let has_external = tx
            .targets
            .iter()
            .any(|target| matches!(target, Target::External { .. }));
        // 提交会话的纯本地投递既不用验签也不用签名：不读文件，省一次整封内存。
        if !ctx.role.is_inbound() && !has_external {
            return self.deliver_to_targets(ctx, tx, path, received_size).await;
        }
        // 大邮件跳过验签/签名：验签 API 需要整封字节，超出上限时宁可不加认证头，
        // 也不能让并发大邮件把 RSS 顶破 D3 红线（docs/architecture/memory-budget.md）。
        if received_size > mailauth.max_verify_bytes() {
            tracing::warn!(
                id = %tx.id,
                size = received_size,
                limit = mailauth.max_verify_bytes(),
                "邮件超过认证校验上限，跳过 DKIM/DMARC 与出站签名"
            );
            return self.deliver_to_targets(ctx, tx, path, received_size).await;
        }
        // 限制"整封入内存"的并发数（默认 2 × 25MiB = 50MiB 峰值增量）。
        let _verify_slot = mailauth.verify_slot().await;
        let raw = {
            let path = path.to_path_buf();
            tokio::task::spawn_blocking(move || authenticate::read_spool_file(&path))
                .await
                .map_err(|_| SmtpError::Internal)?
                .map_err(|err| {
                    tracing::error!(id = %tx.id, error = %err, "读取 spool 文件失败");
                    let error = SmtpError::Internal;
                    self.notify_rejection(ctx, Stage::Data, &error, tx.facts());
                    error
                })?
        };
        let envelope_from = tx.reverse_path.as_ref().map(canonical_address);
        let outcome = match authenticate::authenticate_and_sign(authenticate::EndOfDataInput {
            mailauth: Some(mailauth),
            authserv_id: &self.config.hostname,
            inbound: ctx.role.is_inbound(),
            has_external_targets: has_external,
            envelope_from: envelope_from.as_deref(),
            spf: tx.spf.as_ref(),
            raw: &raw,
            now: received::now_unix(),
        })
        .await
        {
            Ok(outcome) => outcome,
            Err(err) => {
                if matches!(err, SmtpError::DmarcRejected(_)) {
                    self.metrics.rejected_dmarc.fetch_add(1, Ordering::Relaxed);
                }
                self.notify_rejection(ctx, Stage::Data, &err, tx.facts());
                return Err(err);
            }
        };
        let mut size = received_size;
        if let Some(content) = outcome.content {
            let len = content.len() as u64;
            let path = path.to_path_buf();
            tokio::task::spawn_blocking(move || authenticate::rewrite_spool_file(&path, &content))
                .await
                .map_err(|_| SmtpError::Internal)?
                .map_err(|err| {
                    tracing::error!(id = %tx.id, error = %err, "重写 spool 文件失败");
                    let error = SmtpError::Internal;
                    self.notify_rejection(ctx, Stage::Data, &error, tx.facts());
                    error
                })?;
            size = len;
        }
        if outcome.signed {
            self.metrics.signed_outbound.fetch_add(1, Ordering::Relaxed);
        }
        self.deliver_to_targets(ctx, tx, path, size).await
    }

    async fn deliver_to_targets(
        &self,
        ctx: &SessionContext,
        tx: &Transaction,
        path: &Path,
        size: u64,
    ) -> Result<String, SmtpError> {
        // 同一账号可能被多个 RCPT 命中：按账号去重，但保留首个收件地址给过滤器做 `to`。
        let mut local_targets: Vec<(String, String)> = Vec::new();
        let mut external: Vec<String> = Vec::new();
        for target in &tx.targets {
            match target {
                Target::Local { user, address } => {
                    if !local_targets.iter().any(|(known, _)| known == user) {
                        local_targets.push((user.clone(), address.clone()));
                    }
                }
                Target::External { address } => {
                    if !external.iter().any(|known| known == address) {
                        external.push(address.clone());
                    }
                }
            }
        }

        let internaldate = received::now_unix();
        // 过滤器视图：信封发件人（空字符串表示 <>）与队列 meta 形式（带角括号）。
        let envelope_from = tx
            .reverse_path
            .as_ref()
            .map(canonical_address)
            .unwrap_or_default();
        let queue_from = tx.reverse_path_string();
        for (user, address) in &local_targets {
            let stores = Arc::clone(&self.stores);
            let path = path.to_path_buf();
            let header = tx.return_path.clone().into_bytes();
            let user_clone = user.clone();
            let spool_path = path.clone();
            let stored =
                tokio::task::spawn_blocking(move || -> Result<StoredMessage, StoreError> {
                    let store = stores.get(&user_clone)?;
                    let file = std::fs::File::open(&spool_path)
                        .map_err(|err| StoreError::io(&spool_path, err))?;
                    // 只前插 Return-Path；Received 已在 spool 文件开头。
                    let reader = std::io::Cursor::new(header).chain(file);
                    store.append_from_reader(INBOX, reader, Flags::empty(), internaldate)
                })
                .await
                .map_err(|_| SmtpError::Internal)?;
            match stored {
                Ok(message) => {
                    self.metrics.local_delivered.fetch_add(1, Ordering::Relaxed);
                    tracing::debug!(
                        user = %user,
                        uid = message.uid,
                        size = message.size,
                        mailbox = INBOX,
                        "本地投递完成"
                    );
                    // 过滤器在本地落盘成功之后执行（fail-open，绝不改写 SMTP 应答）。
                    self.apply_filters(FilterInput {
                        tx_id: tx.id.clone(),
                        user: user.clone(),
                        envelope_from: envelope_from.clone(),
                        queue_from: queue_from.clone(),
                        to: address.clone(),
                        spool: path.clone(),
                        size: message.size,
                        uid: message.uid,
                        internaldate,
                    })
                    .await;
                }
                Err(err) => {
                    tracing::error!(user = %user, error = %err, "本地投递失败");
                    let error = map_store_error(err);
                    // 投递阶段失败：只通知这一个收件人（同事务的其他本地收件人可能已落盘）。
                    self.notify_rejection(
                        ctx,
                        Stage::Delivery,
                        &error,
                        TxFacts {
                            recipients: vec![(user.clone(), address.clone())],
                            ..tx.facts()
                        },
                    );
                    return Err(error);
                }
            }
        }

        let mut queued_id = String::new();
        if !external.is_empty() {
            let spool_dir = self.config.spool_dir.clone();
            let meta = spool::QueueMeta {
                id: tx.id.clone(),
                mail_from: tx.reverse_path_string(),
                rcpt_to: external.clone(),
                size,
                created_at: internaldate,
            };
            let file = spool::SpoolFile {
                path: path.to_path_buf(),
                size,
            };
            let queued =
                tokio::task::spawn_blocking(move || spool::enqueue(&spool_dir, &file, &meta))
                    .await
                    .map_err(|_| SmtpError::Internal)?;
            match queued {
                Ok(_) => {
                    self.metrics
                        .queued
                        .fetch_add(external.len() as u64, Ordering::Relaxed);
                    queued_id = tx.id.clone();
                }
                Err(err) => {
                    tracing::error!(id = %tx.id, error = %err, "出站队列入队失败");
                    return Err(SmtpError::Internal);
                }
            }
        } else {
            // 纯本地投递：临时文件已无用，删掉（不影响已 fsync 的 Maildir 文件）。
            let _ = tokio::fs::remove_file(path).await;
        }

        self.metrics.messages.fetch_add(1, Ordering::Relaxed);
        self.metrics.bytes.fetch_add(size, Ordering::Relaxed);
        let recipients = tx
            .targets
            .iter()
            .map(Target::address)
            .collect::<Vec<_>>()
            .join(",");
        tracing::info!(
            event = "delivery",
            from = %tx.audit_from(),
            to = %recipients,
            with = tx.with,
            proto = tx.proto,
            id = %tx.id,
            date = %received::rfc5322_date(received::now_utc()),
            bytes = size,
            local = local_targets.len(),
            external = external.len(),
            peer = ?ctx.peer,
            role = ?ctx.role,
            "邮件接收完成"
        );
        Ok(queued_id)
    }
}

/// 一条 SMTP 连接上的投递 handler（每连接一个新实例）。
pub struct DeliveryHandler {
    service: Arc<DeliveryService>,
    /// 连接（会话）标识：同一条连接的所有 AUTH 日志共享，便于关联多次失败。
    session: String,
    transaction: Option<Transaction>,
    /// DATA/BDAT 阶段被拒时的事务快照（供 `data_rejected` 生成通知）。
    rejected: Option<TxFacts>,
    auth_failures: usize,
}

impl DeliveryHandler {
    /// 每连接构造：只持有服务 `Arc`，会话状态为空。
    pub(super) fn new(service: Arc<DeliveryService>, session: String) -> Self {
        Self {
            service,
            session,
            transaction: None,
            rejected: None,
            auth_failures: 0,
        }
    }

    /// 当前连接的会话标识（仅测试断言用；生产日志直接读 `self.session`）。
    #[cfg(test)]
    fn session(&self) -> &str {
        &self.session
    }
}

/// 日志里的 `peer` 字段：**只记客户端 IP**（不带源端口），与 IMAP/POP3 的
/// `"peer":"<HOST>"` 保持同一形态，fail2ban 的 `<HOST>(?::\d+)?` 两种都能匹配。
///
/// 对端未知（自定义流/测试）时写 `-`：不是合法 IP，正则不会误封。
fn peer_field(peer: Option<SocketAddr>) -> String {
    peer.map(|addr| addr.ip().to_string())
        .unwrap_or_else(|| "-".to_string())
}

impl Drop for DeliveryHandler {
    fn drop(&mut self) {
        // 连接在 DATA 中途断开时，Session 不再回调任何方法：这里兜底删临时文件。
        let Some(tx) = self.transaction.take() else {
            return;
        };
        let Some(spool) = tx.spool else {
            return;
        };
        let path = spool.path().to_path_buf();
        drop(spool);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _ = tokio::fs::remove_file(path).await;
            });
        } else if let Err(err) = std::fs::remove_file(&path) {
            tracing::debug!(error = %err, "清理 DATA 中断残留的 spool 文件失败");
        }
    }
}

impl DeliveryHandler {
    async fn route(
        &self,
        ctx: &SessionContext,
        mailbox: &Mailbox,
        declared_size: Option<u64>,
    ) -> Result<Target, SmtpError> {
        if is_local_domain(mailbox, &self.service.config.domains) {
            let local_part = mailbox.local().to_ascii_lowercase();
            return self
                .local_target(ctx, mailbox, declared_size, local_part)
                .await;
        }
        // 自有域名（BYOD）：只有 `active` 才本地投递，其余状态一律 550 5.7.1
        // （`docs/architecture/byod.md` §3.3）。`None` = 不是自有域名，继续按中继判定。
        if let Some(target) = self.route_own_domain(ctx, mailbox, declared_size).await? {
            return Ok(target);
        }
        if self.service.may_relay(ctx) {
            Ok(Target::External {
                address: canonical_address(mailbox),
            })
        } else {
            self.service
                .metrics
                .rejected_relay
                .fetch_add(1, Ordering::Relaxed);
            let error = SmtpError::RelayDenied;
            self.service
                .notify_rejection(ctx, Stage::Rcpt, &error, self.rpc_facts());
            Err(error)
        }
    }

    /// 已确定归属的本地投递：账号存在性（`550 5.1.1`）+ 配额预检（`452 4.2.2`）。
    ///
    /// `lookup_local` 是要查的账号 local-part：本地域用收件人的 local-part，
    /// 自有域名用**域名归属账号**（`docs/architecture/byod.md` §3.3）。
    async fn local_target(
        &self,
        ctx: &SessionContext,
        mailbox: &Mailbox,
        declared_size: Option<u64>,
        lookup_local: String,
    ) -> Result<Target, SmtpError> {
        let Some(record) = lookup_user(&self.service, lookup_local).await? else {
            self.service
                .metrics
                .rejected_unknown_recipient
                .fetch_add(1, Ordering::Relaxed);
            let error = SmtpError::MailboxUnavailable;
            // 收件人不存在：没有可通知的收件箱，只有 notify_admin 兜底。
            self.service
                .notify_rejection(ctx, Stage::Rcpt, &error, self.rpc_facts());
            return Err(error);
        };
        let remaining = self.service.quota_remaining(&record.user).await?;
        if remaining == 0 || declared_size.is_some_and(|size| size > remaining) {
            self.service
                .metrics
                .rejected_over_quota
                .fetch_add(1, Ordering::Relaxed);
            tracing::warn!(
                user = %record.user,
                remaining,
                declared_size = ?declared_size,
                "RCPT 阶段拒绝：配额不足"
            );
            let error = SmtpError::MailboxFull;
            // 配额不足：收件箱存在，通知该收件人（4xx，受 notify_temp_failures 控制）。
            self.service.notify_rejection(
                ctx,
                Stage::Rcpt,
                &error,
                TxFacts {
                    recipients: vec![(record.user.clone(), canonical_address(mailbox))],
                    ..self.rpc_facts()
                },
            );
            return Err(error);
        }
        Ok(Target::Local {
            user: record.user,
            address: canonical_address(mailbox),
        })
    }

    /// 自有域名路由：`Some` = 已判定（本地投递或拒绝），`None` = 不是自有域名。
    ///
    /// - `active` 且 local-part 等于归属账号 → 投递到该账号 INBOX；
    /// - `active` 但 local-part 不是归属账号 → `550 5.1.1`（一个自有域只有一个地址）；
    /// - `pending_verify` / `pending_approval` / `rejected` → `550 5.7.1`
    ///   （明确不接收该域来信）。
    async fn route_own_domain(
        &self,
        ctx: &SessionContext,
        mailbox: &Mailbox,
        declared_size: Option<u64>,
    ) -> Result<Option<Target>, SmtpError> {
        let (Some(domain), Some(lookup)) = (mailbox.domain(), self.service.domain_lookup()) else {
            return Ok(None);
        };
        let lookup = Arc::clone(lookup);
        let key = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        let record = tokio::task::spawn_blocking(move || lookup.lookup(&key))
            .await
            .map_err(|_| SmtpError::Internal)?
            .map_err(LookupError::to_smtp)?;
        let Some(record) = record else {
            return Ok(None);
        };
        if !record.status.is_active() {
            self.service
                .metrics
                .rejected_domain_pending
                .fetch_add(1, Ordering::Relaxed);
            let status = record.status.as_str();
            tracing::warn!(
                event = "byod_rcpt_rejected",
                domain = %domain,
                status,
                "自有域名尚未生效，RCPT 拒绝（550 5.7.1）"
            );
            let error = SmtpError::DomainNotActive(status);
            self.service
                .notify_rejection(ctx, Stage::Rcpt, &error, self.rpc_facts());
            return Err(error);
        }
        let owner = record.user.to_ascii_lowercase();
        if !mailbox.local().eq_ignore_ascii_case(&owner) {
            // 自有域只开通 `<归属账号>@<域>` 一个地址；同域其它收件人不存在。
            self.service
                .metrics
                .rejected_unknown_recipient
                .fetch_add(1, Ordering::Relaxed);
            let error = SmtpError::MailboxUnavailable;
            self.service
                .notify_rejection(ctx, Stage::Rcpt, &error, self.rpc_facts());
            return Err(error);
        }
        Ok(Some(
            self.local_target(ctx, mailbox, declared_size, owner)
                .await?,
        ))
    }

    /// `RCPT` 阶段的信封事实（收件人列表为空：还没接受任何收件人）。
    fn rpc_facts(&self) -> TxFacts {
        match self.transaction.as_ref() {
            Some(tx) => TxFacts {
                recipients: Vec::new(),
                ..tx.facts()
            },
            None => TxFacts::default(),
        }
    }

    /// 丢弃当前事务（RSET / DATA 中断），不留半截文件。
    async fn discard_transaction(&mut self) {
        if let Some(tx) = self.transaction.take()
            && let Some(spool) = tx.spool
        {
            self.service.metrics.aborted.fetch_add(1, Ordering::Relaxed);
            spool.abort().await;
        }
    }
}

#[async_trait]
impl SmtpHandler for DeliveryHandler {
    async fn mail_from(
        &mut self,
        ctx: &SessionContext,
        path: &MailPath,
        params: &crate::protocol::MailParams,
    ) -> Result<(), SmtpError> {
        let reverse_path = path.as_mailbox().cloned();
        if ctx.role.requires_auth_for_mail() {
            let Some(identity) = ctx.authenticated.as_ref() else {
                return Err(SmtpError::AuthRequired);
            };
            // RFC 6409 §3.2：空 reverse-path（退信/MDN）合法，不做发件人归属检查。
            if let Some(sender) = reverse_path.as_ref() {
                let Some(record) =
                    lookup_user(&self.service, account_key(&identity.authcid)).await?
                else {
                    self.service
                        .metrics
                        .rejected_sender
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(SmtpError::RelayDenied);
                };
                if !record.allows_sender(sender, &self.service.config.domains) {
                    self.service
                        .metrics
                        .rejected_sender
                        .fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(
                        event = "submission_sender_denied",
                        user = %identity.authcid,
                        sender = %sender,
                        "提交端口拒绝非本账号发件人"
                    );
                    return Err(SmtpError::RelayDenied);
                }
            }
        }
        if let Some(auth_param) = params.auth.as_deref()
            && let Some(identity) = ctx.authenticated.as_ref()
        {
            let actual = auth_param.trim_matches(['<', '>']);
            if !actual.eq_ignore_ascii_case(&identity.authcid) {
                tracing::warn!(
                    event = "auth_parameter_mismatch",
                    user = %identity.authcid,
                    auth_param = actual,
                    "MAIL AUTH= 与已认证身份不一致（RFC 4954 §5）"
                );
            }
        }
        // RFC 7208 §2.5：SPF 的权威判定点就是 MAIL FROM 的应答；结果存入事务，
        // 供 end-of-data 生成 `Received-SPF` / `Authentication-Results`（§0.5）。
        let spf = match self.service.check_spf(ctx, reverse_path.as_ref()).await {
            Ok(spf) => spf,
            Err(error) => {
                // MAIL 阶段拒绝（SPF 强制拒绝/临时失败）：此时还没有 RCPT，
                // 只能走 notify_admin 兜底（见 notifications.md §2）。
                self.service.notify_rejection(
                    ctx,
                    Stage::Mail,
                    &error,
                    TxFacts {
                        reverse_path: reverse_path
                            .as_ref()
                            .map(canonical_address)
                            .unwrap_or_default(),
                        auto_generated: reverse_path.is_none(),
                        ..TxFacts::default()
                    },
                );
                return Err(error);
            }
        };
        self.transaction = Some(Transaction {
            id: String::new(),
            reverse_path,
            targets: Vec::new(),
            declared_size: params.size,
            smtputf8: params.smtputf8,
            return_path: String::new(),
            spf,
            spool: None,
            header_probe: HeaderProbe::default(),
            with: "ESMTP",
            proto: "ESMTP",
            bytes: 0,
        });
        Ok(())
    }

    async fn rcpt_to(
        &mut self,
        ctx: &SessionContext,
        path: &MailPath,
        _params: &RcptParams,
    ) -> Result<(), SmtpError> {
        let declared = self
            .transaction
            .as_ref()
            .map(|tx| tx.declared_size)
            .ok_or(SmtpError::BadSequence)?;
        let mailbox = path
            .as_mailbox()
            .cloned()
            .ok_or(SmtpError::InvalidPath("前向路径不能为空"))?;
        let target = self.route(ctx, &mailbox, declared).await?;
        let Some(tx) = self.transaction.as_mut() else {
            return Err(SmtpError::BadSequence);
        };
        tx.targets.push(target);
        Ok(())
    }

    async fn data_start(
        &mut self,
        ctx: &SessionContext,
        _envelope: &Envelope,
    ) -> Result<(), SmtpError> {
        let (smtputf8, single_recipient) = match self.transaction.as_ref() {
            Some(tx) => (
                tx.smtputf8,
                (tx.targets.len() == 1).then(|| {
                    tx.targets
                        .first()
                        .map(Target::address)
                        .unwrap_or_default()
                        .to_string()
                }),
            ),
            None => return Err(SmtpError::BadSequence),
        };
        let id = self.service.next_message_id();
        let with = with_clause(ctx, smtputf8);
        let info = received::ReceivedInfo {
            from: ctx.helo.clone().unwrap_or_else(|| "unknown".to_string()),
            peer: ctx.peer,
            by: self.service.config.hostname.clone(),
            with,
            proto: "ESMTP",
            id: id.clone(),
            to: single_recipient,
            date: received::now_utc(),
        };
        let header = received::format_line(&info);
        let tmp_dir = self.service.config.spool_dir.join("tmp");
        let mut spool = match spool::SpoolWriter::create(&tmp_dir, &id).await {
            Ok(spool) => spool,
            Err(err) => {
                tracing::error!(error = %err, "创建 spool 临时文件失败");
                let facts = self.transaction.as_ref().map(Transaction::facts);
                self.transaction = None;
                let error = SmtpError::Internal;
                if let Some(facts) = facts {
                    self.service
                        .notify_rejection(ctx, Stage::Data, &error, facts);
                }
                return Err(error);
            }
        };
        if let Err(err) = spool.write_all(header.as_bytes()).await {
            tracing::error!(error = %err, "写 Received: 头失败");
            spool.abort().await;
            let facts = self.transaction.as_ref().map(Transaction::facts);
            self.transaction = None;
            let error = SmtpError::Internal;
            if let Some(facts) = facts {
                self.service
                    .notify_rejection(ctx, Stage::Data, &error, facts);
            }
            return Err(error);
        }
        let Some(tx) = self.transaction.as_mut() else {
            return Err(SmtpError::BadSequence);
        };
        tx.id = id;
        tx.return_path = return_path_header(tx.reverse_path.as_ref());
        tx.with = with;
        tx.spool = Some(spool);
        Ok(())
    }

    async fn data_chunk(&mut self, chunk: &[u8]) -> Result<(), SmtpError> {
        let max_message_size = self.service.config.max_message_size;
        let Some(tx) = self.transaction.as_mut() else {
            return Err(SmtpError::BadSequence);
        };
        let Some(spool) = tx.spool.as_mut() else {
            return Err(SmtpError::Internal);
        };
        // 防环：只缓存头块，判断被拒邮件本身是不是 DSN/通知/自动回复。
        tx.header_probe.feed(chunk);
        spool.write_all(chunk).await.map_err(|err| {
            tracing::error!(id = %tx.id, error = %err, "写 spool 失败（磁盘满/IO 错误）");
            SmtpError::Internal
        })?;
        tx.bytes = spool.bytes();
        // 协议层已按正文限流；这里再兜住 Received/Return-Path 的额外字节。
        if tx.bytes > max_message_size.saturating_add(8 * 1024) {
            return Err(SmtpError::MessageTooBig);
        }
        Ok(())
    }

    async fn data_end(
        &mut self,
        ctx: &SessionContext,
        _envelope: &Envelope,
    ) -> Result<String, SmtpError> {
        let tx = self.transaction.take().ok_or(SmtpError::BadSequence)?;
        self.service.finish(ctx, tx).await
    }

    async fn data_abort(&mut self) {
        // 先留一份事实快照：会话随后会回调 `data_rejected`，那里要据此生成通知。
        self.rejected = self.transaction.as_ref().map(Transaction::facts);
        self.discard_transaction().await;
    }

    async fn data_rejected(
        &mut self,
        ctx: &SessionContext,
        _envelope: &Envelope,
        error: &SmtpError,
    ) {
        let Some(facts) = self.rejected.take() else {
            return;
        };
        // 只允许后台投递：`notify_rejection` 同步部分只做内存决策（微秒级）。
        self.service
            .notify_rejection(ctx, Stage::Data, error, facts);
    }

    async fn reset(&mut self) {
        self.discard_transaction().await;
    }

    async fn authenticate(
        &mut self,
        ctx: &SessionContext,
        _mechanism: AuthMechanism,
        credentials: AuthCredentials,
    ) -> Result<AuthIdentity, SmtpError> {
        // 所有认证日志都带 `peer`（客户端 IP）与 `session`（连接标识）：
        // PLAIN/LOGIN 在协议层已归一成 [`AuthCredentials`]，这里只按 authcid 校验，
        // 「用户不存在」与「密码错误」由 AuthVerifier 统一返回 InvalidCredentials，
        // 因此两条路径必然落到下面同一个 "SMTP 认证失败" 日志点。
        let peer = peer_field(ctx.peer);
        let session = self.session.as_str();
        if self.auth_failures >= MAX_AUTH_ATTEMPTS {
            tracing::warn!(
                event = "auth_failure",
                peer = %peer,
                session = %session,
                attempts = self.auth_failures,
                "同一连接认证失败次数超限，按临时故障拒绝"
            );
            return Err(SmtpError::AuthTemporaryFailure);
        }
        let (authcid, authzid, password) = match credentials {
            AuthCredentials::Plain {
                authzid,
                authcid,
                password,
            } => (authcid, authzid, password),
            AuthCredentials::Login { username, password } => (username, None, password),
        };
        if let Some(authzid) = authzid.as_deref() {
            let authzid_local = authzid.split('@').next().unwrap_or(authzid);
            if !authzid_local.eq_ignore_ascii_case(&authcid) {
                self.auth_failures += 1;
                self.service
                    .metrics
                    .auth_failure
                    .fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    event = "auth_failure",
                    peer = %peer,
                    session = %session,
                    user = %authcid,
                    authzid,
                    attempts = self.auth_failures,
                    "AUTH ID 与授权身份不一致"
                );
                return Err(SmtpError::AuthenticationFailed);
            }
        }
        let verifier = Arc::clone(&self.service.auth);
        let user = authcid.clone();
        // argon2 是 CPU 密集操作：绝不占用 async worker。
        let verified = tokio::task::spawn_blocking(move || verifier.verify(&user, &password))
            .await
            .map_err(|_| SmtpError::AuthTemporaryFailure)?;
        match verified {
            Ok(()) => {
                self.auth_failures = 0;
                self.service
                    .metrics
                    .auth_success
                    .fetch_add(1, Ordering::Relaxed);
                tracing::info!(
                    event = "auth_success",
                    peer = %peer,
                    session = %session,
                    user = %authcid,
                    "SMTP 认证成功"
                );
                Ok(AuthIdentity {
                    authcid,
                    authzid: None,
                })
            }
            // 旧密码：不写 `SMTP 认证失败`（fail2ban 会据此封 IP），改打一条
            // fail2ban 不匹配的 INFO；线上应答仍由 `to_smtp()` 映射成 535。
            // 单连接计数仍然递增（防 argon2 暴力重试），账号级不计数。
            Err(AuthError::StalePassword) => {
                self.auth_failures += 1;
                tracing::info!(
                    event = "auth_stale_password",
                    peer = %peer,
                    session = %session,
                    user = %authcid,
                    attempts = self.auth_failures,
                    "SMTP 认证使用旧密码"
                );
                Err(SmtpError::AuthenticationFailed)
            }
            Err(err) => {
                self.auth_failures += 1;
                self.service
                    .metrics
                    .auth_failure
                    .fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    event = "auth_failure",
                    peer = %peer,
                    session = %session,
                    user = %authcid,
                    error = %err,
                    attempts = self.auth_failures,
                    "SMTP 认证失败"
                );
                Err(err.to_smtp())
            }
        }
    }
}

/// 事务中的收件人路由结果。
#[derive(Debug, Clone, PartialEq, Eq)]
enum Target {
    Local { user: String, address: String },
    External { address: String },
}

impl Target {
    fn address(&self) -> &str {
        match self {
            Self::Local { address, .. } | Self::External { address } => address,
        }
    }
}

/// 单个 `MAIL`→`DATA` 事务的会话内状态。
pub(super) struct Transaction {
    id: String,
    reverse_path: Option<Mailbox>,
    targets: Vec<Target>,
    declared_size: Option<u64>,
    smtputf8: bool,
    /// `Return-Path:` 行（含 CRLF），仅本地投递前插。
    return_path: String,
    /// `MAIL FROM` 阶段的 SPF 结论（未启用/跳过时为 `None`）。
    spf: Option<SpfResult>,
    /// 头块探针（防环：被拒邮件本身是不是 DSN/通知/自动回复）。
    header_probe: HeaderProbe,
    spool: Option<spool::SpoolWriter>,
    with: &'static str,
    proto: &'static str,
    bytes: u64,
}

impl Transaction {
    /// 本事务的本地收件人（账号名, 规范化地址；按账号去重）。
    fn local_targets(&self) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = Vec::new();
        for target in &self.targets {
            if let Target::Local { user, address } = target
                && !out.iter().any(|(known, _)| known == user)
            {
                out.push((user.clone(), address.clone()));
            }
        }
        out
    }

    /// 通知用的事务事实（`id` 在 `DATA` 之前为空）。
    fn facts(&self) -> TxFacts {
        TxFacts {
            id: self.id.clone(),
            reverse_path: self
                .reverse_path
                .as_ref()
                .map(canonical_address)
                .unwrap_or_default(),
            recipients: self.local_targets(),
            // 空反向路径或自动生成头：任何情况下都不再产生通知（防环）。
            auto_generated: self.reverse_path.is_none() || self.header_probe.is_auto_generated(),
        }
    }

    /// 审计日志用的信封发件人（空路径显示 `<>`）。
    fn audit_from(&self) -> String {
        match &self.reverse_path {
            Some(mailbox) => canonical_address(mailbox),
            None => "<>".to_string(),
        }
    }

    /// 队列 meta 的 `mail_from`（保留角括号，与 `queue.md §2` 一致）。
    fn reverse_path_string(&self) -> String {
        match &self.reverse_path {
            Some(mailbox) => format!("<{}>", received::sanitize(&canonical_address(mailbox))),
            None => "<>".to_string(),
        }
    }
}

/// AUTH 用户名归一化为账号键（去掉可选的 `@domain`，小写）。
fn account_key(authcid: &str) -> String {
    authcid
        .split('@')
        .next()
        .unwrap_or(authcid)
        .to_ascii_lowercase()
}

/// 本地账号查询包装：阻塞 trait 调用放进 `spawn_blocking`。
async fn lookup_user(
    service: &Arc<DeliveryService>,
    local_part: String,
) -> Result<Option<UserRecord>, SmtpError> {
    let users = Arc::clone(&service.users);
    tokio::task::spawn_blocking(move || users.lookup(&local_part))
        .await
        .map_err(|_| SmtpError::Internal)?
        .map_err(LookupError::to_smtp)
}

/// RFC 3848 §1 的 `WITH` 子句判定（SMTPUTF8 → TLS → AUTH 三维查表）。
fn with_clause(ctx: &SessionContext, smtputf8: bool) -> &'static str {
    match (
        smtputf8,
        ctx.tls.is_encrypted(),
        ctx.authenticated.is_some(),
    ) {
        (false, false, false) => "ESMTP",
        (false, false, true) => "ESMTPA",
        (false, true, false) => "ESMTPS",
        (false, true, true) => "ESMTPSA",
        (true, false, false) => "UTF8SMTP",
        (true, false, true) => "UTF8SMTPA",
        (true, true, false) => "UTF8SMTPS",
        (true, true, true) => "UTF8SMTPSA",
    }
}

/// `Return-Path:` 头（RFC 5321 §4.4：最终投递才写，中继不写）。
fn return_path_header(reverse_path: Option<&Mailbox>) -> String {
    match reverse_path {
        Some(mailbox) => format!(
            "Return-Path: <{}>\r\n",
            received::sanitize(&canonical_address(mailbox))
        ),
        None => "Return-Path: <>\r\n".to_string(),
    }
}

#[cfg(test)]
mod tests;

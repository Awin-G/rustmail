//! 出站队列的投递执行（[`super::OutboundWorker`] 的子模块）。
//!
//! 一个条目 = 可能跨多个目标域的一批收件人：
//! 1. 本域收件人短路进 `rustmail-store`（不建出站连接）；
//! 2. 外部收件人按域分组，逐域解析 MX、逐个候选尝试；
//! 3. 结果按收件人拆成 delivered / temporary(4xx) / permanent(5xx)；
//! 4. 永久失败立即生成退信（受 depth / 空发件人抑制），临时失败按退避进 deferred，
//!    重试窗口耗尽转 4.4.7 并退信。

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use super::client::{ClientError, DeliveryPolicy, DeliveryRequest, RecipientFailure, TlsOutcome};
use super::config::{LocalDeliveryError, MtaStsMode, MtaStsPolicy, OutboundError};
use super::dsn::{self, BounceRecipient, BounceSuppressed};
use super::dsn_delayed;
use super::metrics::DeliveryOutcome;
use super::mx;
use super::queue::{ClaimedItem, FailureKind, PolicySnapshot, QueueEntry, QueueError, QueueState};
use super::{
    OutboundWorker, entropy, failure_to_queue_error, group_by_domain, local_part, next_retry_at,
    partition_recipients,
};

impl OutboundWorker {
    /// 处理一个已认领条目：本域短路 + 外部 MX 投递 + 结果落盘。
    pub(super) async fn deliver_claimed(
        &self,
        claimed: ClaimedItem,
        now: i64,
    ) -> Result<DeliveryOutcome, OutboundError> {
        let started = Instant::now();
        let mut outcome = DeliveryOutcome::default();
        let entry = claimed.entry.clone();
        let mut delivered: Vec<String> = Vec::new();
        let mut temporary: Vec<RecipientFailure> = Vec::new();
        let mut permanent: Vec<RecipientFailure> = Vec::new();
        let mut tls_outcome: Option<TlsOutcome> = None;
        let mut tls_reason: Option<String> = None;
        let mut remote_mta: Option<String> = None;
        let mut policy_snapshot = entry.policy_snapshot.clone();

        let (local, external) = partition_recipients(&entry.rcpt_to, &self.config.local_domains);
        for address in local {
            let user = local_part(&address);
            let path = claimed.eml_path.clone();
            let local_backend = Arc::clone(&self.deps.local);
            let from = entry.mail_from.clone();
            let size = entry.size;
            let result = tokio::task::spawn_blocking(move || {
                local_backend.deliver(&user, &from, &path, size)
            })
            .await
            .map_err(|_| OutboundError::Task)?;
            match result {
                Ok(()) => delivered.push(address),
                Err(LocalDeliveryError::Permanent(text)) => permanent.push(RecipientFailure {
                    recipient: address,
                    code: 550,
                    status: Some("5.1.1".to_string()),
                    text,
                }),
                Err(LocalDeliveryError::Temporary(text)) => temporary.push(RecipientFailure {
                    recipient: address,
                    code: 451,
                    status: Some("4.2.0".to_string()),
                    text,
                }),
            }
        }

        for (domain, recipients) in group_by_domain(external) {
            let policy = {
                let provider = Arc::clone(&self.deps.mta_sts);
                let domain = domain.clone();
                tokio::task::spawn_blocking(move || provider.policy(&domain))
                    .await
                    .map_err(|_| OutboundError::Task)?
            };
            let delivery_policy = match policy {
                Some(MtaStsPolicy {
                    mode: MtaStsMode::Enforce,
                    ..
                }) => DeliveryPolicy::MtastsEnforce,
                _ => DeliveryPolicy::Opportunistic,
            };
            let policy_mode = policy.as_ref().map(|policy| policy.mode);
            if let Some(policy) = policy.as_ref() {
                policy_snapshot = Some(PolicySnapshot {
                    id: policy.id.clone(),
                    mode: policy.mode.as_str().to_string(),
                });
            }
            // RFC 8461 §4.1：策略只对策略里列出的 MX 生效；不匹配的候选视为不可达
            // （`smtp-extensions.md` §8.1 第 7 条：策略不得用来预过滤，只能把失败候选
            // 当不可达）。全部候选都不匹配时按临时失败重试（§5 要求先重查策略）。
            let policy_mx: Option<Vec<String>> = policy
                .as_ref()
                .filter(|policy| policy.mode == MtaStsMode::Enforce)
                .map(|policy| {
                    policy
                        .mx
                        .iter()
                        .map(|host| host.trim_end_matches('.').to_ascii_lowercase())
                        .collect()
                });
            let entropy = entropy(entry.id.as_bytes(), now, domain.as_bytes());
            let candidates = match mx::resolve_candidates(
                &domain,
                self.deps.dns.as_ref(),
                self.config.max_mx_candidates,
                entropy,
            )
            .await
            {
                Ok(candidates) => candidates,
                Err(err) => {
                    let status = err.status().to_string();
                    tracing::warn!(
                        id = %entry.id,
                        domain = %domain,
                        error = %err,
                        "MX 解析失败"
                    );
                    if err.is_permanent() {
                        for recipient in recipients {
                            permanent.push(RecipientFailure {
                                recipient,
                                code: 554,
                                status: Some(status.clone()),
                                text: err.to_string(),
                            });
                        }
                    } else {
                        for recipient in recipients {
                            temporary.push(RecipientFailure {
                                recipient,
                                code: 451,
                                status: Some(status.clone()),
                                text: err.to_string(),
                            });
                        }
                    }
                    continue;
                }
            };

            let pending = recipients;
            let mut attempted = false;
            let mut delivered_by_client = false;
            let mut client_tls: Option<TlsOutcome> = None;
            let mut last_error: Option<ClientError> = None;
            for candidate in candidates {
                if let Some(policy_mx) = policy_mx.as_ref()
                    && !policy_mx
                        .iter()
                        .any(|pattern| super::mta_sts::mx_matches_policy(pattern, &candidate.host))
                {
                    tracing::warn!(
                        id = %entry.id,
                        domain = %domain,
                        host = %candidate.host,
                        "MX 不在 MTA-STS enforce 策略列表内，候选按不可达处理"
                    );
                    last_error = Some(ClientError::Tls {
                        enforced: true,
                        reason: format!("MX {} 不在 MTA-STS 策略内", candidate.host),
                        failure_reason: "policy-mx-mismatch",
                    });
                    continue;
                }
                if candidate
                    .addrs
                    .iter()
                    .any(|addr| self.config.self_addresses.contains(addr))
                {
                    tracing::error!(
                        id = %entry.id,
                        domain = %domain,
                        host = %candidate.host,
                        "MX 指向本机地址，按自环永久失败（5.4.4）"
                    );
                    for recipient in &pending {
                        permanent.push(RecipientFailure {
                            recipient: recipient.clone(),
                            code: 554,
                            status: Some("5.4.4".to_string()),
                            text: format!("routing loop detected: {}", candidate.host),
                        });
                    }
                    attempted = true;
                    break;
                }
                let request = DeliveryRequest {
                    mx_host: &candidate.host,
                    addrs: &candidate.addrs,
                    mail_from: &entry.mail_from,
                    recipients: &pending,
                    message_path: &claimed.eml_path,
                    message_size: entry.size,
                    policy: delivery_policy,
                };
                match self.client.deliver(&request).await {
                    Ok(result) => {
                        remote_mta = Some(result.remote_host.clone());
                        tls_outcome = Some(result.tls);
                        client_tls = Some(result.tls);
                        tls_reason = result.tls_failure_reason.clone();
                        delivered.extend(result.delivered);
                        temporary.extend(result.temporary);
                        permanent.extend(result.permanent);
                        attempted = true;
                        delivered_by_client = true;
                        break;
                    }
                    Err(err) => {
                        tracing::warn!(
                            id = %entry.id,
                            host = %candidate.host,
                            error = %err,
                            "候选 MX 投递失败，尝试下一个候选"
                        );
                        last_error = Some(err);
                    }
                }
            }
            if !attempted {
                let err = last_error.unwrap_or_else(|| ClientError::AllAddrsFailed {
                    last: format!("{domain} 没有可用 MX 候选"),
                });
                let temporary_failure = err.is_temporary();
                let status = err.status().to_string();
                for recipient in pending {
                    if temporary_failure {
                        temporary.push(RecipientFailure {
                            recipient,
                            code: 451,
                            status: Some(status.clone()),
                            text: err.to_string(),
                        });
                    } else {
                        permanent.push(RecipientFailure {
                            recipient,
                            code: 554,
                            status: Some(status.clone()),
                            text: err.to_string(),
                        });
                    }
                }
            }
            // RFC 8461 §5：`enforce` 下所有候选都没建立受信 TLS 时，条目只能按临时失败延迟重试
            // （不发明文、不发退信）；`testing` 放行但记录策略失败指标（TLS-RPT 可报告事件，§6）。
            match policy_mode {
                Some(MtaStsMode::Enforce) => {
                    if delivered_by_client {
                        self.metrics
                            .mtasts_enforced_ok
                            .fetch_add(1, Ordering::Relaxed);
                    } else {
                        self.metrics
                            .mtasts_enforced_blocked
                            .fetch_add(1, Ordering::Relaxed);
                    }
                }
                Some(MtaStsMode::Testing) => {
                    self.metrics
                        .mtasts_testing_allowed
                        .fetch_add(1, Ordering::Relaxed);
                    if client_tls.is_some_and(|outcome| outcome != TlsOutcome::TlsOk) {
                        self.metrics
                            .mtasts_testing_tls_failure
                            .fetch_add(1, Ordering::Relaxed);
                    }
                }
                Some(MtaStsMode::None) | None => {}
            }
        }

        let mut updated = entry.clone();
        if let Some(tls) = tls_outcome {
            updated.tls_status = Some(tls.as_str().to_string());
        }
        if let Some(reason) = tls_reason {
            updated.tls_failure_reason = Some(reason);
        }
        if let Some(snapshot) = policy_snapshot {
            updated.policy_snapshot = Some(snapshot);
        }
        updated.attempts = entry.attempts.saturating_add(1);
        if updated.first_attempt_at == 0 {
            updated.first_attempt_at = now;
        }

        outcome.delivered = delivered.len() as u64;
        if !permanent.is_empty() {
            let bounced = self
                .dispatch_bounce(&claimed, &permanent, remote_mta.as_deref(), now)
                .await?;
            if bounced {
                outcome.bounced += 1;
            }
        }

        if temporary.is_empty() {
            if permanent.is_empty() {
                self.metrics
                    .delivery_success
                    .fetch_add(1, Ordering::Relaxed);
                let store = self.store.clone();
                let claimed_for_remove = claimed;
                tokio::task::spawn_blocking(move || store.remove(claimed_for_remove))
                    .await
                    .map_err(|_| OutboundError::Task)??;
            } else {
                // 全部收件人终态失败。
                updated.rcpt_to = permanent.iter().map(|f| f.recipient.clone()).collect();
                updated.next_attempt_at = now;
                updated.last_error = permanent.first().map(failure_to_queue_error);
                let store = self.store.clone();
                let target = QueueState::Failed;
                let updated_for_commit = updated.clone();
                tokio::task::spawn_blocking(move || {
                    store.commit(claimed, &updated_for_commit, target)
                })
                .await
                .map_err(|_| OutboundError::Task)??;
                self.metrics.delivery_failed.fetch_add(1, Ordering::Relaxed);
                outcome.failed += 1;
            }
        } else {
            let retry_delay = next_retry_at(
                updated.attempts,
                now,
                &self.config,
                entropy(entry.id.as_bytes(), now, b"retry"),
            );
            updated.rcpt_to = temporary.iter().map(|f| f.recipient.clone()).collect();
            updated.last_error = temporary.first().map(failure_to_queue_error);
            match retry_delay {
                Some(next_attempt_at) => {
                    updated.next_attempt_at = next_attempt_at;
                    let delay = next_attempt_at.saturating_sub(now);
                    // 延迟警告（RFC 3461 `Action: delayed`）：到期判定只用 meta 里已有的
                    // 时间戳，投递热路径不额外读盘；只有确实到期才读一次原消息头部
                    // （同一份头部既用于生成正文，也用于 DSN 防环判定）。
                    let delayed_headers =
                        self.delayed_notice_headers(&claimed, &updated, now).await?;
                    if delayed_headers.is_some() {
                        // 先落 meta 再发通知：崩溃时宁可少一条通知，也不重复发（每封最多 N 次）。
                        updated.delayed_notified_at = Some(now);
                        updated.delayed_notified_count =
                            updated.delayed_notified_count.saturating_add(1);
                    }
                    if updated.first_failure_at.is_none() {
                        // 首次临时失败：延迟警告的计时起点（之后只读 meta）。
                        updated.first_failure_at = Some(now);
                    }
                    let delayed_entry = updated.clone();
                    let store = self.store.clone();
                    let target = QueueState::Deferred;
                    let updated_for_commit = updated.clone();
                    tokio::task::spawn_blocking(move || {
                        store.commit(claimed, &updated_for_commit, target)
                    })
                    .await
                    .map_err(|_| OutboundError::Task)??;
                    self.metrics
                        .delivery_deferred
                        .fetch_add(1, Ordering::Relaxed);
                    outcome.deferred += 1;
                    tracing::info!(
                        id = %entry.id,
                        attempts = updated.attempts,
                        delay,
                        delayed_notified = delayed_headers.is_some(),
                        "出站投递临时失败，进入 deferred"
                    );
                    if let Some(headers) = delayed_headers {
                        let sent = self
                            .dispatch_delayed(
                                &delayed_entry,
                                &temporary,
                                remote_mta.as_deref(),
                                &headers,
                                now,
                            )
                            .await?;
                        if sent {
                            outcome.delayed += 1;
                        }
                    }
                }
                None => {
                    // 重试窗口耗尽：按 4.4.7 放弃。
                    let expired: Vec<BounceRecipient> = temporary
                        .iter()
                        .map(|failure| {
                            BounceRecipient::expired(&failure.recipient, Some(&failure.text))
                        })
                        .collect();
                    let bounced = self
                        .dispatch_bounce_recipients(&claimed, expired, remote_mta.as_deref(), now)
                        .await?;
                    if bounced {
                        outcome.bounced += 1;
                    }
                    updated.last_error = Some(QueueError::new(
                        FailureKind::Expired,
                        "delivery time expired",
                    ));
                    updated.next_attempt_at = now;
                    let store = self.store.clone();
                    let target = QueueState::Failed;
                    let updated_for_commit = updated.clone();
                    tokio::task::spawn_blocking(move || {
                        store.commit(claimed, &updated_for_commit, target)
                    })
                    .await
                    .map_err(|_| OutboundError::Task)??;
                    self.metrics.delivery_failed.fetch_add(1, Ordering::Relaxed);
                    outcome.expired += 1;
                }
            }
        }

        let elapsed = started.elapsed();
        self.metrics
            .delivery_duration_micros_sum
            .fetch_add(elapsed.as_micros() as u64, Ordering::Relaxed);
        self.metrics
            .delivery_duration_count
            .fetch_add(1, Ordering::Relaxed);
        tracing::debug!(
            id = %entry.id,
            delivered = delivered.len(),
            temporary = temporary.len(),
            permanent = permanent.len(),
            elapsed_ms = elapsed.as_millis() as u64,
            "出站队列条目处理完成"
        );
        Ok(outcome)
    }

    /// 条目已超过重试窗口（`attempts > 计划长度`）：直接进 `failed/` 并退信。
    pub(super) async fn expire(
        &self,
        claimed: ClaimedItem,
        now: i64,
    ) -> Result<DeliveryOutcome, OutboundError> {
        let mut outcome = DeliveryOutcome::default();
        let entry = claimed.entry.clone();
        let last_error = entry.last_error.as_ref().map(QueueError::summary);
        let recipients: Vec<BounceRecipient> = entry
            .rcpt_to
            .iter()
            .map(|recipient| BounceRecipient::expired(recipient, last_error.as_deref()))
            .collect();
        let bounced = self
            .dispatch_bounce_recipients(&claimed, recipients, None, now)
            .await?;
        if bounced {
            outcome.bounced += 1;
        }
        let mut updated = entry;
        updated.next_attempt_at = now;
        updated.last_error = Some(QueueError::new(
            FailureKind::Expired,
            "delivery time expired",
        ));
        let store = self.store.clone();
        let target = QueueState::Failed;
        tokio::task::spawn_blocking(move || store.commit(claimed, &updated, target))
            .await
            .map_err(|_| OutboundError::Task)??;
        self.metrics.delivery_failed.fetch_add(1, Ordering::Relaxed);
        outcome.expired += 1;
        Ok(outcome)
    }

    async fn dispatch_bounce(
        &self,
        claimed: &ClaimedItem,
        failures: &[RecipientFailure],
        remote_mta: Option<&str>,
        now: i64,
    ) -> Result<bool, OutboundError> {
        let recipients: Vec<BounceRecipient> = failures
            .iter()
            .map(|failure| BounceRecipient::from_failure(failure, remote_mta))
            .collect();
        self.dispatch_bounce_recipients(claimed, recipients, remote_mta, now)
            .await
    }

    /// 生成退信并路由：本域发件人直接 store 投递，否则进 `queue/`（仍走本 worker）。
    async fn dispatch_bounce_recipients(
        &self,
        claimed: &ClaimedItem,
        recipients: Vec<BounceRecipient>,
        _remote_mta: Option<&str>,
        now: i64,
    ) -> Result<bool, OutboundError> {
        if let Err(reason) = dsn::suppression(&claimed.entry, self.config.bounce.max_bounce_depth) {
            self.count_suppressed(reason);
            tracing::info!(
                event = "bounce_dropped",
                id = %claimed.entry.id,
                reason = reason.reason(),
                "退信被抑制（防回环）"
            );
            return Ok(false);
        }
        let headers =
            dsn::read_original_headers(&claimed.eml_path, self.config.bounce.max_original_bytes)
                .await
                .map_err(OutboundError::Io)?;
        let bounce = match dsn::generate(
            &self.config.bounce,
            &claimed.entry,
            &recipients,
            &headers,
            now,
        ) {
            Ok(bounce) => bounce,
            Err(reason) => {
                self.count_suppressed(reason);
                return Ok(false);
            }
        };
        self.metrics
            .bounce_generated
            .fetch_add(1, Ordering::Relaxed);

        let sender_domain = bounce
            .recipient
            .rsplit_once('@')
            .map(|(_, domain)| domain.to_ascii_lowercase())
            .unwrap_or_default();
        if self
            .config
            .local_domains
            .iter()
            .any(|domain| domain.eq_ignore_ascii_case(&sender_domain))
        {
            return self
                .deliver_dsn_locally(&bounce.recipient, &bounce.body, now)
                .await;
        }
        let id = self.next_dsn_id(now, "bounce");
        let store = self.store.clone();
        let bounce_for_queue = bounce.clone();
        let id_for_queue = id.clone();
        tokio::task::spawn_blocking(move || bounce_for_queue.enqueue(&store, &id_for_queue, now))
            .await
            .map_err(|_| OutboundError::Task)??;
        tracing::info!(
            original_id = %claimed.entry.id,
            bounce_id = %id,
            depth = bounce.depth,
            recipient = %bounce.recipient,
            "退信已入队"
        );
        Ok(true)
    }

    /// 延迟警告到期判定：只读 meta 内存字段；到期才读一次原消息头部并做防环抑制判定。
    ///
    /// 返回 `Some(headers)` 表示确认要发（调用方负责先落 meta 再调用
    /// [`Self::dispatch_delayed`]）；被抑制或未到期返回 `None`。
    async fn delayed_notice_headers(
        &self,
        claimed: &ClaimedItem,
        entry: &QueueEntry,
        now: i64,
    ) -> Result<Option<Vec<u8>>, OutboundError> {
        if !dsn_delayed::notice_due(
            entry,
            now,
            self.config.delayed_notify_after_secs,
            self.config.delayed_notify_max_per_message,
        ) {
            return Ok(None);
        }
        let headers =
            dsn::read_original_headers(&claimed.eml_path, self.config.bounce.max_original_bytes)
                .await
                .map_err(OutboundError::Io)?;
        match dsn_delayed::suppression(entry, &headers) {
            Ok(()) => Ok(Some(headers)),
            Err(reason) => {
                self.metrics
                    .dsn_delayed_suppressed
                    .fetch_add(1, Ordering::Relaxed);
                tracing::info!(
                    event = "delayed_dropped",
                    id = %entry.id,
                    reason = reason.reason(),
                    "延迟警告被抑制（防回环）"
                );
                Ok(None)
            }
        }
    }

    /// 生成延迟警告并路由：本域发件人直接 store 投递，否则进 `queue/`（仍走本 worker）。
    async fn dispatch_delayed(
        &self,
        entry: &QueueEntry,
        failures: &[RecipientFailure],
        remote_mta: Option<&str>,
        headers: &[u8],
        now: i64,
    ) -> Result<bool, OutboundError> {
        let recipients = dsn_delayed::delayed_recipients(entry, failures, remote_mta);
        let notice =
            match dsn_delayed::generate(&self.config.bounce, entry, &recipients, headers, now) {
                Ok(notice) => notice,
                Err(reason) => {
                    self.metrics
                        .dsn_delayed_suppressed
                        .fetch_add(1, Ordering::Relaxed);
                    tracing::info!(
                        event = "delayed_dropped",
                        id = %entry.id,
                        reason = reason.reason(),
                        "延迟警告被抑制（防回环）"
                    );
                    return Ok(false);
                }
            };
        self.metrics
            .dsn_delayed_generated
            .fetch_add(1, Ordering::Relaxed);

        let sender_domain = notice
            .recipient
            .rsplit_once('@')
            .map(|(_, domain)| domain.to_ascii_lowercase())
            .unwrap_or_default();
        if self
            .config
            .local_domains
            .iter()
            .any(|domain| domain.eq_ignore_ascii_case(&sender_domain))
        {
            return self
                .deliver_dsn_locally(&notice.recipient, &notice.body, now)
                .await;
        }
        let id = self.next_dsn_id(now, "delay");
        let store = self.store.clone();
        let notice_for_queue = notice.clone();
        let id_for_queue = id.clone();
        tokio::task::spawn_blocking(move || notice_for_queue.enqueue(&store, &id_for_queue, now))
            .await
            .map_err(|_| OutboundError::Task)??;
        tracing::info!(
            original_id = %entry.id,
            delayed_id = %id,
            recipient = %notice.recipient,
            "延迟警告已入队"
        );
        Ok(true)
    }

    /// 本域收件人的 DSN（退信 / 延迟警告）：写临时文件后直接 store 投递，**不**进入出站队列。
    async fn deliver_dsn_locally(
        &self,
        recipient: &str,
        body: &[u8],
        now: i64,
    ) -> Result<bool, OutboundError> {
        let id = self.next_dsn_id(now, "local");
        let tmp_path = self.store.tmp_dir().join(format!("{id}.eml"));
        let size = body.len() as u64;
        let body = body.to_vec();
        let path = tmp_path.clone();
        tokio::task::spawn_blocking(move || std::fs::write(&path, body))
            .await
            .map_err(|_| OutboundError::Task)??;
        let user = local_part(recipient);
        let local_backend = Arc::clone(&self.deps.local);
        let path = tmp_path.clone();
        let result =
            tokio::task::spawn_blocking(move || local_backend.deliver(&user, "<>", &path, size))
                .await
                .map_err(|_| OutboundError::Task)?;
        let _ = tokio::fs::remove_file(&tmp_path).await;
        match result {
            Ok(()) => Ok(true),
            Err(err) => {
                self.metrics
                    .bounce_local_delivery_failed
                    .fetch_add(1, Ordering::Relaxed);
                tracing::error!(
                    recipient,
                    error = %err,
                    event = "dsn_dropped",
                    "本域 DSN 投递失败，放弃（不再次入队，避免回环）"
                );
                Ok(false)
            }
        }
    }

    fn count_suppressed(&self, reason: BounceSuppressed) {
        match reason {
            BounceSuppressed::NullSender => self
                .metrics
                .bounce_suppressed_null_sender
                .fetch_add(1, Ordering::Relaxed),
            BounceSuppressed::MaxDepth => self
                .metrics
                .bounce_suppressed_max_depth
                .fetch_add(1, Ordering::Relaxed),
            BounceSuppressed::NoFailures => self
                .metrics
                .bounce_suppressed_no_failures
                .fetch_add(1, Ordering::Relaxed),
        };
    }

    /// 生成 DSN 队列项 / 临时文件名用的唯一 ID（`kind` = `bounce` / `delay` / `local`）。
    fn next_dsn_id(&self, now: i64, kind: &str) -> String {
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        format!("{now}-{kind}-{seq:06}-{:x}", std::process::id())
    }
}

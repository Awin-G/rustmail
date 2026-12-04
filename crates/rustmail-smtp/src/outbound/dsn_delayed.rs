//! 延迟警告 DSN（`Action: delayed`）的判定与生成（RFC 3461 §6.2/§6.3、RFC 3464、RFC 3463）。
//!
//! 与最终失败退信（[`super::dsn`]）共用同一套外层结构：顶层
//! `multipart/report; report-type=delivery-status`、人类可读部分、`message/delivery-status`
//! 与原消息头部；区别只在 `Action: delayed`、`Status: 4.x.y` 与 `Last-Attempt-Date`。
//!
//! 硬性规则：
//! - 通知邮件信封发件人恒为 `<>`（RFC 3461 §6.1），因此它自己失败时不会再生成通知；
//! - 头带 `X-Rustmail-DSN: delayed`（本系统 delayed 防环标记，`docs/architecture/queue.md` §4）；
//! - 原消息本身是 DSN（meta `is_dsn`、空反向路径、或头里已有 `X-Rustmail-DSN` /
//!   `X-Rustmail-Bounce` / 已经是 `multipart/report`）时**不发** delayed 通知；
//! - 每封原邮件最多 `delayed_notify_max_per_message` 次（默认 1），
//!   由 spool meta 的 `delayed_notified_at` / `delayed_notified_count` 持久化，重启不重复；
//! - 是否到期只用 **meta 里已有的时间戳**判定（`first_failure_at` / `delayed_notified_count`），
//!   投递热路径不因此产生额外读盘；只有在通知确实到期时才读一次原消息头部
//!   （同时用于生成正文与防环判定）。
//!
//! 与退信的关系见 `docs/architecture/queue.md` §4.1。

use super::client::RecipientFailure;
use super::dsn::{BounceConfig, BounceRecipient, format_date, push, sanitize, truncate_headers};
use super::queue::{QueueEntry, QueueStore};

/// delayed 通知的防环标记头名（本系统生成，入站侧可据此识别）。
pub const DELAYED_HEADER: &str = "X-Rustmail-DSN";
/// 本系统 delayed 通知的标记值（`X-Rustmail-DSN: delayed`）。
pub const DELAYED_HEADER_VALUE: &str = "delayed";
/// 没有更好取值时的 RFC 3463 状态码（`X.0.0` 兜底，§6.3 (g)）。
pub const DEFAULT_DELAYED_STATUS: &str = "4.0.0";

/// 不发 delayed 通知的原因（进 `smtp_dsn_delayed_total{result="suppressed"}` 分项日志）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DelayedSuppressed {
    /// 原消息反向路径为空（RFC 5321 §4.5.5：`<>` 不得回复）。
    NullSender,
    /// 原消息本身就是 DSN（meta `is_dsn` 或头里已有本系统 DSN 标记）。
    DsnOrigin,
    /// 没有可报告的临时失败收件人。
    NoRecipients,
}

impl DelayedSuppressed {
    pub fn reason(self) -> &'static str {
        match self {
            Self::NullSender => "null_sender",
            Self::DsnOrigin => "dsn_origin",
            Self::NoRecipients => "no_recipients",
        }
    }
}

/// 延迟通知是否到期（**只用 meta 内存字段**，不读盘）。
///
/// 条件（同时满足）：
/// 1. 功能开启：`notify_after_secs > 0` 且 `max_per_message > 0`；
/// 2. 原消息不是 DSN、反向路径非空；
/// 3. 已发次数 `< max_per_message`；
/// 4. `now - first_failure_at >= notify_after_secs`（`first_failure_at` 在首次进入
///    `deferred/` 时写入，因此首次临时失败永远不会触发——那一刻已过时间为 0）。
pub fn notice_due(
    entry: &QueueEntry,
    now: i64,
    notify_after_secs: i64,
    max_per_message: u32,
) -> bool {
    if notify_after_secs <= 0 || max_per_message == 0 {
        return false;
    }
    if entry.is_dsn || entry.is_null_sender() {
        return false;
    }
    if entry.delayed_notified_count >= max_per_message {
        return false;
    }
    match entry.first_failure_at {
        Some(first_failure_at) => now.saturating_sub(first_failure_at) >= notify_after_secs,
        None => false,
    }
}

/// 头块里是否已有 DSN 标记（本系统 `X-Rustmail-DSN` / `X-Rustmail-Bounce`，或已是
/// `multipart/report; report-type=delivery-status`）。只看头部区，遇空行即停。
pub fn headers_mark_dsn(headers: &[u8]) -> bool {
    for line in headers.split(|&byte| byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            break; // 头块结束，后面是正文
        }
        let Some(colon) = line.iter().position(|&byte| byte == b':') else {
            continue;
        };
        let Ok(name) = std::str::from_utf8(&line[..colon]) else {
            continue;
        };
        let name = name.trim();
        if name.eq_ignore_ascii_case(DELAYED_HEADER)
            || name.eq_ignore_ascii_case("X-Rustmail-Bounce")
        {
            return true;
        }
        if name.eq_ignore_ascii_case("Content-Type") {
            let value = std::str::from_utf8(&line[colon + 1..])
                .unwrap_or_default()
                .to_ascii_lowercase();
            if value.contains("multipart/report") && value.contains("report-type=delivery-status") {
                return true;
            }
        }
    }
    false
}

/// 是否允许生成 delayed 通知（meta 标记 + 头块标记）。
pub fn suppression(original: &QueueEntry, headers: &[u8]) -> Result<(), DelayedSuppressed> {
    if original.is_null_sender() {
        return Err(DelayedSuppressed::NullSender);
    }
    if original.is_dsn || headers_mark_dsn(headers) {
        return Err(DelayedSuppressed::DsnOrigin);
    }
    Ok(())
}

/// 把 `temporary`（4xx）失败映射成 delayed 的 `message/delivery-status` 记录。
///
/// `Status` 沿用最后一次 SMTP 应答里的增强码（没有则按应答码族取 `4.0.0`）；
/// `Original-Recipient` 按原消息 `dsn_params.orcpt` 与收件人下标对应（RFC 3461 §6.3 (d)）。
pub fn delayed_recipients(
    original: &QueueEntry,
    failures: &[RecipientFailure],
    remote_mta: Option<&str>,
) -> Vec<BounceRecipient> {
    let orcpt = original
        .dsn_params
        .as_ref()
        .map(|params| params.orcpt.as_slice())
        .unwrap_or(&[]);
    failures
        .iter()
        .map(|failure| {
            let mut record = BounceRecipient::from_failure(failure, remote_mta);
            record.status = normalize_status(&record.status);
            if let Some(index) = original
                .rcpt_to
                .iter()
                .position(|rcpt| rcpt.eq_ignore_ascii_case(&failure.recipient))
            {
                record.original_recipient = orcpt
                    .get(index)
                    .map(|value| value.trim())
                    .filter(|value| !value.is_empty())
                    .map(str::to_string);
            }
            record
        })
        .collect()
}

/// 规范化 `Status`：必须是 RFC 3463 的 `4.x.y`；否则退回 [`DEFAULT_DELAYED_STATUS`]。
pub fn normalize_status(status: &str) -> String {
    let status = status.trim();
    let parts: Vec<&str> = status.split('.').collect();
    let is_status = parts.len() == 3
        && parts[0] == "4"
        && parts
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()));
    if is_status {
        status.to_string()
    } else {
        DEFAULT_DELAYED_STATUS.to_string()
    }
}

/// 生成好的 delayed 通知（尚未入队；路由由 worker 决定）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelayedNotice {
    /// 通知收件人（原信封发件人，已去尖括号）。
    pub recipient: String,
    /// 通知信封发件人：恒为 `<>`（RFC 3461 §6.1）。
    pub envelope_from: String,
    pub original_id: String,
    /// 完整正文（严格 CRLF；上限由配置约束，内存有界）。
    pub body: Vec<u8>,
}

impl DelayedNotice {
    /// 构造队列项：`mail_from` 恒 `<>`、`is_dsn = true`、`bounce_depth = 0`
    /// （delayed 通知不是退信，不推进退信深度链；它自己失败时由空反向路径抑制）。
    pub fn queue_entry(&self, id: impl Into<String>, created_at: i64, size: u64) -> QueueEntry {
        let mut entry = QueueEntry::new(
            id,
            self.envelope_from.clone(),
            [self.recipient.clone()],
            size,
            created_at,
        );
        entry.is_dsn = true;
        entry
    }

    /// 把通知发布进 `queue/`（仍走出站队列，便于重试与审计）。
    pub fn enqueue(&self, store: &QueueStore, id: &str, created_at: i64) -> std::io::Result<()> {
        let entry = self.queue_entry(id, created_at, self.body.len() as u64);
        store.publish(&entry, &self.body)?;
        Ok(())
    }
}

/// 生成延迟通知正文；被抑制时返回 [`DelayedSuppressed`]。
///
/// `original_headers` 由调用方流式截取（最多 [`BounceConfig::max_original_bytes`]），
/// 本函数不再读盘。
pub fn generate(
    config: &BounceConfig,
    original: &QueueEntry,
    recipients: &[BounceRecipient],
    original_headers: &[u8],
    now: i64,
) -> Result<DelayedNotice, DelayedSuppressed> {
    suppression(original, original_headers)?;
    if recipients.is_empty() {
        return Err(DelayedSuppressed::NoRecipients);
    }
    let sender = original
        .sender_address()
        .ok_or(DelayedSuppressed::NullSender)?;
    let host = sanitize(&config.hostname);
    let boundary = sanitize(&format!(
        "Rustmail-Delayed-{}-{}",
        sanitize(&original.id),
        now
    ));
    let date = format_date(now);
    let message_id = format!("<{}.{}.delay@{}>", sanitize(&original.id), now, host);

    let mut body = Vec::with_capacity(8 * 1024);
    push(
        &mut body,
        &format!("From: Mail Delivery System <MAILER-DAEMON@{host}>\r\n"),
    );
    push(&mut body, &format!("To: <{}>\r\n", sanitize(sender)));
    push(
        &mut body,
        "Subject: Delayed Mail (Still Being Delivered)\r\n",
    );
    push(&mut body, &format!("Date: {date}\r\n"));
    push(&mut body, &format!("Message-ID: {message_id}\r\n"));
    push(&mut body, "Auto-Submitted: auto-replied\r\n");
    push(&mut body, "Precedence: bulk\r\n");
    push(&mut body, "MIME-Version: 1.0\r\n");
    push(
        &mut body,
        &format!(
            "Content-Type: multipart/report; report-type=delivery-status; boundary=\"{boundary}\"\r\n"
        ),
    );
    // 防环标记：本系统的 delayed 通知（`docs/architecture/queue.md` §4.1）。
    push(
        &mut body,
        &format!(
            "{DELAYED_HEADER}: {DELAYED_HEADER_VALUE}; original-id={}\r\n",
            sanitize(&original.id)
        ),
    );
    push(&mut body, "\r\n");

    // 第 1 部分：人类可读说明（RFC 3461 §6.2）。
    push(&mut body, &format!("--{boundary}\r\n"));
    push(&mut body, "Content-Type: text/plain; charset=utf-8\r\n");
    push(&mut body, "Content-Transfer-Encoding: 8bit\r\n");
    push(&mut body, "\r\n");
    push(
        &mut body,
        &format!(
            "This is the mail system at host {host}.\r\n\r\n\
             Your message has not yet been delivered to one or more recipients.\r\n\
             This is a temporary failure; the mail system will keep trying.\r\n\
             You do not need to resend your message unless this delay persists.\r\n"
        ),
    );

    // 第 2 部分：machine-readable delivery-status（RFC 3461 §6.3，Action: delayed）。
    push(&mut body, &format!("--{boundary}\r\n"));
    push(&mut body, "Content-Type: message/delivery-status\r\n");
    push(&mut body, "\r\n");
    push(&mut body, &format!("Reporting-MTA: dns; {host}\r\n"));
    for recipient in recipients {
        push(&mut body, "\r\n");
        if let Some(original_recipient) = recipient.original_recipient.as_ref() {
            push(
                &mut body,
                &format!(
                    "Original-Recipient: {}\r\n",
                    original_recipient_field(original_recipient)
                ),
            );
        }
        push(
            &mut body,
            &format!(
                "Final-Recipient: rfc822; {}\r\n",
                sanitize(&recipient.final_recipient)
            ),
        );
        push(&mut body, "Action: delayed\r\n");
        push(
            &mut body,
            &format!("Status: {}\r\n", normalize_status(&recipient.status)),
        );
        if let Some(remote_mta) = recipient.remote_mta.as_ref() {
            push(
                &mut body,
                &format!("Remote-MTA: dns; {}\r\n", sanitize(remote_mta)),
            );
        }
        push(
            &mut body,
            &format!(
                "Diagnostic-Code: smtp; {}\r\n",
                sanitize(&recipient.diagnostic)
            ),
        );
        push(&mut body, &format!("Last-Attempt-Date: {date}\r\n"));
    }

    // 第 3 部分：原消息头部（RFC 3461 §6.2 允许大消息只回头部）。
    push(&mut body, &format!("--{boundary}\r\n"));
    push(&mut body, "Content-Type: text/rfc822-headers\r\n");
    push(&mut body, "\r\n");
    let headers = truncate_headers(original_headers, config.max_original_bytes);
    body.extend_from_slice(headers);
    if !headers.ends_with(b"\r\n") && !headers.is_empty() {
        push(&mut body, "\r\n");
    }
    push(&mut body, &format!("--{boundary}--\r\n"));

    Ok(DelayedNotice {
        recipient: sender.to_string(),
        envelope_from: "<>".to_string(),
        original_id: original.id.clone(),
        body,
    })
}

/// `Original-Recipient` 取值：已经是 `addr-type; address` 形式就原样用，否则补 `rfc822;`。
fn original_recipient_field(value: &str) -> String {
    let cleaned = sanitize(value);
    if cleaned.contains(';') {
        cleaned
    } else {
        format!("rfc822; {cleaned}")
    }
}

#[cfg(test)]
#[path = "dsn_delayed_tests.rs"]
mod tests;

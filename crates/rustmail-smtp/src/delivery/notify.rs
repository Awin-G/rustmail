//! 入站拒收通知：把“这封信为什么被拒”写进本地收件人的收件箱。
//!
//! # 为什么存在
//!
//! 生产事故复盘：QQ 的 `MAIL FROM: <x@y>` 带空格被本机 501 拒收，**收件人只从发件方的
//! 退信才间接知道**，自己的收件箱里没有任何痕迹。本模块把“拒收”这件事变成收件人可见的
//! 第一手证据，并为排查给出日志/审计入口。
//!
//! 完整设计（触发矩阵、限流、防环、日志指引、已知边界）见
//! `docs/architecture/notifications.md`。
//!
//! # 触发矩阵（只做入站；出站失败由 DSN 覆盖，不重复，见 `docs/architecture/queue.md` §4）
//!
//! | 阶段 | 触发点 | 应答 | 通知对象 |
//! |---|---|---|---|
//! | `MAIL` | SPF `fail` / `temperror`（强制拒绝时） | `550 5.7.23` / `451 4.7.24` | 管理员兜底（此时还没有 RCPT） |
//! | `RCPT` | 用户不存在 | `550 5.1.1` | 管理员兜底 |
//! | `RCPT` | 配额不足 | `452 4.2.2` | 该收件人（4xx 需 `notify_temp_failures`） |
//! | `RCPT` | 拒绝对外部域中继 | `550 5.7.1` | 管理员兜底 |
//! | `DATA` | 超过单封大小上限 / 单行超长 | `552 5.3.4` / `500 5.5.2` | 已接受的本地收件人 |
//! | `DATA` | DMARC `p=reject` | `550 5.7.1` | 已接受的本地收件人 |
//! | `DELIVERY` | 本地写入/存储失败（邮箱已不可用等） | `451 4.3.0` / `550 5.1.1` | 该收件人（4xx 需开关） |
//!
//! # 关键不变量
//!
//! 1. **不改变 SMTP 应答**：决策只做内存判断，渲染与写盘全部在 `spawn_blocking` 里；
//!    通知失败只记日志与 `notify_total{result="failed"}`。
//! 2. **防环**：空反向路径、`Auto-Submitted`、`X-Rustmail-*`、`multipart/report` → 不发。
//! 3. **绕过过滤器**：直接 `store.append_from_reader(INBOX, ...)`，不调用投递期过滤器，
//!    避免用户规则把通知搬走或再次触发动作。
//! 4. **有界**：限流/去重表各有硬上限（见 [`state`]），不会随攻击流量无界增长。
//! 5. **无二次通知**：通知自己投递失败时只记指标，绝不再生成通知。

mod message;
mod state;
#[cfg(test)]
mod tests;
mod tz;

pub(crate) use message::HeaderProbe;
pub use state::NotifyMetricsSnapshot;
pub(super) use state::NotifyState;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use time::OffsetDateTime;

use crate::delivery::{DeliveryService, received};
use crate::error::SmtpError;
use crate::handler::SessionContext;

/// 入站拒收通知配置（`rustmail-core` 的 `[notify]` 段的运行形态）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotifyConfig {
    /// 总开关；`false` 时完全不初始化通知状态（零成本、零副作用）。
    pub enabled: bool,
    /// 每个收件人每小时最多几封；`0` = 不限。
    pub max_per_hour: u32,
    /// 同一 `(对端 IP, 信封发件人, 原因类别)` 的去重窗口（秒）；`0` = 不去重。
    pub cooldown_secs: u64,
    /// 没有可用收件人时是否把通知投给兜底账号（见 [`Self::admin_account`]）。
    pub notify_admin: bool,
    /// 4xx 临时拒绝是否也通知（默认关闭，避免与 DSN `Action: delayed` 重复）。
    pub notify_temp_failures: bool,
    /// 管理员兜底收件账号（local-part，投到 `<admin_account>@<hostname>`）；默认 `postmaster`。
    pub admin_account: String,
}

impl Default for NotifyConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_per_hour: 10,
            cooldown_secs: 60,
            notify_admin: false,
            notify_temp_failures: false,
            admin_account: "postmaster".to_string(),
        }
    }
}

/// 拒收发生的协议阶段。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Stage {
    /// `MAIL FROM`（SPF 判定就是这条命令的应答，RFC 7208 §2.5）。
    Mail,
    /// `RCPT TO`（收件人存在性/配额/中继权限）。
    Rcpt,
    /// `DATA` 正文接收与内容检查。
    Data,
    /// `DATA` 之后、应答之前的投递阶段。
    Delivery,
}

impl Stage {
    pub(super) fn key(self) -> &'static str {
        match self {
            Self::Mail => "mail",
            Self::Rcpt => "rcpt",
            Self::Data => "data",
            Self::Delivery => "delivery",
        }
    }

    /// 正文里的中文标签（带阶段含义，避免用户以为是别的东西）。
    fn label(self) -> &'static str {
        match self {
            Self::Mail => "MAIL（信封发件人检查）",
            Self::Rcpt => "RCPT（收件人检查）",
            Self::Data => "DATA（正文接收与内容检查）",
            Self::Delivery => "DELIVERY（本地投递）",
        }
    }
}

/// 拒收原因类别（同时是 `notify_suppressed_total{reason}` 与日志里的稳定标识）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NotifyReason {
    /// SPF `fail`（`550 5.7.23`）。
    SpfRejected,
    /// SPF `temperror`（`451 4.7.24`，临时）。
    SpfTemporary,
    /// DMARC `p=reject`（`550 5.7.1`）。
    DmarcRejected,
    /// 收件人不存在（`550 5.1.1`；RCPT 阶段或投递阶段邮箱已不可用）。
    UnknownRecipient,
    /// 配额不足（`452 4.2.2`，临时）。
    OverQuota,
    /// 拒绝中继（`550 5.7.1`）。
    RelayDenied,
    /// 超过单封大小上限（`552 5.3.4`）。
    MessageTooBig,
    /// 单行/命令超长（`500 5.5.2`，DATA 阶段的内容语法问题）。
    LineTooLong,
    /// 内容不可接受（`554 5.6.0`）。
    ContentRejected,
    /// 本地写入/存储层失败（`451 4.3.0`，临时）。
    InternalFailure,
}

impl NotifyReason {
    /// 稳定标识（指标标签、日志字段、去重键）。
    pub(super) fn key(self) -> &'static str {
        match self {
            Self::SpfRejected => "spf_rejected",
            Self::SpfTemporary => "spf_temporary",
            Self::DmarcRejected => "dmarc_rejected",
            Self::UnknownRecipient => "unknown_recipient",
            Self::OverQuota => "over_quota",
            Self::RelayDenied => "relay_denied",
            Self::MessageTooBig => "message_too_big",
            Self::LineTooLong => "line_too_long",
            Self::ContentRejected => "content_rejected",
            Self::InternalFailure => "internal_failure",
        }
    }

    /// 用户可见的原因摘要（主题与正文；**不含堆栈、不含内部路径**）。
    fn summary(self) -> &'static str {
        match self {
            Self::SpfRejected => "SPF 校验失败（发件服务器不在发件域授权列表内）",
            Self::SpfTemporary => "SPF 校验暂时失败（DNS 查询故障，对端可重试）",
            Self::DmarcRejected => "DMARC 策略拒绝（发件域要求拒收）",
            Self::UnknownRecipient => "收件人邮箱不存在或已不可用",
            Self::OverQuota => "收件箱配额不足",
            Self::RelayDenied => "本服务器拒绝中继到该收件人域",
            Self::MessageTooBig => "邮件超过本站允许的单封大小上限",
            Self::LineTooLong => "邮件内容超出协议单行上限（格式不合法）",
            Self::ContentRejected => "邮件内容不可接受",
            Self::InternalFailure => "本地写入失败（存储层错误，对端可重试）",
        }
    }

    /// 是否属于 4xx 临时失败（受 `notify_temp_failures` 控制）。
    pub(super) fn is_temporary(self) -> bool {
        matches!(
            self,
            Self::SpfTemporary | Self::OverQuota | Self::InternalFailure
        )
    }

    /// 从 SMTP 错误映射：`None` 表示这类错误不产生通知（认证/状态机/语法等）。
    pub(super) fn from_error(error: &SmtpError) -> Option<Self> {
        Some(match error {
            SmtpError::SpfRejected => Self::SpfRejected,
            SmtpError::SpfTemporaryFailure => Self::SpfTemporary,
            SmtpError::DmarcRejected(_) => Self::DmarcRejected,
            SmtpError::MailboxUnavailable => Self::UnknownRecipient,
            SmtpError::MailboxFull => Self::OverQuota,
            SmtpError::RelayDenied => Self::RelayDenied,
            SmtpError::MessageTooBig => Self::MessageTooBig,
            SmtpError::LineTooLong => Self::LineTooLong,
            SmtpError::ContentRejected => Self::ContentRejected,
            SmtpError::Internal => Self::InternalFailure,
            _ => return None,
        })
    }
}

/// 一条待生成的通知：在拒绝点采集协议事实，异步渲染/投递。
#[derive(Debug, Clone)]
pub(super) struct RejectionNotice {
    pub(super) reason: NotifyReason,
    pub(super) stage: Stage,
    /// 事务/会话 ID：日志与正文里的 grep 锚点（`MAIL`/`RCPT` 阶段还没有 `Received:` id，
    /// 由通知层现场生成，并会写进通知相关日志行，因此 grep 依然有效）。
    pub(super) conversation_id: String,
    /// 信封发件人（规范化；空串表示 `<>`）。
    pub(super) reverse_path: String,
    /// 已在 RCPT 阶段接受、与本事务关联的本地收件人（账号名, 规范化地址）。
    pub(super) recipients: Vec<(String, String)>,
    pub(super) helo: Option<String>,
    pub(super) peer: Option<SocketAddr>,
    /// 实际回给对端的应答码与增强码（与实际线上字节一致）。
    pub(super) reply_code: u16,
    pub(super) enhanced: Option<String>,
    /// 被拒邮件本身是否已经是自动生成物（DSN/通知/自动回复）——用于防环。
    pub(super) auto_generated: bool,
}

/// 通知自身 `Message-ID` 的生成：与 `Received:` 的 id 同源（时间 + pid + 序号）。
pub(super) fn notification_id(now: OffsetDateTime, seq: u64) -> String {
    received::message_id(now, std::process::id(), seq)
}

/// 拒绝点上能拿到的“事务事实”（数据面）：由 `DeliveryHandler` 采集，通知层只负责渲染。
#[derive(Debug, Clone, Default)]
pub(super) struct TxFacts {
    /// 事务 ID（`Received:` 的 id；`MAIL`/`RCPT` 阶段可能还没有）。
    pub(super) id: String,
    /// 信封发件人（规范化；空串 = `<>`）。
    pub(super) reverse_path: String,
    /// 已接受的本地收件人（账号名, 规范化地址）。
    pub(super) recipients: Vec<(String, String)>,
    /// 被拒邮件本身是否已经是自动生成物（DSN/通知/自动回复）。
    pub(super) auto_generated: bool,
}

impl DeliveryService {
    /// 生成一条拒收通知：同步决策（微秒级）+ 后台投递，**不阻塞 SMTP 应答**。
    ///
    /// 未配置 `[notify]`（或 `enabled = false`）时是空操作：不建状态、不记指标、不读盘。
    pub(super) fn notify_rejection(
        &self,
        ctx: &SessionContext,
        stage: Stage,
        error: &SmtpError,
        facts: TxFacts,
    ) {
        // 先做最便宜的判断，不配置通知时零成本返回。
        let Some(state) = self.notify.clone() else {
            return;
        };
        let Some(reason) = NotifyReason::from_error(error) else {
            return;
        };
        let reply = error.reply();
        let conversation_id = if facts.id.is_empty() {
            // MAIL/RCPT 阶段还没有 Received 的 id：现场生成，并会写进通知相关日志行，
            // 因此正文里的 `journalctl ... | grep '<id>'` 依然能命中。
            self.next_message_id()
        } else {
            facts.id
        };
        let notice = RejectionNotice {
            reason,
            stage,
            conversation_id,
            reverse_path: facts.reverse_path,
            recipients: facts.recipients,
            helo: ctx.helo.clone(),
            peer: ctx.peer,
            reply_code: reply.code(),
            enhanced: reply.enhanced().map(|enhanced| enhanced.as_str()),
            auto_generated: facts.auto_generated,
        };
        let from = if notice.reverse_path.is_empty() {
            "<>".to_string()
        } else {
            notice.reverse_path.clone()
        };
        match state.plan(&notice, Instant::now()) {
            Ok(plan) => {
                tracing::info!(
                    event = "inbound_reject_notify",
                    id = %plan.notice.conversation_id,
                    stage = plan.notice.stage.key(),
                    reason = plan.notice.reason.key(),
                    peer = ?plan.notice.peer,
                    from = %from,
                    admin = plan.admin,
                    recipients = plan.notice.recipients.len(),
                    "入站拒收通知已排队（后台投递，不影响 SMTP 应答）"
                );
                if tokio::runtime::Handle::try_current().is_err() {
                    // 没有异步运行时（部分单元测试）：只保留指标与日志，不投递。
                    return;
                }
                let stores = Arc::clone(&self.stores);
                let users = Arc::clone(&self.users);
                let state = Arc::clone(&state);
                // JoinHandle 丢弃 = 后台执行；失败不外抛、不重试、不产生二次通知。
                drop(tokio::task::spawn_blocking(move || {
                    state.deliver(&stores, &users, plan);
                }));
            }
            Err(reason) => {
                tracing::debug!(
                    event = "inbound_reject_notify_suppressed",
                    id = %notice.conversation_id,
                    stage = notice.stage.key(),
                    reason = notice.reason.key(),
                    suppressed = reason.key(),
                    "入站拒收通知被抑制"
                );
            }
        }
    }

    /// 通知指标快照（`/metrics` 与测试断言）；未配置时全零。
    pub fn notify_metrics(&self) -> NotifyMetricsSnapshot {
        self.notify
            .as_ref()
            .map(|state| state.metrics_snapshot())
            .unwrap_or_default()
    }
}

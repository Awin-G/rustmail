//! SMTP 会话配置：端口角色、加密状态与各项上限。
//!
//! 同一监听器上的所有连接共享一个 `Arc<SessionConfig>`（memory-budget：禁止每连接 clone Config）。

use std::time::Duration;

/// 默认消息大小上限（50 MiB，RFC 1870 SIZE 广告值）。
pub const DEFAULT_MAX_MESSAGE_SIZE: u64 = 52_428_800;
/// 默认每事务收件人上限（RFC 5321 §4.5.3.1.8）。
pub const DEFAULT_MAX_RECIPIENTS: usize = 100;
/// 默认同一连接协议错误上限（smtp-core §2.6，站点策略）。
pub const DEFAULT_MAX_ERRORS: usize = 20;
/// 默认读超时（RFC 5321 §4.5.3.2.7：SHOULD ≥ 5 分钟）。
pub const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(300);
/// 默认同一连接总时长上限（smtp-core §5.1：3600 s，防长期占用）。
pub const DEFAULT_TOTAL_TIMEOUT: Duration = Duration::from_secs(3600);

/// 监听端口角色（决定 AUTH/认证要求，smtp-core §0.2）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortRole {
    /// 25：入站 MTA；默认不通告 AUTH、不强制认证。
    Mta,
    /// 587：提交（MSA）；MAIL 前必须 AUTH，AUTH 前必须 TLS。
    Submission,
    /// 465：隐式 TLS（TLS 已由上游/监听器终结）。
    Submissions,
}

impl PortRole {
    pub(crate) fn requires_auth_for_mail(self) -> bool {
        matches!(self, Self::Submission | Self::Submissions)
    }

    /// 是否入站 MTA 角色（25 端口）：SPF/DMARC 策略只在这里执行
    /// （`docs/protocol/mail-security.md` §0.3 的 587 说明）。
    pub(crate) fn is_inbound(self) -> bool {
        matches!(self, Self::Mta)
    }
}

/// 当前连接的加密状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsStatus {
    Plaintext,
    /// 本连接已完成 STARTTLS 握手。
    Active,
    /// 465 上游已终结 TLS（ADR-0001）。
    TerminatedUpstream,
}

impl TlsStatus {
    pub fn is_encrypted(self) -> bool {
        !matches!(self, Self::Plaintext)
    }
}

/// 会话级配置；同一监听器上的连接共享一个 `Arc<SessionConfig>`。
#[derive(Debug, Clone)]
pub struct SessionConfig {
    pub hostname: String,
    pub role: PortRole,
    pub tls: TlsStatus,
    /// 25 端口是否允许中继认证（smtp-core §0.2）。
    pub relay_auth: bool,
    /// 是否配置了 STARTTLS（M2 注入 TLS 升级器后置 true）。
    pub starttls_available: bool,
    pub max_message_size: u64,
    pub max_recipients: usize,
    pub max_errors: usize,
    pub read_timeout: Duration,
    /// 单条连接从 accept 到关闭的总时长上限（smtp-core §5.1，默认 3600 s）。
    ///
    /// 与 [`Self::read_timeout`]（单次 IO）不同：这是整条会话的硬期限，
    /// 到期后尽量写出 `421` 再关闭（见 [`crate::session::Session::run`]）。
    pub total_timeout: Duration,
}

impl SessionConfig {
    pub fn new(hostname: impl Into<String>, role: PortRole) -> Self {
        Self {
            hostname: hostname.into(),
            role,
            tls: TlsStatus::Plaintext,
            relay_auth: false,
            starttls_available: false,
            max_message_size: DEFAULT_MAX_MESSAGE_SIZE,
            max_recipients: DEFAULT_MAX_RECIPIENTS,
            max_errors: DEFAULT_MAX_ERRORS,
            read_timeout: DEFAULT_READ_TIMEOUT,
            total_timeout: DEFAULT_TOTAL_TIMEOUT,
        }
    }

    pub fn with_tls(mut self, tls: TlsStatus) -> Self {
        self.tls = tls;
        self
    }

    pub fn with_starttls(mut self, available: bool) -> Self {
        self.starttls_available = available;
        self
    }

    pub fn with_total_timeout(mut self, timeout: Duration) -> Self {
        self.total_timeout = timeout;
        self
    }

    /// 当前条件下是否在 EHLO 中通告 STARTTLS（RFC 3207 §4.2）。
    pub fn starttls_offered(&self) -> bool {
        !self.tls.is_encrypted() && self.role != PortRole::Submissions && self.starttls_available
    }

    /// 当前条件下是否在 EHLO 中通告 AUTH（RFC 4954 §6：缺加密不通告）。
    pub fn auth_offered(&self) -> bool {
        if !self.tls.is_encrypted() {
            return false;
        }
        match self.role {
            PortRole::Mta => self.relay_auth,
            PortRole::Submission | PortRole::Submissions => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_config_capabilities_follow_tls_and_role() {
        let mta = SessionConfig::new("mail.example.test", PortRole::Mta);
        assert!(!mta.auth_offered());
        assert!(!mta.starttls_offered());

        let mut submission =
            SessionConfig::new("mail.example.test", PortRole::Submission).with_starttls(true);
        assert!(submission.starttls_offered());
        assert!(!submission.auth_offered());

        submission.tls = TlsStatus::Active;
        assert!(!submission.starttls_offered());
        assert!(submission.auth_offered());

        let submissions = SessionConfig::new("mail.example.test", PortRole::Submissions)
            .with_tls(TlsStatus::TerminatedUpstream)
            .with_starttls(true);
        assert!(!submissions.starttls_offered());
        assert!(submissions.auth_offered());
    }
}

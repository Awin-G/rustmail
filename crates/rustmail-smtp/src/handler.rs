//! 协议层与业务层的边界：回调 trait 与会话上下文。
//!
//! M1 只定义接口；M2 在此实现投递、spool、DKIM/SPF/DMARC 与认证后端。

use std::net::SocketAddr;

use async_trait::async_trait;

use crate::config::{PortRole, TlsStatus};
use crate::error::SmtpError;
use crate::protocol::{AuthMechanism, MailParams, MailPath, Mailbox, RcptParams};

pub(crate) fn parse_plain_credentials(response: &[u8]) -> Result<AuthCredentials, SmtpError> {
    let fields: Vec<&[u8]> = response.split(|&b| b == 0).collect();
    if fields.len() != 3 {
        return Err(SmtpError::InvalidCredentials);
    }
    let authzid =
        String::from_utf8(fields[0].to_vec()).map_err(|_| SmtpError::InvalidCredentials)?;
    let authcid =
        String::from_utf8(fields[1].to_vec()).map_err(|_| SmtpError::InvalidCredentials)?;
    let password =
        String::from_utf8(fields[2].to_vec()).map_err(|_| SmtpError::InvalidCredentials)?;
    if authcid.is_empty() {
        return Err(SmtpError::InvalidCredentials);
    }
    Ok(AuthCredentials::Plain {
        authzid: (!authzid.is_empty()).then_some(authzid),
        authcid,
        password,
    })
}

pub(crate) fn login_credentials(
    username: Vec<u8>,
    password: Vec<u8>,
) -> Result<AuthCredentials, SmtpError> {
    let username = String::from_utf8(username).map_err(|_| SmtpError::InvalidCredentials)?;
    let password = String::from_utf8(password).map_err(|_| SmtpError::InvalidCredentials)?;
    if username.is_empty() {
        return Err(SmtpError::InvalidCredentials);
    }
    Ok(AuthCredentials::Login { username, password })
}

/// 认证成功后的身份。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthIdentity {
    pub authcid: String,
    pub authzid: Option<String>,
}

/// 交给业务层校验的 AUTH 凭据（Base64/NUL 分隔解析已在协议层完成）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthCredentials {
    Plain {
        authzid: Option<String>,
        authcid: String,
        password: String,
    },
    Login {
        username: String,
        password: String,
    },
}

/// 已接受的事务收件人。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recipient {
    pub path: Mailbox,
    pub params: RcptParams,
}

/// 交给 `data_start` / `data_end` 的事务信封（只含协议层信息；不含消息正文）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    /// `None` = `MAIL FROM:<>`（退信专用，RFC 5321 §4.5.5）。
    pub reverse_path: Option<Mailbox>,
    pub recipients: Vec<Recipient>,
    pub mail_params: MailParams,
}

/// 每次业务回调拿到的只读会话上下文。
#[derive(Debug, Clone)]
pub struct SessionContext {
    /// 对端地址（SPF/DNSBL/限速需要；M2 通过 [`crate::Session::with_peer`] 注入）。
    pub peer: Option<SocketAddr>,
    pub hostname: String,
    pub role: PortRole,
    pub tls: TlsStatus,
    pub helo: Option<String>,
    pub authenticated: Option<AuthIdentity>,
}

/// 业务层接口：协议层只负责状态与应答，投递/存储/认证都通过这里注入（M2 实现）。
///
/// 默认实现接受一切，便于 M1 测试与后续分阶段接入。
#[async_trait]
pub trait SmtpHandler: Send {
    /// MAIL FROM 业务判定（SPF/DNSBL/策略等 M2 逻辑）。`Err` 会原样映射为应答。
    async fn mail_from(
        &mut self,
        _ctx: &SessionContext,
        _path: &MailPath,
        _params: &MailParams,
    ) -> Result<(), SmtpError> {
        Ok(())
    }

    /// RCPT TO 业务判定（本地域/中继权限/收件人存在性/配额）。
    async fn rcpt_to(
        &mut self,
        _ctx: &SessionContext,
        _path: &MailPath,
        _params: &RcptParams,
    ) -> Result<(), SmtpError> {
        Ok(())
    }

    /// 已回 354 之前调用，业务可准备 spool（返回错误则不进入 DATA）。
    async fn data_start(
        &mut self,
        _ctx: &SessionContext,
        _envelope: &Envelope,
    ) -> Result<(), SmtpError> {
        Ok(())
    }

    /// 流式正文块；`chunk` 已做 dot-unstuffing 且行尾规范为 CRLF（不含终止点）。
    async fn data_chunk(&mut self, _chunk: &[u8]) -> Result<(), SmtpError> {
        Ok(())
    }

    /// 正文接收完成；返回队列 ID（空串表示不携带 `queued as`）。
    async fn data_end(
        &mut self,
        _ctx: &SessionContext,
        _envelope: &Envelope,
    ) -> Result<String, SmtpError> {
        Ok(String::new())
    }

    /// 数据阶段失败/中断，业务必须丢弃已接收内容。
    async fn data_abort(&mut self) {}

    /// `DATA`/`BDAT` 阶段因协议层或业务层原因被拒（应答已入队）。
    ///
    /// 用途：入站拒收通知（`docs/architecture/notifications.md`）。实现**必须立即返回**：
    /// 只允许把工作投递到后台任务，绝不能在这里等 IO —— 否则会推迟已排队的应答。
    /// 默认实现什么都不做（不注入通知时零成本、行为与接入前一致）。
    async fn data_rejected(
        &mut self,
        _ctx: &SessionContext,
        _envelope: &Envelope,
        _error: &SmtpError,
    ) {
    }

    /// 清空当前事务（EHLO/RSET/事务结束后调用；不得清除认证与 TLS 状态）。
    async fn reset(&mut self) {}

    /// AUTH 凭据校验；默认 454（M1 未接认证后端）。
    async fn authenticate(
        &mut self,
        _ctx: &SessionContext,
        _mechanism: AuthMechanism,
        _credentials: AuthCredentials,
    ) -> Result<AuthIdentity, SmtpError> {
        Err(SmtpError::AuthTemporaryFailure)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_credentials_parse() {
        let credentials = parse_plain_credentials(b"\0alice\0secret").unwrap();
        assert_eq!(
            credentials,
            AuthCredentials::Plain {
                authzid: None,
                authcid: "alice".into(),
                password: "secret".into(),
            }
        );
        assert_eq!(
            parse_plain_credentials(b"admin\0alice\0secret").unwrap(),
            AuthCredentials::Plain {
                authzid: Some("admin".into()),
                authcid: "alice".into(),
                password: "secret".into(),
            }
        );
        assert!(parse_plain_credentials(b"alice").is_err());
        assert!(parse_plain_credentials(b"\0\0secret").is_err());
    }
}

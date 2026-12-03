//! 认证与 TLS 注入接口。
//!
//! 协议 crate 不持有用户库/口令哈希：二进制层实现 [`Authenticator`]（内部可做
//! argon2 校验，属于阻塞操作，由会话层放进 `spawn_blocking`），把
//! `Arc<dyn Authenticator>` 注入 [`crate::serve::ConnectionContext`]。
//!
//! 同理，`STARTTLS` 的握手实现在二进制层（`rustls`），协议层只依赖
//! [`TlsUpgrader`]：升级成功后会话层丢弃全部明文协商状态（`RFC 2595 §3.1`）。

use std::pin::Pin;

use crate::transport::PlainStream;

/// 一次认证尝试使用的机制。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMechanism {
    /// `LOGIN`（`RFC 3501 §6.2.3`）。
    Login,
    /// `AUTHENTICATE PLAIN`（`RFC 4616`）。
    Plain,
}

/// 认证输入（字节切片，不假设 UTF-8：客户端可能发非 UTF-8 凭据）。
#[derive(Debug, Clone, Copy)]
pub struct Credentials<'a> {
    pub mechanism: AuthMechanism,
    /// 授权身份（SASL `authzid`）；`LOGIN` 时为 `None`。
    pub authzid: Option<&'a [u8]>,
    pub user: &'a [u8],
    pub password: &'a [u8],
}

/// 认证成功后的身份（规范化的用户名，用于打开 `rustmail-store`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthIdentity {
    pub username: String,
}

/// 认证失败原因。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuthError {
    /// 凭据错误（含用户不存在：对外必须是同一个 `NO [AUTHENTICATIONFAILED]`）。
    #[error("credentials rejected")]
    Rejected,
    /// 凭据是**历史密码**（管理员改密后客户端仍在用旧密码）。
    ///
    /// 对外应答必须与 [`AuthError::Rejected`] **逐字节一致**
    /// （`NO [AUTHENTICATIONFAILED]`），区别只在本 crate 内部：
    /// 会话层打另一条日志（fail2ban 的认证失败规则不命中），
    /// 且后端已按"不计失败、不锁号"处理过账号状态。
    #[error("stale credentials rejected")]
    StalePassword,
    /// 认证后端暂时不可用（数据库/IO 错误）。
    #[error("authenticator unavailable: {0}")]
    Unavailable(String),
}

/// 用户认证后端。
///
/// 实现必须是 `Send + Sync`，且**会阻塞**（口令哈希）；会话层在
/// `tokio::task::spawn_blocking` 中调用，绝不占用 async worker 线程。
pub trait Authenticator: Send + Sync {
    fn authenticate(&self, credentials: Credentials<'_>) -> Result<AuthIdentity, AuthError>;
}

/// 握手失败。
#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("TLS handshake failed: {0}")]
    Handshake(String),
    #[error("TLS is not configured")]
    Unavailable,
}

/// `TLS` 升级结果（`Box` 化的 future，保持 [`TlsUpgrader`] object-safe）。
pub type TlsUpgradeFuture<'a> =
    Pin<Box<dyn std::future::Future<Output = Result<Box<dyn PlainStream>, TlsError>> + Send + 'a>>;

/// SASL `PLAIN` 的三段：`(authzid, authcid, passwd)`。
pub type PlainCredentialParts<'a> = (Option<&'a [u8]>, &'a [u8], &'a [u8]);

/// 把明文流转成 TLS 流的注入点（实现放二进制层，依赖 `tokio-rustls`）。
pub trait TlsUpgrader: Send + Sync {
    fn upgrade(&self, stream: Box<dyn PlainStream>) -> TlsUpgradeFuture<'_>;
}

/// 标准 base64 解码（`AUTHENTICATE` 的 SASL 应答用；带 `=` 填充）。
///
/// 只用于 SASL 数据，长度上限由调用方保证（≤ 8 KiB 命令头）。
pub fn decode_base64(input: &[u8]) -> Option<Vec<u8>> {
    let mut output = Vec::with_capacity(input.len() * 3 / 4 + 3);
    let mut bits: u32 = 0;
    let mut bit_count: u32 = 0;
    let mut padding = 0usize;
    for byte in input {
        let value = match byte {
            b'A'..=b'Z' => u32::from(byte - b'A'),
            b'a'..=b'z' => u32::from(byte - b'a') + 26,
            b'0'..=b'9' => u32::from(byte - b'0') + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => {
                padding += 1;
                continue;
            }
            _ => return None,
        };
        if padding > 0 {
            return None;
        }
        bits = (bits << 6) | value;
        bit_count += 6;
        if bit_count >= 8 {
            bit_count -= 8;
            output.push((bits >> bit_count) as u8);
        }
    }
    if padding > 2 {
        return None;
    }
    Some(output)
}

/// 解析 `AUTHENTICATE PLAIN` 的 `authzid NUL authcid NUL passwd`。
pub fn parse_plain_credentials(data: &[u8]) -> Option<PlainCredentialParts<'_>> {
    let mut parts = data.split(|byte| *byte == 0);
    let authzid = parts.next()?;
    let user = parts.next()?;
    let password = parts.next()?;
    if parts.next().is_some() || user.is_empty() {
        return None;
    }
    Some(((!authzid.is_empty()).then_some(authzid), user, password))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_decodes_padded_and_unpadded() {
        assert_eq!(decode_base64(b"").as_deref(), Some(&b""[..]));
        assert_eq!(decode_base64(b"Zm9v").as_deref(), Some(&b"foo"[..]));
        assert_eq!(decode_base64(b"Zm9vYg==").as_deref(), Some(&b"foob"[..]));
        assert_eq!(decode_base64(b"Zm9vYmE=").as_deref(), Some(&b"fooba"[..]));
        assert!(decode_base64(b"Zm9v!").is_none());
        assert!(decode_base64(b"Z=Zv").is_none());
    }

    #[test]
    fn plain_credentials_split_on_nul() {
        let (authzid, user, password) = parse_plain_credentials(b"\0alice\0secret").expect("合法");
        assert!(authzid.is_none());
        assert_eq!(user, b"alice");
        assert_eq!(password, b"secret");
        let (authzid, _user, _) = parse_plain_credentials(b"admin\0alice\0x").expect("合法");
        assert_eq!(authzid, Some(&b"admin"[..]));
        assert!(parse_plain_credentials(b"alice\0secret").is_none());
        assert!(parse_plain_credentials(b"\0\0x").is_none());
    }
}

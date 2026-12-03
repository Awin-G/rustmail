//! `LOGIN` / `AUTHENTICATE`（`RFC 3501 §6.2.2`、§6.2.3；`RFC 4616` PLAIN）。
//!
//! - 认证后端由二进制层注入（[`crate::auth::Authenticator`]），阻塞校验在
//!   `spawn_blocking` 里跑，不占 async worker；
//! - 失败统一 `NO [AUTHENTICATIONFAILED]`，不泄露"用户不存在/密码错误"
//!   （`imap-core.md` §7.7 S5），并加恒定延迟与失败计数；
//! - 失败次数达到上限 → `NO` + `* BYE` 断开（限速）。

use crate::ast::{Command, ParsedCommand};
use crate::auth::{
    AuthError, AuthIdentity, AuthMechanism, Credentials, decode_base64, parse_plain_credentials,
};
use crate::response::{BadReason, ImapError, NoReason};
use crate::session::{Outcome, Session, State, map_store_error};

impl Session {
    pub(crate) async fn cmd_login(
        &mut self,
        command: &ParsedCommand,
        tag: &[u8],
    ) -> Result<Outcome, ImapError> {
        if !self.tls_active && !self.config().allow_plaintext_login {
            return Err(ImapError::No(NoReason::Cannot(
                "LOGIN disabled on plaintext connection; use STARTTLS",
            )));
        }
        let Command::Login { user, password } = command.command() else {
            return Err(ImapError::Bad(BadReason::Protocol("not LOGIN")));
        };
        let user = self.astring_bytes(command, user);
        let password = self.astring_bytes(command, password);
        self.authenticate_with(
            tag,
            AuthMechanism::Login,
            None,
            &user,
            &password,
            "LOGIN completed",
        )
        .await
    }

    pub(crate) async fn cmd_authenticate(
        &mut self,
        command: &ParsedCommand,
        tag: &[u8],
    ) -> Result<Outcome, ImapError> {
        if !self.tls_active && !self.config().allow_plaintext_login {
            return Err(ImapError::No(NoReason::Cannot(
                "authentication disabled on plaintext connection; use STARTTLS",
            )));
        }
        let Command::Authenticate {
            mechanism,
            initial_response,
        } = command.command()
        else {
            return Err(ImapError::Bad(BadReason::Protocol("not AUTHENTICATE")));
        };
        let mechanism_bytes = self.astring_bytes(command, mechanism);
        if !mechanism_bytes.eq_ignore_ascii_case(b"PLAIN") {
            // RFC 3501 §6.2.2：机制不支持 → `NO`（不是 `BAD`）。
            return Err(ImapError::No(NoReason::Cannot(
                "unsupported SASL mechanism; only PLAIN is available",
            )));
        }
        let payload = match initial_response {
            Some(initial) => {
                let bytes = self.astring_bytes(command, initial);
                if bytes == b"=" {
                    Vec::new()
                } else {
                    decode_base64(&bytes).ok_or(ImapError::Bad(BadReason::Syntax(
                        "invalid base64 in SASL initial response",
                    )))?
                }
            }
            None => {
                self.io.put_str("+ \r\n");
                self.io
                    .flush()
                    .await
                    .map_err(|error| crate::session::fatal_io(error, "write SASL challenge"))?;
                let Some(line) = self.read_auth_line().await? else {
                    return Ok(Outcome::Close);
                };
                if line == b"*" {
                    // 客户端取消（RFC 3501 §6.2.2）→ `BAD`，留在 Not Authenticated。
                    return Err(ImapError::Bad(BadReason::Protocol(
                        "authentication cancelled by client",
                    )));
                }
                decode_base64(&line).ok_or(ImapError::Bad(BadReason::Syntax(
                    "invalid base64 in SASL response",
                )))?
            }
        };
        let Some((authzid, user, password)) = parse_plain_credentials(&payload) else {
            return Err(ImapError::Bad(BadReason::Syntax(
                "malformed PLAIN credentials",
            )));
        };
        self.authenticate_with(
            tag,
            AuthMechanism::Plain,
            authzid,
            user,
            password,
            "AUTHENTICATE completed",
        )
        .await
    }

    async fn authenticate_with(
        &mut self,
        tag: &[u8],
        mechanism: AuthMechanism,
        authzid: Option<&[u8]>,
        user: &[u8],
        password: &[u8],
        success_text: &'static str,
    ) -> Result<Outcome, ImapError> {
        if user.is_empty() {
            return self.auth_failure(tag).await;
        }
        let authenticator = self.authenticator.clone();
        let user_owned = user.to_vec();
        let password_owned = password.to_vec();
        let authzid_owned = authzid.map(<[u8]>::to_vec);
        let result = tokio::task::spawn_blocking(move || {
            authenticator.authenticate(Credentials {
                mechanism,
                authzid: authzid_owned.as_deref(),
                user: &user_owned,
                password: &password_owned,
            })
        })
        .await
        .map_err(|_| ImapError::No(NoReason::ServerBug("blocking task failed")))?;
        match result {
            Ok(identity) => self.login_success(tag, identity, success_text).await,
            Err(AuthError::Rejected) => self.auth_failure(tag).await,
            // 旧密码：应答与普通失败逐字节一致，只是日志 message 不同
            // （fail2ban 的 `IMAP 认证失败` 规则不会命中，客户端不会被封 IP）。
            Err(AuthError::StalePassword) => self.stale_password_failure(tag, user).await,
            Err(AuthError::Unavailable(error)) => {
                tracing::error!(error = %error, "认证后端不可用");
                Err(ImapError::No(NoReason::ServerBug(
                    "authenticator unavailable",
                )))
            }
        }
    }

    async fn login_success(
        &mut self,
        tag: &[u8],
        identity: AuthIdentity,
        success_text: &'static str,
    ) -> Result<Outcome, ImapError> {
        let registry = self.registry.clone();
        let username = identity.username.clone();
        let opened = tokio::task::spawn_blocking(move || registry.get(&username))
            .await
            .map_err(|_| ImapError::No(NoReason::ServerBug("blocking task failed")))?;
        let store = opened.map_err(map_store_error)?;
        self.user = Some(identity.username);
        self.store = Some(store);
        self.state = State::Authenticated;
        // 审计 B-1：认证后才放开大字面量（APPEND 外置落盘），认证前只允许
        // 很小的内联字面量（LOGIN 的用户名/口令）。
        self.framing.set_authenticated(true);
        self.auth_failures = 0;
        tracing::info!(
            peer = %self.peer,
            user = %self.user.as_deref().unwrap_or(""),
            "IMAP 认证成功"
        );
        self.finish_ok(tag, None, success_text).await
    }

    async fn auth_failure(&mut self, tag: &[u8]) -> Result<Outcome, ImapError> {
        self.finish_auth_failure(tag, None).await
    }

    /// 命中了历史密码（管理员改密后客户端还在用旧密码）。
    ///
    /// 线上应答与 [`Self::auth_failure`] **完全一致**；唯一的区别是日志
    /// message 换成 `IMAP 认证使用旧密码`，不匹配 fail2ban 的认证失败规则。
    /// 单连接失败计数仍然递增（防 argon2 暴力重试），账号级不计数由后端保证。
    async fn stale_password_failure(
        &mut self,
        tag: &[u8],
        user: &[u8],
    ) -> Result<Outcome, ImapError> {
        let user = String::from_utf8_lossy(user);
        self.finish_auth_failure(tag, Some(&user)).await
    }

    async fn finish_auth_failure(
        &mut self,
        tag: &[u8],
        stale_user: Option<&str>,
    ) -> Result<Outcome, ImapError> {
        self.auth_failures = self.auth_failures.saturating_add(1);
        let delay = self.config().auth_delay;
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        match stale_user {
            Some(user) => tracing::info!(
                event = "auth_stale_password",
                peer = %self.peer,
                user = %user,
                failures = self.auth_failures,
                "IMAP 认证使用旧密码"
            ),
            None => tracing::warn!(
                peer = %self.peer,
                failures = self.auth_failures,
                "IMAP 认证失败"
            ),
        }
        let reason = NoReason::AuthenticationFailed;
        let text = reason.text();
        self.put_tagged(tag, "NO", reason.code(), &text);
        if self.auth_failures >= self.config().max_auth_failures {
            self.put_bye("too many failed authentication attempts");
            self.io
                .flush()
                .await
                .map_err(|error| crate::session::fatal_io(error, "write auth failure"))?;
            self.state = State::Logout;
            return Ok(Outcome::Close);
        }
        self.io
            .flush()
            .await
            .map_err(|error| crate::session::fatal_io(error, "write auth failure"))?;
        Ok(Outcome::Continue)
    }
}

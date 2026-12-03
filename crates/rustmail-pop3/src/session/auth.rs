//! AUTHORIZATION 状态命令（`RFC 1939 §4`、`RFC 2595 §4`、`RFC 5034 §4`）。
//!
//! 从 `session.rs` 拆出只为满足"单文件 ≤ 900 行"；`impl Session` 的私有字段对
//! 子模块可见，因此这里直接操作用户名暂存、认证失败计数与 TLS 升级。
//!
//! 认证后端是 `rustmail-auth` 的同步 trait，调用一律进 `spawn_blocking`。

use std::io;
use std::sync::Arc;

use rustmail_auth::AuthOutcome;

use crate::error::{ParseError, SessionError};
use crate::maildrop::Maildrop;
use crate::protocol::{self, push_number};
use crate::session::{Outcome, Session, State};
use crate::transport::LineRead;

impl Session {
    // ------------------------------------------------------------- AUTHORIZATION

    pub(super) async fn cmd_user(&mut self, name: &[u8]) -> Result<Outcome, SessionError> {
        let name = std::str::from_utf8(name).map_err(|_| ParseError::InvalidUsername)?;
        self.pending_user = Some(name.to_string());
        self.io.put_status(true, None, "send PASS");
        self.io.flush().await?;
        Ok(Outcome::Continue)
    }

    pub(super) async fn cmd_pass(&mut self, password: &[u8]) -> Result<Outcome, SessionError> {
        // 失败时保留 USER 记录，客户端可以换口令重试 PASS（RFC 1939 §4 未禁止）；
        // 成功路径在 `complete_login` 里清空。
        let username = self
            .pending_user
            .clone()
            .ok_or(SessionError::NoPendingUser)?;
        let password = std::str::from_utf8(password)
            .map_err(|_| SessionError::AuthFailed)?
            .to_string();
        self.authenticate_credentials(username, password).await
    }

    pub(super) async fn cmd_auth(
        &mut self,
        mechanism: &[u8],
        initial: Option<&[u8]>,
    ) -> Result<Outcome, SessionError> {
        if !mechanism.eq_ignore_ascii_case(b"PLAIN") {
            return Err(SessionError::UnsupportedMechanism);
        }
        let payload = match initial {
            Some(initial) => protocol::decode_base64(initial).ok_or(ParseError::InvalidBase64)?,
            None => {
                self.io.put_str("+ \r\n");
                self.io.flush().await?;
                let line = self.read_auth_line().await?;
                if line == b"*" {
                    return Err(SessionError::AuthCancelled);
                }
                protocol::decode_base64(&line).ok_or(ParseError::InvalidBase64)?
            }
        };
        let (authzid, user, password) = protocol::parse_plain_credentials(&payload)
            .ok_or(ParseError::MalformedPlainCredentials)?;
        if let Some(authzid) = authzid
            && !authzid.eq_ignore_ascii_case(user)
        {
            // 不允许借他人身份（RFC 4616 §2 的 authzid 语义），直接按认证失败处理。
            return Err(SessionError::AuthFailed);
        }
        let user = std::str::from_utf8(user)
            .map_err(|_| SessionError::AuthFailed)?
            .to_string();
        let password = std::str::from_utf8(password)
            .map_err(|_| SessionError::AuthFailed)?
            .to_string();
        self.authenticate_credentials(user, password).await
    }

    /// 读一条 SASL 应答（`+ ` 挑战之后），不与命令循环混用。
    pub(super) async fn read_auth_line(&mut self) -> Result<Vec<u8>, SessionError> {
        let max_payload = self.config.max_line_bytes.saturating_sub(2);
        let timeout = self.config.idle_timeout;
        let read = self.io.read_line(max_payload);
        let line = tokio::select! {
            biased;
            () = self.shutdown.wait() => return Err(SessionError::ShuttingDown),
            result = tokio::time::timeout(timeout, read) => match result {
                Ok(Ok(line)) => line,
                Ok(Err(error)) => return Err(SessionError::Io(error)),
                Err(_) => return Err(SessionError::IdleTimeout),
            },
        };
        match line {
            LineRead::Line(line) => Ok(line),
            LineRead::TooLong => Err(ParseError::LineTooLong {
                actual: self.config.max_line_bytes + 1,
                limit: self.config.max_line_bytes,
            }
            .into()),
            LineRead::BareLf => Err(ParseError::BareLf.into()),
            LineRead::Eof => Err(SessionError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "客户端在 SASL 协商中关闭连接",
            ))),
        }
    }

    pub(super) async fn authenticate_credentials(
        &mut self,
        username: String,
        password: String,
    ) -> Result<Outcome, SessionError> {
        let authenticator = Arc::clone(&self.authenticator);
        let outcome =
            tokio::task::spawn_blocking(move || authenticator.authenticate(&username, &password))
                .await
                .map_err(|error| SessionError::AuthUnavailable(error.to_string()))?
                .map_err(|error| SessionError::AuthUnavailable(error.to_string()))?;
        match outcome {
            // 邮箱身份必须用认证后端返回的规范用户名：客户端可能用 `user@domain`
            // 登录，沿用原始输入会打开/创建 `user@domain` 错位 Maildir。
            AuthOutcome::Ok { username, .. } => self.complete_login(username).await,
            // 旧密码：线上应答与普通失败一致，只换日志 message（fail2ban 不匹配）。
            AuthOutcome::StalePassword => Err(SessionError::StalePassword),
            AuthOutcome::BadCredentials | AuthOutcome::Locked { .. } | AuthOutcome::Disabled => {
                Err(SessionError::AuthFailed)
            }
        }
    }

    /// 认证成功后：拿排他锁 → 打开 store → 建快照 → 进入 TRANSACTION。
    pub(super) async fn complete_login(
        &mut self,
        username: String,
    ) -> Result<Outcome, SessionError> {
        let Some(guard) = self.locks.acquire(&username) else {
            tracing::warn!(peer = %self.peer, user = %username, "POP3 maildrop 已被占用");
            return Err(SessionError::InUse);
        };
        let registry = Arc::clone(&self.registry);
        let max_entries = self.config.max_snapshot_entries;
        let open_user = username.clone();
        let opened = tokio::task::spawn_blocking(move || {
            let store = registry.get(&open_user)?;
            Maildrop::open(store, max_entries)
        })
        .await
        .map_err(|error| SessionError::AuthUnavailable(error.to_string()))??;
        let stats = opened.snapshot_stats();
        self.maildrop = Some(opened);
        self.lock = Some(guard);
        self.pending_user = None;
        self.auth_failures = 0;
        self.auth_window_start = None;
        self.state = State::Transaction;
        tracing::info!(
            peer = %self.peer,
            user = %username,
            messages = stats.messages,
            "POP3 认证成功，进入 TRANSACTION"
        );
        let mut text = format!("maildrop has {} messages (", stats.messages);
        push_number(&mut text, stats.total_size);
        text.push_str(" octets)");
        self.io.put_status(true, None, &text);
        self.io.flush().await?;
        Ok(Outcome::Continue)
    }

    pub(super) async fn cmd_stls(&mut self) -> Result<Outcome, SessionError> {
        if self.secure {
            return Err(SessionError::WrongState("STLS"));
        }
        let Some(upgrader) = self.tls_upgrader.clone() else {
            return Err(SessionError::TlsUnavailable);
        };
        self.io.put_status(true, None, "Begin TLS negotiation");
        self.io.flush().await?;
        let stream = self.io.take_stream().ok_or_else(|| {
            SessionError::Io(io::Error::new(io::ErrorKind::NotConnected, "连接流已取出"))
        })?;
        let upgraded = upgrader
            .upgrade(stream)
            .await
            .map_err(|error| SessionError::Io(io::Error::other(error.to_string())))?;
        self.io.replace_stream(upgraded);
        // TLS 后仍在 AUTHORIZATION（RFC 2595 §4）；明文阶段的 USER 记录清空。
        self.secure = true;
        self.pending_user = None;
        tracing::info!(peer = %self.peer, "POP3 STLS 握手完成");
        Ok(Outcome::Continue)
    }

    pub(super) async fn cmd_quit_authorization(&mut self) -> Result<Outcome, SessionError> {
        let text = format!("{} POP3 server signing off", self.config.server_name);
        self.io.put_status(true, None, &text);
        self.io.flush().await?;
        Ok(Outcome::Close)
    }
}

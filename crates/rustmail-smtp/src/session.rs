//! SMTP 服务端会话状态机（M1：协议层，不含投递/队列/TLS 实现）。
//!
//! 状态与允许命令表严格对应 `docs/protocol/smtp-core.md` §3：
//! `S1_GREETED → S2_EHLO/HELO → S5_MAIL_OPEN → S5_RCPT_OK → S6_DATA / S7_BDAT`。
//!
//! 设计要点：
//! - 协议交互与业务解耦：业务通过 [`crate::handler::SmtpHandler`] 回调；
//! - TLS 与认证后端通过 [`crate::wire::TlsUpgrader`] / handler 注入，M1 不实现；
//! - 配置用 `Arc<SessionConfig>` 共享，不为每条连接 clone；
//! - 读缓冲 4 KiB 起、按需增长到 64 KiB，空闲时缩回（memory-budget）。

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::{BufMut, BytesMut};
use tokio::sync::watch;

use crate::config::{PortRole, SessionConfig, TlsStatus};
use crate::error::{SessionError, SessionOutcome, SmtpError};
use crate::handler::{
    AuthCredentials, AuthIdentity, Envelope, Recipient, SessionContext, SmtpHandler,
    login_credentials, parse_plain_credentials,
};
use crate::protocol::{
    AuthMechanism, Command, MAX_COMMAND_LINE, MAX_DATA_LINE, MailParams, MailPath, RcptParams,
    decode_base64, parse_command,
};
use crate::reply::{EnhancedStatus, Reply, dot_unstuff_line};
use crate::wire::{
    AsyncStream, LineEnding, LineReader, TlsUpgradeError, TlsUpgrader, WireError, WireLine,
};

/// 应答缓冲上限；超过立即 flush（RFC 2920 §3.2(7)）。
pub const OUTPUT_BUFFER_MAX: usize = 64 * 1024;

/// STARTTLS 握手超时（smtp-core §5.1：60 s，超时直接 close，不再发 SMTP 应答）。
pub const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(60);

/// 会话状态机（对应 smtp-core §3.1 的 S1–S8）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    /// S1_GREETED：已发 220，未 HELO/EHLO。
    Greeted,
    /// S2_HELO：只有 RFC 821 能力。
    Helo,
    /// S2_EHLO：已协商扩展。
    Ehlo,
    /// S5_MAIL_OPEN：MAIL 已接受，尚无有效 RCPT。
    MailOpen,
    /// S5_RCPT_OK：至少 1 个有效 RCPT。
    Recipients,
    /// S6_DATA：已回 354，正在读正文。
    Data,
    /// S7_BDAT：已收到非 LAST 的 BDAT 块。
    Bdat,
}

struct Transaction {
    reverse_path: MailPath,
    mail_params: MailParams,
    recipients: Vec<Recipient>,
    rcpt_attempts: usize,
    bdat_started: bool,
    bdat_bytes: u64,
    bdat_discard: bool,
}

/// 一条 SMTP 服务端会话。
pub struct Session<H: SmtpHandler, U: TlsUpgrader> {
    config: Arc<SessionConfig>,
    handler: H,
    tls: U,
    io: LineReader,
    out: BytesMut,
    state: SessionState,
    helo_name: Option<String>,
    extended: bool,
    authenticated: Option<AuthIdentity>,
    tls_status: TlsStatus,
    transaction: Option<Transaction>,
    protocol_errors: usize,
    peer: Option<SocketAddr>,
    /// 关停信号：retain 时在**命令边界**发 `421 4.3.1` 并关闭（smtp-core §11.2）。
    shutdown: Option<watch::Receiver<bool>>,
}

impl<H: SmtpHandler, U: TlsUpgrader> Session<H, U> {
    /// 用一条已建立的连接创建会话。
    pub fn new<S>(stream: S, config: Arc<SessionConfig>, handler: H, tls: U) -> Self
    where
        S: AsyncStream + 'static,
    {
        let tls_status = config.tls;
        let read_timeout = config.read_timeout;
        Self {
            config,
            handler,
            tls,
            io: LineReader::new(Box::new(stream), read_timeout),
            out: BytesMut::new(),
            state: SessionState::Greeted,
            helo_name: None,
            extended: false,
            authenticated: None,
            tls_status,
            transaction: None,
            protocol_errors: 0,
            peer: None,
            shutdown: None,
        }
    }

    /// 注入对端地址（监听器 accept 后调用；SPF/DNSBL 等策略需要）。
    pub fn with_peer(mut self, peer: SocketAddr) -> Self {
        self.peer = Some(peer);
        self
    }

    /// 注入关停信号；触发后会话在**下一条命令边界**回 `421 4.3.1` 并关闭，
    /// 不会打断正在接收的 DATA（smtp-core §11.2：进行中的事务要么完成、要么不落盘）。
    pub fn with_shutdown(mut self, shutdown: watch::Receiver<bool>) -> Self {
        self.shutdown = Some(shutdown);
        self
    }

    /// 驱动会话直到 QUIT / 对端关闭 / 致命错误 / 总时限 / 关停信号。
    ///
    /// 总时限（[`SessionConfig::total_timeout`]）包住整个会话：到期后尽量写出
    /// `421 4.3.0` 再关闭，避免长期占用连接（smtp-core §5.1）。
    pub async fn run(mut self) -> Result<SessionOutcome, SessionError> {
        let deadline = tokio::time::Instant::now() + self.config.total_timeout;
        let timed = tokio::time::timeout_at(deadline, self.run_loop()).await;
        match timed {
            Ok(result) => result,
            Err(_elapsed) => {
                tracing::debug!(
                    hostname = %self.config.hostname,
                    role = ?self.config.role,
                    total_timeout = ?self.config.total_timeout,
                    "SMTP 会话超过总时限，回 421 后关闭"
                );
                self.queue_reply(SmtpError::ServiceUnavailable.reply());
                let _ = self.flush().await;
                Ok(SessionOutcome::Timeout)
            }
        }
    }

    async fn run_loop(&mut self) -> Result<SessionOutcome, SessionError> {
        tracing::debug!(
            hostname = %self.config.hostname,
            role = ?self.config.role,
            "SMTP 会话开始"
        );
        self.queue_reply(Reply::single(
            220,
            None,
            format!("{} ESMTP rustmail", self.config.hostname),
        ));
        self.flush().await?;

        loop {
            if self.out.len() >= OUTPUT_BUFFER_MAX
                || (!self.out.is_empty() && !self.io.has_complete_line())
            {
                self.flush().await?;
            }
            let line = match self.read_command().await {
                CommandRead::Shutdown => return self.finish_shutdown().await,
                CommandRead::Line(Ok(Some(line))) => line,
                CommandRead::Line(Ok(None)) => return Ok(SessionOutcome::PeerClosed),
                CommandRead::Line(Err(WireError::Timeout)) => return self.finish_timeout().await,
                CommandRead::Line(Err(WireError::UnexpectedEof)) => {
                    return Ok(SessionOutcome::PeerClosed);
                }
                CommandRead::Line(Err(err)) => return Err(SessionError::Wire(err)),
            };
            if line.overlong {
                if self.record_protocol_error(SmtpError::LineTooLong).await? {
                    return Ok(SessionOutcome::TooManyErrors);
                }
                continue;
            }
            let command = match parse_command(&line.payload) {
                Ok(command) => command,
                Err(err) if matches!(err, SmtpError::BdatChunkTooBig) => {
                    // smtp-core §10.4.11：无法安全同步，回 500 后 close。
                    self.queue_reply(err.reply());
                    self.flush().await?;
                    return Ok(SessionOutcome::Closed);
                }
                Err(err) => {
                    if self.record_protocol_error(err).await? {
                        return Ok(SessionOutcome::TooManyErrors);
                    }
                    continue;
                }
            };
            let immediate = force_flush(&command);
            let close = match self.dispatch(command).await {
                Ok(close) => close,
                Err(SessionError::Wire(WireError::Timeout)) => {
                    return self.finish_timeout().await;
                }
                Err(err) => return Err(err),
            };
            if close {
                self.flush().await?;
                return Ok(SessionOutcome::Quit);
            }
            if immediate || (!self.io.has_complete_line() && !self.out.is_empty()) {
                self.flush().await?;
            }
        }
    }

    /// 读下一条命令；同时监听关停信号（仅影响命令边界，不打断 DATA）。
    async fn read_command(&mut self) -> CommandRead {
        match self.shutdown.take() {
            None => CommandRead::Line(self.io.read_line(MAX_COMMAND_LINE).await),
            Some(mut shutdown) => {
                let selected = tokio::select! {
                    biased;
                    () = shutdown_requested(&mut shutdown) => None,
                    line = self.io.read_line(MAX_COMMAND_LINE) => Some(line),
                };
                self.shutdown = Some(shutdown);
                match selected {
                    None => CommandRead::Shutdown,
                    Some(line) => CommandRead::Line(line),
                }
            }
        }
    }

    async fn finish_shutdown(&mut self) -> Result<SessionOutcome, SessionError> {
        self.queue_reply(SmtpError::ShuttingDown.reply());
        let _ = self.flush().await;
        Ok(SessionOutcome::Shutdown)
    }

    async fn finish_timeout(&mut self) -> Result<SessionOutcome, SessionError> {
        self.queue_reply(SmtpError::ServiceUnavailable.reply());
        // 超时后尽力送出 421；写失败也按超时结束（RFC 5321 §4.5.3.2）。
        let _ = self.flush().await;
        Ok(SessionOutcome::Timeout)
    }

    /// 分发一条命令；`Ok(true)` 表示立即关闭连接（QUIT 或协议错误超限）。
    async fn dispatch(&mut self, command: Command) -> Result<bool, SessionError> {
        match command {
            Command::Ehlo(arg) => self.handle_helo(arg, true).await?,
            Command::Helo(arg) => self.handle_helo(arg, false).await?,
            Command::Mail { path, params } => self.handle_mail(path, params).await?,
            Command::Rcpt { path, params } => self.handle_rcpt(path, params).await?,
            Command::Data => self.handle_data_command().await?,
            Command::Bdat { size, last } => self.handle_bdat(size, last).await?,
            Command::Rset => self.handle_rset().await?,
            Command::Noop => {
                self.queue_reply(Reply::single(250, Some(EnhancedStatus::OK), "Ok"));
            }
            Command::Quit => {
                self.queue_reply(Reply::single(221, Some(EnhancedStatus::OK), "Bye"));
                return Ok(true);
            }
            Command::Vrfy(_) => {
                // RFC 5321 §3.5.3：恒 252，避免账号枚举。
                self.queue_reply(Reply::single(
                    252,
                    Some(EnhancedStatus::OK),
                    "Cannot VRFY user, but will accept message",
                ));
            }
            Command::Help(_) => self.handle_help(),
            Command::Auth { mechanism, initial } => self.handle_auth(mechanism, initial).await?,
            Command::StartTls => self.handle_starttls().await?,
        }
        Ok(false)
    }

    async fn handle_helo(&mut self, arg: String, extended: bool) -> Result<(), SessionError> {
        let hostname = self.config.hostname.clone();
        self.helo_name = Some(arg);
        self.extended = extended;
        self.state = if extended {
            SessionState::Ehlo
        } else {
            SessionState::Helo
        };
        self.transaction = None;
        self.handler.reset().await;
        if extended {
            let lines = self.capabilities();
            self.queue_reply(Reply::multiline(250, None, lines));
        } else {
            // RFC 2034 §4：对 HELO/EHLO 的应答不带增强码。
            self.queue_reply(Reply::single(250, None, hostname));
        }
        Ok(())
    }

    fn capabilities(&self) -> Vec<String> {
        let mut lines = Vec::with_capacity(12);
        lines.push(self.config.hostname.clone());
        lines.push("PIPELINING".to_string());
        lines.push(format!("SIZE {}", self.config.max_message_size));
        lines.push("8BITMIME".to_string());
        lines.push("SMTPUTF8".to_string());
        lines.push("CHUNKING".to_string());
        lines.push("ENHANCEDSTATUSCODES".to_string());
        lines.push("DSN".to_string());
        if self.starttls_offered() {
            lines.push("STARTTLS".to_string());
        }
        if self.auth_offered() {
            lines.push("AUTH PLAIN LOGIN".to_string());
        }
        lines.push("HELP".to_string());
        lines
    }

    async fn handle_mail(
        &mut self,
        path: MailPath,
        params: MailParams,
    ) -> Result<(), SessionError> {
        if !matches!(self.state, SessionState::Ehlo | SessionState::Helo) {
            self.queue_reply(SmtpError::BadSequence.reply());
            return Ok(());
        }
        if self.config.role.requires_auth_for_mail() && self.authenticated.is_none() {
            self.queue_reply(SmtpError::AuthRequired.reply());
            return Ok(());
        }
        if self.state == SessionState::Helo && !params.is_empty() {
            self.queue_reply(
                SmtpError::UnsupportedParameter("HELO 会话不支持 ESMTP 参数".into()).reply(),
            );
            return Ok(());
        }
        if let Some(size) = params.size
            && size > self.config.max_message_size
        {
            self.queue_reply(SmtpError::MessageTooBig.reply());
            return Ok(());
        }
        if path.requires_smtputf8() && !params.smtputf8 {
            self.queue_reply(SmtpError::SmtpUtf8RequiredMail.reply());
            return Ok(());
        }
        let ctx = self.context();
        if let Err(err) = self.handler.mail_from(&ctx, &path, &params).await {
            self.queue_reply(err.reply());
            return Ok(());
        }
        self.transaction = Some(Transaction {
            reverse_path: path,
            mail_params: params,
            recipients: Vec::new(),
            rcpt_attempts: 0,
            bdat_started: false,
            bdat_bytes: 0,
            bdat_discard: false,
        });
        self.state = SessionState::MailOpen;
        self.queue_reply(Reply::single(250, Some(EnhancedStatus::MAIL_OK), "Ok"));
        Ok(())
    }

    async fn handle_rcpt(
        &mut self,
        path: MailPath,
        params: RcptParams,
    ) -> Result<(), SessionError> {
        if !matches!(
            self.state,
            SessionState::MailOpen | SessionState::Recipients
        ) {
            self.queue_reply(SmtpError::BadSequence.reply());
            return Ok(());
        }
        let Some(mailbox) = path.as_mailbox().cloned() else {
            self.queue_reply(SmtpError::InvalidPath("前向路径不能为空").reply());
            return Ok(());
        };
        let smtputf8 = self
            .transaction
            .as_ref()
            .is_some_and(|tx| tx.mail_params.smtputf8);
        let count = self
            .transaction
            .as_ref()
            .map_or(0, |tx| tx.recipients.len());
        if count >= self.config.max_recipients {
            self.queue_reply(SmtpError::TooManyRecipients.reply());
            return Ok(());
        }
        if path.requires_smtputf8() && !smtputf8 {
            self.queue_reply(SmtpError::SmtpUtf8RequiredRcpt.reply());
            return Ok(());
        }
        let ctx = self.context();
        let result = self.handler.rcpt_to(&ctx, &path, &params).await;
        if let Some(tx) = &mut self.transaction {
            tx.rcpt_attempts += 1;
            if result.is_ok() {
                tx.recipients.push(Recipient {
                    path: mailbox,
                    params,
                });
            }
        }
        match result {
            Ok(()) => {
                self.state = SessionState::Recipients;
                self.queue_reply(Reply::single(250, Some(EnhancedStatus::RCPT_OK), "Ok"));
            }
            Err(err) => self.queue_reply(err.reply()),
        }
        Ok(())
    }

    async fn handle_data_command(&mut self) -> Result<(), SessionError> {
        if self.state != SessionState::Recipients {
            // smtp-core §3.4：BDAT 之后 DATA 属于混用，回 503。
            let attempts = self.transaction.as_ref().map_or(0, |tx| tx.rcpt_attempts);
            let error = if self.state != SessionState::Bdat && attempts > 0 {
                // smtp-core §2.4.2：全部 RCPT 失败回 554。
                SmtpError::NoValidRecipients
            } else {
                SmtpError::BadSequence
            };
            self.queue_reply(error.reply());
            return Ok(());
        }
        let envelope = self.envelope();
        let ctx = self.context();
        if let Err(err) = self.handler.data_start(&ctx, &envelope).await {
            self.queue_reply(err.reply());
            return Ok(());
        }
        self.state = SessionState::Data;
        self.queue_reply(Reply::single(354, None, "End data with <CRLF>.<CRLF>"));
        // RFC 2920 §3.2(5)：DATA 的应答必须立即 flush，之后是原始数据流。
        self.flush().await?;
        self.read_data_body(envelope).await
    }

    async fn read_data_body(&mut self, envelope: Envelope) -> Result<(), SessionError> {
        let mut total = 0u64;
        let mut failure: Option<SmtpError> = None;
        loop {
            let line = match self.io.read_line(MAX_DATA_LINE + 1).await? {
                Some(line) => line,
                None => return Err(SessionError::Wire(WireError::UnexpectedEof)),
            };
            if line.overlong {
                self.note_data_failure(&mut failure, SmtpError::LineTooLong)
                    .await;
                continue;
            }
            // 结束判定只认严格的 `<CRLF>.<CRLF>`（RFC 5321 §4.1.1.4）。
            if line.ending == LineEnding::CrLf && line.payload.as_ref() == b"." {
                break;
            }
            // 裸 `<LF>.<LF>` 不结束事务，也不作为正文（smtp-core §1.1 容错决策）。
            if line.ending == LineEnding::Lf && line.payload.as_ref() == b"." {
                continue;
            }
            let payload = dot_unstuff_line(&line.payload);
            let counted = payload.len();
            if counted > MAX_DATA_LINE - 2 {
                self.note_data_failure(&mut failure, SmtpError::LineTooLong)
                    .await;
                continue;
            }
            total = total.saturating_add(counted as u64 + 2);
            if total > self.config.max_message_size {
                self.note_data_failure(&mut failure, SmtpError::MessageTooBig)
                    .await;
                continue;
            }
            if failure.is_none() {
                let mut chunk = BytesMut::with_capacity(payload.len() + 2);
                chunk.put_slice(payload);
                chunk.put_slice(b"\r\n");
                if let Err(err) = self.handler.data_chunk(&chunk).await {
                    failure = Some(err);
                    self.handler.data_abort().await;
                }
            }
        }

        let ctx = self.context();
        self.transaction = None;
        self.state = self.base_state();
        match failure {
            Some(err) => {
                self.queue_reply(err.reply());
                // 通知业务层“这封邮件在 DATA 阶段被拒了”；实现只允许后台投递，
                // 不得延迟已经入队的应答（见 `SmtpHandler::data_rejected`）。
                self.handler.data_rejected(&ctx, &envelope, &err).await;
            }
            None => match self.handler.data_end(&ctx, &envelope).await {
                Ok(queue_id) => self.reply_queued(queue_id),
                Err(err) => self.queue_reply(err.reply()),
            },
        }
        self.handler.reset().await;
        Ok(())
    }

    async fn note_data_failure(&mut self, failure: &mut Option<SmtpError>, error: SmtpError) {
        if failure.is_none() {
            *failure = Some(error);
            self.handler.data_abort().await;
        }
    }

    async fn handle_bdat(&mut self, size: u64, last: bool) -> Result<(), SessionError> {
        if !matches!(
            self.state,
            SessionState::MailOpen | SessionState::Recipients | SessionState::Bdat
        ) {
            // 无法安全同步：BDAT 后本应跟定长数据；这里仍按顺序消费掉再回 503。
            if self.transaction.is_some() {
                let _ = self.consume_bdat(size, false).await?;
            }
            self.queue_reply(SmtpError::BadSequence.reply());
            return Ok(());
        }
        if self.transaction.as_ref().is_some_and(|tx| tx.bdat_discard) {
            return self.discard_bdat(size, last).await;
        }
        if !self.transaction.as_ref().is_some_and(|tx| tx.bdat_started)
            && !self.start_bdat(size).await?
        {
            return Ok(());
        }
        let chunk_error = self.consume_bdat(size, true).await?;
        if let Some(err) = chunk_error {
            let envelope = self.envelope();
            let ctx = self.context();
            self.handler.data_abort().await;
            self.clear_transaction().await;
            self.queue_reply(err.reply());
            self.handler.data_rejected(&ctx, &envelope, &err).await;
            return Ok(());
        }
        if self.bdat_over_limit(size) {
            let envelope = self.envelope();
            let ctx = self.context();
            self.handler.data_abort().await;
            if let Some(tx) = &mut self.transaction {
                tx.bdat_discard = true;
            }
            let error = SmtpError::MessageTooBig;
            self.queue_reply(error.reply());
            if last {
                self.clear_transaction().await;
            }
            self.handler.data_rejected(&ctx, &envelope, &error).await;
            return Ok(());
        }
        self.finish_bdat(last).await
    }

    /// 事务首次 BDAT：调用 `data_start`；失败时仍要读完当前块再回错误。
    async fn start_bdat(&mut self, size: u64) -> Result<bool, SessionError> {
        let envelope = self.envelope();
        let ctx = self.context();
        if let Err(err) = self.handler.data_start(&ctx, &envelope).await {
            let _ = self.consume_bdat(size, false).await?;
            self.clear_transaction().await;
            self.queue_reply(err.reply());
            return Ok(false);
        }
        if let Some(tx) = &mut self.transaction {
            tx.bdat_started = true;
        }
        Ok(true)
    }

    /// 超限后进入丢弃模式：后续块的字节仍必须消费掉以保持同步。
    async fn discard_bdat(&mut self, size: u64, last: bool) -> Result<(), SessionError> {
        let _ = self.consume_bdat(size, false).await?;
        if last {
            self.clear_transaction().await;
        }
        self.queue_reply(SmtpError::MessageTooBig.reply());
        Ok(())
    }

    fn bdat_over_limit(&mut self, size: u64) -> bool {
        if let Some(tx) = &mut self.transaction {
            tx.bdat_bytes = tx.bdat_bytes.saturating_add(size);
            tx.bdat_bytes > self.config.max_message_size
        } else {
            false
        }
    }

    async fn finish_bdat(&mut self, last: bool) -> Result<(), SessionError> {
        if !last {
            self.state = SessionState::Bdat;
            self.queue_reply(Reply::single(
                250,
                Some(EnhancedStatus::OK),
                "Chunk received",
            ));
            return Ok(());
        }
        let envelope = self.envelope();
        let ctx = self.context();
        let result = self.handler.data_end(&ctx, &envelope).await;
        self.clear_transaction().await;
        match result {
            Ok(queue_id) => self.reply_queued(queue_id),
            Err(err) => self.queue_reply(err.reply()),
        }
        Ok(())
    }

    /// 读满一个 BDAT 块；`deliver = false` 时只消费不交给业务。
    async fn consume_bdat(
        &mut self,
        mut remaining: u64,
        deliver: bool,
    ) -> Result<Option<SmtpError>, SessionError> {
        let mut handler_error = None;
        let mut buffer = [0u8; 8192];
        while remaining > 0 {
            let want = remaining.min(buffer.len() as u64) as usize;
            let read = self.io.read_some(&mut buffer[..want]).await?;
            if read == 0 {
                return Err(SessionError::Wire(WireError::UnexpectedEof));
            }
            remaining -= read as u64;
            if deliver
                && handler_error.is_none()
                && let Err(err) = self.handler.data_chunk(&buffer[..read]).await
            {
                handler_error = Some(err);
            }
        }
        Ok(handler_error)
    }

    async fn handle_rset(&mut self) -> Result<(), SessionError> {
        self.clear_transaction().await;
        self.queue_reply(Reply::single(250, Some(EnhancedStatus::OK), "Ok"));
        Ok(())
    }

    fn handle_help(&mut self) {
        self.queue_reply(Reply::multiline(
            214,
            Some(EnhancedStatus::OK),
            [
                "rustmail SMTP command list",
                "EHLO HELO MAIL RCPT DATA BDAT RSET NOOP QUIT VRFY HELP AUTH STARTTLS",
                "See docs/protocol/smtp-core.md",
            ],
        ));
    }

    async fn handle_auth(
        &mut self,
        mechanism: AuthMechanism,
        initial: Option<Vec<u8>>,
    ) -> Result<(), SessionError> {
        if self.state != SessionState::Ehlo
            || self.transaction.is_some()
            || self.authenticated.is_some()
        {
            self.queue_reply(SmtpError::BadSequence.reply());
            return Ok(());
        }
        if !self.auth_offered() {
            // RFC 4954 §4 + smtp-core §10.6：未加密时机制不可用，回 504 而不是 538。
            self.queue_reply(SmtpError::AuthMechanismUnavailable.reply());
            return Ok(());
        }
        let Some(credentials) = self.collect_credentials(mechanism, initial).await? else {
            return Ok(());
        };
        let ctx = self.context();
        match self
            .handler
            .authenticate(&ctx, mechanism, credentials)
            .await
        {
            Ok(identity) => {
                self.authenticated = Some(identity);
                self.queue_reply(Reply::single(
                    235,
                    Some(EnhancedStatus::AUTH_OK),
                    "Authentication successful",
                ));
            }
            Err(err) => self.queue_reply(err.reply()),
        }
        Ok(())
    }

    async fn collect_credentials(
        &mut self,
        mechanism: AuthMechanism,
        initial: Option<Vec<u8>>,
    ) -> Result<Option<AuthCredentials>, SessionError> {
        match mechanism {
            AuthMechanism::Plain => {
                let Some(response) = self.auth_initial_or_challenge(initial, "").await? else {
                    return Ok(None);
                };
                match parse_plain_credentials(&response) {
                    Ok(credentials) => Ok(Some(credentials)),
                    Err(err) => {
                        self.queue_reply(err.reply());
                        Ok(None)
                    }
                }
            }
            AuthMechanism::Login => {
                let Some(username) = self
                    .auth_initial_or_challenge(initial, "VXNlcm5hbWU6")
                    .await?
                else {
                    return Ok(None);
                };
                let Some(password) = self.auth_challenge("UGFzc3dvcmQ6").await? else {
                    return Ok(None);
                };
                match login_credentials(username, password) {
                    Ok(credentials) => Ok(Some(credentials)),
                    Err(err) => {
                        self.queue_reply(err.reply());
                        Ok(None)
                    }
                }
            }
        }
    }

    /// 有初始应答则直接使用，否则发 334 挑战并读一行。
    async fn auth_initial_or_challenge(
        &mut self,
        initial: Option<Vec<u8>>,
        challenge: &str,
    ) -> Result<Option<Vec<u8>>, SessionError> {
        match initial {
            Some(response) => Ok(Some(response)),
            None => self.auth_challenge(challenge).await,
        }
    }

    async fn auth_challenge(&mut self, challenge: &str) -> Result<Option<Vec<u8>>, SessionError> {
        self.queue_reply(Reply::single(334, None, challenge));
        self.flush().await?;
        let line: WireLine = match self.io.read_line(MAX_COMMAND_LINE).await? {
            Some(line) => line,
            None => return Err(SessionError::Wire(WireError::UnexpectedEof)),
        };
        if line.overlong {
            self.queue_reply(SmtpError::AuthLineTooLong.reply());
            return Ok(None);
        }
        if line.payload.as_ref() == b"*" {
            self.queue_reply(Reply::single(
                501,
                Some(EnhancedStatus::SYNTAX),
                "Authentication cancelled",
            ));
            return Ok(None);
        }
        match std::str::from_utf8(&line.payload) {
            Ok(text) => match decode_base64(text) {
                Ok(decoded) => Ok(Some(decoded)),
                Err(err) => {
                    self.queue_reply(err.reply());
                    Ok(None)
                }
            },
            Err(_) => {
                self.queue_reply(SmtpError::InvalidBase64.reply());
                Ok(None)
            }
        }
    }

    async fn handle_starttls(&mut self) -> Result<(), SessionError> {
        if self.state != SessionState::Ehlo
            || self.tls_status.is_encrypted()
            || self.transaction.is_some()
        {
            self.queue_reply(SmtpError::BadSequence.reply());
            return Ok(());
        }
        if !self.starttls_offered() {
            self.queue_reply(SmtpError::StartTlsUnavailable.reply());
            return Ok(());
        }
        self.queue_reply(Reply::single(
            220,
            Some(EnhancedStatus::OK),
            "Ready to start TLS",
        ));
        self.flush().await?;
        let io = self.io.take_stream();
        // smtp-core §5.1：TLS 握手 60 s 超时后直接 close（已发 220，不能再发 SMTP 应答）。
        let upgraded = match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, self.tls.upgrade(io)).await
        {
            Ok(Ok(stream)) => stream,
            Ok(Err(err)) => return Err(SessionError::Tls(err)),
            Err(_elapsed) => {
                return Err(SessionError::Tls(TlsUpgradeError::new("TLS 握手超过 60 s")));
            }
        };
        self.io.replace_stream(upgraded);
        // RFC 3207 §4.2：丢弃所有明文阶段状态，回到 S1_GREETED（不重发 220）。
        self.tls_status = TlsStatus::Active;
        self.helo_name = None;
        self.extended = false;
        self.authenticated = None;
        self.transaction = None;
        self.state = SessionState::Greeted;
        self.handler.reset().await;
        Ok(())
    }

    async fn clear_transaction(&mut self) {
        self.transaction = None;
        self.state = self.base_state();
        self.handler.reset().await;
    }

    /// 运行时（含 STARTTLS 后）是否通告 STARTTLS。
    fn starttls_offered(&self) -> bool {
        !self.tls_status.is_encrypted()
            && self.config.role != PortRole::Submissions
            && self.config.starttls_available
    }

    /// 运行时（含 STARTTLS 后）是否通告 AUTH。
    fn auth_offered(&self) -> bool {
        if !self.tls_status.is_encrypted() {
            return false;
        }
        match self.config.role {
            PortRole::Mta => self.config.relay_auth,
            PortRole::Submission | PortRole::Submissions => true,
        }
    }

    fn base_state(&self) -> SessionState {
        if self.helo_name.is_none() {
            SessionState::Greeted
        } else if self.extended {
            SessionState::Ehlo
        } else {
            SessionState::Helo
        }
    }

    fn context(&self) -> SessionContext {
        SessionContext {
            peer: self.peer,
            hostname: self.config.hostname.clone(),
            role: self.config.role,
            tls: self.tls_status,
            helo: self.helo_name.clone(),
            authenticated: self.authenticated.clone(),
        }
    }

    fn envelope(&self) -> Envelope {
        let transaction = self
            .transaction
            .as_ref()
            .expect("envelope 仅在事务开启时调用");
        Envelope {
            reverse_path: transaction.reverse_path.as_mailbox().cloned(),
            recipients: transaction.recipients.clone(),
            mail_params: transaction.mail_params.clone(),
        }
    }

    /// `250 2.0.0 Ok[ queued as <id>]`；队列 ID 由业务返回（M2）。
    fn reply_queued(&mut self, queue_id: String) {
        let text = if queue_id.is_empty() {
            "Ok".to_string()
        } else {
            format!("Ok: queued as {queue_id}")
        };
        self.queue_reply(Reply::single(250, Some(EnhancedStatus::OK), text));
    }

    fn queue_reply(&mut self, reply: Reply) {
        reply.encode_into(&mut self.out);
    }

    async fn flush(&mut self) -> Result<(), SessionError> {
        if self.out.is_empty() {
            return Ok(());
        }
        let data = self.out.split().freeze();
        self.io.write_all(&data).await?;
        self.io.flush().await?;
        Ok(())
    }

    /// 记录协议错误；达到上限时回 421 并要求调用方关闭连接。
    async fn record_protocol_error(&mut self, error: SmtpError) -> Result<bool, SessionError> {
        self.protocol_errors += 1;
        if self.protocol_errors >= self.config.max_errors {
            self.queue_reply(SmtpError::TooManyErrors.reply());
            self.flush().await?;
            return Ok(true);
        }
        self.queue_reply(error.reply());
        Ok(false)
    }
}

/// 命令读取结果：正常行 / 关停信号。
enum CommandRead {
    Line(Result<Option<WireLine>, WireError>),
    Shutdown,
}

/// 等待关停信号被置为 `true`；发送端先于本 future 释放时永久挂起
/// （关停信号不会再触发，不能误判为关停）。
async fn shutdown_requested(shutdown: &mut watch::Receiver<bool>) {
    loop {
        if *shutdown.borrow_and_update() {
            return;
        }
        if shutdown.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// 这些命令的应答不允许被 PIPELINING 缓冲（RFC 2920 §3.2(5)）。
fn force_flush(command: &Command) -> bool {
    matches!(
        command,
        Command::Ehlo(_)
            | Command::Helo(_)
            | Command::Noop
            | Command::Vrfy(_)
            | Command::Help(_)
            | Command::Data
            | Command::Auth { .. }
            | Command::StartTls
    )
}

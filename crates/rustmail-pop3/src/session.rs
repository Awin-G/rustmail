//! POP3 三状态机会话（`RFC 1939 §3/§4/§5/§6`、`RFC 2449`、`RFC 2595 §4`、`RFC 5034`）。
//!
//! # 状态机
//!
//! ```text
//! AUTHORIZATION ──USER/PASS 或 AUTH 成功──▶ TRANSACTION ──QUIT──▶ UPDATE ──▶ 关闭
//!       │                                                   
//!       ├──QUIT──▶ +OK 后关闭（**不进 UPDATE**，不删任何邮件）
//!       └──STLS──▶ 成功后仍在 AUTHORIZATION
//! ```
//!
//! 硬规则（`docs/protocol/pop3.md` §2.1）：
//! - **只有客户端主动 `QUIT` 才提交删除**；断线/超时/进程崩溃只释放锁（`Maildrop`
//!   的删除位图随会话丢弃），绝不删除任何邮件；
//! - 进入 TRANSACTION 前必须拿到 1/用户排他锁（第二个会话 `-ERR [IN-USE]`）并建立
//!   maildrop 快照；
//! - 错误状态下的命令统一 `-ERR`（不用 `BAD`/`NO`）；
//! - 认证失败同文本、可配置恒定延迟、连续失败超限断开（与 `rustmail-auth` 的
//!   账号级锁定共同构成限速，`docs/protocol/pop3.md` §5.1、§10）。
//!
//! # 阻塞调用
//!
//! `rustmail-auth` 与 `rustmail-store` 的同步 API 全部是阻塞的，本模块一律放进
//! `tokio::task::spawn_blocking`（`AGENTS.md` §3）；邮件正文用 64 KiB 块经有界
//! channel 流式写出，单连接内存与邮件大小无关。

mod auth;

use std::collections::HashSet;
use std::fs::File;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustmail_auth::Authenticator;
use rustmail_store::{Store, StoreError, StoreRegistry};
use tokio::sync::mpsc;

use crate::error::SessionError;
use crate::maildrop::{INBOX, Maildrop, StreamMode};
use crate::protocol::{self, Command, MAX_LINE_BYTES, ResponseCode, push_number};
use crate::transport::{Io, LineRead, PlainStream, TlsUpgrader};

/// 默认空闲超时（`RFC 1939 §3`：≥ 10 分钟；超时**不得**进入 UPDATE）。
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(10 * 60);
/// 认证失败后的默认恒定延迟（`docs/protocol/pop3.md` §5.1）。
pub const DEFAULT_AUTH_DELAY: Duration = Duration::from_millis(250);
/// 默认并发连接上限。
pub const DEFAULT_MAX_CONNECTIONS: usize = 1024;
/// 默认单 IP 并发连接上限（安全审计 M-2，与 `[limits] max_connections_per_ip` 一致）。
pub const DEFAULT_MAX_CONNECTIONS_PER_IP: usize = 64;
/// 会话快照默认上限（`docs/protocol/pop3.md` §10）。
pub const DEFAULT_MAX_SNAPSHOT_ENTRIES: usize = 500_000;
/// 认证失败计数窗口（与 `rustmail-auth` 的 10 分钟/5 次对齐）。
pub const AUTH_FAILURE_WINDOW: Duration = Duration::from_secs(10 * 60);

/// 连接级配置（与 IMAP 的 `[limits]` 同源，由二进制层构造）。
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// banner / `QUIT` 应答里的服务器名（不泄露版本号）。
    pub server_name: String,
    /// 认证失败后的恒定延迟；测试可置 0。
    pub auth_delay: Duration,
    /// 单连接允许的认证失败次数；达到后 `-ERR [AUTH]` 并断开。
    pub max_auth_failures: u32,
    /// 空闲超时（≥ 10 分钟；超时只关连接，不删除）。
    pub idle_timeout: Duration,
    /// 并发连接上限（[`crate::serve::Server`] 用信号量控制）。
    pub max_connections: usize,
    /// 单个来源 IP 的同时连接上限（[`crate::serve::PerIpLimiter`] 控制，安全审计 M-2）。
    ///
    /// 全局 `max_connections` 仍是硬上限；本项防止单个 IP 占满全部连接。默认 64。
    pub max_connections_per_ip: usize,
    /// maildrop 快照上限，超限 `-ERR [SYS/PERM]`。
    pub max_snapshot_entries: usize,
    /// 命令行长度上限（含 CRLF，`RFC 2449 §4` 要求 ≥ 255）。
    pub max_line_bytes: usize,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            server_name: "rustmail".to_string(),
            auth_delay: DEFAULT_AUTH_DELAY,
            max_auth_failures: 5,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            max_connections_per_ip: DEFAULT_MAX_CONNECTIONS_PER_IP,
            max_snapshot_entries: DEFAULT_MAX_SNAPSHOT_ENTRIES,
            max_line_bytes: MAX_LINE_BYTES,
        }
    }
}

/// 三状态机（`RFC 1939 §3`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Authorization,
    Transaction,
    Update,
}

/// 一条命令执行后的连接去向。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    Continue,
    Close,
}

/// 服务器关闭信号（`SIGTERM` 时由 [`crate::serve::Server`] 触发）。
///
/// 用 `watch` 而不是 `Notify`：多个会话同时 `wait()` 时都能被唤醒，
/// 且不存在"检查后到 await 前被触发"的丢信号窗口。
#[derive(Debug)]
pub struct Shutdown {
    sender: tokio::sync::watch::Sender<bool>,
    receiver: tokio::sync::watch::Receiver<bool>,
}

impl Shutdown {
    pub fn new() -> Self {
        let (sender, receiver) = tokio::sync::watch::channel(false);
        Self { sender, receiver }
    }

    /// 触发关闭：所有 `wait()` 立即返回。
    pub fn trigger(&self) {
        let _ = self.sender.send(true);
    }

    pub fn is_triggered(&self) -> bool {
        *self.receiver.borrow()
    }

    /// 等待关闭信号（已触发则立刻返回）。
    pub async fn wait(&self) {
        if self.is_triggered() {
            return;
        }
        let mut receiver = self.receiver.clone();
        let _ = receiver.changed().await;
    }
}

impl Default for Shutdown {
    fn default() -> Self {
        Self::new()
    }
}

/// 每用户 POP3 排他锁（`docs/protocol/pop3.md` §8.1：同一 maildrop 只允许一个会话）。
///
/// 进程内锁：跨进程的 `flock` 由二进制层多加一层（本 crate 只保证进程内语义）。
#[derive(Debug, Default)]
pub struct SessionLocks {
    inner: Mutex<HashSet<String>>,
}

impl SessionLocks {
    pub fn new() -> Self {
        Self::default()
    }

    /// 尝试为 `user` 拿排他锁；已被占用返回 `None`。
    pub fn acquire(self: &Arc<Self>, user: &str) -> Option<SessionLockGuard> {
        let mut locked = match self.inner.lock() {
            Ok(locked) => locked,
            Err(poisoned) => poisoned.into_inner(),
        };
        if !locked.insert(user.to_string()) {
            return None;
        }
        Some(SessionLockGuard {
            locks: Arc::clone(self),
            user: user.to_string(),
        })
    }

    /// 当前是否已被锁定（测试/指标用）。
    pub fn is_locked(&self, user: &str) -> bool {
        match self.inner.lock() {
            Ok(locked) => locked.contains(user),
            Err(poisoned) => poisoned.into_inner().contains(user),
        }
    }

    fn release(&self, user: &str) {
        let mut locked = match self.inner.lock() {
            Ok(locked) => locked,
            Err(poisoned) => poisoned.into_inner(),
        };
        locked.remove(user);
    }
}

/// 排他锁的 RAII 守卫：会话结束（含异常断开）时释放。
#[derive(Debug)]
pub struct SessionLockGuard {
    locks: Arc<SessionLocks>,
    user: String,
}

impl Drop for SessionLockGuard {
    fn drop(&mut self) {
        self.locks.release(&self.user);
    }
}

/// 一条 POP3 连接。
pub struct Session {
    config: Arc<ServerConfig>,
    io: Io,
    registry: Arc<StoreRegistry>,
    authenticator: Arc<dyn Authenticator>,
    tls_upgrader: Option<Arc<dyn TlsUpgrader>>,
    locks: Arc<SessionLocks>,
    shutdown: Arc<Shutdown>,
    peer: String,
    state: State,
    /// 连接已受 TLS 保护（隐式 TLS 或 `STLS` 成功）。
    secure: bool,
    pending_user: Option<String>,
    maildrop: Option<Maildrop>,
    /// 排他锁守卫；`QUIT` 与 Drop 都会释放。
    lock: Option<SessionLockGuard>,
    auth_failures: u32,
    auth_window_start: Option<Instant>,
}

impl Session {
    /// 构造会话（由 [`crate::serve::serve_connection`] 调用）。
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        stream: Box<dyn PlainStream>,
        config: Arc<ServerConfig>,
        registry: Arc<StoreRegistry>,
        authenticator: Arc<dyn Authenticator>,
        tls_upgrader: Option<Arc<dyn TlsUpgrader>>,
        locks: Arc<SessionLocks>,
        shutdown: Arc<Shutdown>,
        secure: bool,
        peer: String,
    ) -> Self {
        Self {
            config,
            io: Io::new(stream),
            registry,
            authenticator,
            tls_upgrader,
            locks,
            shutdown,
            peer,
            state: State::Authorization,
            secure,
            pending_user: None,
            maildrop: None,
            lock: None,
            auth_failures: 0,
            auth_window_start: None,
        }
    }

    /// 当前状态（测试/排障用）。
    pub fn state(&self) -> State {
        self.state
    }

    /// 会话主循环：发布 greeting → 逐条读命令 → 执行，直到关闭。
    pub async fn run(mut self) -> io::Result<()> {
        let greeting = format!("{} POP3 server ready", self.config.server_name);
        self.io.put_status(true, None, &greeting);
        self.io.flush().await?;
        loop {
            let line = match self.read_command().await {
                Ok(LineRead::Line(line)) => line,
                Ok(LineRead::TooLong) => {
                    self.reply_plain_error("command line too long").await?;
                    continue;
                }
                Ok(LineRead::BareLf) => {
                    self.reply_plain_error("commands must end with CRLF")
                        .await?;
                    continue;
                }
                Ok(LineRead::Eof) => break,
                Err(error) => {
                    self.log_read_error(&error);
                    let _ = self.reply_read_failure(&error).await;
                    break;
                }
            };
            match self.execute(&line).await {
                Ok(Outcome::Continue) => {}
                Ok(Outcome::Close) => break,
                Err(error) => match self.handle_error(error).await? {
                    Outcome::Continue => {}
                    Outcome::Close => break,
                },
            }
            self.io.shrink();
        }
        // 正常 QUIT 已在 UPDATE 里提交；其余路径只释放锁，绝不删除（P1）。
        let _ = self.io.flush().await;
        Ok(())
    }

    // ---------------------------------------------------------- 读 / 错误处理

    async fn read_command(&mut self) -> Result<LineRead, SessionError> {
        let max_payload = self.config.max_line_bytes.saturating_sub(2);
        let timeout = self.config.idle_timeout;
        let read = self.io.read_line(max_payload);
        tokio::select! {
            biased;
            () = self.shutdown.wait() => Err(SessionError::ShuttingDown),
            result = tokio::time::timeout(timeout, read) => match result {
                Ok(Ok(line)) => Ok(line),
                Ok(Err(error)) => Err(SessionError::Io(error)),
                Err(_) => Err(SessionError::IdleTimeout),
            },
        }
    }

    fn log_read_error(&self, error: &SessionError) {
        match error {
            SessionError::ShuttingDown => {
                tracing::info!(peer = %self.peer, "POP3 连接因服务器关闭而结束");
            }
            SessionError::IdleTimeout => {
                tracing::info!(
                    peer = %self.peer,
                    timeout = ?self.config.idle_timeout,
                    "POP3 连接空闲超时（不提交删除）"
                );
            }
            _ => tracing::debug!(peer = %self.peer, error = %error, "POP3 连接读取结束"),
        }
    }

    /// 读循环拿到致命错误时尽力回一条 `-ERR`（写失败就放弃）。
    async fn reply_read_failure(&mut self, error: &SessionError) -> io::Result<()> {
        let text = match error {
            SessionError::ShuttingDown => "server shutting down",
            SessionError::IdleTimeout => "idle timeout, closing connection",
            _ => return Ok(()),
        };
        self.io.put_status(false, None, text);
        self.io.flush().await
    }

    async fn reply_plain_error(&mut self, text: &str) -> io::Result<()> {
        self.io.put_status(false, None, text);
        self.io.flush().await
    }

    /// 把命令处理错误映射成应答；返回连接去向。写失败按致命错误上抛。
    async fn handle_error(&mut self, error: SessionError) -> io::Result<Outcome> {
        if error.is_fatal() {
            self.log_read_error(&error);
            return Ok(Outcome::Close);
        }
        if matches!(
            error,
            SessionError::AuthFailed | SessionError::StalePassword
        ) {
            let now = Instant::now();
            if self
                .auth_window_start
                .is_some_and(|start| now.duration_since(start) >= AUTH_FAILURE_WINDOW)
            {
                self.auth_failures = 0;
                self.auth_window_start = None;
            }
            if self.auth_window_start.is_none() {
                self.auth_window_start = Some(now);
            }
            self.auth_failures = self.auth_failures.saturating_add(1);
            if matches!(error, SessionError::StalePassword) {
                // 旧密码：fail2ban 只匹配 "POP3 认证失败"，这条不会导致封 IP。
                tracing::info!(
                    event = "auth_stale_password",
                    peer = %self.peer,
                    user = %self.pending_user.as_deref().unwrap_or(""),
                    failures = self.auth_failures,
                    "POP3 认证使用旧密码"
                );
            } else {
                tracing::warn!(
                    peer = %self.peer,
                    user = %self.pending_user.as_deref().unwrap_or(""),
                    failures = self.auth_failures,
                    "POP3 认证失败"
                );
            }
            if !self.config.auth_delay.is_zero() {
                tokio::time::sleep(self.config.auth_delay).await;
            }
            if self.auth_failures >= self.config.max_auth_failures {
                let text = SessionError::TooManyFailures
                    .response()
                    .map(|(_, text)| text)
                    .unwrap_or_default();
                self.io.put_status(false, Some(ResponseCode::Auth), &text);
                self.io.flush().await?;
                return Ok(Outcome::Close);
            }
            self.io
                .put_status(false, Some(ResponseCode::Auth), "authentication failed");
            self.io.flush().await?;
            return Ok(Outcome::Continue);
        }
        if let Some((code, text)) = error.response() {
            self.io.put_status(false, code, &text);
            self.io.flush().await?;
            return Ok(Outcome::Continue);
        }
        Ok(Outcome::Close)
    }

    // ------------------------------------------------------------- 命令分发

    async fn execute(&mut self, line: &[u8]) -> Result<Outcome, SessionError> {
        let command = protocol::parse_line(line)?;
        match self.state {
            State::Authorization => self.execute_authorization(command).await,
            State::Transaction => self.execute_transaction(command).await,
            State::Update => Err(SessionError::WrongState(command.name())),
        }
    }

    async fn execute_authorization(
        &mut self,
        command: Command<'_>,
    ) -> Result<Outcome, SessionError> {
        match command {
            Command::User(name) => self.cmd_user(name).await,
            Command::Pass(password) => self.cmd_pass(password).await,
            Command::Auth { mechanism, initial } => self.cmd_auth(mechanism, initial).await,
            Command::Capa => self.cmd_capa().await,
            Command::Stls => self.cmd_stls().await,
            Command::Quit => self.cmd_quit_authorization().await,
            other => Err(SessionError::WrongState(other.name())),
        }
    }

    async fn execute_transaction(&mut self, command: Command<'_>) -> Result<Outcome, SessionError> {
        match command {
            Command::Stat => self.cmd_stat().await,
            Command::List(number) => self.cmd_list(number).await,
            Command::Uidl(number) => self.cmd_uidl(number).await,
            Command::Retr(number) => self.cmd_retr(number).await,
            Command::Top { message, lines } => self.cmd_top(message, lines).await,
            Command::Dele(number) => self.cmd_dele(number).await,
            Command::Noop => self.cmd_noop().await,
            Command::Rset => self.cmd_rset().await,
            Command::Capa => self.cmd_capa().await,
            Command::Quit => self.cmd_quit_transaction().await,
            other => Err(SessionError::WrongState(other.name())),
        }
    }

    // ------------------------------------------------------------- TRANSACTION

    async fn cmd_stat(&mut self) -> Result<Outcome, SessionError> {
        let present = self.present_uids().await?;
        let stats = self.maildrop_stats(&present)?;
        let mut text = String::new();
        push_number(&mut text, u64::from(stats.messages));
        text.push(' ');
        push_number(&mut text, stats.total_size);
        self.io.put_status(true, None, &text);
        self.io.flush().await?;
        Ok(Outcome::Continue)
    }

    async fn cmd_list(&mut self, number: Option<u32>) -> Result<Outcome, SessionError> {
        match number {
            Some(number) => {
                let entry = self.entry_for_read(number)?;
                self.require_message(entry.uid).await?;
                let mut text = String::new();
                push_number(&mut text, u64::from(number));
                text.push(' ');
                push_number(&mut text, entry.size);
                self.io.put_status(true, None, &text);
            }
            None => {
                let present = self.present_uids().await?;
                let stats = self.maildrop_stats(&present)?;
                let mut head = String::new();
                push_number(&mut head, u64::from(stats.messages));
                head.push_str(" messages (");
                push_number(&mut head, stats.total_size);
                head.push_str(" octets)");
                self.io.put_status(true, None, &head);
                let Session { io, maildrop, .. } = self;
                let maildrop = maildrop.as_ref().ok_or(SessionError::WrongState("LIST"))?;
                for (index, entry) in maildrop.entries().iter().enumerate() {
                    if maildrop.is_deleted(entry.uid) || !present.contains(&entry.uid) {
                        continue;
                    }
                    io.put_u64(index as u64 + 1);
                    io.put_str(" ");
                    io.put_u64(entry.size);
                    io.put_crlf();
                    io.flush_if_large().await?;
                }
                self.io.put_multiline_end();
            }
        }
        self.io.flush().await?;
        Ok(Outcome::Continue)
    }

    async fn cmd_uidl(&mut self, number: Option<u32>) -> Result<Outcome, SessionError> {
        match number {
            Some(number) => {
                let entry = self.entry_for_read(number)?;
                self.require_message(entry.uid).await?;
                let uid_string = self
                    .maildrop
                    .as_ref()
                    .ok_or(SessionError::WrongState("UIDL"))?
                    .uid_string(entry.uid);
                let mut text = String::new();
                push_number(&mut text, u64::from(number));
                text.push(' ');
                text.push_str(&uid_string);
                self.io.put_status(true, None, &text);
            }
            None => {
                let present = self.present_uids().await?;
                self.io.put_status(true, None, "unique-id listing follows");
                let Session { io, maildrop, .. } = self;
                let maildrop = maildrop.as_ref().ok_or(SessionError::WrongState("UIDL"))?;
                for (index, entry) in maildrop.entries().iter().enumerate() {
                    if maildrop.is_deleted(entry.uid) || !present.contains(&entry.uid) {
                        continue;
                    }
                    io.put_u64(index as u64 + 1);
                    io.put_str(" ");
                    io.put_str(&maildrop.uid_string(entry.uid));
                    io.put_crlf();
                    io.flush_if_large().await?;
                }
                self.io.put_multiline_end();
            }
        }
        self.io.flush().await?;
        Ok(Outcome::Continue)
    }

    async fn cmd_retr(&mut self, number: u32) -> Result<Outcome, SessionError> {
        let entry = self.entry_for_read(number)?;
        let Some(file) = self.open_message(entry.uid).await? else {
            return Err(SessionError::NoSuchMessage);
        };
        let mut text = String::new();
        push_number(&mut text, entry.size);
        text.push_str(" octets");
        self.io.put_status(true, None, &text);
        self.io.flush().await?;
        self.stream_body(file, StreamMode::Full).await
    }

    async fn cmd_top(&mut self, number: u32, lines: u32) -> Result<Outcome, SessionError> {
        let entry = self.entry_for_read(number)?;
        let Some(file) = self.open_message(entry.uid).await? else {
            return Err(SessionError::NoSuchMessage);
        };
        self.io.put_status(true, None, "top of message follows");
        self.io.flush().await?;
        self.stream_body(file, StreamMode::Top(lines)).await
    }

    /// 把已打开的邮件文件流式写出（`RETR`/`TOP` 共用）。
    async fn stream_body(&mut self, file: File, mode: StreamMode) -> Result<Outcome, SessionError> {
        let (sender, mut receiver) = mpsc::channel::<Vec<u8>>(4);
        let handle = crate::maildrop::spawn_stream_file(file, mode, sender);
        let write_timeout = self.config.idle_timeout;
        while let Some(chunk) = receiver.recv().await {
            // 慢速客户端（读得比服务器写得慢）不能无限占用连接：每个块都要在
            // 空闲超时内写完；超时按致命错误关闭，且此时仍在 TRANSACTION，
            // 不做 UPDATE 提交（P1）。
            match tokio::time::timeout(write_timeout, self.io.write_chunk(&chunk)).await {
                Ok(result) => result?,
                Err(_) => return Err(SessionError::IdleTimeout),
            }
        }
        match handle.await {
            Ok(Ok(())) => Ok(Outcome::Continue),
            Ok(Err(error)) => Err(SessionError::Io(error)),
            Err(error) => Err(SessionError::Store(StoreError::Task(error.to_string()))),
        }
    }

    async fn cmd_dele(&mut self, number: u32) -> Result<Outcome, SessionError> {
        let uid = {
            let maildrop = self
                .maildrop
                .as_ref()
                .ok_or(SessionError::WrongState("DELE"))?;
            let entry = *maildrop.entry(number).ok_or(SessionError::NoSuchMessage)?;
            if maildrop.is_deleted(entry.uid) {
                return Err(SessionError::AlreadyDeleted);
            }
            entry.uid
        };
        self.require_message(uid).await?;
        if let Some(maildrop) = self.maildrop.as_mut() {
            maildrop.mark_deleted(uid);
        }
        let mut text = String::new();
        text.push_str("message ");
        push_number(&mut text, u64::from(number));
        text.push_str(" deleted");
        self.io.put_status(true, None, &text);
        self.io.flush().await?;
        Ok(Outcome::Continue)
    }

    async fn cmd_noop(&mut self) -> Result<Outcome, SessionError> {
        self.io.put_status(true, None, "OK");
        self.io.flush().await?;
        Ok(Outcome::Continue)
    }

    async fn cmd_rset(&mut self) -> Result<Outcome, SessionError> {
        if let Some(maildrop) = self.maildrop.as_mut() {
            maildrop.restore();
        }
        let present = self.present_uids().await?;
        let stats = self.maildrop_stats(&present)?;
        let mut text = String::new();
        text.push_str("maildrop has ");
        push_number(&mut text, u64::from(stats.messages));
        text.push_str(" messages (");
        push_number(&mut text, stats.total_size);
        text.push_str(" octets)");
        self.io.put_status(true, None, &text);
        self.io.flush().await?;
        Ok(Outcome::Continue)
    }

    /// `QUIT`（TRANSACTION）：进入 UPDATE，提交删除，释放锁，关闭。
    async fn cmd_quit_transaction(&mut self) -> Result<Outcome, SessionError> {
        self.state = State::Update;
        let (store, uids) = {
            let maildrop = self
                .maildrop
                .as_ref()
                .ok_or(SessionError::WrongState("QUIT"))?;
            (Arc::clone(maildrop.store()), maildrop.deleted_uids())
        };
        let result = if uids.is_empty() {
            Ok(0)
        } else {
            let committed = uids.len();
            match store_call(store, move |store| store.expunge(INBOX, &uids)).await {
                Ok(_modseq) => Ok(committed),
                Err(error) => Err(error),
            }
        };
        match result {
            Ok(committed) => {
                tracing::info!(
                    peer = %self.peer,
                    deleted = committed,
                    "POP3 UPDATE 提交删除完成"
                );
                let text = format!("{} POP3 server signing off", self.config.server_name);
                self.io.put_status(true, None, &text);
            }
            Err(error) => {
                tracing::error!(peer = %self.peer, error = %error, "POP3 UPDATE 删除失败（部分邮件未删除）");
                self.io
                    .put_status(false, None, "some deleted messages not removed");
            }
        }
        self.io.flush().await?;
        // 无论成败都释放排他锁（P7）。
        self.lock.take();
        Ok(Outcome::Close)
    }

    // ------------------------------------------------------------- CAPA

    async fn cmd_capa(&mut self) -> Result<Outcome, SessionError> {
        let capabilities = self.capabilities();
        self.io.put_status(true, None, "Capability list follows");
        for capability in capabilities {
            self.io.put_str(capability);
            self.io.put_crlf();
        }
        self.io.put_multiline_end();
        self.io.flush().await?;
        Ok(Outcome::Continue)
    }

    /// 能力串必须与实际行为一致（`RFC 2449 §5`、`docs/protocol/pop3.md` §5.12）。
    fn capabilities(&self) -> Vec<&'static str> {
        let mut capabilities = vec![
            "TOP",
            "USER",
            "UIDL",
            "RESP-CODES",
            "PIPELINING",
            "IMPLEMENTATION rustmail",
        ];
        if self.state == State::Authorization {
            capabilities.push("SASL PLAIN");
            if !self.secure && self.tls_upgrader.is_some() {
                capabilities.push("STLS");
            }
        }
        capabilities
    }

    // ------------------------------------------------------------- 内部帮助

    fn maildrop_stats(
        &self,
        present: &HashSet<u32>,
    ) -> Result<crate::maildrop::MaildropStats, SessionError> {
        self.maildrop
            .as_ref()
            .map(|maildrop| maildrop.stats(present))
            .ok_or(SessionError::WrongState("STAT"))
    }

    /// 编号 → 快照条目；越界或已标记删除都按 `-ERR no such message`。
    fn entry_for_read(&self, number: u32) -> Result<crate::maildrop::SnapshotEntry, SessionError> {
        let maildrop = self
            .maildrop
            .as_ref()
            .ok_or(SessionError::WrongState("TRANSACTION"))?;
        let entry = *maildrop.entry(number).ok_or(SessionError::NoSuchMessage)?;
        if maildrop.is_deleted(entry.uid) {
            return Err(SessionError::NoSuchMessage);
        }
        Ok(entry)
    }

    /// 单封邮件是否仍在索引里（外部 IMAP 删除后立即 `-ERR`；只查一行，不拉全表）。
    async fn require_message(&self, uid: u32) -> Result<(), SessionError> {
        let maildrop = self
            .maildrop
            .as_ref()
            .ok_or(SessionError::WrongState("TRANSACTION"))?;
        let store = Arc::clone(maildrop.store());
        let mailbox_id = maildrop.mailbox_id();
        let exists = store_call(store, move |store| {
            let exists = store.index().message(mailbox_id, uid)?.is_some();
            Ok(exists)
        })
        .await?;
        if exists {
            Ok(())
        } else {
            Err(SessionError::NoSuchMessage)
        }
    }

    /// 当前索引里仍存在的 UID 集合（外部 IMAP 删除后立即生效，`STAT` 随之减少）。
    async fn present_uids(&self) -> Result<HashSet<u32>, SessionError> {
        let maildrop = self
            .maildrop
            .as_ref()
            .ok_or(SessionError::WrongState("STAT"))?;
        let store = Arc::clone(maildrop.store());
        let mailbox_id = maildrop.mailbox_id();
        let uids = store_call(store, move |store| store.index().uids(mailbox_id)).await?;
        Ok(uids.into_iter().collect())
    }

    /// 打开邮件文件；索引/文件都已不存在时返回 `None`（→ `-ERR no such message`）。
    async fn open_message(&self, uid: u32) -> Result<Option<File>, SessionError> {
        let maildrop = self
            .maildrop
            .as_ref()
            .ok_or(SessionError::WrongState("RETR"))?;
        let store = Arc::clone(maildrop.store());
        store_call(store, move |store| open_message_file(store, uid)).await
    }
}

/// 在阻塞线程里定位并打开邮件文件；文件消失按"不存在"处理。
fn open_message_file(store: &Store, uid: u32) -> Result<Option<File>, StoreError> {
    let Some(path) = store.message_path(INBOX, uid)? else {
        return Ok(None);
    };
    match File::open(&path) {
        Ok(file) => Ok(Some(file)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(StoreError::io(path, error)),
    }
}

/// 在阻塞线程池里执行一次 store 调用（`rustmail-store` 全部是阻塞 API）。
async fn store_call<T, F>(store: Arc<Store>, f: F) -> Result<T, SessionError>
where
    F: FnOnce(&Store) -> Result<T, StoreError> + Send + 'static,
    T: Send + 'static,
{
    match tokio::task::spawn_blocking(move || f(&store)).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => Err(SessionError::Store(error)),
        Err(error) => Err(SessionError::Store(StoreError::Task(error.to_string()))),
    }
}

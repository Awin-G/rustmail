//! 出站 SMTP 客户端（`docs/protocol/smtp-extensions.md` §8.2、§8.3，`docs/protocol/smtp-core.md` §5.2）。
//!
//! 能力：
//! - 机会式 STARTTLS；MTA-STS `enforce` 时强制 TLS、**禁止任何降级**；
//! - 证书链与主机名由 rustls 强制校验（不提供关闭开关，`queue.md` §5）；
//! - `EHLO` 能力协商（`SIZE`/`8BITMIME`/`STARTTLS`/`CHUNKING`），`HELO` 回退；
//! - `MAIL`/`RCPT` 部分收件人成功/失败分开返回；
//! - `DATA`（点透明）与 `BDAT`（RFC 3030）**流式**发送：固定 64 KiB 读缓冲，
//!   内存占用与邮件大小无关（`AGENTS.md` §4）；
//! - 错误分类：4xx → deferred，5xx → failed，网络错误 → deferred 并带原因。
//!
//! 超时默认值取 `docs/protocol/smtp-core.md` §5.2 的“本项目取值”，连接超时取
//! `smtp-extensions.md` §8.2 的 10 s（文档间取更严格且可配置）。

use std::io;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use super::tls;
use crate::wire::BoxStream;

/// 出站读缓冲（命令/应答阶段）。
pub const READ_BUFFER: usize = 8 * 1024;
/// DATA/BDAT 流式发送的读块大小。
pub const DATA_CHUNK: usize = 64 * 1024;
/// 单条应答行上限（RFC 5321 §4.5.3.1.5 要求至少接受 512，这里放宽到 2 KiB）。
pub const MAX_REPLY_LINE: usize = 2048;
/// 单次响应最多行数（防止恶意服务器用超长多行应答耗尽内存）。
pub const MAX_REPLY_LINES: usize = 64;
/// 单次响应的总字节预算（64 KiB）：与 [`crate::outbound::MAX_IN_FLIGHT_BUFFER`] 一致，
/// 保证每个在飞投递单元的应答缓冲有上界（行数上限 × 行长上限单独看会到 128 KiB）。
pub const MAX_REPLY_BYTES: usize = 64 * 1024;

/// 出站各阶段超时（`smtp-core.md` §5.2 客户端表）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timeouts {
    /// TCP 建连（`smtp-extensions.md` §8.2：10 s）。
    pub connect: Duration,
    /// 等初始 `220`。
    pub greeting: Duration,
    /// `EHLO`/`STARTTLS` 等命令应答。
    pub command: Duration,
    /// `DATA` 的 `354`。
    pub data_accept: Duration,
    /// 每块数据传输（BDAT 每块 / DATA 写入后等最终应答前的块进度）。
    pub data_block: Duration,
    /// `DATA`/`BDAT LAST` 之后等最终 `250`（RFC 5321 §4.5.3.2.6，**不得**缩短）。
    pub final_reply: Duration,
    /// 单次连接总时长。
    pub overall: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(10),
            greeting: Duration::from_secs(60),
            command: Duration::from_secs(120),
            data_accept: Duration::from_secs(60),
            data_block: Duration::from_secs(120),
            final_reply: Duration::from_secs(600),
            overall: Duration::from_secs(900),
        }
    }
}

/// 出站投递策略（`smtp-extensions.md` §8.3 的档 A / 档 B）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryPolicy {
    /// 机会式：优先 STARTTLS，失败可回退明文（记录 `tls_verify_failed`）。
    Opportunistic,
    /// MTA-STS `enforce`：必须 TLS，证书/握手失败即该候选不可达，**不得**回退。
    MtastsEnforce,
}

/// 本次投递实际达到的 TLS 状态（写入 meta 的 `tls_status`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsOutcome {
    Plaintext,
    TlsOk,
    /// 机会式 TLS 失败后回退明文（`queue.md` §5 的反面案例，必须记录原因）。
    TlsVerifyFailed,
    /// 对端拒绝 STARTTLS 后继续明文（`smtp-extensions.md` §8.3 档 A 的记录值）。
    PlaintextAfterTlsFailure,
}

impl TlsOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Plaintext => "plain",
            Self::TlsOk => "tls_ok",
            Self::TlsVerifyFailed => "tls_verify_failed",
            Self::PlaintextAfterTlsFailure => "plaintext_after_tls_failure",
        }
    }
}

/// 客户端配置（每个进程一份，`Arc` 共享）。
#[derive(Debug, Clone)]
pub struct ClientConfig {
    /// `EHLO` 使用的本机主机名。
    pub ehlo_name: String,
    /// 目标端口（生产 25；测试用假服务器端口）。
    pub port: u16,
    /// 对端通告 STARTTLS 时是否尝试升级（机会式）。
    pub opportunistic_tls: bool,
    pub timeouts: Timeouts,
    /// BDAT 分块大小（`smtp-extensions.md` §8.4 `bdat_chunk_size`，默认 1 MiB）。
    pub bdat_chunk_size: usize,
    /// rustls 配置（已经装配根证书；**总是**校验证书与主机名）。
    pub tls: Arc<rustls::ClientConfig>,
}

impl ClientConfig {
    pub fn new(ehlo_name: impl Into<String>, tls: Arc<rustls::ClientConfig>) -> Self {
        Self {
            ehlo_name: ehlo_name.into(),
            port: 25,
            opportunistic_tls: true,
            timeouts: Timeouts::default(),
            bdat_chunk_size: 1024 * 1024,
            tls,
        }
    }
}

/// 一次投递请求（一个目标域、一批收件人）。
#[derive(Debug, Clone)]
pub struct DeliveryRequest<'a> {
    /// MX 主机名（TLS SNI / 证书主机名校验用它）。
    pub mx_host: &'a str,
    /// 该 MX 的地址列表（按尝试顺序）。
    pub addrs: &'a [IpAddr],
    /// 信封发件人：`"<>"` 或 `"<a@b>"`（`queue.md` §2 的存储形式）。
    pub mail_from: &'a str,
    /// 信封收件人（不带尖括号的地址）。
    pub recipients: &'a [String],
    /// 正文文件（流式读取，不整封入内存）。
    pub message_path: &'a Path,
    /// 正文字节数（`MAIL SIZE=` 参数与对端 `SIZE` 比较）。
    pub message_size: u64,
    pub policy: DeliveryPolicy,
}

/// 单个收件人的失败结果（4xx → `temporary`，5xx → `permanent`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecipientFailure {
    pub recipient: String,
    pub code: u16,
    pub status: Option<String>,
    pub text: String,
}

impl RecipientFailure {
    /// 状态码（对端没给增强码时按应答码族取默认值）。
    pub fn status_or_default(&self) -> String {
        self.status.clone().unwrap_or_else(|| match self.code {
            400..=499 => "4.0.0".to_string(),
            _ => "5.0.0".to_string(),
        })
    }

    /// DSN 的 `Diagnostic-Code: smtp; ...` 文本。
    pub fn diagnostic(&self) -> String {
        format!("smtp; {} {}", self.code, self.text.trim())
    }
}

/// 一次投递的结果（部分收件人成功是合法状态）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryReport {
    pub remote_host: String,
    pub delivered: Vec<String>,
    pub temporary: Vec<RecipientFailure>,
    pub permanent: Vec<RecipientFailure>,
    pub tls: TlsOutcome,
    pub tls_failure_reason: Option<String>,
}

impl DeliveryReport {
    pub fn is_fully_delivered(&self) -> bool {
        self.temporary.is_empty() && self.permanent.is_empty() && !self.delivered.is_empty()
    }

    fn new(remote_host: &str) -> Self {
        Self {
            remote_host: remote_host.to_string(),
            delivered: Vec::new(),
            temporary: Vec::new(),
            permanent: Vec::new(),
            tls: TlsOutcome::Plaintext,
            tls_failure_reason: None,
        }
    }
}

/// 连接级错误（整个候选主机不可用；逐收件人的应答不在这里）。
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("连接 {host} 失败: {source}")]
    Connect {
        host: String,
        #[source]
        source: io::Error,
    },
    #[error("{phase} 阶段超时")]
    Timeout { phase: &'static str },
    #[error("对端问候异常: {code} {text}")]
    Greeting { code: u16, text: String },
    #[error("{phase} 命令被拒绝: {code} {text}")]
    ReplyRejected {
        phase: &'static str,
        code: u16,
        status: Option<String>,
        text: String,
    },
    /// TLS 不可用/被拒；`enforced` 为真时表示 MTA-STS enforce 下禁止降级。
    #[error("TLS 不可用（强制={enforced}）: {reason}")]
    Tls {
        enforced: bool,
        reason: String,
        failure_reason: &'static str,
    },
    /// 证书或主机名校验失败（机会式模式下 `deliver` 会改用明文重连一次）。
    #[error("TLS 证书/握手失败（强制={enforced}）: {reason}")]
    TlsHandshake {
        enforced: bool,
        reason: String,
        failure_reason: &'static str,
    },
    #[error("协议错误: {0}")]
    Protocol(String),
    #[error("I/O 错误: {0}")]
    Io(#[from] io::Error),
    #[error("消息含 8 位字节，但对端未通告 8BITMIME（RFC 6152 §3 禁止 7bit 降级）")]
    EightBitNotSupported,
    #[error("信封地址不合法: {0}")]
    InvalidEnvelope(String),
    #[error("所有地址都连接失败: {last}")]
    AllAddrsFailed { last: String },
}

impl ClientError {
    /// 该错误是否应按“临时失败”入队重试（网络/超时/4xx/TLS 策略）。
    pub fn is_temporary(&self) -> bool {
        !matches!(self, Self::EightBitNotSupported | Self::InvalidEnvelope(_))
    }

    /// RFC 3463 状态码（DSN / 队列记录用）。
    pub fn status(&self) -> &'static str {
        match self {
            Self::Connect { .. } | Self::Protocol(_) => "4.4.2",
            Self::Timeout { .. } | Self::Greeting { .. } => "4.4.1",
            Self::ReplyRejected { code, .. } => match code {
                400..=499 => "4.0.0",
                _ => "5.0.0",
            },
            Self::Tls { .. } | Self::TlsHandshake { .. } => "4.7.1",
            Self::Io(_) | Self::AllAddrsFailed { .. } => "4.4.2",
            Self::EightBitNotSupported => "5.6.3",
            Self::InvalidEnvelope(_) => "5.1.3",
        }
    }

    /// TLSRPT `result-type` 风格的原因（`mail-security.md` §5 的可报告事件）。
    pub fn failure_reason(&self) -> &'static str {
        match self {
            Self::Tls { failure_reason, .. } | Self::TlsHandshake { failure_reason, .. } => {
                failure_reason
            }
            Self::Connect { .. } => "connection-failure",
            Self::Timeout { .. } => "timeout",
            Self::Greeting { .. } => "greeting-failure",
            _ => "other",
        }
    }

    fn is_candidate_failure(&self) -> bool {
        !matches!(self, Self::EightBitNotSupported | Self::InvalidEnvelope(_))
    }
}

/// 出站 SMTP 客户端（无状态，可 `Arc` 共享）。
pub struct SmtpClient {
    config: Arc<ClientConfig>,
}

impl SmtpClient {
    pub fn new(config: Arc<ClientConfig>) -> Self {
        Self { config }
    }

    pub fn config(&self) -> &ClientConfig {
        &self.config
    }

    /// 依次尝试 `req.addrs` 投递；返回按收件人拆分的结果。
    ///
    /// 机会式模式下，TLS 证书/握手失败会**换新连接用明文重试一次**并标记
    /// `tls_verify_failed`（`smtp-extensions.md` §8.3 档 A）；enforce 模式下直接失败。
    pub async fn deliver(&self, req: &DeliveryRequest<'_>) -> Result<DeliveryReport, ClientError> {
        let enforce = req.policy == DeliveryPolicy::MtastsEnforce;
        let mut last_error: Option<ClientError> = None;
        for addr in req.addrs {
            let attempt = tokio::time::timeout(
                self.config.timeouts.overall,
                self.attempt(*addr, req, enforce, false),
            )
            .await
            .unwrap_or(Err(ClientError::Timeout { phase: "overall" }));
            match attempt {
                Ok(report) => return Ok(report),
                Err(err) => {
                    let retry_plaintext = !enforce
                        && matches!(
                            err,
                            ClientError::TlsHandshake {
                                enforced: false,
                                ..
                            } | ClientError::Tls {
                                enforced: false,
                                ..
                            }
                        );
                    if retry_plaintext {
                        let reason = err.to_string();
                        let fallback = tokio::time::timeout(
                            self.config.timeouts.overall,
                            self.attempt(*addr, req, enforce, true),
                        )
                        .await
                        .unwrap_or(Err(ClientError::Timeout { phase: "overall" }));
                        match fallback {
                            Ok(mut report) => {
                                if report.delivered.is_empty() {
                                    report.tls = TlsOutcome::Plaintext;
                                } else {
                                    report.tls = TlsOutcome::TlsVerifyFailed;
                                }
                                report.tls_failure_reason = Some(reason);
                                return Ok(report);
                            }
                            Err(fallback_err) => {
                                last_error = Some(fallback_err);
                                continue;
                            }
                        }
                    }
                    if err.is_candidate_failure() {
                        tracing::debug!(addr = %addr, error = %err, "候选地址投递失败，尝试下一个地址");
                        last_error = Some(err);
                        continue;
                    }
                    return Err(err);
                }
            }
        }
        Err(last_error.unwrap_or_else(|| ClientError::AllAddrsFailed {
            last: "没有可用地址".to_string(),
        }))
    }

    async fn attempt(
        &self,
        addr: IpAddr,
        req: &DeliveryRequest<'_>,
        enforce: bool,
        plaintext_only: bool,
    ) -> Result<DeliveryReport, ClientError> {
        let stream = self.connect(addr).await?;
        let mut reader = BufReader::with_capacity(READ_BUFFER, Box::new(stream) as BoxStream);
        let mut report = DeliveryReport::new(req.mx_host);

        let greeting = self.read_reply(&mut reader, "greeting", true).await?;
        if greeting.code != 220 {
            return Err(ClientError::Greeting {
                code: greeting.code,
                text: greeting.text,
            });
        }
        let mut caps = self.ehlo(&mut reader).await?;

        let use_tls = caps.starttls && (enforce || self.config.opportunistic_tls);
        if use_tls && !plaintext_only {
            let command = self
                .command(&mut reader, "STARTTLS\r\n", "STARTTLS")
                .await?;
            if command.code == 220 {
                match self.upgrade(reader, req.mx_host, enforce).await {
                    Ok(upgraded) => {
                        reader = upgraded;
                        report.tls = TlsOutcome::TlsOk;
                        // RFC 3207 §4.2：TLS 握手后必须丢弃旧 EHLO 知识并重新 EHLO。
                        caps = self.ehlo(&mut reader).await?;
                    }
                    Err(err) => {
                        if !enforce {
                            return Err(err);
                        }
                        return Err(err);
                    }
                }
            } else if enforce {
                return Err(ClientError::Tls {
                    enforced: true,
                    reason: format!("STARTTLS 被拒绝: {} {}", command.code, command.text),
                    failure_reason: "starttls-rejected",
                });
            } else {
                // 机会式：对端拒绝 STARTTLS，继续明文（不能第二次尝试同一候选 TLS）。
                tracing::debug!(
                    host = %req.mx_host,
                    code = command.code,
                    "对端拒绝 STARTTLS，机会式回退明文"
                );
                report.tls = TlsOutcome::PlaintextAfterTlsFailure;
                report.tls_failure_reason = Some(format!(
                    "starttls-rejected: {} {}",
                    command.code, command.text
                ));
            }
        } else if enforce {
            return Err(ClientError::Tls {
                enforced: true,
                reason: "对端未通告 STARTTLS".to_string(),
                failure_reason: "starttls-not-offered",
            });
        }

        if let Some(size_limit) = caps.size
            && req.message_size > size_limit
        {
            let failure = RecipientFailure {
                recipient: String::new(),
                code: 552,
                status: Some("5.3.4".to_string()),
                text: format!(
                    "message size {} exceeds SIZE {}",
                    req.message_size, size_limit
                ),
            };
            report.permanent = req
                .recipients
                .iter()
                .map(|recipient| RecipientFailure {
                    recipient: recipient.clone(),
                    ..failure.clone()
                })
                .collect();
            self.quit(reader).await;
            return Ok(report);
        }

        let mail_path = normalize_mail_path(req.mail_from)?;
        let mut mail = format!("MAIL FROM:{mail_path}");
        if caps.eight_bit_mime {
            mail.push_str(" BODY=8BITMIME");
        }
        mail.push_str(&format!(" SIZE={}", req.message_size));
        mail.push_str("\r\n");
        let mail_reply = self.command(&mut reader, &mail, "MAIL").await?;
        if !mail_reply.is_positive() {
            Self::fill_all(&mut report, mail_reply, req.recipients);
            self.quit(reader).await;
            return Ok(report);
        }

        let mut accepted: Vec<String> = Vec::with_capacity(req.recipients.len());
        for recipient in req.recipients {
            validate_address(recipient)?;
            let command = format!("RCPT TO:<{recipient}>\r\n");
            let reply = self.command(&mut reader, &command, "RCPT").await?;
            if reply.is_positive() {
                accepted.push(recipient.clone());
            } else if reply.is_temporary() {
                report.temporary.push(reply.to_failure(recipient));
            } else if reply.is_permanent() {
                report.permanent.push(reply.to_failure(recipient));
            } else {
                return Err(ClientError::Protocol(format!(
                    "RCPT 收到意外应答 {} {}",
                    reply.code, reply.text
                )));
            }
        }

        if accepted.is_empty() {
            self.quit(reader).await;
            return Ok(report);
        }

        let final_reply = if caps.chunking && self.config.bdat_chunk_size > 0 {
            self.send_bdat(&mut reader, req).await?
        } else {
            self.send_data(&mut reader, req, caps.eight_bit_mime)
                .await?
        };
        if final_reply.is_positive() {
            report.delivered = accepted;
        } else {
            for recipient in accepted {
                if final_reply.is_temporary() {
                    report.temporary.push(final_reply.to_failure(&recipient));
                } else {
                    report.permanent.push(final_reply.to_failure(&recipient));
                }
            }
        }
        self.quit(reader).await;
        Ok(report)
    }

    async fn connect(&self, addr: IpAddr) -> Result<TcpStream, ClientError> {
        let target = format!("{addr}:{}", self.config.port);
        match tokio::time::timeout(self.config.timeouts.connect, TcpStream::connect(&target)).await
        {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                Ok(stream)
            }
            Ok(Err(source)) => Err(ClientError::Connect {
                host: target,
                source,
            }),
            Err(_) => Err(ClientError::Timeout { phase: "connect" }),
        }
    }

    async fn ehlo(&self, reader: &mut BufReader<BoxStream>) -> Result<Capabilities, ClientError> {
        let command = format!("EHLO {}\r\n", self.config.ehlo_name);
        let reply = self.command(reader, &command, "EHLO").await?;
        if reply.is_positive() {
            return Ok(Capabilities::parse(&reply.lines));
        }
        if reply.is_permanent() {
            // RFC 5321 §4.1.1.1：EHLO 不支持时回退 HELO（随后按无扩展能力处理）。
            let command = format!("HELO {}\r\n", self.config.ehlo_name);
            let reply = self.command(reader, &command, "HELO").await?;
            if reply.is_positive() {
                return Ok(Capabilities::default());
            }
            return Err(ClientError::ReplyRejected {
                phase: "HELO",
                code: reply.code,
                status: reply.status,
                text: reply.text,
            });
        }
        Err(ClientError::ReplyRejected {
            phase: "EHLO",
            code: reply.code,
            status: reply.status,
            text: reply.text,
        })
    }

    async fn upgrade(
        &self,
        reader: BufReader<BoxStream>,
        host: &str,
        enforce: bool,
    ) -> Result<BufReader<BoxStream>, ClientError> {
        if !reader.buffer().is_empty() {
            return Err(ClientError::Protocol(
                "STARTTLS 前存在未读的明文数据（RFC 3207 §4 禁止）".to_string(),
            ));
        }
        let inner = reader.into_inner();
        let name = tls::server_name(host).map_err(|err| ClientError::TlsHandshake {
            enforced: enforce,
            reason: err.to_string(),
            failure_reason: "invalid-server-name",
        })?;
        let connector = tokio_rustls::TlsConnector::from(Arc::clone(&self.config.tls));
        match connector.connect(name, inner).await {
            Ok(stream) => Ok(BufReader::with_capacity(
                READ_BUFFER,
                Box::new(stream) as BoxStream,
            )),
            Err(err) => Err(ClientError::TlsHandshake {
                enforced: enforce,
                reason: format!("TLS 握手失败: {err}"),
                failure_reason: "starttls-or-cert-failure",
            }),
        }
    }

    async fn command(
        &self,
        reader: &mut BufReader<BoxStream>,
        command: &str,
        phase: &'static str,
    ) -> Result<SmtpReply, ClientError> {
        self.write_all(reader, command.as_bytes()).await?;
        self.read_reply(reader, phase, false).await
    }

    async fn write_all(
        &self,
        reader: &mut BufReader<BoxStream>,
        bytes: &[u8],
    ) -> Result<(), ClientError> {
        reader
            .get_mut()
            .write_all(bytes)
            .await
            .map_err(ClientError::Io)
    }

    async fn read_reply(
        &self,
        reader: &mut BufReader<BoxStream>,
        phase: &'static str,
        greeting: bool,
    ) -> Result<SmtpReply, ClientError> {
        let timeout = if greeting {
            self.config.timeouts.greeting
        } else {
            self.config.timeouts.command
        };
        match tokio::time::timeout(timeout, read_reply(reader)).await {
            Ok(result) => result,
            Err(_) => Err(ClientError::Timeout { phase }),
        }
    }

    /// `DATA` 流程：`354` → 流式点透明写入 → `.` → 最终应答。
    async fn send_data(
        &self,
        reader: &mut BufReader<BoxStream>,
        req: &DeliveryRequest<'_>,
        eight_bit_mime: bool,
    ) -> Result<SmtpReply, ClientError> {
        self.write_all(reader, b"DATA\r\n").await?;
        let reply = match tokio::time::timeout(self.config.timeouts.data_accept, read_reply(reader))
            .await
        {
            Ok(result) => result?,
            Err(_) => {
                return Err(ClientError::Timeout {
                    phase: "data-accept",
                });
            }
        };
        // RFC 5321 §4.1.1.4：DATA 的中间应答固定是 354，不能按 2xx 判定。
        if reply.code != 354 {
            return Ok(reply);
        }

        let mut file = tokio::fs::File::open(req.message_path)
            .await
            .map_err(ClientError::Io)?;
        let mut chunk = vec![0u8; DATA_CHUNK];
        let mut out = Vec::with_capacity(DATA_CHUNK + DATA_CHUNK / 16 + 4);
        let mut at_line_start = true;
        let mut last_byte = 0u8;
        let mut wrote_any = false;
        loop {
            let read = file.read(&mut chunk).await.map_err(ClientError::Io)?;
            if read == 0 {
                break;
            }
            if !eight_bit_mime && chunk[..read].iter().any(|&byte| byte >= 0x80) {
                // 不能静默做 7bit 降级：直接关闭连接（对端不会收到完整消息）。
                return Err(ClientError::EightBitNotSupported);
            }
            out.clear();
            for &byte in &chunk[..read] {
                if at_line_start && byte == b'.' {
                    out.push(b'.');
                }
                out.push(byte);
                at_line_start = byte == b'\n';
                last_byte = byte;
            }
            wrote_any = true;
            match tokio::time::timeout(
                self.config.timeouts.data_block,
                reader.get_mut().write_all(&out),
            )
            .await
            {
                Ok(result) => result.map_err(ClientError::Io)?,
                Err(_) => {
                    return Err(ClientError::Timeout {
                        phase: "data-block",
                    });
                }
            }
        }
        if wrote_any && last_byte != b'\n' {
            self.write_all(reader, b"\r\n").await?;
        }
        self.write_all(reader, b".\r\n").await?;
        match tokio::time::timeout(self.config.timeouts.final_reply, read_reply(reader)).await {
            Ok(result) => result,
            Err(_) => Err(ClientError::Timeout {
                phase: "final-reply",
            }),
        }
    }

    /// `BDAT` 流程（RFC 3030 §2）：每块 `BDAT n` + 裸字节 + 一个应答，末块 `LAST`。
    async fn send_bdat(
        &self,
        reader: &mut BufReader<BoxStream>,
        req: &DeliveryRequest<'_>,
    ) -> Result<SmtpReply, ClientError> {
        let chunk_size = self.config.bdat_chunk_size.max(1);
        let mut file = tokio::fs::File::open(req.message_path)
            .await
            .map_err(ClientError::Io)?;
        let mut read_buffer = vec![0u8; DATA_CHUNK.min(chunk_size)];
        let mut pending: Vec<u8> = Vec::with_capacity(chunk_size + DATA_CHUNK);
        loop {
            let read = file.read(&mut read_buffer).await.map_err(ClientError::Io)?;
            if read == 0 {
                let last = pending.len();
                let mut command = format!("BDAT {last} LAST\r\n").into_bytes();
                command.extend_from_slice(&pending);
                pending.clear();
                self.write_all(reader, &command).await?;
                return match tokio::time::timeout(
                    self.config.timeouts.final_reply,
                    read_reply(reader),
                )
                .await
                {
                    Ok(result) => result,
                    Err(_) => Err(ClientError::Timeout {
                        phase: "bdat-final",
                    }),
                };
            }
            pending.extend_from_slice(&read_buffer[..read]);
            while pending.len() >= chunk_size {
                let rest = pending.split_off(chunk_size);
                self.send_bdat_chunk(reader, &pending, false).await?;
                pending = rest;
            }
        }
    }

    async fn send_bdat_chunk(
        &self,
        reader: &mut BufReader<BoxStream>,
        chunk: &[u8],
        last: bool,
    ) -> Result<(), ClientError> {
        let mut command = if last {
            format!("BDAT {} LAST\r\n", chunk.len())
        } else {
            format!("BDAT {}\r\n", chunk.len())
        }
        .into_bytes();
        command.extend_from_slice(chunk);
        self.write_all(reader, &command).await?;
        match tokio::time::timeout(self.config.timeouts.data_block, read_reply(reader)).await {
            Ok(result) => {
                let reply = result?;
                if reply.is_positive() {
                    Ok(())
                } else {
                    Err(ClientError::Protocol(format!(
                        "BDAT 块被拒绝: {} {}",
                        reply.code, reply.text
                    )))
                }
            }
            Err(_) => Err(ClientError::Timeout {
                phase: "bdat-block",
            }),
        }
    }

    /// 尽力 `QUIT`（失败不影响投递结果）。
    async fn quit(&self, mut reader: BufReader<BoxStream>) {
        if self.write_all(&mut reader, b"QUIT\r\n").await.is_ok() {
            let _ = tokio::time::timeout(Duration::from_secs(5), read_reply(&mut reader)).await;
        }
    }

    fn fill_all(report: &mut DeliveryReport, reply: SmtpReply, recipients: &[String]) {
        for recipient in recipients {
            let failure = reply.to_failure(recipient);
            if reply.is_temporary() {
                report.temporary.push(failure);
            } else {
                report.permanent.push(failure);
            }
        }
    }
}

pub use super::smtp_wire::Capabilities;
use super::smtp_wire::{SmtpReply, read_reply};

/// 规范化 `MAIL FROM:` 的路径参数（`<>` 或 `<a@b>`）。
fn normalize_mail_path(mail_from: &str) -> Result<String, ClientError> {
    let trimmed = mail_from.trim();
    if trimmed.is_empty() || trimmed == "<>" {
        return Ok("<>".to_string());
    }
    let address = trimmed.trim_start_matches('<').trim_end_matches('>');
    validate_address(address)?;
    Ok(format!("<{address}>"))
}

/// 信封地址校验：不允许控制字符/空白/超长（外部输入不可信，`AGENTS.md` §3）。
fn validate_address(address: &str) -> Result<(), ClientError> {
    if address.is_empty()
        || address.len() > 256
        || address
            .bytes()
            .any(|byte| byte < 0x20 || byte == 0x7f || byte == b' ')
    {
        return Err(ClientError::InvalidEnvelope(format!("{address:?}")));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_paths_are_normalized_and_validated() {
        assert_eq!(normalize_mail_path("").unwrap(), "<>");
        assert_eq!(normalize_mail_path("<>").unwrap(), "<>");
        assert_eq!(
            normalize_mail_path("<alice@example.com>").unwrap(),
            "<alice@example.com>"
        );
        assert_eq!(
            normalize_mail_path("alice@example.com").unwrap(),
            "<alice@example.com>"
        );
        assert!(normalize_mail_path("<a\r\nRCPT TO:<evil@x>>").is_err());
        assert!(validate_address("a b@example.com").is_err());
        assert!(validate_address("").is_err());
    }

    #[test]
    fn client_errors_map_to_expected_status_and_temporariness() {
        let connect = ClientError::Connect {
            host: "mx:25".into(),
            source: io::Error::other("refused"),
        };
        assert!(connect.is_temporary());
        assert_eq!(connect.status(), "4.4.2");
        let eight_bit = ClientError::EightBitNotSupported;
        assert!(!eight_bit.is_temporary());
        assert_eq!(eight_bit.status(), "5.6.3");
        let tls = ClientError::Tls {
            enforced: true,
            reason: "no starttls".into(),
            failure_reason: "starttls-not-offered",
        };
        assert!(tls.is_temporary());
        assert_eq!(tls.failure_reason(), "starttls-not-offered");
    }
}

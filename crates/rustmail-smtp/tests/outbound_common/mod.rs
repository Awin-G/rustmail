//! 出站队列测试支撑：进程内假 MX 服务器（`TcpListener`）+ 假 DNS/MTA-STS/本域投递/时钟。
//!
//! 所有测试**不依赖外网**：MX 解析、TLS 证书、SMTP 对端全部进程内构造。
//! 假服务器按配置脚本应答，并记录收到的信封、正文与是否使用 STARTTLS/BDAT。

#![allow(dead_code)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use rustmail_smtp::outbound::tls::{TlsTrust, client_config as build_client_tls};
use rustmail_smtp::{
    BoxStream, ClientConfig, Clock, DnsResolver, LocalDelivery, LocalDeliveryError, MtaStsMode,
    MtaStsPolicy, MtaStsPolicyProvider, MxRecord, OutboundConfig, OutboundDeps, OutboundWorker,
    Timeouts,
};
use rustmail_store::{StoreOptions, StoreRegistry};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

// ---------------------------------------------------------------------------
// TLS 测试材料
// ---------------------------------------------------------------------------

/// 服务端 TLS 材料 + 客户端应信任的根。
pub struct TestTls {
    pub server: Arc<rustls::ServerConfig>,
    /// 客户端信任库（CA 证书）。
    pub trust_root: rustls::pki_types::CertificateDer<'static>,
}

/// 生成 CA + `localhost` 叶子证书（客户端把返回的 CA 当唯一信任根）。
pub fn issued_tls() -> TestTls {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let leaf_key = KeyPair::generate().unwrap();
    let leaf_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    let issuer = Issuer::from_params(&ca_params, &ca_key);
    let leaf = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

    let server = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![leaf.der().clone()],
        rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
    )
    .unwrap();
    TestTls {
        server: Arc::new(server),
        trust_root: ca_cert.der().clone(),
    }
}

/// 自签 `localhost` 证书（客户端**不**信任它，用来测试校验失败）。
pub fn untrusted_tls() -> Arc<rustls::ServerConfig> {
    use rcgen::{CertificateParams, KeyPair};
    let key = KeyPair::generate().unwrap();
    let params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    let cert = params.self_signed(&key).unwrap();
    Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
        .unwrap(),
    )
}

/// 客户端 TLS 配置：`trust` 为空时用 [`issued_tls`] 的 CA。
pub fn client_tls(trust: Option<&TestTls>) -> Arc<rustls::ClientConfig> {
    let root = match trust {
        Some(tls) => tls.trust_root.clone(),
        None => issued_tls().trust_root,
    };
    build_client_tls(TlsTrust::Only(vec![root])).unwrap()
}

// ---------------------------------------------------------------------------
// 假 MX 服务器
// ---------------------------------------------------------------------------

/// 假服务器行为脚本。
#[derive(Clone)]
pub struct FakeMxConfig {
    /// `EHLO` 通告的扩展行（不含首行欢迎语）。
    pub caps: Vec<String>,
    /// 收到 `STARTTLS` 时是否升级 TLS（`None` = 不通告 STARTTLS）。
    pub tls: Option<Arc<rustls::ServerConfig>>,
    /// 覆盖 `STARTTLS` 的应答（例如 `454`），用于测试回退/强制失败。
    pub starttls_reply: Option<(u16, String)>,
    /// 未 TLS 时拒绝 `MAIL`（`530 5.7.0`）。
    pub require_tls_for_mail: bool,
    /// 覆盖 `MAIL` 应答。
    pub mail_reply: Option<(u16, String)>,
    /// 按收件人覆盖 `RCPT` 应答；未命中用 250。
    pub rcpt_replies: HashMap<String, (u16, String)>,
    /// 默认 `RCPT` 应答（未命中映射时）。
    pub default_rcpt_reply: (u16, String),
    /// 覆盖 `DATA`/`BDAT LAST` 的最终应答。
    pub data_reply: Option<(u16, String)>,
    /// 收到 `DATA` 后不回应答直接断开。
    pub drop_after_data: bool,
    /// 问候前延迟（测试超时）。
    pub greeting_delay: Duration,
    /// 是否真的执行 `BDAT`（否则即使通告 CHUNKING 也回 502）。
    pub bdat: bool,
    /// 收到正文后、应答最终 `250` 之前的延迟（并发测试用它制造“连接同时打开”窗口）。
    pub data_delay: Duration,
}

impl Default for FakeMxConfig {
    fn default() -> Self {
        Self {
            caps: vec![
                "SIZE 52428800".into(),
                "8BITMIME".into(),
                "PIPELINING".into(),
            ],
            tls: None,
            starttls_reply: None,
            require_tls_for_mail: false,
            mail_reply: None,
            rcpt_replies: HashMap::new(),
            default_rcpt_reply: (250, "2.1.5 Ok".into()),
            data_reply: None,
            drop_after_data: false,
            greeting_delay: Duration::ZERO,
            bdat: false,
            data_delay: Duration::ZERO,
        }
    }
}

impl FakeMxConfig {
    pub fn with_tls(mut self, tls: &TestTls) -> Self {
        self.caps.push("STARTTLS".into());
        self.tls = Some(Arc::clone(&tls.server));
        self
    }

    pub fn with_caps(mut self, caps: &[&str]) -> Self {
        self.caps = caps.iter().map(|cap| cap.to_string()).collect();
        self
    }

    pub fn with_bdat(mut self) -> Self {
        self.bdat = true;
        self.caps.push("CHUNKING".into());
        self
    }

    pub fn rcpt(mut self, recipient: &str, code: u16, text: &str) -> Self {
        self.rcpt_replies
            .insert(recipient.to_string(), (code, text.to_string()));
        self
    }

    pub fn default_rcpt(mut self, code: u16, text: &str) -> Self {
        self.default_rcpt_reply = (code, text.to_string());
        self
    }

    /// 收到正文后延迟应答，用于放大并发窗口（并发上限测试）。
    pub fn with_data_delay(mut self, delay: Duration) -> Self {
        self.data_delay = delay;
        self
    }
}

/// 服务器收到的邮件。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedMessage {
    pub ehlo: String,
    pub mail_from: String,
    pub rcpt_to: Vec<String>,
    pub mail_params: String,
    pub data: Vec<u8>,
    pub used_starttls: bool,
    pub used_bdat: bool,
}

/// 进程内假 MX 服务器。
pub struct FakeMx {
    pub addr: SocketAddr,
    pub captured: Arc<Mutex<Vec<CapturedMessage>>>,
    pub commands: Arc<Mutex<Vec<String>>>,
    /// 累计接受过的连接数。
    pub connections: Arc<AtomicUsize>,
    /// 同时打开的连接数峰值（并发上限断言用）。
    peak_connections: Arc<AtomicUsize>,
    live_connections: Arc<AtomicUsize>,
    /// 每封邮件完成投递（发出最终 `250` 前）的时刻（延迟/吞吐统计用）。
    completed_at: Arc<Mutex<Vec<Instant>>>,
    task: JoinHandle<()>,
}

impl Drop for FakeMx {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl FakeMx {
    pub async fn start(config: FakeMxConfig) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let captured = Arc::new(Mutex::new(Vec::new()));
        let commands = Arc::new(Mutex::new(Vec::new()));
        let connections = Arc::new(AtomicUsize::new(0));
        let peak_connections = Arc::new(AtomicUsize::new(0));
        let live_connections = Arc::new(AtomicUsize::new(0));
        let completed_at = Arc::new(Mutex::new(Vec::new()));
        let cfg = Arc::new(config);
        let captured_task = Arc::clone(&captured);
        let commands_task = Arc::clone(&commands);
        let connections_task = Arc::clone(&connections);
        let peak_task = Arc::clone(&peak_connections);
        let live_task = Arc::clone(&live_connections);
        let completed_task = Arc::clone(&completed_at);
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                connections_task.fetch_add(1, Ordering::Relaxed);
                let live = live_task.fetch_add(1, Ordering::SeqCst) + 1;
                peak_task.fetch_max(live, Ordering::SeqCst);
                let cfg = Arc::clone(&cfg);
                let captured = Arc::clone(&captured_task);
                let commands = Arc::clone(&commands_task);
                let completed = Arc::clone(&completed_task);
                let live_guard = LiveGuard(Arc::clone(&live_task));
                tokio::spawn(async move {
                    let _guard = live_guard;
                    let _ = serve(stream, cfg, captured, commands, completed).await;
                });
            }
        });
        Self {
            addr,
            captured,
            commands,
            connections,
            peak_connections,
            live_connections,
            completed_at,
            task,
        }
    }

    /// 同时打开过的连接数峰值（同一域并发上限断言用）。
    pub fn peak_connections(&self) -> usize {
        self.peak_connections.load(Ordering::SeqCst)
    }

    /// 当前同时打开的连接数。
    pub fn live_connections(&self) -> usize {
        self.live_connections.load(Ordering::SeqCst)
    }

    /// 每封邮件完成投递的时刻（与 [`Self::messages`] 顺序一致）。
    pub fn completed_at(&self) -> Vec<Instant> {
        self.completed_at.lock().unwrap().clone()
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    pub fn messages(&self) -> Vec<CapturedMessage> {
        self.captured.lock().unwrap().clone()
    }
}

/// 连接关闭时递减“同时打开连接数”（panic/提前返回也会递减）。
struct LiveGuard(Arc<AtomicUsize>);

impl Drop for LiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

enum Reply {
    Continue,
    Quit,
}

async fn serve(
    stream: tokio::net::TcpStream,
    cfg: Arc<FakeMxConfig>,
    captured: Arc<Mutex<Vec<CapturedMessage>>>,
    commands: Arc<Mutex<Vec<String>>>,
    completed_at: Arc<Mutex<Vec<Instant>>>,
) -> std::io::Result<()> {
    if !cfg.greeting_delay.is_zero() {
        tokio::time::sleep(cfg.greeting_delay).await;
    }
    let mut reader = BufReader::new(Box::new(stream) as BoxStream);
    reader
        .get_mut()
        .write_all(b"220 fake.mx ESMTP ready\r\n")
        .await?;
    let mut state = ConnState::default();
    let mut line = String::new();
    loop {
        line.clear();
        let read = reader.read_line(&mut line).await?;
        if read == 0 {
            return Ok(());
        }
        let command = line.trim_end_matches(['\r', '\n']).to_string();
        commands.lock().unwrap().push(command.clone());
        match handle_command(
            &mut reader,
            &cfg,
            &captured,
            &mut state,
            &command,
            &completed_at,
        )
        .await?
        {
            Reply::Continue => {}
            Reply::Quit => return Ok(()),
        }
    }
}

#[derive(Default)]
struct ConnState {
    ehlo: String,
    mail_from: String,
    mail_params: String,
    rcpt_to: Vec<String>,
    tls_active: bool,
    bdat_payload: Vec<u8>,
    used_bdat: bool,
}

async fn handle_command(
    reader: &mut BufReader<BoxStream>,
    cfg: &FakeMxConfig,
    captured: &Arc<Mutex<Vec<CapturedMessage>>>,
    state: &mut ConnState,
    command: &str,
    completed_at: &Arc<Mutex<Vec<Instant>>>,
) -> std::io::Result<Reply> {
    let upper = command.to_ascii_uppercase();
    if upper.starts_with("EHLO ") || upper.starts_with("HELO ") {
        state.ehlo = command[5..].to_string();
        if upper.starts_with("EHLO ") {
            let mut lines = Vec::new();
            lines.push("fake.mx greets you".to_string());
            lines.extend(cfg.caps.iter().cloned());
            let mut reply = String::new();
            for (index, line) in lines.iter().enumerate() {
                let separator = if index + 1 == lines.len() { ' ' } else { '-' };
                reply.push_str(&format!("250{separator}{line}\r\n"));
            }
            reader.get_mut().write_all(reply.as_bytes()).await?;
        } else {
            reader.get_mut().write_all(b"250 fake.mx\r\n").await?;
        }
        return Ok(Reply::Continue);
    }
    if upper == "STARTTLS" {
        if let Some((code, text)) = &cfg.starttls_reply {
            reply(reader, *code, text).await?;
            return Ok(Reply::Continue);
        }
        match &cfg.tls {
            Some(tls) => {
                reader
                    .get_mut()
                    .write_all(b"220 2.0.0 Ready to start TLS\r\n")
                    .await?;
                let inner = std::mem::replace(
                    reader,
                    BufReader::new(Box::new(tokio::io::empty()) as BoxStream),
                )
                .into_inner();
                let acceptor = tokio_rustls::TlsAcceptor::from(Arc::clone(tls));
                match acceptor.accept(inner).await {
                    Ok(stream) => {
                        *reader = BufReader::new(Box::new(stream) as BoxStream);
                        state.tls_active = true;
                        // STARTTLS 后必须重新 EHLO；保持状态机简单：允许客户端再发 EHLO。
                    }
                    Err(_) => {
                        // 客户端不信任证书：握手失败，结束本连接（客户端会换连接重试）。
                        return Ok(Reply::Quit);
                    }
                }
            }
            None => reply(reader, 454, "4.7.0 TLS not available").await?,
        }
        return Ok(Reply::Continue);
    }
    if upper.starts_with("MAIL FROM:") {
        if cfg.require_tls_for_mail && !state.tls_active {
            reply(reader, 530, "5.7.0 Must issue a STARTTLS command first").await?;
            return Ok(Reply::Continue);
        }
        let rest = &command[10..];
        let (path, params) = match rest.split_once(' ') {
            Some((path, params)) => (path, params.to_string()),
            None => (rest, String::new()),
        };
        state.mail_from = path.trim().to_string();
        state.mail_params = params;
        state.rcpt_to.clear();
        state.bdat_payload.clear();
        state.used_bdat = false;
        if let Some((code, text)) = &cfg.mail_reply {
            reply(reader, *code, text).await?;
        } else {
            reply(reader, 250, "2.1.0 Ok").await?;
        }
        return Ok(Reply::Continue);
    }
    if upper.starts_with("RCPT TO:") {
        let path = command[8..].trim().to_string();
        let address = path
            .trim_start_matches('<')
            .trim_end_matches('>')
            .to_string();
        let (code, text) = cfg
            .rcpt_replies
            .get(&address)
            .cloned()
            .unwrap_or_else(|| cfg.default_rcpt_reply.clone());
        if (200..300).contains(&code) {
            state.rcpt_to.push(address.clone());
        }
        reply(reader, code, &text).await?;
        return Ok(Reply::Continue);
    }
    if upper == "DATA" {
        if cfg.drop_after_data {
            return Ok(Reply::Quit);
        }
        reply(reader, 354, "End data with <CR><LF>.<CR><LF>").await?;
        let mut data = Vec::new();
        loop {
            let mut line = Vec::new();
            reader.read_until(b'\n', &mut line).await?;
            if line.is_empty() {
                return Ok(Reply::Quit);
            }
            if line == b".\r\n" || line == b".\n" {
                break;
            }
            if let Some(rest) = line.strip_prefix(b".") {
                data.extend_from_slice(rest);
            } else {
                data.extend_from_slice(&line);
            }
        }
        finish_message(captured, state, data);
        complete(cfg, completed_at).await;
        if let Some((code, text)) = &cfg.data_reply {
            reply(reader, *code, text).await?;
        } else {
            reply(reader, 250, "2.0.0 Ok: queued").await?;
        }
        return Ok(Reply::Continue);
    }
    if upper.starts_with("BDAT ") {
        if !cfg.bdat {
            reply(reader, 502, "5.5.1 BDAT not implemented").await?;
            return Ok(Reply::Continue);
        }
        let parts: Vec<&str> = command.split_whitespace().collect();
        let size: usize = parts.get(1).and_then(|part| part.parse().ok()).unwrap_or(0);
        let last = parts
            .get(2)
            .is_some_and(|part| part.eq_ignore_ascii_case("LAST"));
        let mut chunk = vec![0u8; size];
        reader.read_exact(&mut chunk).await?;
        state.bdat_payload.extend_from_slice(&chunk);
        state.used_bdat = true;
        if last {
            let payload = std::mem::take(&mut state.bdat_payload);
            finish_message(captured, state, payload);
            complete(cfg, completed_at).await;
        }
        reply(reader, 250, "2.0.0 Ok").await?;
        return Ok(Reply::Continue);
    }
    if upper == "RSET" || upper == "NOOP" {
        reply(reader, 250, "2.0.0 Ok").await?;
        return Ok(Reply::Continue);
    }
    if upper == "QUIT" {
        reply(reader, 221, "2.0.0 Bye").await?;
        return Ok(Reply::Quit);
    }
    reply(reader, 502, "5.5.1 Command not implemented").await?;
    Ok(Reply::Continue)
}

/// 记录完成时刻；`data_delay` 用于放大并发窗口（连接保持打开）。
async fn complete(cfg: &FakeMxConfig, completed_at: &Arc<Mutex<Vec<Instant>>>) {
    if !cfg.data_delay.is_zero() {
        tokio::time::sleep(cfg.data_delay).await;
    }
    completed_at.lock().unwrap().push(Instant::now());
}

fn finish_message(
    captured: &Arc<Mutex<Vec<CapturedMessage>>>,
    state: &mut ConnState,
    data: Vec<u8>,
) {
    captured.lock().unwrap().push(CapturedMessage {
        ehlo: state.ehlo.clone(),
        mail_from: state.mail_from.clone(),
        rcpt_to: state.rcpt_to.clone(),
        mail_params: state.mail_params.clone(),
        data,
        used_starttls: state.tls_active,
        used_bdat: state.used_bdat,
    });
    state.rcpt_to.clear();
}

async fn reply(reader: &mut BufReader<BoxStream>, code: u16, text: &str) -> std::io::Result<()> {
    reader
        .get_mut()
        .write_all(format!("{code} {text}\r\n").as_bytes())
        .await
}

// ---------------------------------------------------------------------------
// 假依赖
// ---------------------------------------------------------------------------

/// 假 DNS：按域名/主机返回固定记录。
#[derive(Default)]
pub struct FakeDns {
    mx: Mutex<HashMap<String, Result<Vec<MxRecord>, rustmail_smtp::DnsError>>>,
    ipv4: Mutex<HashMap<String, Vec<std::net::Ipv4Addr>>>,
    calls: AtomicUsize,
}

impl FakeDns {
    pub fn new() -> Self {
        Self::default()
    }

    /// 目标域 → MX 主机 `localhost` → 127.0.0.1（假服务器）。
    pub fn localhost(self, domain: &str) -> Self {
        self.mx_rr(domain, 10, "localhost")
    }

    pub fn mx_rr(self, domain: &str, preference: u16, host: &str) -> Self {
        self.mx.lock().unwrap().insert(
            domain.to_string(),
            Ok(vec![MxRecord {
                preference,
                host: host.to_string(),
            }]),
        );
        self
    }

    pub fn nxdomain(self, domain: &str) -> Self {
        self.mx.lock().unwrap().insert(
            domain.to_string(),
            Err(rustmail_smtp::DnsError::NoSuchDomain),
        );
        self
    }

    pub fn temporary(self, domain: &str) -> Self {
        self.mx
            .lock()
            .unwrap()
            .insert(domain.to_string(), Err(rustmail_smtp::DnsError::Timeout));
        self
    }

    pub fn a(self, host: &str, addr: std::net::Ipv4Addr) -> Self {
        self.ipv4
            .lock()
            .unwrap()
            .insert(host.to_string(), vec![addr]);
        self
    }

    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::Relaxed)
    }
}

#[async_trait]
impl DnsResolver for FakeDns {
    async fn lookup_mx(&self, domain: &str) -> Result<Vec<MxRecord>, rustmail_smtp::DnsError> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.mx
            .lock()
            .unwrap()
            .get(domain)
            .cloned()
            .unwrap_or(Err(rustmail_smtp::DnsError::NoRecords))
    }

    async fn lookup_ipv4(
        &self,
        host: &str,
    ) -> Result<Vec<std::net::Ipv4Addr>, rustmail_smtp::DnsError> {
        Ok(self
            .ipv4
            .lock()
            .unwrap()
            .get(host)
            .cloned()
            .unwrap_or_else(|| vec![std::net::Ipv4Addr::LOCALHOST]))
    }

    async fn lookup_ipv6(
        &self,
        _host: &str,
    ) -> Result<Vec<std::net::Ipv6Addr>, rustmail_smtp::DnsError> {
        Err(rustmail_smtp::DnsError::NoRecords)
    }
}

/// 固定 MTA-STS 策略的注入实现。
#[derive(Default)]
pub struct FakeMtaSts {
    policies: Mutex<HashMap<String, MtaStsPolicy>>,
}

impl FakeMtaSts {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn enforce(self, domain: &str) -> Self {
        self.policies.lock().unwrap().insert(
            domain.to_string(),
            MtaStsPolicy {
                id: "20260101T000000".to_string(),
                mode: MtaStsMode::Enforce,
                max_age_secs: 86_400,
                mx: vec!["localhost".to_string()],
            },
        );
        self
    }

    /// enforce 且 MX 列表为指定主机（测试策略 MX 不匹配）。
    pub fn enforce_mx(self, domain: &str, mx: &str) -> Self {
        self.policies.lock().unwrap().insert(
            domain.to_string(),
            MtaStsPolicy {
                id: "20260101T000000".to_string(),
                mode: MtaStsMode::Enforce,
                max_age_secs: 86_400,
                mx: vec![mx.to_string()],
            },
        );
        self
    }

    pub fn testing(self, domain: &str) -> Self {
        self.policies.lock().unwrap().insert(
            domain.to_string(),
            MtaStsPolicy {
                id: "20260101T000000".to_string(),
                mode: MtaStsMode::Testing,
                max_age_secs: 86_400,
                mx: vec!["localhost".to_string()],
            },
        );
        self
    }
}

impl MtaStsPolicyProvider for FakeMtaSts {
    fn policy(&self, domain: &str) -> Option<MtaStsPolicy> {
        self.policies.lock().unwrap().get(domain).cloned()
    }
}

/// 记录调用的本域投递后端。
#[derive(Default)]
pub struct FakeLocal {
    pub delivered: Mutex<Vec<(String, String, Vec<u8>)>>,
    pub fail_temporary: AtomicUsize,
    pub fail_permanent: AtomicUsize,
    stores: Option<StoreRegistry>,
}

impl FakeLocal {
    pub fn new() -> Self {
        Self::default()
    }

    /// 真正写 Maildir 的版本（用于本域退信/短路投递断言）。
    pub fn with_store(base: impl Into<std::path::PathBuf>) -> Self {
        Self {
            stores: Some(StoreRegistry::new(base, StoreOptions::default())),
            ..Self::default()
        }
    }

    pub fn calls(&self) -> usize {
        self.delivered.lock().unwrap().len()
    }
}

impl LocalDelivery for FakeLocal {
    fn deliver(
        &self,
        user: &str,
        envelope_from: &str,
        message_path: &std::path::Path,
        _size: u64,
    ) -> Result<(), LocalDeliveryError> {
        if self.fail_permanent.load(Ordering::Relaxed) > 0 {
            self.fail_permanent.fetch_sub(1, Ordering::Relaxed);
            return Err(LocalDeliveryError::Permanent("测试永久失败".into()));
        }
        if self.fail_temporary.load(Ordering::Relaxed) > 0 {
            self.fail_temporary.fetch_sub(1, Ordering::Relaxed);
            return Err(LocalDeliveryError::Temporary("测试临时失败".into()));
        }
        let body = std::fs::read(message_path).unwrap_or_default();
        self.delivered
            .lock()
            .unwrap()
            .push((user.to_string(), envelope_from.to_string(), body));
        if let Some(stores) = &self.stores {
            let store = stores
                .get(user)
                .map_err(|err| LocalDeliveryError::Permanent(format!("store 打开失败: {err}")))?;
            let file = std::fs::File::open(message_path)
                .map_err(|err| LocalDeliveryError::Temporary(format!("打开失败: {err}")))?;
            store
                .append_from_reader(
                    rustmail_store::INBOX,
                    file,
                    rustmail_store::Flags::empty(),
                    0,
                )
                .map_err(|err| LocalDeliveryError::Permanent(format!("store 写入失败: {err}")))?;
        }
        Ok(())
    }
}

/// 手动推进的测试时钟。
pub struct TestClock(Arc<AtomicI64>);

impl TestClock {
    pub fn new(now: i64) -> Self {
        Self(Arc::new(AtomicI64::new(now)))
    }

    pub fn advance(&self, seconds: i64) {
        self.0.fetch_add(seconds, Ordering::Relaxed);
    }
}

impl Clock for TestClock {
    fn now_unix(&self) -> i64 {
        self.0.load(Ordering::Relaxed)
    }
}

// ---------------------------------------------------------------------------
// 组装 helper
// ---------------------------------------------------------------------------

/// 快速构造 worker 依赖。
pub fn deps(dns: FakeDns, client: ClientConfig) -> OutboundDeps {
    OutboundDeps::new(Arc::new(dns), client)
}

/// 客户端配置：连接到 `port`、信任 `trust`。
pub fn client_config(port: u16, trust: Option<&TestTls>) -> ClientConfig {
    let mut config = ClientConfig::new("mail.example.test", client_tls(trust));
    config.port = port;
    config
}

/// 缩短超时，避免测试挂死。
pub fn fast_timeouts() -> Timeouts {
    Timeouts {
        connect: Duration::from_secs(2),
        greeting: Duration::from_millis(500),
        command: Duration::from_secs(2),
        data_accept: Duration::from_secs(2),
        data_block: Duration::from_secs(2),
        final_reply: Duration::from_secs(5),
        overall: Duration::from_secs(10),
    }
}

pub fn outbound_config(hostname: &str, spool: &std::path::Path) -> OutboundConfig {
    OutboundConfig::new(hostname, spool)
}

/// 打开一个已经装配好的 worker（调用方再补 `tick`）。
pub fn worker(config: OutboundConfig, deps: OutboundDeps) -> Arc<OutboundWorker> {
    Arc::new(OutboundWorker::open(config, deps).expect("worker 初始化失败"))
}

/// 一个空闲端口（先绑定再释放；用于“连接被拒”测试）。
pub fn closed_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

/// 构造一条待投递消息（正文含主体）。
pub fn message_bytes(subject: &str, body: &str) -> Vec<u8> {
    format!(
        "Received: from sender.example.org by mail.example.test\r\n\
         From: <alice@example.com>\r\n\
         To: <bob@example.com>\r\n\
         Subject: {subject}\r\n\
         Message-ID: <test@mail.example.test>\r\n\
         \r\n\
         {body}\r\n"
    )
    .into_bytes()
}

//! SMTP 集成测试支撑：临时 store + duplex 驱动 + 简易账号/认证后端。
//!
//! 所有测试都走**协议级**路径（`serve_connection` + 裸字节断言），不使用内部函数直调
//! （`AGENTS.md` §5.2）。

#![allow(dead_code)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use rustmail_filters::FiltersConfig;
use rustmail_filters::rule::Rule;
use rustmail_filters::store::{RuleCache, RuleSource, StaticRules};
use rustmail_smtp::{
    AuthError, AuthVerifier, BoxStream, DeliveryConfig, DeliveryService, DomainLookup,
    DomainRecord, DomainStatus, LookupError, NotifyConfig, NotifyMetricsSnapshot, PortRole,
    SessionConfig, SessionError, SessionOutcome, TlsStatus, TlsUpgradeError, TlsUpgrader,
    UserLookup, UserRecord, serve_connection,
};
use rustmail_store::{INBOX, Store, StoreOptions};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;

pub const HOST: &str = "mail.example.test";
pub const DOMAIN: &str = "example.com";
pub const ALIAS_DOMAIN: &str = "mail.example.com";
pub const READ_TIMEOUT: Duration = Duration::from_secs(10);

/// 测试账号后端（内存表；`lookup` 是阻塞语义，DeliveryService 负责 spawn_blocking）。
pub struct MemoryUsers {
    records: Mutex<HashMap<String, UserRecord>>,
    calls: AtomicUsize,
}

impl MemoryUsers {
    pub fn new(records: impl IntoIterator<Item = UserRecord>) -> Self {
        let map = records
            .into_iter()
            .map(|record| (record.user.clone(), record))
            .collect();
        Self {
            records: Mutex::new(map),
            calls: AtomicUsize::new(0),
        }
    }

    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::Relaxed)
    }
}

impl UserLookup for MemoryUsers {
    fn lookup(&self, local_part: &str) -> Result<Option<UserRecord>, LookupError> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        Ok(self.records.lock().unwrap().get(local_part).cloned())
    }
}

/// 测试认证后端：`passwords[user] == password` 即通过。
pub struct MemoryAuth {
    passwords: HashMap<String, String>,
}

impl MemoryAuth {
    pub fn new(passwords: impl IntoIterator<Item = (&'static str, &'static str)>) -> Self {
        Self {
            passwords: passwords
                .into_iter()
                .map(|(user, password)| (user.to_string(), password.to_string()))
                .collect(),
        }
    }
}

impl AuthVerifier for MemoryAuth {
    fn verify(&self, user: &str, password: &str) -> Result<(), AuthError> {
        match self.passwords.get(user) {
            Some(expected) if expected == password => Ok(()),
            Some(_) => Err(AuthError::InvalidCredentials),
            None => Err(AuthError::InvalidCredentials),
        }
    }
}

/// 测试夹具：临时目录 + 投递服务。
pub struct Fixture {
    pub dir: tempfile::TempDir,
    pub users: Arc<MemoryUsers>,
    pub service: Arc<DeliveryService>,
}

pub struct FixtureOptions {
    pub max_message_size: u64,
    pub quota_limit: u64,
    pub relay_authenticated: bool,
    /// 可选邮件认证依赖（SPF/DKIM/DMARC/出站签名）；`None` = 与接入前行为一致。
    pub mailauth: Option<Arc<rustmail_smtp::MailAuth>>,
    /// 可选投递期过滤器；`None` = 与接入前行为一致。
    pub filters: Option<FilterOptions>,
    /// 可选入站拒收通知；`None` = 不生成任何通知（与接入前行为一致）。
    pub notify: Option<NotifyConfig>,
    /// 可选自有域名（BYOD）路由；`None` = 与接入前行为一致（非本地域一律中继判定）。
    pub domains: Option<Arc<dyn DomainLookup>>,
    /// spool 磁盘上限覆盖（字节）；`None` = 默认 2 GiB（安全审计 M-8 测试用）。
    pub max_spool_bytes: Option<u64>,
    /// RCPT 探测限速覆盖（阈值, 窗口秒数）；`None` = 默认 10 / 300 s（安全审计 M-3 测试用）。
    pub rcpt_probe: Option<(u32, u64)>,
}

/// 测试用过滤器装配：规则源（默认 `StaticRules`）与运行配置。
pub struct FilterOptions {
    pub config: FiltersConfig,
    /// 静态规则（`source` 为 `None` 时使用）。
    pub rules: Vec<Rule>,
    /// 自定义规则来源（用于故障注入；优先于 `rules`）。
    pub source: Option<Arc<dyn RuleSource>>,
}

impl FilterOptions {
    /// 用静态规则构造（默认 `FiltersConfig`）。
    pub fn new(rules: Vec<Rule>) -> Self {
        Self {
            config: FiltersConfig::default(),
            rules,
            source: None,
        }
    }

    /// 用自定义规则来源构造（fail-open 测试用）。
    pub fn from_source(source: Arc<dyn RuleSource>) -> Self {
        Self {
            config: FiltersConfig::default(),
            rules: Vec::new(),
            source: Some(source),
        }
    }
}

impl Default for FixtureOptions {
    fn default() -> Self {
        Self {
            max_message_size: 1024 * 1024,
            quota_limit: 64 * 1024 * 1024,
            relay_authenticated: false,
            mailauth: None,
            filters: None,
            notify: None,
            domains: None,
            max_spool_bytes: None,
            rcpt_probe: None,
        }
    }
}

impl Fixture {
    pub fn new(options: FixtureOptions, users: Arc<MemoryUsers>) -> Self {
        Self::build(options, Arc::clone(&users), users)
    }

    /// 用自定义 [`UserLookup`] 构造夹具（别名 / 附加登录名解析测试用）。
    ///
    /// `users` 字段保留一个空的内存表（仅兼容既有字段；投递服务使用 `lookup`）。
    pub fn with_lookup(options: FixtureOptions, lookup: Arc<dyn UserLookup>) -> Self {
        Self::build(
            options,
            Arc::new(MemoryUsers::new(std::iter::empty::<UserRecord>())),
            lookup,
        )
    }

    fn build(
        options: FixtureOptions,
        users: Arc<MemoryUsers>,
        lookup: Arc<dyn UserLookup>,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store_options = StoreOptions {
            quota_limit: options.quota_limit,
            max_message_size: options.max_message_size,
            host: HOST.to_string(),
            ..StoreOptions::default()
        };
        let config = DeliveryConfig::new(
            HOST,
            [DOMAIN, ALIAS_DOMAIN],
            dir.path().join("mail"),
            dir.path().join("spool"),
        )
        .with_store_options(store_options)
        .with_max_message_size(options.max_message_size)
        .with_relay_authenticated(options.relay_authenticated);
        let mut config = config;
        if let Some(bytes) = options.max_spool_bytes {
            config = config.with_max_spool_bytes(bytes);
        }
        if let Some((threshold, window_secs)) = options.rcpt_probe {
            config = config.with_rcpt_probe(threshold, window_secs);
        }
        let mut service = DeliveryService::open(
            config,
            lookup,
            Arc::new(MemoryAuth::new([("alice", "secret"), ("bob", "hunter2")])),
        )
        .expect("投递服务初始化");
        if let Some(mailauth) = options.mailauth {
            service = service.with_mailauth(mailauth);
        }
        if let Some(filters) = options.filters {
            let source: Arc<dyn RuleSource> = match filters.source {
                Some(source) => source,
                None => Arc::new(StaticRules::new(filters.rules)),
            };
            let cache = Arc::new(RuleCache::new(
                source,
                filters.config.limits(),
                filters.config.max_cached_users,
            ));
            service = service.with_filters(cache, filters.config);
        }
        if let Some(notify) = options.notify {
            service = service.with_notify(notify);
        }
        if let Some(domains) = options.domains {
            service = service.with_domains(domains);
        }
        let service = Arc::new(service);
        Self {
            dir,
            users,
            service,
        }
    }

    pub fn with_users(users: impl IntoIterator<Item = UserRecord>) -> Self {
        Self::new(FixtureOptions::default(), Arc::new(MemoryUsers::new(users)))
    }

    pub fn maildir(&self, user: &str) -> PathBuf {
        self.dir.path().join("mail").join(user).join("Maildir")
    }

    /// 某用户 INBOX `new/` 下的消息文件（按文件名排序）。
    pub fn new_files(&self, user: &str) -> Vec<PathBuf> {
        let dir = self.maildir(user).join("new");
        let mut files: Vec<PathBuf> = match std::fs::read_dir(&dir) {
            Ok(entries) => entries
                .filter_map(|entry| entry.ok())
                .map(|entry| entry.path())
                .filter(|path| path.is_file())
                .collect(),
            Err(_) => Vec::new(),
        };
        files.sort();
        files
    }

    /// 唯一一封消息的原始字节。
    pub fn only_message(&self, user: &str) -> (PathBuf, Vec<u8>) {
        let files = self.new_files(user);
        assert_eq!(files.len(), 1, "用户 {user} 应有且只有 1 封邮件: {files:?}");
        let path = files.into_iter().next().unwrap();
        let bytes = std::fs::read(&path).unwrap();
        (path, bytes)
    }

    pub fn queue_files(&self) -> Vec<PathBuf> {
        let dir = self.dir.path().join("spool/queue");
        let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.path())
            .collect();
        files.sort();
        files
    }

    pub fn metrics(&self) -> rustmail_smtp::DeliveryMetricsSnapshot {
        self.service.metrics()
    }

    /// 入站拒收通知指标。
    pub fn notify_metrics(&self) -> NotifyMetricsSnapshot {
        self.service.notify_metrics()
    }

    /// 某邮箱目录（`new/` + `cur/`）下的邮件文件，按路径排序；INBOX 用裸 Maildir 根。
    pub fn mailbox_files(&self, user: &str, mailbox: &str) -> Vec<PathBuf> {
        let root = if mailbox == "INBOX" {
            self.maildir(user)
        } else {
            self.maildir(user).join(format!(".{mailbox}"))
        };
        let mut files = Vec::new();
        for dir in [root.join("new"), root.join("cur")] {
            if let Ok(entries) = std::fs::read_dir(&dir) {
                files.extend(
                    entries
                        .filter_map(|entry| entry.ok())
                        .map(|entry| entry.path())
                        .filter(|path| path.is_file()),
                );
            }
        }
        files.sort();
        files
    }

    /// 等某邮箱下出现至少 `count` 封邮件（后台通知是异步的），返回读到的原始字节。
    ///
    /// 超时直接 panic，避免"偶发漏断言"变成肉眼回归。
    pub async fn wait_mailbox_messages(
        &self,
        user: &str,
        mailbox: &str,
        count: usize,
    ) -> Vec<Vec<u8>> {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            let files = self.mailbox_files(user, mailbox);
            if files.len() >= count {
                return files
                    .iter()
                    .map(|path| std::fs::read(path).expect("读邮件文件失败"))
                    .collect();
            }
            assert!(
                std::time::Instant::now() < deadline,
                "等待 {user}/{mailbox} 的邮件超时：已有 {} 封，期望 ≥{count}",
                files.len()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// 等 INBOX 的邮件（通知测试的常用写法）。
    pub async fn wait_inbox_messages(&self, user: &str, count: usize) -> Vec<Vec<u8>> {
        self.wait_mailbox_messages(user, "INBOX", count).await
    }

    /// 等 INBOX 里出现一封“拒收通知”（按 `X-Rustmail-Notification` 头识别）并返回原始字节。
    ///
    /// 比“等第 N 封邮件”稳：测试夹具里常有预置邮件，通知到达顺序不与文件数挂钩。
    pub async fn wait_notification(&self, user: &str) -> Vec<u8> {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            for path in self.mailbox_files(user, "INBOX") {
                let bytes = std::fs::read(&path).expect("读邮件文件失败");
                if bytes
                    .windows(b"X-Rustmail-Notification:".len())
                    .any(|window| window == b"X-Rustmail-Notification:")
                {
                    return bytes;
                }
            }
            assert!(
                std::time::Instant::now() < deadline,
                "等待 {user} 的拒收通知超时"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// 等通知指标 `sent` 达到 `count` 并返回快照。
    ///
    /// 通知的写入与计数都在后台任务里：文件先落盘、计数器后自增，
    /// 因此“看到文件”不等于“指标已更新”，断言指标必须轮询。
    pub async fn wait_notify_sent(&self, count: u64) -> NotifyMetricsSnapshot {
        self.wait_notify_metric(count, false).await
    }

    /// 等通知指标 `failed` 达到 `count` 并返回快照。
    pub async fn wait_notify_failed(&self, count: u64) -> NotifyMetricsSnapshot {
        self.wait_notify_metric(count, true).await
    }

    async fn wait_notify_metric(&self, count: u64, failed: bool) -> NotifyMetricsSnapshot {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            let snapshot = self.notify_metrics();
            let current = if failed {
                snapshot.failed
            } else {
                snapshot.sent
            };
            if current >= count {
                return snapshot;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "等待通知指标超时（期望 {} ≥ {count}）: {snapshot:?}",
                if failed { "failed" } else { "sent" }
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// 给后台任务一点时间再断言“什么都没发生”（负向断言用）。
    pub async fn settle(&self) {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// 直接向 Maildir 追加一封邮件（配额预检测试的“已有占用”）。
///
/// 必须与服务使用同一份 [`StoreOptions`]（配额上限写进索引的 quota 行）。
pub fn prefill(fixture: &Fixture, user: &str, bytes: &[u8]) {
    let options = fixture.service.config().store_options.clone();
    let store =
        Store::open_with(fixture.dir.path().join("mail"), user, options).expect("打开 store");
    store.append(INBOX, bytes).expect("预置邮件");
}

/// 读 Maildir 文件名里的 `,S=<size>`（store 用它与实际文件大小互相校验）。
pub fn declared_size(path: &Path) -> u64 {
    let name = path.file_name().unwrap().to_string_lossy().to_string();
    let start = name.find(",S=").expect("文件名必须含 ,S= 大小字段") + 3;
    let digits: String = name[start..]
        .chars()
        .take_while(|ch| ch.is_ascii_digit())
        .collect();
    digits.parse().expect("S= 必须是数字")
}

/// 一次会话的客户端句柄。
pub struct Harness {
    pub client: BufReader<DuplexStream>,
    task: JoinHandle<Result<SessionOutcome, SessionError>>,
}

/// 直通 TLS 升级器：只验证 STARTTLS 后的协议状态重置，不做真实握手。
pub struct EchoTls;

#[async_trait]
impl TlsUpgrader for EchoTls {
    async fn upgrade(&mut self, io: BoxStream) -> Result<BoxStream, TlsUpgradeError> {
        Ok(io)
    }
}

impl Harness {
    pub async fn start(fixture: &Fixture, config: SessionConfig) -> Self {
        Self::start_with(fixture, config, rustmail_smtp::NoTlsUpgrader).await
    }

    pub async fn start_with<U>(fixture: &Fixture, config: SessionConfig, tls: U) -> Self
    where
        U: TlsUpgrader + 'static,
    {
        Self::start_full(fixture, config, tls, None).await
    }

    /// 指定 TCP 对端地址（SPF 只看 socket 对端，不看 HELO 自述）。
    pub async fn start_with_peer(
        fixture: &Fixture,
        config: SessionConfig,
        peer: std::net::SocketAddr,
    ) -> Self {
        Self::start_full(fixture, config, rustmail_smtp::NoTlsUpgrader, Some(peer)).await
    }

    async fn start_full<U>(
        fixture: &Fixture,
        config: SessionConfig,
        tls: U,
        peer: Option<std::net::SocketAddr>,
    ) -> Self
    where
        U: TlsUpgrader + 'static,
    {
        let (client, server) = tokio::io::duplex(256 * 1024);
        let handler = fixture.service.handler();
        let config = Arc::new(config);
        let task = tokio::spawn(async move {
            serve_connection(server, peer, config, handler, tls, None).await
        });
        let mut harness = Self {
            client: BufReader::new(client),
            task,
        };
        let (code, raw) = harness.reply().await;
        assert_eq!(code, 220, "首包必须是 220 问候: {raw:?}");
        harness
    }

    pub async fn send(&mut self, bytes: &[u8]) {
        self.client
            .get_mut()
            .write_all(bytes)
            .await
            .expect("写客户端失败");
    }

    pub async fn send_line(&mut self, line: &str) {
        let mut bytes = line.as_bytes().to_vec();
        bytes.extend_from_slice(b"\r\n");
        self.send(&bytes).await;
    }

    /// 读一个完整应答（多行读到 `<code> ` 终止行），断言严格 CRLF。
    pub async fn reply(&mut self) -> (u16, Vec<u8>) {
        let mut raw = Vec::new();
        loop {
            let mut line = Vec::new();
            let read = timeout(READ_TIMEOUT, self.client.read_until(b'\n', &mut line))
                .await
                .expect("等待应答超时（客户端可能挂死）")
                .expect("读应答失败");
            assert!(read > 0, "连接在应答中途关闭");
            assert!(line.ends_with(b"\r\n"), "应答行必须以 CRLF 结尾: {line:?}");
            assert!(line.len() >= 5, "应答行过短: {line:?}");
            let code: u16 = std::str::from_utf8(&line[..3])
                .expect("应答码必须是 ASCII")
                .parse()
                .expect("应答码必须是数字");
            raw.extend_from_slice(&line);
            match line[3] {
                b' ' => return (code, raw),
                b'-' => continue,
                other => panic!("非法应答分隔符 {other:?}: {line:?}"),
            }
        }
    }

    pub async fn reply_text(&mut self) -> (u16, String) {
        let (code, raw) = self.reply().await;
        (code, String::from_utf8(raw).expect("应答必须是 UTF-8"))
    }

    pub async fn expect_code(&mut self, expected: u16) -> String {
        let (code, text) = self.reply_text().await;
        assert_eq!(code, expected, "应答码不符，实际响应: {text}");
        text
    }

    pub async fn ehlo(&mut self) -> String {
        self.send_line("EHLO client.example").await;
        self.expect_code(250).await
    }

    pub async fn auth_plain(&mut self, credentials_b64: &str) -> String {
        self.send_line(&format!("AUTH PLAIN {credentials_b64}"))
            .await;
        self.expect_code(235).await
    }

    pub async fn quit(mut self) -> SessionOutcome {
        self.send_line("QUIT").await;
        let text = self.expect_code(221).await;
        assert!(text.starts_with("221 2.0.0 "), "QUIT 应答: {text}");
        self.finish().await
    }

    pub async fn finish(self) -> SessionOutcome {
        self.finish_result().await.expect("会话返回错误")
    }

    pub async fn finish_result(self) -> Result<SessionOutcome, SessionError> {
        timeout(READ_TIMEOUT, self.task)
            .await
            .expect("会话未在超时内结束")
            .expect("会话任务 panic")
    }
}

/// 常用会话配置：25 入站 MTA。
pub fn mta_config(max_message_size: u64) -> SessionConfig {
    let mut config = SessionConfig::new(HOST, PortRole::Mta);
    config.max_message_size = max_message_size;
    config
}

/// 587 提交（明文 + STARTTLS 可用）。
pub fn submission_starttls_config() -> SessionConfig {
    SessionConfig::new(HOST, PortRole::Submission).with_starttls(true)
}

/// 465 提交（TLS 已由上游终结，直接可用 AUTH）。
pub fn submissions_config() -> SessionConfig {
    SessionConfig::new(HOST, PortRole::Submissions).with_tls(TlsStatus::TerminatedUpstream)
}

/// `\0alice\0secret` 的标准 Base64（避免测试再引一个 base64 依赖）。
pub const AUTH_ALICE: &str = "AGFsaWNlAHNlY3JldA==";

/// 展开折行（RFC 5322 §2.2.3）后取某个头的值。
pub fn header_value(raw: &[u8], name: &str) -> Option<String> {
    let text = String::from_utf8_lossy(raw);
    let head = text.split("\r\n\r\n").next().unwrap_or_default();
    let unfolded = head.replace("\r\n ", " ").replace("\r\n\t", " ");
    for line in unfolded.split("\r\n") {
        if let Some((key, value)) = line.split_once(':')
            && key.trim().eq_ignore_ascii_case(name)
        {
            return Some(value.trim().to_string());
        }
    }
    None
}

/// 正文（去掉头块）。
pub fn body_of(raw: &[u8]) -> String {
    let text = String::from_utf8_lossy(raw).to_string();
    match text.split_once("\r\n\r\n") {
        Some((_, body)) => body.to_string(),
        None => String::new(),
    }
}

/// 解码 RFC 2047 base64 encoded-word。
///
/// RFC 2047 §6.2：**相邻两个 encoded-word 之间的折行空白在显示时被忽略**，
/// 而“普通文本 ↔ encoded-word”之间的空白保留一个空格。本函数按这条规则还原。
pub fn decode_encoded_words(value: &str) -> String {
    use base64::Engine as _;
    let mut out = String::new();
    let mut previous_encoded = false;
    for token in value.split_whitespace() {
        let decoded = token
            .strip_prefix("=?UTF-8?B?")
            .and_then(|rest| rest.strip_suffix("?="))
            .map(|body| {
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(body)
                    .expect("encoded-word 必须是合法 base64");
                String::from_utf8(bytes).expect("encoded-word 必须是 UTF-8")
            });
        let encoded = decoded.is_some();
        if !out.is_empty() && !(previous_encoded && encoded) {
            out.push(' ');
        }
        match decoded {
            Some(text) => out.push_str(&text),
            None => out.push_str(token),
        }
        previous_encoded = encoded;
    }
    out
}

/// 通知主题（RFC 2047 解码后）。
pub fn subject_of(raw: &[u8]) -> String {
    decode_encoded_words(&header_value(raw, "Subject").expect("通知必须带 Subject"))
}

/// 测试用自有域名（BYOD）路由：内存表，阻塞语义与生产一致。
pub struct MemoryDomains {
    records: Mutex<HashMap<String, DomainRecord>>,
}

impl MemoryDomains {
    pub fn new(records: impl IntoIterator<Item = (&'static str, DomainRecord)>) -> Self {
        Self {
            records: Mutex::new(
                records
                    .into_iter()
                    .map(|(domain, record)| (domain.to_ascii_lowercase(), record))
                    .collect(),
            ),
        }
    }

    pub fn active(user: &'static str, domain: &'static str) -> Self {
        Self::new([(
            domain,
            DomainRecord {
                user: user.to_string(),
                status: DomainStatus::Active,
            },
        )])
    }

    /// 切换某个域的状态（模拟审批/驳回后的即时生效）。
    pub fn set_status(&self, domain: &str, status: DomainStatus) {
        if let Some(record) = self
            .records
            .lock()
            .unwrap()
            .get_mut(&domain.to_ascii_lowercase())
        {
            record.status = status;
        }
    }
}

impl DomainLookup for MemoryDomains {
    fn lookup(&self, domain: &str) -> Result<Option<DomainRecord>, LookupError> {
        Ok(self
            .records
            .lock()
            .unwrap()
            .get(&domain.to_ascii_lowercase())
            .cloned())
    }
}

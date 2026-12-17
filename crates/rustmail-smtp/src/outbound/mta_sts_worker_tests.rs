//! 出站 worker 级的 MTA-STS 行为测试（进程内假 MX 服务器，不依赖公网）。
//!
//! 覆盖 RFC 8461 §5 的投递结论：`enforce` 下策略不满足 → deferred（不发明文、不退信）、
//! `testing` → 放行并记指标、`enforce` 且 TLS 通过 → 正常投递、`*.` 通配匹配。

use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

use crate::outbound::mta_sts::{StsCache, StsFetchError, StsFetcher, StsResolver};
use crate::outbound::tls::{TlsTrust, client_config};
use crate::outbound::{
    ClientConfig, Clock, DnsError, DnsResolver, MtaStsMode, MtaStsPolicy, NoMtaSts, OutboundConfig,
    OutboundDeps, OutboundWorker, QueueEntry, Timeouts,
};
use crate::wire::BoxStream;

const NOW: i64 = 1_000_000;

// ---------------------------------------------------------------------------
// 假时钟 / 假 DNS / 假策略缓存
// ---------------------------------------------------------------------------

struct TestClock(AtomicI64);

impl TestClock {
    fn new(now: i64) -> Arc<Self> {
        Arc::new(Self(AtomicI64::new(now)))
    }
}

impl Clock for TestClock {
    fn now_unix(&self) -> i64 {
        self.0.load(Ordering::Relaxed)
    }
}

/// 假 DNS：MX 固定为一个主机名，任何 A 查询都返回 127.0.0.1（测试服务器监听本机）。
struct WorkerDns {
    mx_host: String,
}

#[async_trait]
impl DnsResolver for WorkerDns {
    async fn lookup_mx(&self, _domain: &str) -> Result<Vec<crate::outbound::MxRecord>, DnsError> {
        Ok(vec![crate::outbound::MxRecord {
            preference: 10,
            host: self.mx_host.clone(),
        }])
    }

    async fn lookup_ipv4(&self, _host: &str) -> Result<Vec<Ipv4Addr>, DnsError> {
        Ok(vec![Ipv4Addr::LOCALHOST])
    }

    async fn lookup_ipv6(&self, _host: &str) -> Result<Vec<std::net::Ipv6Addr>, DnsError> {
        Err(DnsError::NoRecords)
    }
}

/// 恒定返回同一条 `_mta-sts` TXT + 同一份策略文件的假依赖（只用于把缓存灌满）。
struct StaticStsDns {
    records: Vec<String>,
}

#[async_trait]
impl DnsResolver for StaticStsDns {
    async fn lookup_mx(&self, _domain: &str) -> Result<Vec<crate::outbound::MxRecord>, DnsError> {
        Err(DnsError::NoRecords)
    }

    async fn lookup_ipv4(&self, _host: &str) -> Result<Vec<Ipv4Addr>, DnsError> {
        Err(DnsError::NoRecords)
    }

    async fn lookup_ipv6(&self, _host: &str) -> Result<Vec<std::net::Ipv6Addr>, DnsError> {
        Err(DnsError::NoRecords)
    }

    async fn lookup_txt(&self, _name: &str) -> Result<Vec<String>, DnsError> {
        Ok(self.records.clone())
    }
}

struct StaticFetcher {
    body: String,
}

impl StsFetcher for StaticFetcher {
    fn fetch(&self, _url: &str, _max_bytes: usize) -> Result<Vec<u8>, StsFetchError> {
        Ok(self.body.clone().into_bytes())
    }
}

fn policy_of(mode: MtaStsMode, mx: &[&str]) -> MtaStsPolicy {
    MtaStsPolicy {
        id: "testid".to_string(),
        mode,
        max_age_secs: 86_400,
        mx: mx.iter().map(|pattern| (*pattern).to_string()).collect(),
    }
}

fn policy_file_text(policy: &MtaStsPolicy) -> String {
    let mut text = format!("version: STSv1\r\nmode: {}\r\n", policy.mode.as_str());
    for pattern in &policy.mx {
        text.push_str(&format!("mx: {pattern}\r\n"));
    }
    text.push_str(&format!("max_age: {}\r\n", policy.max_age_secs));
    text
}

/// 用假依赖把一条策略灌进真实 [`StsCache`]（不碰网络）。
async fn cache_with_policy(policy: &MtaStsPolicy, clock: Arc<TestClock>) -> Arc<StsCache> {
    let dns = Arc::new(StaticStsDns {
        records: vec![format!("v=STSv1; id={};", policy.id)],
    });
    let fetcher = Arc::new(StaticFetcher {
        body: policy_file_text(policy),
    });
    let cache = Arc::new(StsCache::new(
        Arc::new(StsResolver::new(dns, fetcher)),
        clock,
    ));
    cache.refresh_domain("example.com").await;
    assert!(
        cache.policy_for("example.com").is_some(),
        "策略缓存必须灌满"
    );
    cache
}

// ---------------------------------------------------------------------------
// 进程内假 MX 服务器（可选 STARTTLS）
// ---------------------------------------------------------------------------

struct FakeSmtp {
    port: u16,
    messages: Arc<Mutex<Vec<Vec<u8>>>>,
    connections: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for FakeSmtp {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl FakeSmtp {
    async fn start(tls: Option<Arc<rustls::ServerConfig>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let messages = Arc::new(Mutex::new(Vec::new()));
        let connections = Arc::new(AtomicUsize::new(0));
        let messages_task = Arc::clone(&messages);
        let connections_task = Arc::clone(&connections);
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                connections_task.fetch_add(1, Ordering::Relaxed);
                let messages = Arc::clone(&messages_task);
                let tls = tls.clone();
                tokio::spawn(async move {
                    let _ = serve_smtp(stream, tls, messages).await;
                });
            }
        });
        Self {
            port,
            messages,
            connections,
            task,
        }
    }

    fn messages(&self) -> Vec<Vec<u8>> {
        self.messages.lock().unwrap().clone()
    }

    fn connections(&self) -> usize {
        self.connections.load(Ordering::Relaxed)
    }
}

async fn serve_smtp(
    stream: TcpStream,
    tls: Option<Arc<rustls::ServerConfig>>,
    messages: Arc<Mutex<Vec<Vec<u8>>>>,
) -> std::io::Result<()> {
    let mut reader = BufReader::new(Box::new(stream) as BoxStream);
    reader.get_mut().write_all(b"220 fake.mx ESMTP\r\n").await?;
    let mut secure = false;
    let mut body: Vec<u8> = Vec::new();
    let mut in_data = false;
    let mut line = String::new();
    loop {
        line.clear();
        if reader.read_line(&mut line).await? == 0 {
            return Ok(());
        }
        let command = line.trim_end_matches(['\r', '\n']).to_string();
        if in_data {
            if command == "." {
                in_data = false;
                messages.lock().unwrap().push(std::mem::take(&mut body));
                reader.get_mut().write_all(b"250 2.0.0 queued\r\n").await?;
            } else {
                body.extend_from_slice(command.as_bytes());
                body.extend_from_slice(b"\r\n");
            }
            continue;
        }
        let upper = command.to_ascii_uppercase();
        if upper.starts_with("EHLO") {
            let reply = if tls.is_some() && !secure {
                "250-fake.mx greets you\r\n250 STARTTLS\r\n"
            } else {
                "250 fake.mx greets you\r\n"
            };
            reader.get_mut().write_all(reply.as_bytes()).await?;
        } else if upper == "STARTTLS" {
            reader.get_mut().write_all(b"220 2.0.0 ready\r\n").await?;
            let Some(server_config) = tls.clone() else {
                return Ok(());
            };
            let inner = reader.into_inner();
            let acceptor = tokio_rustls::TlsAcceptor::from(server_config);
            let Ok(tls_stream) = acceptor.accept(inner).await else {
                return Ok(());
            };
            reader = BufReader::new(Box::new(tls_stream) as BoxStream);
            secure = true;
        } else if upper.starts_with("MAIL") || upper.starts_with("RCPT") {
            reader.get_mut().write_all(b"250 2.1.0 ok\r\n").await?;
        } else if upper == "DATA" {
            reader.get_mut().write_all(b"354 go ahead\r\n").await?;
            in_data = true;
        } else if upper == "QUIT" {
            let _ = reader.get_mut().write_all(b"221 bye\r\n").await;
            return Ok(());
        } else {
            reader.get_mut().write_all(b"250 ok\r\n").await?;
        }
    }
}

// ---------------------------------------------------------------------------
// 测试环境
// ---------------------------------------------------------------------------

struct TestPki {
    server: Arc<rustls::ServerConfig>,
    root: rustls::pki_types::CertificateDer<'static>,
}

fn test_pki(hostname: &str) -> TestPki {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let leaf_key = KeyPair::generate().unwrap();
    let leaf_params = CertificateParams::new(vec![hostname.to_string()]).unwrap();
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
    TestPki {
        server: Arc::new(server),
        root: ca_cert.der().clone(),
    }
}

struct Env {
    worker: Arc<OutboundWorker>,
    server: FakeSmtp,
    _spool: tempfile::TempDir,
}

impl Env {
    async fn build(
        policy: Option<MtaStsPolicy>,
        server_tls: Option<Arc<rustls::ServerConfig>>,
        trust: rustls::pki_types::CertificateDer<'static>,
        mx_host: &str,
    ) -> Self {
        let server = FakeSmtp::start(server_tls).await;
        let clock = TestClock::new(NOW);
        let mta_sts: Arc<dyn crate::outbound::MtaStsPolicyProvider> = match policy {
            Some(policy) => cache_with_policy(&policy, clock.clone()).await,
            None => Arc::new(NoMtaSts),
        };
        let mut client = ClientConfig::new(
            "mail.example.test",
            client_config(TlsTrust::Only(vec![trust])).unwrap(),
        );
        client.port = server.port;
        client.timeouts = fast_timeouts();
        let mut deps = OutboundDeps::new(
            Arc::new(WorkerDns {
                mx_host: mx_host.to_string(),
            }),
            client,
        );
        deps.mta_sts = mta_sts;
        deps.clock = clock;
        let spool = tempfile::TempDir::new().unwrap();
        let config = OutboundConfig::new("mail.example.test", spool.path().to_path_buf());
        let worker = Arc::new(OutboundWorker::open(config, deps).unwrap());
        Self {
            worker,
            server,
            _spool: spool,
        }
    }

    fn publish(&self) {
        let body = b"Subject: mtasts\r\n\r\nhello";
        let entry = QueueEntry::new(
            "mtasts-1",
            "<alice@example.org>",
            ["bob@example.com".to_string()],
            body.len() as u64,
            NOW,
        );
        self.worker.store().publish(&entry, body).unwrap();
    }
}

fn fast_timeouts() -> Timeouts {
    Timeouts {
        connect: Duration::from_secs(2),
        greeting: Duration::from_secs(3),
        command: Duration::from_secs(3),
        data_accept: Duration::from_secs(3),
        data_block: Duration::from_secs(3),
        final_reply: Duration::from_secs(5),
        overall: Duration::from_secs(15),
    }
}

// ---------------------------------------------------------------------------
// 测试
// ---------------------------------------------------------------------------

#[tokio::test]
async fn worker_enforce_blocks_plaintext_delivery_and_defers() {
    let pki = test_pki("localhost");
    let env = Env::build(
        Some(policy_of(MtaStsMode::Enforce, &["localhost"])),
        None,
        pki.root,
        "localhost",
    )
    .await;
    env.publish();
    let report = env.worker.tick().await.unwrap();
    assert_eq!(report.delivered, 0);
    assert_eq!(report.deferred, 1);
    assert_eq!(report.bounced, 0);
    assert!(
        env.server.messages().is_empty(),
        "MTA-STS enforce 下不得用明文投递"
    );
    let metrics = env.worker.metrics();
    assert_eq!(metrics.mtasts_enforced_blocked, 1);
    assert_eq!(metrics.bounce_generated, 0);
    assert!(
        metrics
            .render_prometheus()
            .contains("mtasts_enforced_total{result=\"blocked\"} 1"),
        "enforce 阻断必须出 mtasts_enforced_total 指标"
    );
    let deferred = env
        .worker
        .store()
        .list(crate::outbound::QueueState::Deferred)
        .unwrap();
    assert_eq!(deferred.len(), 1);
    assert_eq!(
        env.worker.metrics().queue_depth_deferred,
        1,
        "策略失败必须进 deferred 等待重试"
    );
}

#[tokio::test]
async fn worker_enforce_blocks_mx_outside_policy_without_bounce() {
    let pki = test_pki("localhost");
    let env = Env::build(
        Some(policy_of(MtaStsMode::Enforce, &["other.example.com"])),
        None,
        pki.root,
        "localhost",
    )
    .await;
    env.publish();
    let report = env.worker.tick().await.unwrap();
    assert_eq!(report.delivered, 0);
    assert_eq!(report.deferred, 1);
    assert_eq!(report.bounced, 0);
    assert_eq!(env.server.connections(), 0, "MX 不在策略内时不得建立连接");
    assert_eq!(env.worker.metrics().mtasts_enforced_blocked, 1);
    assert_eq!(env.worker.metrics().delivery_failed, 0);
    let deferred = env
        .worker
        .store()
        .list(crate::outbound::QueueState::Deferred)
        .unwrap();
    let last_error = deferred[0].entry.last_error.as_ref().unwrap().summary();
    assert!(
        last_error.contains("4.7.1") && !last_error.is_empty(),
        "策略不匹配应按 4.7.1 临时失败延迟重试，实际 {last_error}"
    );
}

#[tokio::test]
async fn worker_testing_mode_delivers_and_records_metric() {
    let pki = test_pki("localhost");
    let env = Env::build(
        Some(policy_of(MtaStsMode::Testing, &["other.example.com"])),
        None,
        pki.root,
        "localhost",
    )
    .await;
    env.publish();
    let report = env.worker.tick().await.unwrap();
    assert_eq!(report.delivered, 1, "testing 不阻断投递");
    assert_eq!(env.server.messages().len(), 1);
    let metrics = env.worker.metrics();
    assert_eq!(metrics.mtasts_testing_allowed, 1);
    assert_eq!(
        metrics.mtasts_testing_tls_failure, 1,
        "testing 放行但实际明文，必须记 TLS 失败指标"
    );
    assert_eq!(metrics.mtasts_enforced_blocked, 0);
}

#[tokio::test]
async fn worker_enforce_with_trusted_tls_delivers_and_records_ok() {
    let pki = test_pki("localhost");
    let env = Env::build(
        Some(policy_of(MtaStsMode::Enforce, &["localhost"])),
        Some(Arc::clone(&pki.server)),
        pki.root,
        "localhost",
    )
    .await;
    env.publish();
    let report = env.worker.tick().await.unwrap();
    assert_eq!(report.delivered, 1);
    assert_eq!(env.server.messages().len(), 1);
    let metrics = env.worker.metrics();
    assert_eq!(metrics.mtasts_enforced_ok, 1);
    assert_eq!(metrics.mtasts_enforced_blocked, 0);
}

#[tokio::test]
async fn worker_enforce_matches_wildcard_policy_mx() {
    let pki = test_pki("mx.example.com");
    let env = Env::build(
        Some(policy_of(MtaStsMode::Enforce, &["*.example.com"])),
        Some(Arc::clone(&pki.server)),
        pki.root,
        "mx.example.com",
    )
    .await;
    env.publish();
    let report = env.worker.tick().await.unwrap();
    assert_eq!(report.delivered, 1, "*.example.com 必须匹配 mx.example.com");
    assert_eq!(env.server.messages().len(), 1);
    assert_eq!(env.worker.metrics().mtasts_enforced_ok, 1);
}

#[tokio::test]
async fn worker_without_policy_keeps_opportunistic_tls() {
    let pki = test_pki("localhost");
    let env = Env::build(None, None, pki.root, "localhost").await;
    env.publish();
    let report = env.worker.tick().await.unwrap();
    assert_eq!(report.delivered, 1, "无策略时保持机会式 TLS（可用明文）");
    assert_eq!(env.server.messages().len(), 1);
    let metrics = env.worker.metrics();
    assert_eq!(metrics.mtasts_enforced_ok, 0);
    assert_eq!(metrics.mtasts_testing_allowed, 0);
}

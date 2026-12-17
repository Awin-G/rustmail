//! [`super::mta_sts`] 的单元测试（独立文件保持单文件 ≤900 行）。
//!
//! 不依赖公网：DNS 用内存假解析器，HTTPS 用**进程内** rustls 服务器（rcgen 私有 CA）
//! 或直接喂内存响应字节。

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::fetch::{HttpsTarget, read_http_response};
use super::*;
use crate::outbound::config::Clock;
use crate::outbound::mx::{DnsError, DnsResolver, MxRecord};
use crate::outbound::tls::{TlsTrust, client_config};

// ---------------------------------------------------------------------------
// 假依赖
// ---------------------------------------------------------------------------

struct TestClock(AtomicI64);

impl TestClock {
    fn new(now: i64) -> Arc<Self> {
        Arc::new(Self(AtomicI64::new(now)))
    }

    fn advance(&self, seconds: i64) {
        self.0.fetch_add(seconds, Ordering::Relaxed);
    }
}

impl Clock for TestClock {
    fn now_unix(&self) -> i64 {
        self.0.load(Ordering::Relaxed)
    }
}

/// 内存假 DNS：TXT 响应按队列依次返回，记录查询名。
#[derive(Default)]
struct MockDns {
    responses: Mutex<Vec<Result<Vec<String>, DnsError>>>,
    txt_names: Mutex<Vec<String>>,
}

impl MockDns {
    fn with_txt(records: &[&str]) -> Arc<Self> {
        let dns = Arc::new(Self::default());
        dns.push_txt(records);
        dns
    }

    fn push_txt(&self, records: &[&str]) {
        self.responses.lock().unwrap().push(Ok(records
            .iter()
            .map(|record| (*record).to_string())
            .collect()));
    }

    fn push_error(&self, error: DnsError) {
        self.responses.lock().unwrap().push(Err(error));
    }

    fn txt_names(&self) -> Vec<String> {
        self.txt_names.lock().unwrap().clone()
    }
}

#[async_trait]
impl DnsResolver for MockDns {
    async fn lookup_mx(&self, _domain: &str) -> Result<Vec<MxRecord>, DnsError> {
        Err(DnsError::NoRecords)
    }

    async fn lookup_ipv4(&self, _host: &str) -> Result<Vec<std::net::Ipv4Addr>, DnsError> {
        Err(DnsError::NoRecords)
    }

    async fn lookup_ipv6(&self, _host: &str) -> Result<Vec<std::net::Ipv6Addr>, DnsError> {
        Err(DnsError::NoRecords)
    }

    async fn lookup_txt(&self, name: &str) -> Result<Vec<String>, DnsError> {
        self.txt_names.lock().unwrap().push(name.to_string());
        let mut responses = self.responses.lock().unwrap();
        if responses.is_empty() {
            return Ok(Vec::new());
        }
        responses.remove(0)
    }
}

/// 内存假 HTTPS 客户端：按队列返回响应体/错误，记录被调用的 URL。
#[derive(Default)]
struct MockFetcher {
    responses: Mutex<Vec<Result<Vec<u8>, StsFetchError>>>,
    urls: Mutex<Vec<String>>,
}

impl MockFetcher {
    fn push_body(&self, body: &str) {
        self.responses
            .lock()
            .unwrap()
            .push(Ok(body.as_bytes().to_vec()));
    }

    fn push_error(&self, error: StsFetchError) {
        self.responses.lock().unwrap().push(Err(error));
    }

    fn calls(&self) -> usize {
        self.urls.lock().unwrap().len()
    }

    fn urls(&self) -> Vec<String> {
        self.urls.lock().unwrap().clone()
    }
}

impl StsFetcher for MockFetcher {
    fn fetch(&self, url: &str, _max_bytes: usize) -> Result<Vec<u8>, StsFetchError> {
        self.urls.lock().unwrap().push(url.to_string());
        let mut responses = self.responses.lock().unwrap();
        if responses.is_empty() {
            return Err(StsFetchError::Io("测试没有配置响应".to_string()));
        }
        responses.remove(0)
    }
}

fn policy_text(mode: &str, mx: &[&str], max_age: u64) -> String {
    let mut text = format!("version: STSv1\r\nmode: {mode}\r\n");
    for pattern in mx {
        text.push_str(&format!("mx: {pattern}\r\n"));
    }
    text.push_str(&format!("max_age: {max_age}\r\n"));
    text
}

fn cache_raw(dns: Arc<MockDns>, fetcher: Arc<MockFetcher>, clock: Arc<TestClock>) -> StsCache {
    StsCache::new(Arc::new(StsResolver::new(dns, fetcher)), clock)
}

fn test_cache(
    dns: Arc<MockDns>,
    fetcher: Arc<MockFetcher>,
    clock: Arc<TestClock>,
) -> Arc<StsCache> {
    Arc::new(cache_raw(dns, fetcher, clock))
}

// ---------------------------------------------------------------------------
// TXT 解析（RFC 8461 §3.1）
// ---------------------------------------------------------------------------

#[test]
fn txt_single_valid_record_returns_id() {
    let records = vec!["v=STSv1; id=20160831085700Z;".to_string()];
    assert_eq!(parse_sts_txt(&records), Some("20160831085700Z".to_string()));
}

#[test]
fn txt_ignores_records_that_do_not_start_with_stsv1() {
    let records = vec!["v=spf1 -all".to_string(), "v=STSv1; id=abc123;".to_string()];
    assert_eq!(parse_sts_txt(&records), Some("abc123".to_string()));
}

#[test]
fn txt_multiple_sts_records_mean_no_policy() {
    let records = vec![
        "v=STSv1; id=aaa;".to_string(),
        "v=STSv1; id=bbb;".to_string(),
    ];
    assert_eq!(parse_sts_txt(&records), None);
}

#[test]
fn txt_invalid_id_is_rejected() {
    for record in [
        "v=STSv1; id=abc-def;",                           // 非 ALPHA/DIGIT
        "v=STSv1; id=;",                                  // 空 id
        "v=STSv1;",                                       // 缺 id
        "v=STSv1; id=012345678901234567890123456789012;", // 33 字符
        "v=STSv1; id=abc def;",                           // 含空格
    ] {
        assert_eq!(
            parse_sts_txt(&[record.to_string()]),
            None,
            "记录 {record:?} 必须判为无策略"
        );
    }
}

#[test]
fn txt_empty_or_missing_records_mean_no_policy() {
    assert_eq!(parse_sts_txt(&[]), None);
    assert_eq!(
        parse_sts_txt(&vec!["v=STSv1; id=abc;".to_string(); 2]),
        None
    );
}

// ---------------------------------------------------------------------------
// 策略文件解析（RFC 8461 §3.2）
// ---------------------------------------------------------------------------

#[test]
fn policy_parses_all_fields_and_normalizes_mx() {
    let text = "version: STSv1\r\nmode: enforce\r\nmx: Mail.Example.COM.\r\nmx: *.example.net\r\nmax_age: 604800\r\n";
    let policy = StsPolicyFile::parse(text.as_bytes()).unwrap();
    assert_eq!(policy.mode, MtaStsMode::Enforce);
    assert_eq!(policy.max_age_secs, 604_800);
    assert_eq!(policy.mx, vec!["mail.example.com", "*.example.net"]);
    assert!(!policy.max_age_clamped);
}

#[test]
fn policy_accepts_lf_only_and_unknown_fields() {
    let text =
        "version: STSv1\nmode: Enforce\nmx: mx.example.com\nmax_age: 86400\nx-custom: whatever\n";
    let policy = StsPolicyFile::parse(text.as_bytes()).unwrap();
    assert_eq!(policy.mode, MtaStsMode::Enforce);
    assert_eq!(policy.max_age_secs, 86_400);
}

#[test]
fn policy_mode_none_needs_no_mx() {
    let text = "version: STSv1\r\nmode: none\r\nmax_age: 86400\r\n";
    let policy = StsPolicyFile::parse(text.as_bytes()).unwrap();
    assert_eq!(policy.mode, MtaStsMode::None);
    assert!(policy.mx.is_empty());
}

#[test]
fn policy_rejects_unknown_mode() {
    let text = "version: STSv1\r\nmode: relaxed\r\nmx: mx.example.com\r\nmax_age: 86400\r\n";
    assert_eq!(
        StsPolicyFile::parse(text.as_bytes()),
        Err(StsPolicyError::InvalidMode("relaxed".to_string()))
    );
}

#[test]
fn policy_requires_version_mode_max_age_and_mx() {
    for (text, missing) in [
        (
            "mode: enforce\r\nmx: a.example\r\nmax_age: 86400\r\n",
            "version",
        ),
        (
            "version: STSv1\r\nmx: a.example\r\nmax_age: 86400\r\n",
            "mode",
        ),
        (
            "version: STSv1\r\nmode: enforce\r\nmx: a.example\r\n",
            "max_age",
        ),
        (
            "version: STSv1\r\nmode: enforce\r\nmax_age: 86400\r\n",
            "mx",
        ),
    ] {
        assert_eq!(
            StsPolicyFile::parse(text.as_bytes()),
            Err(StsPolicyError::MissingField(missing)),
            "文本 {text:?} 必须报缺 {missing}"
        );
    }
}

#[test]
fn policy_rejects_wrong_version() {
    let text = "version: STSv2\r\nmode: enforce\r\nmx: a.example\r\nmax_age: 86400\r\n";
    assert_eq!(
        StsPolicyFile::parse(text.as_bytes()),
        Err(StsPolicyError::InvalidVersion("STSv2".to_string()))
    );
}

#[test]
fn policy_max_age_above_rfc_limit_is_rejected() {
    for value in ["31557601", "-1", "abc", ""] {
        let text =
            format!("version: STSv1\r\nmode: enforce\r\nmx: a.example\r\nmax_age: {value}\r\n");
        assert!(
            matches!(
                StsPolicyFile::parse(text.as_bytes()),
                Err(StsPolicyError::InvalidMaxAge(_))
            ),
            "max_age={value:?} 必须拒绝"
        );
    }
    let max = "version: STSv1\r\nmode: enforce\r\nmx: a.example\r\nmax_age: 31557600\r\n";
    assert_eq!(
        StsPolicyFile::parse(max.as_bytes()).unwrap().max_age_secs,
        31_557_600
    );
}

#[test]
fn policy_max_age_below_local_min_is_clamped() {
    let text = "version: STSv1\r\nmode: enforce\r\nmx: a.example\r\nmax_age: 0\r\n";
    let policy = StsPolicyFile::parse(text.as_bytes()).unwrap();
    assert_eq!(policy.max_age_secs, MAX_AGE_MIN_SECS);
    assert!(policy.max_age_clamped);
}

#[test]
fn policy_duplicate_non_mx_fields_keep_first_value() {
    let text = "version: STSv1\r\nmode: testing\r\nmode: enforce\r\nmx: a.example\r\nmax_age: 86400\r\nmax_age: 999999\r\n";
    let policy = StsPolicyFile::parse(text.as_bytes()).unwrap();
    assert_eq!(policy.mode, MtaStsMode::Testing);
    assert_eq!(policy.max_age_secs, 86_400);
}

#[test]
fn policy_rejects_invalid_mx_forms() {
    for pattern in [
        "*",
        "*.",
        "foo.*.example.com",
        "bad host",
        "ümlaut.example",
        "a..b",
    ] {
        let text =
            format!("version: STSv1\r\nmode: enforce\r\nmx: {pattern}\r\nmax_age: 86400\r\n");
        assert!(
            matches!(
                StsPolicyFile::parse(text.as_bytes()),
                Err(StsPolicyError::InvalidMx(_))
            ),
            "mx={pattern:?} 必须拒绝"
        );
    }
}

#[test]
fn policy_rejects_too_many_mx_patterns() {
    let mut text = String::from("version: STSv1\r\nmode: enforce\r\n");
    for index in 0..=MAX_MX_PATTERNS {
        text.push_str(&format!("mx: mx{index}.example.com\r\n"));
    }
    text.push_str("max_age: 86400\r\n");
    assert_eq!(
        StsPolicyFile::parse(text.as_bytes()),
        Err(StsPolicyError::TooManyMx)
    );
}

// ---------------------------------------------------------------------------
// MX 匹配（RFC 8461 §4.1）
// ---------------------------------------------------------------------------

#[test]
fn mx_pattern_wildcard_matches_exactly_one_leftmost_label() {
    assert!(mx_matches_policy("*.example.com", "mail.example.com"));
    assert!(mx_matches_policy("*.example.com", "MAIL.Example.COM."));
    assert!(!mx_matches_policy("*.example.com", "example.com"));
    assert!(!mx_matches_policy("*.example.com", "foo.bar.example.com"));
}

#[test]
fn mx_pattern_literal_match_is_case_insensitive() {
    assert!(mx_matches_policy("mx.example.com", "MX.example.com."));
    assert!(mx_matches_policy("MX.Example.COM", "mx.example.com"));
    assert!(!mx_matches_policy("mx.example.com", "mx.example.net"));
    assert!(!mx_matches_policy("", ""));
}

#[test]
fn policy_and_txt_names_use_policy_host() {
    assert_eq!(
        policy_url("Example.COM."),
        Some("https://mta-sts.example.com/.well-known/mta-sts.txt".to_string())
    );
    assert_eq!(policy_url("bad host"), None);
    assert_eq!(STS_TXT_PREFIX, "_mta-sts.");
}

// ---------------------------------------------------------------------------
// HTTP 响应解析（内存字节，无网络）
// ---------------------------------------------------------------------------

#[test]
fn http_response_reads_content_length_body() {
    let response = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello";
    let body = read_http_response(&mut &response[..], 1024).unwrap();
    assert_eq!(body, b"hello");
}

#[test]
fn http_response_reads_eof_body_without_content_length() {
    let response = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nhello world";
    let body = read_http_response(&mut &response[..], 1024).unwrap();
    assert_eq!(body, b"hello world");
}

#[test]
fn http_response_decodes_chunked_body() {
    let response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
    let body = read_http_response(&mut &response[..], 1024).unwrap();
    assert_eq!(body, b"hello world");
}

#[test]
fn http_response_rejects_non_200_status() {
    let response =
        b"HTTP/1.1 302 Found\r\nLocation: https://evil.example/\r\nContent-Length: 0\r\n\r\n";
    assert_eq!(
        read_http_response(&mut &response[..], 1024),
        Err(StsFetchError::Status(302))
    );
}

#[test]
fn http_response_enforces_body_limit() {
    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123456789";
    assert_eq!(
        read_http_response(&mut &response[..], 4),
        Err(StsFetchError::TooLarge { limit: 4 })
    );
}

#[test]
fn https_target_parser_accepts_https_and_rejects_other_schemes() {
    let target = HttpsTarget::parse("https://mta-sts.example.com/.well-known/mta-sts.txt").unwrap();
    assert_eq!(target.host, "mta-sts.example.com");
    assert_eq!(target.port, 443);
    assert_eq!(target.path, "/.well-known/mta-sts.txt");
    let target = HttpsTarget::parse("https://mta-sts.example.com:8443/p").unwrap();
    assert_eq!(target.port, 8443);
    for url in [
        "http://mta-sts.example.com/.well-known/mta-sts.txt",
        "https:///p",
        "https://user@mta-sts.example.com/p",
        "https://mta-sts.example.com/p?x=1",
    ] {
        match HttpsTarget::parse(url) {
            Err(StsFetchError::InvalidUrl(_)) => {}
            other => panic!("URL {url:?} 必须被拒绝，实际 {other:?}"),
        }
    }
}

// ---------------------------------------------------------------------------
// 进程内 HTTPS 服务器（rcgen 私有 CA + tokio-rustls）
// ---------------------------------------------------------------------------

struct TestPki {
    server: Arc<rustls::ServerConfig>,
    root: rustls::pki_types::CertificateDer<'static>,
}

/// CA + `localhost` 叶子证书（客户端把 CA 当唯一信任根）。
fn test_pki() -> TestPki {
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
    TestPki {
        server: Arc::new(server),
        root: ca_cert.der().clone(),
    }
}

fn client_tls(roots: Vec<rustls::pki_types::CertificateDer<'static>>) -> Arc<rustls::ClientConfig> {
    client_config(TlsTrust::Only(roots)).unwrap()
}

/// 起一个进程内 HTTPS 服务器：每个连接回同一份响应字节，并记录请求头。
async fn start_https_server(
    server: Arc<rustls::ServerConfig>,
    response: Vec<u8>,
) -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let acceptor = tokio_rustls::TlsAcceptor::from(server);
    let requests = Arc::new(Mutex::new(Vec::new()));
    let requests_task = Arc::clone(&requests);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            let requests = Arc::clone(&requests_task);
            let response = response.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                let mut request = Vec::new();
                let mut chunk = [0u8; 1024];
                while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                    match tls.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => request.extend_from_slice(&chunk[..read]),
                    }
                }
                requests
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&request).into_owned());
                let _ = tls.write_all(&response).await;
                let _ = tls.shutdown().await;
            });
        }
    });
    (port, requests)
}

fn response_200(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

async fn fetch_blocking(
    fetcher: Arc<HttpsFetcher>,
    url: String,
    max_bytes: usize,
) -> Result<Vec<u8>, StsFetchError> {
    tokio::task::spawn_blocking(move || fetcher.fetch(&url, max_bytes))
        .await
        .unwrap()
}

#[tokio::test]
async fn https_fetcher_fetches_policy_over_verified_tls() {
    let pki = test_pki();
    let body = policy_text("enforce", &["mx.example.com"], 86_400);
    let (port, requests) = start_https_server(Arc::clone(&pki.server), response_200(&body)).await;
    let fetcher = Arc::new(HttpsFetcher::new(client_tls(vec![pki.root.clone()])));
    let url = format!("https://localhost:{port}/.well-known/mta-sts.txt");
    let fetched = fetch_blocking(fetcher, url, MAX_POLICY_BYTES)
        .await
        .unwrap();
    assert_eq!(fetched, body.as_bytes());
    let request = &requests.lock().unwrap()[0];
    assert!(request.starts_with("GET /.well-known/mta-sts.txt HTTP/1.1\r\n"));
    assert!(request.contains(&format!("Host: localhost:{port}\r\n")));
}

#[tokio::test]
async fn https_fetcher_rejects_untrusted_certificate() {
    let server_pki = test_pki();
    let other_pki = test_pki();
    let (port, _) = start_https_server(Arc::clone(&server_pki.server), response_200("x")).await;
    let fetcher = Arc::new(HttpsFetcher::new(client_tls(vec![other_pki.root.clone()])));
    let url = format!("https://localhost:{port}/.well-known/mta-sts.txt");
    match fetch_blocking(fetcher, url, MAX_POLICY_BYTES).await {
        Err(StsFetchError::Tls(_)) => {}
        other => panic!("自签证书不可信时必须报 TLS 错误，实际 {other:?}"),
    }
}

#[tokio::test]
async fn https_fetcher_rejects_redirect() {
    let pki = test_pki();
    let response =
        b"HTTP/1.1 301 Moved Permanently\r\nLocation: https://evil.example/\r\nContent-Length: 0\r\n\r\n"
            .to_vec();
    let (port, _) = start_https_server(Arc::clone(&pki.server), response).await;
    let fetcher = Arc::new(HttpsFetcher::new(client_tls(vec![pki.root.clone()])));
    let url = format!("https://localhost:{port}/.well-known/mta-sts.txt");
    assert_eq!(
        fetch_blocking(fetcher, url, MAX_POLICY_BYTES).await,
        Err(StsFetchError::Status(301))
    );
}

#[tokio::test]
async fn https_fetcher_enforces_body_limit_from_server() {
    let pki = test_pki();
    let big = "x".repeat(4096);
    let (port, _) = start_https_server(Arc::clone(&pki.server), response_200(&big)).await;
    let fetcher = Arc::new(HttpsFetcher::new(client_tls(vec![pki.root.clone()])));
    let url = format!("https://localhost:{port}/.well-known/mta-sts.txt");
    assert_eq!(
        fetch_blocking(fetcher, url, 64).await,
        Err(StsFetchError::TooLarge { limit: 64 })
    );
}

#[tokio::test]
async fn https_fetcher_rejects_non_https_url_without_network() {
    let pki = test_pki();
    let fetcher = HttpsFetcher::new(client_tls(vec![pki.root])).fetch("http://example.com/x", 1024);
    assert!(matches!(fetcher, Err(StsFetchError::InvalidUrl(_))));
}

#[path = "mta_sts_cache_tests.rs"]
mod cache_tests;

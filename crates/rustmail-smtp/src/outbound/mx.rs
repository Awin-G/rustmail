//! MX 解析与候选排序（`docs/protocol/smtp-extensions.md` §8.1、§8.2）。
//!
//! 规则按文档顺序执行，每一步都可断言：
//!
//! 1. `NXDOMAIN` → 永久失败 `5.4.4`；`SERVFAIL`/超时 → 临时失败 `4.4.1`；
//! 2. 空 MX 列表 → 隐式 MX（preference 0，指向域名本身）；有 MX 时**不**回退 A/AAAA；
//! 3. preference 升序，**同 preference 必须随机化**（RFC 5321 §5.1）；
//! 4. 每个 MX 目标至少解析出一个 A/AAAA，解析不出则该候选不可用；
//! 5. Null MX（RFC 7505，目标为 `.`）→ 立即永久失败 `5.1.2`，不得重试；
//! 6. 候选按 MX 顺序逐个尝试（尝试上限由调用方的 `max_candidates` 控制）。
//!
//! DNS 查询通过 [`DnsResolver`] 注入：生产用 [`HickoryDnsResolver`]，
//! 测试用内存假解析器，**不依赖外网**。A/AAAA 对同一 MX 主机并发查询，
//! 结果 IPv4 优先（`smtp-extensions.md` §8.2 的串行 + 短超时策略）。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use async_trait::async_trait;

/// 一条 MX 记录（preference 越小越优先）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MxRecord {
    pub preference: u16,
    /// 已去尾点、小写的主机名；Null MX 为 `.`。
    pub host: String,
}

/// DNS 查询失败分类（决定 `4xx defer` 还是 `5xx fail`）。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DnsError {
    #[error("域名不存在（NXDOMAIN）")]
    NoSuchDomain,
    #[error("没有记录")]
    NoRecords,
    #[error("DNS 查询超时")]
    Timeout,
    #[error("DNS 服务器失败: {0}")]
    ServerFailure(String),
}

/// DNS 解析器注入点（生产实现见 [`HickoryDnsResolver`]；`spawn_blocking` 语义由实现自理）。
#[async_trait]
pub trait DnsResolver: Send + Sync + 'static {
    async fn lookup_mx(&self, domain: &str) -> Result<Vec<MxRecord>, DnsError>;
    async fn lookup_ipv4(&self, host: &str) -> Result<Vec<Ipv4Addr>, DnsError>;
    async fn lookup_ipv6(&self, host: &str) -> Result<Vec<Ipv6Addr>, DnsError>;

    /// 查 TXT 记录（出站 MTA-STS 用 `_mta-sts.<domain>`，RFC 8461 §3.1）。
    ///
    /// 每个元素是一条 TXT 记录；同一记录内的多个 character-string **已按无空格拼接**
    /// （RFC 8461 §3.1 要求）。默认实现返回 [`DnsError::NoRecords`]：不提供 TXT 能力的
    /// 解析器会被消费侧当作“该域没有 MTA-STS 策略”，不会因此发不出信。
    async fn lookup_txt(&self, _name: &str) -> Result<Vec<String>, DnsError> {
        Err(DnsError::NoRecords)
    }
}

/// 一个可尝试的 MX 候选：主机名 + 按尝试顺序排好的地址（IPv4 在前）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MxCandidate {
    pub host: String,
    pub preference: u16,
    pub addrs: Vec<IpAddr>,
}

/// MX 解析的终态错误（带 RFC 3463 状态码，直接进 DSN / 队列记录）。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MxError {
    #[error("域名不存在: {domain}")]
    NoSuchDomain { domain: String },
    #[error("Null MX（RFC 7505）: {domain}")]
    NullMx { domain: String },
    #[error("所有 MX 候选都解析不出地址: {domain}")]
    NoUsableHosts { domain: String },
    #[error("MX 解析临时失败: {domain}: {detail}")]
    Temporary { domain: String, detail: String },
}

impl MxError {
    /// RFC 3463 状态码（`smtp-extensions.md` §8.5 映射表）。
    pub fn status(&self) -> &'static str {
        match self {
            Self::NoSuchDomain { .. } | Self::NoUsableHosts { .. } => "5.4.4",
            Self::NullMx { .. } => "5.1.2",
            Self::Temporary { .. } => "4.4.1",
        }
    }

    /// DSN `Action` 用：永久失败不重试，临时失败进 deferred。
    pub fn is_permanent(&self) -> bool {
        !matches!(self, Self::Temporary { .. })
    }

    pub fn summary(&self) -> String {
        format!("{} {}", self.status(), self)
    }
}

/// 规范化域名：去尾点、小写、拒绝空串与控制字符（外部输入不可信，`AGENTS.md` §3）。
fn normalize_domain(domain: &str) -> Result<String, MxError> {
    let domain = domain.trim().trim_end_matches('.');
    if domain.is_empty()
        || domain.len() > 253
        || domain
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b' ' || byte == b'/')
    {
        return Err(MxError::NoSuchDomain {
            domain: domain.to_string(),
        });
    }
    Ok(domain.to_ascii_lowercase())
}

/// 解析目标域的 MX 候选列表（已排序、已带地址、已截断）。
///
/// `entropy` 用于同 preference 组的随机化（由调用方提供时钟/队列 ID 派生的熵，
/// 测试可传固定值保证可断言）。
pub async fn resolve_candidates(
    domain: &str,
    resolver: &dyn DnsResolver,
    max_candidates: usize,
    entropy: u64,
) -> Result<Vec<MxCandidate>, MxError> {
    let domain = normalize_domain(domain)?;
    let mut records = match resolver.lookup_mx(&domain).await {
        Ok(records) => records,
        Err(DnsError::NoSuchDomain) => {
            return Err(MxError::NoSuchDomain { domain });
        }
        Err(err @ (DnsError::Timeout | DnsError::ServerFailure(_))) => {
            return Err(MxError::Temporary {
                domain,
                detail: err.to_string(),
            });
        }
        // RFC 5321 §5.1：没有 MX 记录 → 隐式 MX 指向域名本身。
        Err(DnsError::NoRecords) => vec![MxRecord {
            preference: 0,
            host: domain.clone(),
        }],
    };

    // Null MX：目标为 `.`（RFC 7505 §3），不得重试、不得回退 A/AAAA。
    if records.iter().any(|record| record.host == ".") {
        return Err(MxError::NullMx { domain });
    }
    for record in &mut records {
        record.host = record.host.trim_end_matches('.').to_ascii_lowercase();
    }
    records.retain(|record| !record.host.is_empty());
    if records.is_empty() {
        return Err(MxError::NoSuchDomain { domain });
    }

    sort_records(&mut records, entropy);
    let limit = max_candidates.max(1);
    records.truncate(limit);

    let mut candidates = Vec::with_capacity(records.len());
    let mut temporary_error: Option<String> = None;
    for record in records {
        match resolve_host(&record.host, resolver).await {
            Ok(addrs) if !addrs.is_empty() => candidates.push(MxCandidate {
                host: record.host,
                preference: record.preference,
                addrs,
            }),
            Ok(_) => {
                tracing::warn!(host = %record.host, "MX 主机解析不出 A/AAAA，跳过候选");
            }
            Err(HostError::Temporary(detail)) => {
                // 文档 §8.1 第 4 条：解析不出的候选视为不可用；但若失败是临时性的，
                // 全部候选都不可用时按临时失败重试（不能误判成永久失败）。
                tracing::warn!(host = %record.host, error = %detail, "MX 主机地址解析临时失败");
                temporary_error = Some(detail);
            }
            Err(HostError::NoRecords) => {
                tracing::warn!(host = %record.host, "MX 主机没有 A/AAAA 记录");
            }
        }
    }

    if candidates.is_empty() {
        return Err(match temporary_error {
            Some(detail) => MxError::Temporary { domain, detail },
            None => MxError::NoUsableHosts { domain },
        });
    }
    Ok(candidates)
}

enum HostError {
    NoRecords,
    Temporary(String),
}

/// 同一 MX 主机的 A/AAAA 并发解析；结果 IPv4 在前。
async fn resolve_host(host: &str, resolver: &dyn DnsResolver) -> Result<Vec<IpAddr>, HostError> {
    let (ipv4, ipv6) = tokio::join!(resolver.lookup_ipv4(host), resolver.lookup_ipv6(host));
    let mut addrs = Vec::new();
    let mut temporary: Option<String> = None;
    let mut saw_success = false;
    let ipv4: Result<Vec<IpAddr>, DnsError> = ipv4.map(|v| v.into_iter().map(IpAddr::V4).collect());
    let ipv6: Result<Vec<IpAddr>, DnsError> = ipv6.map(|v| v.into_iter().map(IpAddr::V6).collect());
    for result in [ipv4, ipv6] {
        match result {
            Ok(found) => {
                saw_success = true;
                addrs.extend(found);
            }
            Err(DnsError::NoRecords) => {}
            Err(err) => {
                temporary.get_or_insert_with(|| err.to_string());
            }
        }
    }
    if !addrs.is_empty() {
        return Ok(addrs);
    }
    if !saw_success && let Some(detail) = temporary {
        return Err(HostError::Temporary(detail));
    }
    Err(HostError::NoRecords)
}

/// preference 升序；同 preference 组用确定性 Fisher-Yates 打乱（RFC 5321 §5.1 要求随机化）。
fn sort_records(records: &mut [MxRecord], entropy: u64) {
    records.sort_by_key(|record| record.preference);
    let mut rng = entropy | 1;
    let mut start = 0;
    while start < records.len() {
        let mut end = start + 1;
        while end < records.len() && records[end].preference == records[start].preference {
            end += 1;
        }
        for index in (start + 1..end).rev() {
            rng = rng
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let pick = start + (rng as usize) % (index - start + 1);
            records.swap(index, pick);
        }
        start = end;
    }
}

/// 生产用 DNS 解析器：hickory-resolver（系统 `/etc/resolv.conf`，带缓存）。
pub struct HickoryDnsResolver {
    resolver: hickory_resolver::TokioResolver,
}

impl HickoryDnsResolver {
    /// 用系统 DNS 配置构造（阻塞读 `/etc/resolv.conf`，只在启动期调用）。
    pub fn system() -> Result<Self, DnsError> {
        let builder = hickory_resolver::TokioResolver::builder_tokio()
            .map_err(|err| DnsError::ServerFailure(format!("读取系统 DNS 配置失败: {err}")))?;
        let resolver = builder
            .build()
            .map_err(|err| DnsError::ServerFailure(format!("构造 DNS 解析器失败: {err}")))?;
        Ok(Self { resolver })
    }

    pub fn from_resolver(resolver: hickory_resolver::TokioResolver) -> Self {
        Self { resolver }
    }

    fn fqdn(name: &str) -> String {
        let name = name.trim_end_matches('.');
        format!("{name}.")
    }
}

fn map_net_error(err: hickory_resolver::net::NetError) -> DnsError {
    use hickory_resolver::net::DnsError as HickoryDnsError;
    use hickory_resolver::proto::op::ResponseCode;
    match err {
        hickory_resolver::net::NetError::Dns(HickoryDnsError::ResponseCode(
            ResponseCode::NXDomain,
        )) => DnsError::NoSuchDomain,
        hickory_resolver::net::NetError::Dns(HickoryDnsError::NoRecordsFound(_)) => {
            DnsError::NoRecords
        }
        hickory_resolver::net::NetError::Timeout => DnsError::Timeout,
        other => DnsError::ServerFailure(other.to_string()),
    }
}

#[async_trait]
impl DnsResolver for HickoryDnsResolver {
    async fn lookup_mx(&self, domain: &str) -> Result<Vec<MxRecord>, DnsError> {
        use hickory_resolver::proto::rr::{RData, RecordType};
        let lookup = self
            .resolver
            .lookup(Self::fqdn(domain), RecordType::MX)
            .await
            .map_err(map_net_error)?;
        let mut records = Vec::new();
        for record in lookup.answers() {
            if let RData::MX(mx) = &record.data {
                let host = if mx.exchange.is_root() {
                    ".".to_string()
                } else {
                    mx.exchange.to_utf8()
                };
                records.push(MxRecord {
                    preference: mx.preference,
                    host,
                });
            }
        }
        if records.is_empty() {
            return Err(DnsError::NoRecords);
        }
        Ok(records)
    }

    async fn lookup_ipv4(&self, host: &str) -> Result<Vec<Ipv4Addr>, DnsError> {
        use hickory_resolver::proto::rr::{RData, RecordType};
        let lookup = self
            .resolver
            .lookup(Self::fqdn(host), RecordType::A)
            .await
            .map_err(map_net_error)?;
        let mut addrs = Vec::new();
        for record in lookup.answers() {
            if let RData::A(a) = &record.data {
                addrs.push(a.0);
            }
        }
        if addrs.is_empty() {
            return Err(DnsError::NoRecords);
        }
        Ok(addrs)
    }

    async fn lookup_ipv6(&self, host: &str) -> Result<Vec<Ipv6Addr>, DnsError> {
        use hickory_resolver::proto::rr::{RData, RecordType};
        let lookup = self
            .resolver
            .lookup(Self::fqdn(host), RecordType::AAAA)
            .await
            .map_err(map_net_error)?;
        let mut addrs = Vec::new();
        for record in lookup.answers() {
            if let RData::AAAA(aaaa) = &record.data {
                addrs.push(aaaa.0);
            }
        }
        if addrs.is_empty() {
            return Err(DnsError::NoRecords);
        }
        Ok(addrs)
    }

    async fn lookup_txt(&self, name: &str) -> Result<Vec<String>, DnsError> {
        use hickory_resolver::proto::rr::{RData, RecordType};
        let lookup = self
            .resolver
            .lookup(Self::fqdn(name), RecordType::TXT)
            .await
            .map_err(map_net_error)?;
        let mut records = Vec::new();
        for record in lookup.answers() {
            if let RData::TXT(txt) = &record.data {
                // RFC 8461 §3.1：同一记录内的多个 character-string 按无空格拼接。
                let mut joined = Vec::new();
                for part in txt.txt_data.iter() {
                    joined.extend_from_slice(part);
                }
                records.push(String::from_utf8_lossy(&joined).into_owned());
            }
        }
        if records.is_empty() {
            return Err(DnsError::NoRecords);
        }
        Ok(records)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

    /// 内存假 DNS：按 (域名, 类型) 返回结果，测试不依赖外网。
    #[derive(Default)]
    struct FakeDns {
        mx: Mutex<HashMap<String, Result<Vec<MxRecord>, DnsError>>>,
        a: Mutex<HashMap<String, Result<Vec<Ipv4Addr>, DnsError>>>,
        aaaa: Mutex<HashMap<String, Result<Vec<Ipv6Addr>, DnsError>>>,
    }

    impl FakeDns {
        fn mx(self, domain: &str, records: Vec<(u16, &str)>) -> Self {
            self.mx.lock().unwrap().insert(
                domain.into(),
                Ok(records
                    .into_iter()
                    .map(|(preference, host)| MxRecord {
                        preference,
                        host: host.into(),
                    })
                    .collect()),
            );
            self
        }

        fn mx_error(self, domain: &str, error: DnsError) -> Self {
            self.mx.lock().unwrap().insert(domain.into(), Err(error));
            self
        }

        fn a(self, host: &str, addrs: &[&str]) -> Self {
            self.a.lock().unwrap().insert(
                host.into(),
                Ok(addrs.iter().map(|addr| addr.parse().unwrap()).collect()),
            );
            self
        }

        fn a_error(self, host: &str, error: DnsError) -> Self {
            self.a.lock().unwrap().insert(host.into(), Err(error));
            self
        }

        fn aaaa(self, host: &str, addrs: &[&str]) -> Self {
            self.aaaa.lock().unwrap().insert(
                host.into(),
                Ok(addrs.iter().map(|addr| addr.parse().unwrap()).collect()),
            );
            self
        }

        fn aaaa_error(self, host: &str, error: DnsError) -> Self {
            self.aaaa.lock().unwrap().insert(host.into(), Err(error));
            self
        }
    }

    #[async_trait]
    impl DnsResolver for FakeDns {
        async fn lookup_mx(&self, domain: &str) -> Result<Vec<MxRecord>, DnsError> {
            self.mx
                .lock()
                .unwrap()
                .get(domain)
                .cloned()
                .unwrap_or(Err(DnsError::NoRecords))
        }

        async fn lookup_ipv4(&self, host: &str) -> Result<Vec<Ipv4Addr>, DnsError> {
            self.a
                .lock()
                .unwrap()
                .get(host)
                .cloned()
                .unwrap_or(Err(DnsError::NoRecords))
        }

        async fn lookup_ipv6(&self, host: &str) -> Result<Vec<Ipv6Addr>, DnsError> {
            self.aaaa
                .lock()
                .unwrap()
                .get(host)
                .cloned()
                .unwrap_or(Err(DnsError::NoRecords))
        }
    }

    #[tokio::test]
    async fn sorts_by_preference_and_resolves_addresses() {
        let dns = FakeDns::default()
            .mx(
                "example.com",
                vec![(20, "mx2.example.com"), (10, "mx1.example.com")],
            )
            .a("mx1.example.com", &["192.0.2.1"])
            .a("mx2.example.com", &["192.0.2.2"]);
        let candidates = resolve_candidates("example.com", &dns, 8, 7).await.unwrap();
        assert_eq!(candidates.len(), 2);
        assert_eq!(candidates[0].host, "mx1.example.com");
        assert_eq!(candidates[0].preference, 10);
        assert_eq!(candidates[1].host, "mx2.example.com");
    }

    #[tokio::test]
    async fn ipv4_addresses_come_before_ipv6() {
        let dns = FakeDns::default()
            .mx("example.com", vec![(10, "mx.example.com")])
            .a("mx.example.com", &["192.0.2.10", "192.0.2.11"])
            .aaaa("mx.example.com", &["2001:db8::10"]);
        let candidates = resolve_candidates("example.com", &dns, 8, 1).await.unwrap();
        let addrs = &candidates[0].addrs;
        assert_eq!(addrs.len(), 3);
        assert!(addrs[0].is_ipv4() && addrs[1].is_ipv4());
        assert!(addrs[2].is_ipv6(), "IPv6 必须排在 IPv4 之后");
    }

    #[tokio::test]
    async fn same_preference_group_is_shuffled_but_grouped() {
        let dns = FakeDns::default()
            .mx(
                "example.com",
                vec![
                    (10, "a.example.com"),
                    (10, "b.example.com"),
                    (10, "c.example.com"),
                    (20, "d.example.com"),
                ],
            )
            .a("a.example.com", &["192.0.2.1"])
            .a("b.example.com", &["192.0.2.2"])
            .a("c.example.com", &["192.0.2.3"])
            .a("d.example.com", &["192.0.2.4"]);
        let first = resolve_candidates("example.com", &dns, 8, 42)
            .await
            .unwrap();
        let second = resolve_candidates("example.com", &dns, 8, 42)
            .await
            .unwrap();
        assert_eq!(first, second, "同一熵必须给出同一顺序（测试可断言）");
        assert_eq!(first.len(), 4);
        assert!(first[..3].iter().all(|c| c.preference == 10));
        assert_eq!(first[3].preference, 20);
        // 同 preference 组必须真的会被打乱（不是永远保持 DNS 返回顺序）。
        let original = ["a.example.com", "b.example.com", "c.example.com"];
        let mut seen_other_order = false;
        for entropy in 1..=64u64 {
            let candidates = resolve_candidates("example.com", &dns, 8, entropy)
                .await
                .unwrap();
            let hosts: Vec<&str> = candidates[..3].iter().map(|c| c.host.as_str()).collect();
            if hosts != original {
                seen_other_order = true;
                break;
            }
        }
        assert!(
            seen_other_order,
            "同 preference 组必须被打乱，不能沿用 DNS 返回顺序"
        );
    }

    #[tokio::test]
    async fn no_mx_records_uses_implicit_mx() {
        let dns = FakeDns::default().a("example.com", &["192.0.2.20"]);
        let candidates = resolve_candidates("example.com", &dns, 8, 3).await.unwrap();
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].host, "example.com");
        assert_eq!(candidates[0].preference, 0);
    }

    #[tokio::test]
    async fn null_mx_is_permanent_5_1_2() {
        let dns = FakeDns::default().mx("example.com", vec![(0, ".")]);
        let err = resolve_candidates("example.com", &dns, 8, 3)
            .await
            .unwrap_err();
        assert!(matches!(err, MxError::NullMx { .. }));
        assert_eq!(err.status(), "5.1.2");
        assert!(err.is_permanent());
    }

    #[tokio::test]
    async fn nxdomain_maps_to_5_4_4_and_timeout_to_4_4_1() {
        let dns = FakeDns::default().mx_error("nx.example", DnsError::NoSuchDomain);
        let err = resolve_candidates("nx.example", &dns, 8, 3)
            .await
            .unwrap_err();
        assert_eq!(err.status(), "5.4.4");
        assert!(err.is_permanent());

        let dns = FakeDns::default().mx_error("slow.example", DnsError::Timeout);
        let err = resolve_candidates("slow.example", &dns, 8, 3)
            .await
            .unwrap_err();
        assert_eq!(err.status(), "4.4.1");
        assert!(!err.is_permanent());
    }

    #[tokio::test]
    async fn unresolvable_mx_hosts_are_skipped() {
        let dns = FakeDns::default()
            .mx(
                "example.com",
                vec![(10, "dead.example.com"), (20, "alive.example.com")],
            )
            .a("dead.example.com", &[])
            .a("alive.example.com", &["192.0.2.30"]);
        let candidates = resolve_candidates("example.com", &dns, 8, 3).await.unwrap();
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].host, "alive.example.com");
    }

    #[tokio::test]
    async fn all_hosts_unresolvable_is_permanent() {
        let dns = FakeDns::default()
            .mx("example.com", vec![(10, "dead.example.com")])
            .a("dead.example.com", &[]);
        let err = resolve_candidates("example.com", &dns, 8, 3)
            .await
            .unwrap_err();
        assert!(matches!(err, MxError::NoUsableHosts { .. }));
        assert_eq!(err.status(), "5.4.4");
    }

    #[tokio::test]
    async fn address_lookup_timeout_on_every_host_is_temporary() {
        let dns = FakeDns::default()
            .mx("example.com", vec![(10, "slow.example.com")])
            .a_error("slow.example.com", DnsError::Timeout)
            .aaaa_error("slow.example.com", DnsError::Timeout);
        let err = resolve_candidates("example.com", &dns, 8, 3)
            .await
            .unwrap_err();
        assert!(matches!(err, MxError::Temporary { .. }));
        assert_eq!(err.status(), "4.4.1");
    }

    #[tokio::test]
    async fn max_candidates_truncates_after_sorting() {
        let dns = FakeDns::default()
            .mx(
                "example.com",
                vec![
                    (30, "mx3.example.com"),
                    (10, "mx1.example.com"),
                    (20, "mx2.example.com"),
                ],
            )
            .a("mx1.example.com", &["192.0.2.1"])
            .a("mx2.example.com", &["192.0.2.2"])
            .a("mx3.example.com", &["192.0.2.3"]);
        let candidates = resolve_candidates("example.com", &dns, 2, 3).await.unwrap();
        assert_eq!(candidates.len(), 2);
        assert_eq!(candidates[0].preference, 10);
        assert_eq!(candidates[1].preference, 20);
    }
}

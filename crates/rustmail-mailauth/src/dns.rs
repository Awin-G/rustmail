//! DNS 抽象层：异步 trait + `hickory-resolver` 默认实现 + 测试用 mock。
//!
//! 为什么要 trait：SPF/DKIM/DMARC/ARC 的判定完全由 DNS 内容决定，把 DNS 抽出来之后
//! 所有协议逻辑都能在**无网络**的单元测试里构造任意应答（包括 SERVFAIL、超时、空应答、
//! 多条记录），这是 `docs/protocol/mail-security.md` §10 验收点可自动化的前提。
//!
//! 默认实现 [`HickoryResolver`] 基于 `hickory-resolver` 的 tokio 解析器：
//!
//! - **异步**：内部是 tokio 网络任务，绝不在 async 上下文里做阻塞 `getaddrinfo`；
//! - **缓存**：解析器自带正/负缓存（容量与 TTL 上下限可配，见 [`ResolverSettings`]）；
//! - **超时与重试**：`timeout` × `attempts` 是单次查询的硬预算，超出映射为
//!   [`DnsError::Timeout`]（→ SPF `temperror` / DKIM `temperror`，不是 `fail`）。
//!
//! 错误分类刻意保持 SPF/DKIM 需要的粒度：**NXDOMAIN 与 NODATA 必须可区分**（void lookup
//! 计数把两者都算作 void，但 DKIM 把“记录不存在”映射成 PERMFAIL，把“SERVFAIL/超时”
//! 映射成 TEMPFAIL，方向相反），因此不能让底层错误类型泄漏到协议层。

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use thiserror::Error;

/// DNS 查询失败的类型化原因。
///
/// [`DnsError::is_temporary`] 是协议层唯一的分类入口：SPF 用它区分 `temperror` /
/// `none`，DKIM 用它区分 TEMPFAIL / PERMFAIL（RFC 6376 §6.1.2）。
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DnsError {
    /// RCODE 3：名字不存在。
    #[error("domain does not exist (NXDOMAIN)")]
    NxDomain,
    /// 查询超时（`hickory-resolver` 的 timeout × attempts 用尽）。
    #[error("dns query timed out")]
    Timeout,
    /// RCODE 2 或其它非 0/3 的应答码（SERVFAIL / REFUSED / FORMERR ...）。
    #[error("dns server failure")]
    Servfail,
    /// 传输层或解析器内部错误（网络不可达、报文畸形等），按临时失败处理。
    #[error("dns transport error: {0}")]
    Transport(String),
}

impl DnsError {
    /// 是否属于“稍后重试可能成功”的临时失败。
    ///
    /// NXDOMAIN 是**确定性**的否定答案，不是临时失败；这是 SPF/DKIM 里最容易写反的一处。
    pub fn is_temporary(&self) -> bool {
        match self {
            Self::NxDomain => false,
            Self::Timeout | Self::Servfail | Self::Transport(_) => true,
        }
    }
}

/// 一条 TXT 记录：一个 RR 内部的多个 character-string（每段 ≤ 255 字节）。
///
/// 协议层（SPF §3.3 / DKIM §3.6.2.2 / DMARC §6.6.3）要求**无空格拼接**，因此这里保留
/// 分段而不是提前拼好，方便按协议各自决定是否保留原始分段。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxtRecord {
    chunks: Vec<Vec<u8>>,
}

impl TxtRecord {
    /// 由多段字节构造。
    pub fn new(chunks: Vec<Vec<u8>>) -> Self {
        Self { chunks }
    }

    /// 由单段字符串构造（测试与 mock 最常用）。
    pub fn from_text(text: impl Into<String>) -> Self {
        Self {
            chunks: vec![text.into().into_bytes()],
        }
    }

    /// 协议的“无空格拼接”视图。
    pub fn concatenated(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.chunks.iter().map(Vec::len).sum());
        for chunk in &self.chunks {
            out.extend_from_slice(chunk);
        }
        out
    }

    /// 拼接后按 UTF-8 解码（非法字节用 `U+FFFD` 替换，协议层随后自会判语法错）。
    pub fn to_lossy_string(&self) -> String {
        String::from_utf8_lossy(&self.concatenated()).into_owned()
    }

    /// 原始分段（诊断/日志用）。
    pub fn chunks(&self) -> &[Vec<u8>] {
        &self.chunks
    }
}

impl From<&str> for TxtRecord {
    fn from(value: &str) -> Self {
        Self::from_text(value)
    }
}

impl From<String> for TxtRecord {
    fn from(value: String) -> Self {
        Self::from_text(value)
    }
}

/// MX 记录：偏好值 + 交换主机名（已去掉末尾点、保留原大小写以外的语义）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MxRecord {
    /// RFC 1035 §3.3.9 的 PREFERENCE，越小越优先。
    pub preference: u16,
    /// EXCHANGE 主机名（末尾点已去掉）。
    pub exchange: String,
}

/// 异步 DNS 查询接口。实现者必须内部保证并发安全（`&self` 调用）。
///
/// 约定：
/// - **成功但无记录**（NODATA，RCODE 0 / answer count 0）返回 `Ok(vec![])`；
/// - **NXDOMAIN** 返回 `Err(DnsError::NxDomain)`；
/// - 其它失败按 [`DnsError`] 分类，不得 panic、不得阻塞线程。
#[async_trait]
pub trait DnsResolver: Send + Sync {
    /// TXT 查询。返回顺序不保证语义（除 MX 外），协议层自行排序/筛选。
    async fn lookup_txt(&self, name: &str) -> Result<Vec<TxtRecord>, DnsError>;
    /// A 查询。
    async fn lookup_a(&self, name: &str) -> Result<Vec<Ipv4Addr>, DnsError>;
    /// AAAA 查询。
    async fn lookup_aaaa(&self, name: &str) -> Result<Vec<Ipv6Addr>, DnsError>;
    /// MX 查询（返回值未排序，协议层按 preference 排序）。
    async fn lookup_mx(&self, name: &str) -> Result<Vec<MxRecord>, DnsError>;
    /// PTR 查询（`ip` → 主机名列表）。
    async fn lookup_ptr(&self, ip: IpAddr) -> Result<Vec<String>, DnsError>;
}

/// `hickory-resolver` 默认实现的构造参数。
///
/// 默认值对应 `docs/protocol/mail-security.md` §9.3 的 DNS 预算：单次查询 5s、重试 2 次，
/// 缓存 2048 条；TTL 下限 30s、上限 3600s（与文档 §2.4/§3.4 一致）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolverSettings {
    /// 单次查询超时。
    pub timeout: Duration,
    /// 单次查询的重试次数（`hickory-resolver` 语义：总共 `attempts` 次尝试）。
    pub attempts: usize,
    /// 正/负缓存条数上限。
    pub cache_size: u64,
    /// 正缓存 TTL 上限（避免上游给出超长 TTL）。
    pub positive_max_ttl: Duration,
    /// 负缓存 TTL 上限。
    pub negative_max_ttl: Duration,
}

impl Default for ResolverSettings {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(5),
            attempts: 2,
            cache_size: 2048,
            positive_max_ttl: Duration::from_secs(3600),
            negative_max_ttl: Duration::from_secs(300),
        }
    }
}

/// 基于 `hickory-resolver` 的默认异步解析器（自带缓存、超时、重试）。
///
/// 构造需要 tokio 运行时上下文（解析器会 spawn 后台任务）。
pub struct HickoryResolver {
    inner: hickory_resolver::TokioResolver,
}

impl fmt::Debug for HickoryResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HickoryResolver").finish_non_exhaustive()
    }
}

impl HickoryResolver {
    /// 用系统 `/etc/resolv.conf` 与给定参数构造。
    pub fn system(settings: ResolverSettings) -> Result<Self, DnsError> {
        let mut builder = hickory_resolver::TokioResolver::builder_tokio()
            .map_err(|err| DnsError::Transport(err.to_string()))?;
        {
            let options = builder.options_mut();
            options.timeout = settings.timeout;
            options.attempts = settings.attempts;
            options.cache_size = settings.cache_size;
            options.positive_max_ttl = Some(settings.positive_max_ttl);
            options.negative_max_ttl = Some(settings.negative_max_ttl);
            // 缓存也必须遵守下限，否则上游 TTL=0 会让每封邮件都重新查询。
            options.positive_min_ttl = Some(Duration::from_secs(30));
        }
        let inner = builder
            .build()
            .map_err(|err| DnsError::Transport(err.to_string()))?;
        Ok(Self { inner })
    }

    /// 自行指定上游名字服务器（测试/自建递归时使用）。
    pub fn with_nameservers(
        settings: ResolverSettings,
        servers: impl IntoIterator<Item = std::net::SocketAddr>,
    ) -> Result<Self, DnsError> {
        use hickory_resolver::config::{NameServerConfig, ResolverConfig};
        let name_servers = servers
            .into_iter()
            .map(|server| NameServerConfig::udp_and_tcp(server.ip()))
            .collect();
        let mut builder = hickory_resolver::TokioResolver::builder_with_config(
            ResolverConfig::from_name_servers(name_servers),
            hickory_resolver::net::runtime::TokioRuntimeProvider::new(),
        );
        {
            let options = builder.options_mut();
            options.timeout = settings.timeout;
            options.attempts = settings.attempts;
            options.cache_size = settings.cache_size;
        }
        let inner = builder
            .build()
            .map_err(|err| DnsError::Transport(err.to_string()))?;
        Ok(Self { inner })
    }
}

/// 把 `hickory` 的 `NetError` 映射成协议层可用的 [`DnsError`]。
fn map_net_error(err: &hickory_resolver::net::NetError) -> DnsError {
    use hickory_resolver::net::{DnsError as HickoryDnsError, NetError};
    use hickory_resolver::proto::op::ResponseCode;
    match err {
        NetError::Timeout | NetError::Busy => DnsError::Timeout,
        NetError::Dns(HickoryDnsError::ResponseCode(ResponseCode::NXDomain)) => DnsError::NxDomain,
        NetError::Dns(HickoryDnsError::ResponseCode(_)) => DnsError::Servfail,
        NetError::Dns(HickoryDnsError::NoRecordsFound(no_records)) => {
            if no_records.response_code == ResponseCode::NXDomain {
                DnsError::NxDomain
            } else {
                // RCODE 0 但 answer 为空：NODATA。返回空集而非错误，交给调用方计 void。
                // 这里只能借错误通道表达，故在 lookup 包装里单独处理。
                DnsError::Transport("nodata".to_string())
            }
        }
        other => DnsError::Transport(other.to_string()),
    }
}

/// 把 `NoRecordsFound(NODATA)` 这个特殊情况转成空结果。
fn map_lookup<T>(
    result: Result<T, hickory_resolver::net::NetError>,
) -> Result<Option<T>, DnsError> {
    use hickory_resolver::net::{DnsError as HickoryDnsError, NetError};
    use hickory_resolver::proto::op::ResponseCode;
    match result {
        Ok(value) => Ok(Some(value)),
        Err(NetError::Dns(HickoryDnsError::NoRecordsFound(no_records)))
            if no_records.response_code != ResponseCode::NXDomain =>
        {
            Ok(None)
        }
        Err(err) => Err(map_net_error(&err)),
    }
}

#[async_trait]
impl DnsResolver for HickoryResolver {
    async fn lookup_txt(&self, name: &str) -> Result<Vec<TxtRecord>, DnsError> {
        use hickory_resolver::proto::rr::RData;
        let fqdn = format!("{}.", name.trim_end_matches('.'));
        let lookup = match map_lookup(self.inner.txt_lookup(fqdn).await)? {
            Some(lookup) => lookup,
            None => return Ok(Vec::new()),
        };
        let mut out = Vec::new();
        for record in lookup.answers() {
            if let RData::TXT(txt) = &record.data {
                out.push(TxtRecord::new(
                    txt.txt_data.iter().map(|part| part.to_vec()).collect(),
                ));
            }
        }
        Ok(out)
    }

    async fn lookup_a(&self, name: &str) -> Result<Vec<Ipv4Addr>, DnsError> {
        use hickory_resolver::proto::rr::RData;
        let fqdn = format!("{}.", name.trim_end_matches('.'));
        let lookup = match map_lookup(self.inner.ipv4_lookup(fqdn).await)? {
            Some(lookup) => lookup,
            None => return Ok(Vec::new()),
        };
        Ok(lookup
            .answers()
            .iter()
            .filter_map(|record| match &record.data {
                RData::A(addr) => Some(addr.0),
                _ => None,
            })
            .collect())
    }

    async fn lookup_aaaa(&self, name: &str) -> Result<Vec<Ipv6Addr>, DnsError> {
        use hickory_resolver::proto::rr::RData;
        let fqdn = format!("{}.", name.trim_end_matches('.'));
        let lookup = match map_lookup(self.inner.ipv6_lookup(fqdn).await)? {
            Some(lookup) => lookup,
            None => return Ok(Vec::new()),
        };
        Ok(lookup
            .answers()
            .iter()
            .filter_map(|record| match &record.data {
                RData::AAAA(addr) => Some(addr.0),
                _ => None,
            })
            .collect())
    }

    async fn lookup_mx(&self, name: &str) -> Result<Vec<MxRecord>, DnsError> {
        use hickory_resolver::proto::rr::RData;
        let fqdn = format!("{}.", name.trim_end_matches('.'));
        let lookup = match map_lookup(self.inner.mx_lookup(fqdn).await)? {
            Some(lookup) => lookup,
            None => return Ok(Vec::new()),
        };
        Ok(lookup
            .answers()
            .iter()
            .filter_map(|record| match &record.data {
                RData::MX(mx) => Some(MxRecord {
                    preference: mx.preference,
                    exchange: mx.exchange.to_utf8().trim_end_matches('.').to_string(),
                }),
                _ => None,
            })
            .collect())
    }

    async fn lookup_ptr(&self, ip: IpAddr) -> Result<Vec<String>, DnsError> {
        use hickory_resolver::proto::rr::RData;
        let reverse = reverse_name(ip);
        let lookup = match map_lookup(
            self.inner
                .lookup(reverse, hickory_resolver::proto::rr::RecordType::PTR)
                .await,
        )? {
            Some(lookup) => lookup,
            None => return Ok(Vec::new()),
        };
        Ok(lookup
            .answers()
            .iter()
            .filter_map(|record| match &record.data {
                RData::PTR(name) => Some(name.to_utf8().trim_end_matches('.').to_string()),
                _ => None,
            })
            .collect())
    }
}

/// IPv4/IPv6 → `in-addr.arpa` / `ip6.arpa` 反向名（RFC 1035 §3.5 / RFC 3596 §2.5）。
pub fn reverse_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(v6) => {
            let mut labels = Vec::with_capacity(32);
            for byte in v6.octets().iter().rev() {
                labels.push(format!("{:x}", byte & 0x0f));
                labels.push(format!("{:x}", byte >> 4));
            }
            format!("{}.ip6.arpa", labels.join("."))
        }
    }
}

/// 测试/离线场景的 mock 解析器：预先塞入应答，支持注入错误并记录查询序列。
///
/// 所有状态用 `Arc<Mutex<..>>` 共享，`clone()` 得到同一份数据（方便在 `async_trait`
/// 对象间传递）。方法返回 `&self` 以便链式构造。
#[derive(Debug, Clone, Default)]
pub struct MockResolver {
    data: Arc<Mutex<MockData>>,
}

#[derive(Debug, Default)]
struct MockData {
    txt: HashMap<String, Vec<TxtRecord>>,
    a: HashMap<String, Vec<Ipv4Addr>>,
    aaaa: HashMap<String, Vec<Ipv6Addr>>,
    mx: HashMap<String, Vec<MxRecord>>,
    ptr: HashMap<IpAddr, Vec<String>>,
    errors: HashMap<(String, MockQueryKind), DnsError>,
    queries: Vec<QueryRecord>,
}

/// mock 里可单独注入错误的查询类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MockQueryKind {
    /// TXT。
    Txt,
    /// A。
    A,
    /// AAAA。
    Aaaa,
    /// MX。
    Mx,
    /// PTR。
    Ptr,
}

/// mock 记录的一次查询，用于断言“查询预算没有超”、“某域名未被查询”。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryRecord {
    /// 查询类型。
    pub kind: MockQueryKind,
    /// 规范化后的查询名（PTR 记录的是 IP 字符串）。
    pub name: String,
}

impl MockResolver {
    /// 空 mock：任何未显式设置的查询都返回 NXDOMAIN（与真实 DNS 的缺省行为一致）。
    pub fn new() -> Self {
        Self::default()
    }

    fn key(name: &str) -> String {
        name.trim_end_matches('.').to_ascii_lowercase()
    }

    /// 设置一条 TXT 记录（单段）。
    pub fn set_txt(&self, name: &str, text: &str) -> &Self {
        self.set_txt_records(name, vec![TxtRecord::from_text(text)])
    }

    /// 设置多条 TXT 记录。
    pub fn set_txt_records(&self, name: &str, records: Vec<TxtRecord>) -> &Self {
        self.data
            .lock()
            .expect("mock resolver 锁被 poison")
            .txt
            .insert(Self::key(name), records);
        self
    }

    /// 设置一条由多个 character-string 组成的 TXT 记录（测 §3.3 拼接）。
    pub fn set_txt_chunks(&self, name: &str, chunks: &[&str]) -> &Self {
        let chunks = chunks.iter().map(|part| part.as_bytes().to_vec()).collect();
        self.set_txt_records(name, vec![TxtRecord::new(chunks)])
    }

    /// 设置 A 记录。
    pub fn set_a(&self, name: &str, ips: &[&str]) -> &Self {
        let ips = ips
            .iter()
            .map(|ip| ip.parse().expect("mock A 记录必须是合法 IPv4"))
            .collect();
        self.data
            .lock()
            .expect("mock resolver 锁被 poison")
            .a
            .insert(Self::key(name), ips);
        self
    }

    /// 设置 AAAA 记录。
    pub fn set_aaaa(&self, name: &str, ips: &[&str]) -> &Self {
        let ips = ips
            .iter()
            .map(|ip| ip.parse().expect("mock AAAA 记录必须是合法 IPv6"))
            .collect();
        self.data
            .lock()
            .expect("mock resolver 锁被 poison")
            .aaaa
            .insert(Self::key(name), ips);
        self
    }

    /// 设置 MX 记录。
    pub fn set_mx(&self, name: &str, records: &[(u16, &str)]) -> &Self {
        let records = records
            .iter()
            .map(|(preference, exchange)| MxRecord {
                preference: *preference,
                exchange: exchange.to_string(),
            })
            .collect();
        self.data
            .lock()
            .expect("mock resolver 锁被 poison")
            .mx
            .insert(Self::key(name), records);
        self
    }

    /// 设置 PTR 记录。
    pub fn set_ptr(&self, ip: &str, names: &[&str]) -> &Self {
        let ip: IpAddr = ip.parse().expect("mock PTR 记录必须是合法 IP");
        self.data
            .lock()
            .expect("mock resolver 锁被 poison")
            .ptr
            .insert(ip, names.iter().map(|name| name.to_string()).collect());
        self
    }

    /// 为某类查询注入错误（优先于已设置的记录返回）。
    pub fn set_error(&self, name: &str, kind: MockQueryKind, error: DnsError) -> &Self {
        self.data
            .lock()
            .expect("mock resolver 锁被 poison")
            .errors
            .insert((Self::key(name), kind), error);
        self
    }

    /// 已发生的查询序列（按发生顺序）。
    pub fn queries(&self) -> Vec<QueryRecord> {
        self.data
            .lock()
            .expect("mock resolver 锁被 poison")
            .queries
            .clone()
    }

    /// 已发生的查询条数（SPF 预算断言用）。
    pub fn query_count(&self) -> usize {
        self.data
            .lock()
            .expect("mock resolver 锁被 poison")
            .queries
            .len()
    }

    fn fail(&self, kind: MockQueryKind, name: &str) -> Result<(), DnsError> {
        let mut data = self.data.lock().expect("mock resolver 锁被 poison");
        data.queries.push(QueryRecord {
            kind,
            name: name.to_string(),
        });
        let key = (Self::key(name), kind);
        match data.errors.get(&key) {
            Some(error) => Err(error.clone()),
            None => Ok(()),
        }
    }

    fn answered<T: Clone>(
        &self,
        name: &str,
        table: &HashMap<String, Vec<T>>,
    ) -> Result<Vec<T>, DnsError> {
        match table.get(&Self::key(name)) {
            Some(values) => Ok(values.clone()),
            // 未设置 = 名字不存在，与真实 DNS 一致。
            None => Err(DnsError::NxDomain),
        }
    }
}

#[async_trait]
impl DnsResolver for MockResolver {
    async fn lookup_txt(&self, name: &str) -> Result<Vec<TxtRecord>, DnsError> {
        self.fail(MockQueryKind::Txt, name)?;
        let data = self.data.lock().expect("mock resolver 锁被 poison");
        self.answered(name, &data.txt)
    }

    async fn lookup_a(&self, name: &str) -> Result<Vec<Ipv4Addr>, DnsError> {
        self.fail(MockQueryKind::A, name)?;
        let data = self.data.lock().expect("mock resolver 锁被 poison");
        self.answered(name, &data.a)
    }

    async fn lookup_aaaa(&self, name: &str) -> Result<Vec<Ipv6Addr>, DnsError> {
        self.fail(MockQueryKind::Aaaa, name)?;
        let data = self.data.lock().expect("mock resolver 锁被 poison");
        self.answered(name, &data.aaaa)
    }

    async fn lookup_mx(&self, name: &str) -> Result<Vec<MxRecord>, DnsError> {
        self.fail(MockQueryKind::Mx, name)?;
        let data = self.data.lock().expect("mock resolver 锁被 poison");
        self.answered(name, &data.mx)
    }

    async fn lookup_ptr(&self, ip: IpAddr) -> Result<Vec<String>, DnsError> {
        self.fail(MockQueryKind::Ptr, &ip.to_string())?;
        let data = self.data.lock().expect("mock resolver 锁被 poison");
        Ok(data.ptr.get(&ip).cloned().unwrap_or_default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_classify_temporary_correctly() {
        assert!(DnsError::Timeout.is_temporary());
        assert!(DnsError::Servfail.is_temporary());
        assert!(!DnsError::NxDomain.is_temporary());
        assert!(DnsError::Transport("boom".into()).is_temporary());
    }

    #[test]
    fn txt_record_concatenates_without_spaces() {
        let record = TxtRecord::new(vec![b"v=spf1 ".to_vec(), b"-all".to_vec()]);
        assert_eq!(record.to_lossy_string(), "v=spf1 -all");
        assert_eq!(record.chunks().len(), 2);
    }

    #[test]
    fn reverse_name_for_ipv4_and_ipv6() {
        assert_eq!(
            reverse_name("192.0.2.10".parse().unwrap()),
            "10.2.0.192.in-addr.arpa"
        );
        assert_eq!(
            reverse_name("2001:db8::1".parse().unwrap()),
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"
        );
    }

    #[tokio::test]
    async fn mock_returns_configured_answers_and_records_queries() {
        let resolver = MockResolver::new();
        resolver.set_txt("example.org", "v=spf1 -all");
        assert_eq!(
            resolver.lookup_txt("EXAMPLE.ORG.").await.unwrap()[0].to_lossy_string(),
            "v=spf1 -all"
        );
        assert_eq!(resolver.query_count(), 1);
        assert_eq!(resolver.queries()[0].kind, MockQueryKind::Txt);

        let err = resolver.lookup_txt("missing.example").await.unwrap_err();
        assert_eq!(err, DnsError::NxDomain);
    }

    #[tokio::test]
    async fn mock_injects_typed_errors() {
        let resolver = MockResolver::new();
        resolver.set_error("example.org", MockQueryKind::Txt, DnsError::Servfail);
        assert_eq!(
            resolver.lookup_txt("example.org").await.unwrap_err(),
            DnsError::Servfail
        );
    }
}

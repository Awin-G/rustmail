//! 最小同步 HTTPS 客户端（MTA-STS 取策略专用，RFC 8461 §3.3）。
//!
//! 只做三件事：解析 `https://host[:port]/path`、用 rustls 建立**校验证书链与主机名**的
//! TLS 连接、发一条 `GET` 并解析 HTTP 响应。刻意不引入 `ureq`/`reqwest`：本 crate 已有
//! `rustls` + `rustls-native-certs`，直接用 [`rustls::StreamOwned`] 零新增依赖、体积最小。
//!
//! 硬约束：
//! - 只接受 `200`；**3xx 不跟随**、不使用 HTTP 缓存（RFC 8461 §3.3）；
//! - 证书链/主机名校验由 rustls 强制，没有关闭开关；SNI 取 Policy Host（RFC 8461 §7.1）；
//! - 响应体与响应头都有上限（防资源耗尽），超限报 [`StsFetchError::TooLarge`]；
//! - 同步阻塞接口，调用方必须包 `tokio::task::spawn_blocking`。

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use super::super::tls::{self, TlsTrust};

/// 响应头上限（本地防御性上限；策略响应头远小于此）。
pub const MAX_RESPONSE_HEADER_BYTES: usize = 16 * 1024;
/// HTTPS 取策略的整体超时（RFC 8461 §3.3 建议 ≤1 分钟，这里取更严格的 10 s）。
pub const DEFAULT_FETCH_TIMEOUT: Duration = Duration::from_secs(10);

/// HTTPS 取策略失败分类（对应 TLS-RPT 的 `sts-policy-fetch-error` 等）。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StsFetchError {
    #[error("策略 URL 不合法: {0}")]
    InvalidUrl(String),
    #[error("连接策略主机失败: {0}")]
    Connect(String),
    #[error("HTTPS 证书/握手失败: {0}")]
    Tls(String),
    #[error("策略 HTTPS 状态码不是 200（3xx 不跟随）: {0}")]
    Status(u16),
    #[error("策略响应超过 {limit} 字节上限")]
    TooLarge { limit: usize },
    #[error("HTTP 响应不合法: {0}")]
    Protocol(String),
    #[error("策略 HTTPS I/O 失败: {0}")]
    Io(String),
}

/// 取策略用的最小 HTTPS 客户端（同步阻塞；调用方负责 `spawn_blocking`）。
///
/// 生产实现是 [`HttpsFetcher`]；测试注入内存假实现或进程内 HTTPS 服务器，**不依赖公网**。
pub trait StsFetcher: Send + Sync + 'static {
    /// 用 HTTPS `GET` 取 `url` 的响应体，最多读 `max_bytes` 字节。
    ///
    /// 实现必须：只接受 HTTPS、校验证书链与主机名、**不跟随 3xx**、不使用 HTTP 缓存。
    fn fetch(&self, url: &str, max_bytes: usize) -> Result<Vec<u8>, StsFetchError>;
}

/// 用 rustls + 根证书实现的最小同步 HTTPS 客户端。
///
/// `tls` 配置决定信任根：生产用 [`HttpsFetcher::from_system_roots`]（系统根证书），
/// 测试用 [`crate::outbound::tls::TlsTrust::Only`] 注入私有 CA。两种情况下证书链与
/// 主机名校验都是 rustls 默认行为，不可关闭。
pub struct HttpsFetcher {
    tls: Arc<rustls::ClientConfig>,
    timeout: Duration,
}

impl std::fmt::Debug for HttpsFetcher {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HttpsFetcher")
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl HttpsFetcher {
    /// 用给定 rustls 配置构造（根证书与主机名校验由该配置决定）。
    pub fn new(tls: Arc<rustls::ClientConfig>) -> Self {
        Self {
            tls,
            timeout: DEFAULT_FETCH_TIMEOUT,
        }
    }

    /// 生产用法：系统根证书（`rustls-native-certs`）。**启动期**调用（会读系统信任库）。
    pub fn from_system_roots() -> Result<Self, StsFetchError> {
        let tls = tls::client_config(TlsTrust::System)
            .map_err(|err| StsFetchError::Tls(format!("加载系统根证书失败: {err}")))?;
        Ok(Self::new(tls))
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    fn connect(&self, host: &str, port: u16) -> Result<TcpStream, StsFetchError> {
        let addrs: Vec<SocketAddr> = (host, port)
            .to_socket_addrs()
            .map_err(|err| StsFetchError::Connect(format!("{host}:{port} 解析失败: {err}")))?
            .collect();
        if addrs.is_empty() {
            return Err(StsFetchError::Connect(format!("{host}:{port} 没有地址")));
        }
        let mut last_error = None;
        for addr in addrs {
            match TcpStream::connect_timeout(&addr, self.timeout) {
                Ok(stream) => return Ok(stream),
                Err(err) => last_error = Some(format!("{addr}: {err}")),
            }
        }
        Err(StsFetchError::Connect(
            last_error.unwrap_or_else(|| "没有可用地址".to_string()),
        ))
    }

    fn exchange(
        &self,
        stream: TcpStream,
        target: &HttpsTarget,
        max_bytes: usize,
    ) -> Result<Vec<u8>, StsFetchError> {
        stream
            .set_read_timeout(Some(self.timeout))
            .map_err(map_io_error)?;
        stream
            .set_write_timeout(Some(self.timeout))
            .map_err(map_io_error)?;
        // SNI + 主机名由 rustls 的 ServerName 决定；证书校验不可关闭。
        let server_name =
            tls::server_name(&target.host).map_err(|err| StsFetchError::Tls(err.to_string()))?;
        let connection = rustls::ClientConnection::new(Arc::clone(&self.tls), server_name)
            .map_err(|err| StsFetchError::Tls(err.to_string()))?;
        let mut stream = rustls::StreamOwned::new(connection, stream);
        let request = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: rustmail-mta-sts/1\r\nAccept: text/plain\r\nConnection: close\r\n\r\n",
            target.path,
            target.host_header()
        );
        stream.write_all(request.as_bytes()).map_err(map_io_error)?;
        stream.flush().map_err(map_io_error)?;
        read_http_response(&mut stream, max_bytes)
    }
}

impl StsFetcher for HttpsFetcher {
    fn fetch(&self, url: &str, max_bytes: usize) -> Result<Vec<u8>, StsFetchError> {
        let target = HttpsTarget::parse(url)?;
        let stream = self.connect(&target.host, target.port)?;
        self.exchange(stream, &target, max_bytes)
    }
}

/// 解析 `https://host[:port]/path`（只支持本模块需要的最小子集，不跟随重定向）。
#[derive(Debug)]
pub(super) struct HttpsTarget {
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) path: String,
}

impl HttpsTarget {
    pub(super) fn parse(url: &str) -> Result<Self, StsFetchError> {
        let rest = url
            .strip_prefix("https://")
            .ok_or_else(|| StsFetchError::InvalidUrl(format!("不是 https URL: {url}")))?;
        if rest.is_empty() || rest.starts_with('/') || rest.contains(['@', '#', '?', '\\', ' ']) {
            return Err(StsFetchError::InvalidUrl(url.to_string()));
        }
        let (authority, path) = match rest.find('/') {
            Some(index) => (&rest[..index], &rest[index..]),
            None => (rest, "/"),
        };
        let (host, port) = match authority.rfind(':') {
            Some(index) => {
                let port: u16 = authority[index + 1..]
                    .parse()
                    .map_err(|_| StsFetchError::InvalidUrl(url.to_string()))?;
                (&authority[..index], port)
            }
            None => (authority, 443),
        };
        if host.is_empty() || host.contains('[') || host.contains(']') {
            return Err(StsFetchError::InvalidUrl(url.to_string()));
        }
        if !super::policy::is_valid_hostname(host) {
            return Err(StsFetchError::InvalidUrl(url.to_string()));
        }
        if !path.starts_with('/') {
            return Err(StsFetchError::InvalidUrl(url.to_string()));
        }
        Ok(Self {
            host: host.to_ascii_lowercase(),
            port,
            path: path.to_string(),
        })
    }

    fn host_header(&self) -> String {
        if self.port == 443 {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// 读取并校验一条 HTTP 响应（只接受 200；3xx/4xx/5xx 都是错误，不跟随重定向）。
pub(super) fn read_http_response(
    stream: &mut impl Read,
    max_bytes: usize,
) -> Result<Vec<u8>, StsFetchError> {
    let mut raw = Vec::with_capacity(1024);
    let header_end = loop {
        if let Some(position) = find_header_end(&raw) {
            break position;
        }
        if raw.len() > MAX_RESPONSE_HEADER_BYTES {
            return Err(StsFetchError::Protocol("响应头超过上限".to_string()));
        }
        let mut chunk = [0u8; 1024];
        let read = read_some(stream, &mut chunk)?;
        if read == 0 {
            return Err(StsFetchError::Protocol("响应头未完整即断开".to_string()));
        }
        raw.extend_from_slice(&chunk[..read]);
    };
    let (status, content_length, chunked) = {
        let head = std::str::from_utf8(&raw[..header_end])
            .map_err(|_| StsFetchError::Protocol("响应头不是 UTF-8".to_string()))?;
        let mut lines = head.split("\r\n");
        let status = parse_status_code(lines.next().unwrap_or_default())?;
        let mut content_length: Option<usize> = None;
        let mut chunked = false;
        for line in lines {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            match name.trim().to_ascii_lowercase().as_str() {
                "content-length" => content_length = value.trim().parse::<usize>().ok(),
                "transfer-encoding" => {
                    let value = value.trim().to_ascii_lowercase();
                    chunked = value.split(',').any(|part| part.trim() == "chunked");
                }
                _ => {}
            }
        }
        (status, content_length, chunked)
    };
    if status != 200 {
        return Err(StsFetchError::Status(status));
    }
    let leftover = raw.split_off(header_end + 4);
    let mut reader = BodyReader::new(stream, leftover);
    if chunked {
        read_chunked_body(&mut reader, max_bytes)
    } else if let Some(length) = content_length {
        read_fixed_body(&mut reader, length, max_bytes)
    } else {
        reader.read_to_end(max_bytes)
    }
}

fn find_header_end(bytes: &[u8]) -> Option<usize> {
    bytes.windows(4).position(|window| window == b"\r\n\r\n")
}

fn parse_status_code(line: &str) -> Result<u16, StsFetchError> {
    let mut parts = line.split_whitespace();
    let version = parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/") {
        return Err(StsFetchError::Protocol(format!("状态行不合法: {line:?}")));
    }
    parts
        .next()
        .and_then(|code| code.parse::<u16>().ok())
        .filter(|code| (100..=599).contains(code))
        .ok_or_else(|| StsFetchError::Protocol(format!("状态码不合法: {line:?}")))
}

/// 带“已读前缀”的响应体读取器（响应头与响应体在同一个 TCP 读块里时用）。
struct BodyReader<'a, R: Read> {
    stream: &'a mut R,
    pending: Vec<u8>,
    position: usize,
}

impl<'a, R: Read> BodyReader<'a, R> {
    fn new(stream: &'a mut R, pending: Vec<u8>) -> Self {
        Self {
            stream,
            pending,
            position: 0,
        }
    }

    fn fill(&mut self) -> Result<bool, StsFetchError> {
        if self.position < self.pending.len() {
            return Ok(true);
        }
        self.pending.clear();
        self.position = 0;
        let mut chunk = [0u8; 4096];
        match read_some(self.stream, &mut chunk)? {
            0 => Ok(false),
            read => {
                self.pending.extend_from_slice(&chunk[..read]);
                Ok(true)
            }
        }
    }

    fn take(&mut self) -> Result<Option<u8>, StsFetchError> {
        if !self.fill()? {
            return Ok(None);
        }
        let byte = self.pending[self.position];
        self.position += 1;
        Ok(Some(byte))
    }

    fn read_line(&mut self, limit: usize) -> Result<Vec<u8>, StsFetchError> {
        let mut line = Vec::new();
        loop {
            match self.take()? {
                None => {
                    return Err(StsFetchError::Protocol("响应体在行结束前截断".to_string()));
                }
                Some(b'\n') => {
                    if line.last() == Some(&b'\r') {
                        line.pop();
                    }
                    return Ok(line);
                }
                Some(byte) => {
                    line.push(byte);
                    if line.len() > limit {
                        return Err(StsFetchError::Protocol("响应体单行过长".to_string()));
                    }
                }
            }
        }
    }

    fn read_into(&mut self, out: &mut Vec<u8>, count: usize) -> Result<(), StsFetchError> {
        let mut remaining = count;
        while remaining > 0 {
            if !self.fill()? {
                return Err(StsFetchError::Protocol("响应体在读完前截断".to_string()));
            }
            let available = self.pending.len() - self.position;
            let take = available.min(remaining);
            out.extend_from_slice(&self.pending[self.position..self.position + take]);
            self.position += take;
            remaining -= take;
        }
        Ok(())
    }

    fn read_to_end(&mut self, max_bytes: usize) -> Result<Vec<u8>, StsFetchError> {
        let mut body = Vec::new();
        loop {
            if !self.fill()? {
                return Ok(body);
            }
            let available = self.pending.len() - self.position;
            if body.len() + available > max_bytes {
                return Err(StsFetchError::TooLarge { limit: max_bytes });
            }
            body.extend_from_slice(&self.pending[self.position..]);
            self.position = self.pending.len();
        }
    }
}

fn read_fixed_body(
    reader: &mut BodyReader<'_, impl Read>,
    length: usize,
    max_bytes: usize,
) -> Result<Vec<u8>, StsFetchError> {
    if length > max_bytes {
        return Err(StsFetchError::TooLarge { limit: max_bytes });
    }
    let mut body = Vec::with_capacity(length.min(8192));
    reader.read_into(&mut body, length)?;
    Ok(body)
}

/// `Transfer-Encoding: chunked` 解码（HTTP/1.1 服务器可能忽略 `Connection: close` 的简写）。
fn read_chunked_body(
    reader: &mut BodyReader<'_, impl Read>,
    max_bytes: usize,
) -> Result<Vec<u8>, StsFetchError> {
    let mut body = Vec::new();
    loop {
        let line = reader.read_line(1024)?;
        let size_text = line.split(|byte| *byte == b';').next().unwrap_or(&line);
        let size_text = std::str::from_utf8(size_text)
            .map_err(|_| StsFetchError::Protocol("chunk 长度不是 ASCII".to_string()))?
            .trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| StsFetchError::Protocol(format!("chunk 长度非法: {size_text:?}")))?;
        if size == 0 {
            // 0 长度 chunk 之后是 trailer，读到空行结束。
            while !reader.read_line(1024)?.is_empty() {}
            return Ok(body);
        }
        if body.len() + size > max_bytes {
            return Err(StsFetchError::TooLarge { limit: max_bytes });
        }
        reader.read_into(&mut body, size)?;
        if !reader.read_line(4)?.is_empty() {
            return Err(StsFetchError::Protocol("chunk 数据后缺少 CRLF".to_string()));
        }
    }
}

fn read_some(stream: &mut impl Read, buffer: &mut [u8]) -> Result<usize, StsFetchError> {
    loop {
        match stream.read(buffer) {
            Ok(read) => return Ok(read),
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(map_io_error(err)),
        }
    }
}

/// 把 I/O 错误映射成带类型的失败；rustls 的证书/主机名错误单独归类（TLS-RPT 可报告）。
fn map_io_error(err: std::io::Error) -> StsFetchError {
    if let Some(source) = err.get_ref()
        && let Some(tls_error) = source.downcast_ref::<rustls::Error>()
    {
        return StsFetchError::Tls(tls_error.to_string());
    }
    StsFetchError::Io(err.to_string())
}

//! 连接级读写缓冲与 TLS 注入点（`docs/protocol/pop3.md` §1、§10、§11.5）。
//!
//! - 读缓冲从 [`READ_BUFFER_INITIAL`]（4 KiB）起步；超长行的字节**边读边丢**，
//!   缓冲上限 ≈ 单行上限 + 一个读块，不会被慢速攻击撑爆；
//! - 写缓冲固定上限 [`WRITE_BUFFER_MAX`]（8 KiB），超出即 flush（背压来自 socket）；
//! - `RETR`/`TOP` 的正文块用 [`Io::write_chunk`] 绕过写缓冲直接写流，
//!   单连接内存与邮件大小无关（`AGENTS.md` §4）；
//! - TLS 由二进制层实现，通过 [`TlsUpgrader`]（`STLS`）与 [`TlsAcceptor`]
//!   （995 隐式 TLS）注入，本 crate 不依赖 rustls。
//!
//! 缓冲内**只放明文**：TLS 升级时 [`Io::take_stream`] 与 [`Io::replace_stream`]
//! 都会清空读写缓冲（`RFC 2595 §4`、`docs/protocol/pop3.md` §5.2）。

use std::future::Future;
use std::pin::Pin;

use bytes::BytesMut;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

/// 空闲连接读缓冲初始值。
pub const READ_BUFFER_INITIAL: usize = 4 * 1024;
/// 每次从 socket 读取的块大小（POP3 命令短，无需 IMAP 的 8 KiB）。
pub const READ_CHUNK: usize = 4 * 1024;
/// 写缓冲上限；超出后调用方应 flush。
pub const WRITE_BUFFER_MAX: usize = 8 * 1024;

/// 可被会话层持有的双向字节流。
pub trait PlainStream: AsyncRead + AsyncWrite + Unpin + Send + Sync {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send + Sync> PlainStream for T {}

/// TLS 握手失败。
#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("TLS 握手失败: {0}")]
    Handshake(String),
    #[error("未配置 TLS")]
    Unavailable,
}

/// `STLS` 升级结果（`Box` 化的 future，保持 [`TlsUpgrader`] object-safe）。
pub type TlsUpgradeFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Box<dyn PlainStream>, TlsError>> + Send + 'a>>;

/// 明文流 → TLS 流的注入点（实现放二进制层，依赖 `tokio-rustls`）。
pub trait TlsUpgrader: Send + Sync {
    fn upgrade(&self, stream: Box<dyn PlainStream>) -> TlsUpgradeFuture<'_>;
}

/// 隐式 TLS（995）的注入点：二进制层用 `TlsAcceptor` 套好流后再交给本 crate。
pub type TlsAcceptFuture<'a> =
    Pin<Box<dyn Future<Output = std::io::Result<Box<dyn PlainStream>>> + Send + 'a>>;

pub trait TlsAcceptor: Send + Sync {
    /// 完成 TLS 握手，返回已加密的流；失败只影响这条连接。
    fn accept(&self, stream: TcpStream) -> TlsAcceptFuture<'_>;
}

/// 一次 `read_line` 的结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LineRead {
    /// 一条完整命令（不含 CRLF）。
    Line(Vec<u8>),
    /// 行超过上限：已吞掉整行，连接保持（`docs/protocol/pop3.md` §10）。
    TooLong,
    /// 裸 `\n` 行结束（`RFC 1939 §3` 只认 `CRLF`）：已吞掉整行。
    BareLf,
    /// 对端关闭（半行数据丢弃，**不得**进入 UPDATE）。
    Eof,
}

/// 一条连接的读写缓冲。
pub struct Io {
    stream: Option<Box<dyn PlainStream>>,
    read_buf: BytesMut,
    write_buf: Vec<u8>,
    /// 正在丢弃一个超长行（直到下一个 `\n`）。
    discarding: bool,
}

impl Io {
    pub fn new(stream: Box<dyn PlainStream>) -> Self {
        Self {
            stream: Some(stream),
            read_buf: BytesMut::with_capacity(READ_BUFFER_INITIAL),
            write_buf: Vec::with_capacity(WRITE_BUFFER_MAX),
            discarding: false,
        }
    }

    /// 取出底层流（`STLS` 升级用；取出后 [`Io`] 处于不可读写状态）。
    pub fn take_stream(&mut self) -> Option<Box<dyn PlainStream>> {
        self.read_buf.clear();
        self.write_buf.clear();
        self.discarding = false;
        self.stream.take()
    }

    /// 替换底层流并清空明文缓冲（`STLS` 成功后调用）。
    pub fn replace_stream(&mut self, stream: Box<dyn PlainStream>) {
        self.stream = Some(stream);
        self.read_buf = BytesMut::with_capacity(READ_BUFFER_INITIAL);
        self.write_buf.clear();
        self.discarding = false;
    }

    fn stream(&mut self) -> std::io::Result<&mut Box<dyn PlainStream>> {
        self.stream
            .as_mut()
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotConnected, "连接流已取出"))
    }

    /// 读一条命令；`max_payload` 是命令行载荷上限（不含 CRLF）。
    ///
    /// 超长行与裸 `\n` 都会**吞掉整行**后返回对应事件，保证后续命令不被错位解析。
    pub async fn read_line(&mut self, max_payload: usize) -> std::io::Result<LineRead> {
        loop {
            if let Some(position) = self.read_buf.iter().position(|byte| *byte == b'\n') {
                let mut frame = self.read_buf.split_to(position + 1);
                if self.discarding {
                    self.discarding = false;
                    return Ok(LineRead::TooLong);
                }
                let crlf = frame.len() >= 2 && frame[frame.len() - 2] == b'\r';
                let payload_len = if crlf {
                    frame.len() - 2
                } else {
                    frame.len() - 1
                };
                if payload_len > max_payload {
                    return Ok(LineRead::TooLong);
                }
                if !crlf {
                    return Ok(LineRead::BareLf);
                }
                frame.truncate(payload_len);
                return Ok(LineRead::Line(frame.to_vec()));
            }
            if self.discarding {
                // 超长行的中间块：直接丢弃，缓冲不增长。
                self.read_buf.clear();
            } else if self.read_buf.len() > max_payload + 1 {
                // 还没有换行但已经确定超长：进入丢弃模式。
                self.discarding = true;
                self.read_buf.clear();
            }
            let read = self.read_more().await?;
            if read == 0 {
                self.read_buf.clear();
                return Ok(LineRead::Eof);
            }
        }
    }

    async fn read_more(&mut self) -> std::io::Result<usize> {
        self.read_buf.reserve(READ_CHUNK);
        let Self {
            stream, read_buf, ..
        } = self;
        let stream = stream
            .as_mut()
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotConnected, "连接流已取出"))?;
        stream.read_buf(read_buf).await
    }

    // ------------------------------------------------------------- 写

    pub fn put_str(&mut self, text: &str) {
        self.write_buf.extend_from_slice(text.as_bytes());
    }

    pub fn put_bytes(&mut self, bytes: &[u8]) {
        self.write_buf.extend_from_slice(bytes);
    }

    pub fn put_u64(&mut self, value: u64) {
        let mut buffer = [0u8; 20];
        let mut index = buffer.len();
        let mut value = value;
        loop {
            index -= 1;
            buffer[index] = b'0' + (value % 10) as u8;
            value /= 10;
            if value == 0 {
                break;
            }
        }
        self.write_buf.extend_from_slice(&buffer[index..]);
    }

    pub fn put_crlf(&mut self) {
        self.write_buf.extend_from_slice(b"\r\n");
    }

    /// 追加一条状态行（`+OK`/`-ERR`，文本超长自动截断）。
    pub fn put_status(
        &mut self,
        ok: bool,
        code: Option<crate::protocol::ResponseCode>,
        text: &str,
    ) {
        crate::protocol::append_status(&mut self.write_buf, ok, code, text);
    }

    /// 追加一条多行应答的内容行（自动 dot-stuffing）。
    pub fn put_content_line(&mut self, line: &str) {
        crate::protocol::append_content_line(&mut self.write_buf, line);
    }

    /// 追加多行应答终止符。
    pub fn put_multiline_end(&mut self) {
        crate::protocol::append_multiline_end(&mut self.write_buf);
    }

    pub fn pending_write(&self) -> usize {
        self.write_buf.len()
    }

    /// 写缓冲达到上限时 flush（`LIST`/`UIDL` 大列表的背压点）。
    pub async fn flush_if_large(&mut self) -> std::io::Result<()> {
        if self.write_buf.len() >= WRITE_BUFFER_MAX {
            self.flush().await?;
        }
        Ok(())
    }

    pub async fn flush(&mut self) -> std::io::Result<()> {
        if self.write_buf.is_empty() {
            let stream = self.stream()?;
            return stream.flush().await;
        }
        let data = std::mem::take(&mut self.write_buf);
        let stream = self.stream()?;
        let result = match stream.write_all(&data).await {
            Ok(()) => stream.flush().await,
            Err(error) => Err(error),
        };
        let mut recycled = data;
        recycled.clear();
        if recycled.capacity() <= WRITE_BUFFER_MAX {
            self.write_buf = recycled;
        }
        result
    }

    /// 先 flush 缓冲，再把整块字节直接写到流（`RETR`/`TOP` 的正文块）。
    pub async fn write_chunk(&mut self, chunk: &[u8]) -> std::io::Result<()> {
        self.flush().await?;
        let stream = self.stream()?;
        stream.write_all(chunk).await
    }

    /// 写缓冲里的字节数超过空闲预算时缩容（会话边界调用）。
    pub fn shrink(&mut self) {
        if self.read_buf.is_empty() && self.read_buf.capacity() > READ_BUFFER_INITIAL {
            self.read_buf = BytesMut::with_capacity(READ_BUFFER_INITIAL);
        }
        if self.write_buf.capacity() > WRITE_BUFFER_MAX {
            self.write_buf = Vec::with_capacity(WRITE_BUFFER_MAX);
        }
    }
}

impl std::fmt::Debug for Io {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Io")
            .field("stream", &self.stream.is_some())
            .field("read_buf", &self.read_buf.len())
            .field("write_buf", &self.write_buf.len())
            .field("discarding", &self.discarding)
            .finish()
    }
}

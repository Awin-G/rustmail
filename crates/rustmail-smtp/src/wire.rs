//! 连接 I/O 基础设施：流类型擦除、TLS 升级挂钩、有界行读取。
//!
//! 内存约束（docs/architecture/memory-budget.md）：读缓冲初始 4 KiB、按需翻倍、
//! 上限 64 KiB；空闲时缩回 4 KiB，保证每个空闲连接常量级内存。

use std::time::Duration;

use async_trait::async_trait;
use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// 读缓冲初始容量（4 KiB）。
pub const READ_BUFFER_INITIAL: usize = 4 * 1024;
/// 读缓冲硬上限（64 KiB）。
pub const READ_BUFFER_MAX: usize = 64 * 1024;

/// 会话可用流：可读可写、`Unpin`、可跨 task（M2 的 `tokio-rustls` 流满足）。
pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T> AsyncStream for T where T: AsyncRead + AsyncWrite + Unpin + Send {}

/// 类型擦除后的连接流。
pub type BoxStream = Box<dyn AsyncStream>;

/// TLS 升级失败。
#[derive(Debug, thiserror::Error)]
#[error("TLS 升级失败: {0}")]
pub struct TlsUpgradeError(pub String);

impl TlsUpgradeError {
    pub fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

/// STARTTLS 的传输层挂钩。
///
/// M1 只定义接口，不做 TLS 实现；M2 用 `tokio-rustls` 实现：
/// 收到 `220 Ready to start TLS` 并 flush 后，把同一 TCP 流升级为 TLS 流返回。
#[async_trait]
pub trait TlsUpgrader: Send {
    async fn upgrade(&mut self, io: BoxStream) -> Result<BoxStream, TlsUpgradeError>;
}

/// 未配置 TLS 后端时的占位实现（M1 默认）。
///
/// 若配置了 `starttls_available = true` 却没有真实升级器，`STARTTLS` 会在这里
/// 失败并按 RFC 3207 §4 直接关闭（此时已回 220，不能再发 SMTP 应答）。
pub struct NoTlsUpgrader;

#[async_trait]
impl TlsUpgrader for NoTlsUpgrader {
    async fn upgrade(&mut self, _io: BoxStream) -> Result<BoxStream, TlsUpgradeError> {
        Err(TlsUpgradeError::new("本进程未配置 TLS 升级器"))
    }
}

/// 行终止符类型（用于 strict CRLF 判定）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineEnding {
    CrLf,
    /// 裸 LF：互操作性容忍，但 DATA 结束只认 CRLF（RFC 5321 §4.1.1.4）。
    Lf,
}

/// 读取到的一行文本（载荷不含行终止符）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireLine {
    pub payload: Bytes,
    pub ending: LineEnding,
    /// 超过调用方给的行长上限；载荷已被截断，调用方不应再解析。
    pub overlong: bool,
}

/// 行读取错误（会转换成 421 或直接 close）。
#[derive(Debug, thiserror::Error)]
pub enum WireError {
    #[error("读超时")]
    Timeout,
    #[error("I/O 错误: {0}")]
    Io(#[from] std::io::Error),
    #[error("对端在行中间关闭")]
    UnexpectedEof,
}

/// 带自适应缓冲的线协议读取器。
pub struct LineReader {
    io: BoxStream,
    buffer: BytesMut,
    read_timeout: Duration,
}

impl LineReader {
    pub fn new(io: BoxStream, read_timeout: Duration) -> Self {
        Self {
            io,
            buffer: BytesMut::with_capacity(READ_BUFFER_INITIAL),
            read_timeout,
        }
    }

    /// 缓冲里是否已有完整的一行。
    ///
    /// PIPELINING 的 flush 判定必须用它：只剩半行时应先把已生成的应答发出去，
    /// 否则客户端等应答、服务端等换行会互相死锁（RFC 2920 §3.2(7)）。
    pub fn has_complete_line(&self) -> bool {
        self.buffer.contains(&b'\n')
    }

    /// 读出下一行；`None` 表示对端在行边界正常关闭。
    ///
    /// `max_incl_crlf` 是含 CRLF 的行长上限。超限行仍会被消费到行尾
    /// （保证连接可继续），但载荷被截断并置 `overlong = true`。
    pub async fn read_line(&mut self, max_incl_crlf: usize) -> Result<Option<WireLine>, WireError> {
        let max_payload = max_incl_crlf.saturating_sub(2);
        loop {
            if let Some(position) = self.buffer.iter().position(|&b| b == b'\n') {
                let mut raw = self.buffer.split_to(position + 1);
                let mut content_len = position;
                let ending = if content_len > 0 && raw[content_len - 1] == b'\r' {
                    content_len -= 1;
                    LineEnding::CrLf
                } else {
                    LineEnding::Lf
                };
                let overlong = content_len > max_payload;
                raw.truncate(content_len.min(max_payload));
                self.shrink_if_idle();
                return Ok(Some(WireLine {
                    payload: raw.freeze(),
                    ending,
                    overlong,
                }));
            }
            // 单行超过读缓冲上限：丢弃已读部分，继续消费到行尾，避免内存放大。
            if self.buffer.len() >= READ_BUFFER_MAX {
                self.buffer.clear();
                self.drain_to_newline().await?;
                self.shrink_if_idle();
                return Ok(Some(WireLine {
                    payload: Bytes::new(),
                    ending: LineEnding::CrLf,
                    overlong: true,
                }));
            }
            if !self.fill().await? {
                if self.buffer.is_empty() {
                    return Ok(None);
                }
                return Err(WireError::UnexpectedEof);
            }
        }
    }

    /// 读取最多 `dst.len()` 字节（供 BDAT 的定长块使用）。
    pub async fn read_some(&mut self, dst: &mut [u8]) -> Result<usize, WireError> {
        if !self.buffer.is_empty() {
            let take = self.buffer.len().min(dst.len());
            dst[..take].copy_from_slice(&self.buffer[..take]);
            self.buffer.advance(take);
            return Ok(take);
        }
        let read = tokio::time::timeout(self.read_timeout, self.io.read(dst))
            .await
            .map_err(|_| WireError::Timeout)??;
        Ok(read)
    }

    pub async fn write_all(&mut self, data: &[u8]) -> Result<(), WireError> {
        self.io.write_all(data).await?;
        Ok(())
    }

    pub async fn flush(&mut self) -> Result<(), WireError> {
        self.io.flush().await?;
        Ok(())
    }

    /// 取走底层流（STARTTLS 用），调用方必须随后 [`Self::replace_stream`]。
    pub fn take_stream(&mut self) -> BoxStream {
        std::mem::replace(&mut self.io, Box::new(tokio::io::empty()))
    }

    /// 替换为升级后的流，并清空明文阶段的残余缓冲（RFC 3207 §4.2 协议重置）。
    pub fn replace_stream(&mut self, io: BoxStream) {
        self.io = io;
        self.buffer.clear();
    }

    async fn fill(&mut self) -> Result<bool, WireError> {
        if self.buffer.capacity() == self.buffer.len() {
            let growth = self
                .buffer
                .capacity()
                .min(READ_BUFFER_MAX - self.buffer.capacity());
            if growth > 0 {
                self.buffer.reserve(growth);
            }
        }
        if self.buffer.capacity() == 0 {
            self.buffer = BytesMut::with_capacity(READ_BUFFER_INITIAL);
        }
        let read = tokio::time::timeout(self.read_timeout, self.io.read_buf(&mut self.buffer))
            .await
            .map_err(|_| WireError::Timeout)??;
        Ok(read > 0)
    }

    async fn drain_to_newline(&mut self) -> Result<(), WireError> {
        loop {
            if let Some(position) = self.buffer.iter().position(|&b| b == b'\n') {
                self.buffer.advance(position + 1);
                return Ok(());
            }
            self.buffer.clear();
            if !self.fill().await? {
                return Err(WireError::UnexpectedEof);
            }
        }
    }

    fn shrink_if_idle(&mut self) {
        if self.buffer.is_empty() && self.buffer.capacity() > READ_BUFFER_INITIAL {
            self.buffer = BytesMut::with_capacity(READ_BUFFER_INITIAL);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn read_buffer_grows_for_long_line_then_shrinks_when_idle() {
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let mut reader = LineReader::new(Box::new(server), Duration::from_secs(5));
        assert_eq!(
            reader.buffer.capacity(),
            READ_BUFFER_INITIAL,
            "读缓冲初始必须是 4 KiB"
        );

        client.write_all(&vec![b'A'; 15_000]).await.unwrap();
        for _ in 0..3 {
            assert!(reader.fill().await.unwrap());
        }
        assert!(
            reader.buffer.capacity() > READ_BUFFER_INITIAL,
            "长行应按需扩容，实际容量 {}",
            reader.buffer.capacity()
        );
        assert!(reader.buffer.capacity() <= READ_BUFFER_MAX);

        client.write_all(b"\r\n").await.unwrap();
        let line = reader.read_line(512).await.unwrap().unwrap();
        assert!(line.overlong);
        assert_eq!(line.payload.len(), 510, "超长命令只保留上限内字节");
        assert!(
            reader.buffer.capacity() <= READ_BUFFER_INITIAL,
            "空闲时不得保留大缓冲，实际容量 {}",
            reader.buffer.capacity()
        );
    }

    #[tokio::test]
    async fn crlf_and_bare_lf_are_reported_separately() {
        let (mut client, server) = tokio::io::duplex(1024);
        let mut reader = LineReader::new(Box::new(server), Duration::from_secs(5));
        client.write_all(b"one\r\ntwo\n").await.unwrap();

        let first = reader.read_line(512).await.unwrap().unwrap();
        assert_eq!(first.payload.as_ref(), b"one");
        assert_eq!(first.ending, LineEnding::CrLf);
        assert!(!first.overlong);

        let second = reader.read_line(512).await.unwrap().unwrap();
        assert_eq!(second.payload.as_ref(), b"two");
        assert_eq!(second.ending, LineEnding::Lf);
    }

    #[tokio::test]
    async fn overlong_line_is_drained_and_next_line_is_intact() {
        let (mut client, server) = tokio::io::duplex(128 * 1024);
        let mut reader = LineReader::new(Box::new(server), Duration::from_secs(5));
        let mut long = vec![b'x'; 70_000];
        long.extend_from_slice(b"\r\nNOOP\r\n");
        client.write_all(&long).await.unwrap();

        let line = reader.read_line(512).await.unwrap().unwrap();
        assert!(line.overlong);
        let next = reader.read_line(512).await.unwrap().unwrap();
        assert_eq!(next.payload.as_ref(), b"NOOP");
    }
}

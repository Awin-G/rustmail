//! 连接级缓冲与流抽象。
//!
//! 内存纪律（`docs/architecture/memory-budget.md` §3、`imap-core.md` §13）：
//! - 读缓冲 4 KiB 起步，解析中最多 [`READ_BUFFER_MAX`]（64 KiB），命令结束时回缩；
//! - 写缓冲固定上限 [`WRITE_BUFFER_MAX`]（8 KiB），超出即 flush（背压由 socket 提供）；
//! - 大 literal 由会话层按 64 KiB 块直接写流（[`Io::write_chunk`]），不经过写缓冲。

use std::io;

use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// 空闲连接读缓冲初始值（与 `rustmail_imap::limits::READ_BUFFER_INITIAL` 一致）。
pub const READ_BUFFER_INITIAL: usize = 4 * 1024;
/// 解析中读缓冲上限（`imap-core.md` §13：8 KiB → 64 KiB 自适应）。
pub const READ_BUFFER_MAX: usize = 64 * 1024;
/// 每次从 socket 读取的块大小。
pub const READ_CHUNK: usize = 8 * 1024;
/// 写缓冲上限；超过后调用方应 flush。
pub const WRITE_BUFFER_MAX: usize = 8 * 1024;

/// 可被会话层持有的双向字节流（`Box<dyn PlainStream>` 同时实现 `AsyncRead`/`AsyncWrite`）。
pub trait PlainStream: AsyncRead + AsyncWrite + Unpin + Send + Sync {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send + Sync> PlainStream for T {}

/// 一条连接的读写缓冲。
pub struct Io {
    stream: Option<Box<dyn PlainStream>>,
    read_buf: BytesMut,
    write_buf: Vec<u8>,
}

impl Io {
    pub fn new(stream: Box<dyn PlainStream>) -> Self {
        Self {
            stream: Some(stream),
            read_buf: BytesMut::with_capacity(READ_BUFFER_INITIAL),
            write_buf: Vec::with_capacity(WRITE_BUFFER_MAX),
        }
    }

    /// 取出底层流（`STARTTLS` 升级用；取出后 [`Io`] 处于不可读写状态）。
    pub fn take_stream(&mut self) -> Option<Box<dyn PlainStream>> {
        self.write_buf.clear();
        self.read_buf.clear();
        self.stream.take()
    }

    /// 替换底层流并清空明文缓冲（🔴 `imap-extensions.md` §2.1.1：不得把明文缓冲带入 TLS）。
    pub fn replace_stream(&mut self, stream: Box<dyn PlainStream>) {
        self.stream = Some(stream);
        self.read_buf = BytesMut::with_capacity(READ_BUFFER_INITIAL);
        self.write_buf.clear();
    }

    pub fn stream(&mut self) -> io::Result<&mut Box<dyn PlainStream>> {
        self.stream
            .as_mut()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "连接流已取出"))
    }

    /// 从 socket 再读一块进读缓冲；返回读到的字节数（0 = 对端关闭）。
    pub async fn read_more(&mut self) -> io::Result<usize> {
        if self.read_buf.len() >= READ_BUFFER_MAX {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "读缓冲超过单命令上限",
            ));
        }
        let spare = READ_BUFFER_MAX - self.read_buf.len();
        self.read_buf.reserve(spare.min(READ_CHUNK));
        let Some(stream) = self.stream.as_mut() else {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "连接流已取出"));
        };
        stream.read_buf(&mut self.read_buf).await
    }

    /// 直接喂入字节（测试/内部驱动用）。
    pub fn feed(&mut self, bytes: &[u8]) {
        self.read_buf.extend_from_slice(bytes);
    }

    pub fn buffered(&self) -> &[u8] {
        &self.read_buf
    }

    /// 直接访问读缓冲（framing 状态机用）。
    pub fn buffer_mut(&mut self) -> &mut BytesMut {
        &mut self.read_buf
    }

    pub fn buffered_len(&self) -> usize {
        self.read_buf.len()
    }

    /// 丢弃已消费的前 `count` 字节。
    pub fn consume(&mut self, count: usize) {
        let count = count.min(self.read_buf.len());
        self.read_buf.advance(count);
    }

    /// 命令结束时回收读缓冲（空闲连接 4 KiB；`memory-budget.md` §5.3）。
    pub fn shrink_idle(&mut self) {
        if self.read_buf.is_empty() && self.read_buf.capacity() > READ_BUFFER_INITIAL {
            self.read_buf = BytesMut::with_capacity(READ_BUFFER_INITIAL);
        }
    }

    pub fn put_str(&mut self, text: &str) {
        self.write_buf.extend_from_slice(text.as_bytes());
    }

    pub fn put_bytes(&mut self, bytes: &[u8]) {
        self.write_buf.extend_from_slice(bytes);
    }

    pub fn put_u32(&mut self, value: u32) {
        let mut buffer = [0u8; 10];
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

    pub fn pending_write(&self) -> usize {
        self.write_buf.len()
    }

    /// 写缓冲超过上限时 flush（流式大应答的分批点）。
    pub async fn flush_if_needed(&mut self) -> io::Result<()> {
        if self.write_buf.len() >= WRITE_BUFFER_MAX {
            self.flush().await?;
        }
        Ok(())
    }

    pub async fn flush(&mut self) -> io::Result<()> {
        if self.write_buf.is_empty() {
            let stream = self.stream()?;
            return stream.flush().await;
        }
        // 写缓冲与流分离，避免同时借用。
        let data = std::mem::take(&mut self.write_buf);
        let stream = self.stream()?;
        let result = stream.write_all(&data).await;
        let result = match result {
            Ok(()) => stream.flush().await,
            Err(error) => Err(error),
        };
        // 保留容量，降低后续命令的分配。
        let mut recycled = data;
        recycled.clear();
        if recycled.capacity() <= WRITE_BUFFER_MAX {
            self.write_buf = recycled;
        }
        result
    }

    /// 先 flush 缓冲，再把整块字节直接写到流（literal 分块）。
    pub async fn write_chunk(&mut self, chunk: &[u8]) -> io::Result<()> {
        self.flush().await?;
        let stream = self.stream()?;
        stream.write_all(chunk).await
    }

    // ------------------------------------------------------- 应答格式化

    /// 输出 `quoted` 字符串（`RFC 3501 §4.3`：只允许 7-bit，转义 `\` 与 `"`）。
    ///
    /// 调用方保证 `value` 是 7-bit；含 8-bit/CR/LF 时必须走 [`Io::put_string`]（literal）。
    pub fn put_quoted(&mut self, value: &[u8]) {
        if !is_quote_safe(value) {
            self.put_string(value);
            return;
        }
        self.write_buf.push(b'"');
        for byte in value {
            if matches!(byte, b'"' | b'\\') {
                self.write_buf.push(b'\\');
            }
            self.write_buf.push(*byte);
        }
        self.write_buf.push(b'"');
    }

    /// 输出字符串：可安全引号化则 quoted，否则 literal（`{n}` + CRLF + 原始字节）。
    pub fn put_string(&mut self, value: &[u8]) {
        if is_quote_safe(value) {
            self.put_quoted(value);
            return;
        }
        self.write_buf.push(b'{');
        self.put_u64(value.len() as u64);
        self.write_buf.extend_from_slice(b"}\r\n");
        self.write_buf.extend_from_slice(value);
    }

    /// 输出 `nstring`：`NIL` 或字符串。
    pub fn put_nstring(&mut self, value: Option<&[u8]>) {
        match value {
            Some(value) => self.put_string(value),
            None => self.put_str("NIL"),
        }
    }

    /// 输出 `sequence set`（升序、去重、连续区间压缩），`UIDPLUS` 的应答码用。
    pub fn put_uid_set(&mut self, uids: &[u32]) {
        let mut sorted: Vec<u32> = uids.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        let mut first = true;
        let mut index = 0;
        while index < sorted.len() {
            let start = sorted[index];
            let mut end = start;
            while index + 1 < sorted.len() && sorted[index + 1] == end.saturating_add(1) {
                index += 1;
                end = sorted[index];
            }
            if !first {
                self.write_buf.push(b',');
            }
            first = false;
            self.put_u32(start);
            if end != start {
                self.write_buf.push(b':');
                self.put_u32(end);
            }
            index += 1;
        }
    }
}

/// 全部字节都是可安全引号化的 7-bit 可见 ASCII（不含 CR/LF/NUL/8-bit）。
fn is_quote_safe(value: &[u8]) -> bool {
    value.iter().all(|byte| (0x20..=0x7e).contains(byte))
}

impl std::fmt::Debug for Io {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Io")
            .field("stream", &self.stream.is_some())
            .field("read_buf", &self.read_buf.len())
            .field("write_buf", &self.write_buf.len())
            .finish()
    }
}

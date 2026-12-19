//! spool 写入（`docs/architecture/queue.md` §1）：**先落盘再应答 250**。
//!
//! 两条路径共用同一个临时文件：
//!
//! ```text
//! DATA 流式写 <spool>/tmp/<id>.eml（含 Received:，不含 Return-Path）
//!   ├─ 本地投递：fsync 后由 store 从该文件流式读入 Maildir（Return-Path 在读取时前插）
//!   └─ 外部收件人：写 <id>.meta.json → fsync → rename 两个文件到 queue/ → fsync(queue/)
//! ```
//!
//! 文件 IO 全部是阻塞调用，由 [`super::DeliveryService`] 放进 `spawn_blocking`；
//! 只有 DATA 阶段的流式写入用 tokio 的异步文件 API。

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use tokio::io::AsyncWriteExt;

/// DATA 阶段的内存写缓冲上限（流式落盘，内存占用与邮件大小无关）。
pub const WRITE_BUFFER: usize = 64 * 1024;

/// 已写完的临时邮件文件（`fsync` 完成）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpoolFile {
    pub path: PathBuf,
    pub size: u64,
}

/// 流式写入中的临时文件。
pub struct SpoolWriter {
    path: PathBuf,
    file: Option<tokio::fs::File>,
    buffer: Vec<u8>,
    bytes: u64,
}

impl SpoolWriter {
    /// 在 `dir` 下以 `create_new` 创建 `<id>.eml`。
    pub async fn create(dir: &Path, id: &str) -> io::Result<Self> {
        let path = dir.join(format!("{id}.eml"));
        let file = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .await?;
        Ok(Self {
            path,
            file: Some(file),
            buffer: Vec::with_capacity(WRITE_BUFFER),
            bytes: 0,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// 已接收的字节数（含 `Received:` 头，不含 `Return-Path:`）。
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// 当前仍在内存写缓冲、尚未 `write()` 到文件的字节数（spool 预算记账用，
    /// 安全审计 M-8：重扫目录看不到这部分，必须在 `pending` 中单独保留）。
    pub fn buffered_len(&self) -> usize {
        self.buffer.len()
    }

    /// 追加数据；缓冲到 [`WRITE_BUFFER`] 才真正写盘。
    pub async fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        self.bytes = self.bytes.saturating_add(data.len() as u64);
        self.buffer.extend_from_slice(data);
        if self.buffer.len() >= WRITE_BUFFER {
            self.flush_buffer().await?;
        }
        Ok(())
    }

    /// flush + `fsync(file)`，返回可被 store/队列消费的 [`SpoolFile`]。
    pub async fn finish(mut self) -> io::Result<SpoolFile> {
        self.flush_buffer().await?;
        let file = self.file.take().expect("SpoolWriter 尚未 finish");
        file.sync_all().await?;
        drop(file);
        Ok(SpoolFile {
            path: self.path,
            size: self.bytes,
        })
    }

    /// 放弃写入并删除临时文件（DATA 中断 / 内容超限）。
    pub async fn abort(mut self) {
        self.file.take();
        let _ = tokio::fs::remove_file(&self.path).await;
    }

    async fn flush_buffer(&mut self) -> io::Result<()> {
        if self.buffer.is_empty() {
            return Ok(());
        }
        let file = self.file.as_mut().ok_or_else(|| {
            io::Error::new(io::ErrorKind::BrokenPipe, "SpoolWriter 已结束，不能再写")
        })?;
        file.write_all(&self.buffer).await?;
        self.buffer.clear();
        Ok(())
    }
}

/// 队列项元数据（字段与 `queue.md §2` 对齐）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueMeta {
    pub id: String,
    pub mail_from: String,
    pub rcpt_to: Vec<String>,
    pub size: u64,
    pub created_at: i64,
}

impl QueueMeta {
    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "id": self.id,
            "mail_from": self.mail_from,
            "rcpt_to": self.rcpt_to,
            "attempts": 0,
            "first_attempt_at": 0,
            "next_attempt_at": self.created_at,
            "last_error": null,
            "bounce_depth": 0,
            "created_at": self.created_at,
            "size": self.size,
        })
    }

    /// 写入 `queue/<id>.meta.json` 的精确字节数（含尾部换行）。
    ///
    /// spool 磁盘预算（安全审计 M-8）在入队前连同正文一起记账；失败时按同值归还。
    pub fn encoded_len(&self) -> u64 {
        match serde_json::to_vec_pretty(&self.to_json()) {
            Ok(mut bytes) => {
                bytes.push(b'\n');
                bytes.len() as u64
            }
            Err(_) => 1024,
        }
    }
}

/// 确保 spool 目录存在（`tmp/`、`queue/`，权限 0700）。
pub fn ensure_spool_dirs(spool_dir: &Path) -> io::Result<()> {
    for dir in [
        spool_dir.to_path_buf(),
        spool_dir.join("tmp"),
        spool_dir.join("queue"),
    ] {
        fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(())
}

/// 把已写完的临时邮件发布到 `queue/`：`fsync(file)` → 写 meta → `fsync` →
/// `rename` 两个文件 → `fsync(queue/)`；返回队列中的 `.eml` 路径。
///
/// 阻塞函数；调用方必须放进 `spawn_blocking`。
pub fn enqueue(spool_dir: &Path, file: &SpoolFile, meta: &QueueMeta) -> io::Result<PathBuf> {
    let tmp_dir = spool_dir.join("tmp");
    let queue_dir = spool_dir.join("queue");
    let meta_tmp = tmp_dir.join(format!("{}.meta.json", meta.id));

    // 1. 正文先持久化（DATA 阶段只写了页缓存）。
    File::open(&file.path)?.sync_all()?;

    // 2. meta 写 tmp 并 fsync。
    {
        let mut writer = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&meta_tmp)?;
        let json = serde_json::to_vec_pretty(&meta.to_json()).map_err(io::Error::other)?;
        writer.write_all(&json)?;
        writer.write_all(b"\n")?;
        writer.sync_all()?;
    }

    // 3. 两个文件 rename 进 queue/，再 fsync 目录（保证目录项持久）。
    let eml_dest = queue_dir.join(format!("{}.eml", meta.id));
    let meta_dest = queue_dir.join(format!("{}.meta.json", meta.id));
    fs::rename(&file.path, &eml_dest)?;
    if let Err(err) = fs::rename(&meta_tmp, &meta_dest) {
        // meta 没进去时正文也不该留在 queue/，否则 worker 会看到半个队列项。
        let _ = fs::remove_file(&eml_dest);
        let _ = fs::remove_file(&meta_tmp);
        return Err(err);
    }
    fsync_dir(&queue_dir)?;
    Ok(eml_dest)
}

/// 目录 `fsync`（Linux 上 rename 的持久化依赖它）。
pub fn fsync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn writer_streams_and_fsyncs_then_enqueues() {
        let dir = tempfile::tempdir().unwrap();
        ensure_spool_dirs(dir.path()).unwrap();
        let tmp = dir.path().join("tmp");

        let mut writer = SpoolWriter::create(&tmp, "id1").await.unwrap();
        let line = vec![b'a'; 1000];
        for _ in 0..100 {
            writer.write_all(&line).await.unwrap();
        }
        let file = writer.finish().await.unwrap();
        assert_eq!(file.size, 100_000);
        assert!(file.path.exists());

        let meta = QueueMeta {
            id: "id1".into(),
            mail_from: "<a@b.c>".into(),
            rcpt_to: vec!["d@e.f".into()],
            size: file.size,
            created_at: 1_796_171_400,
        };
        let eml = enqueue(dir.path(), &file, &meta).unwrap();
        assert!(eml.exists());
        assert!(!file.path.exists(), "tmp 文件应已 rename 走");
        let meta_path = dir.path().join("queue/id1.meta.json");
        assert!(meta_path.exists());
        let json: serde_json::Value =
            serde_json::from_slice(&fs::read(&meta_path).unwrap()).unwrap();
        assert_eq!(json["mail_from"], "<a@b.c>");
        assert_eq!(json["rcpt_to"][0], "d@e.f");
        assert_eq!(json["size"], 100_000);
        assert_eq!(json["attempts"], 0);
        assert_eq!(json["bounce_depth"], 0);
    }

    #[tokio::test]
    async fn abort_removes_partial_file() {
        let dir = tempfile::tempdir().unwrap();
        ensure_spool_dirs(dir.path()).unwrap();
        let path;
        {
            let mut writer = SpoolWriter::create(&dir.path().join("tmp"), "id2")
                .await
                .unwrap();
            path = writer.path().to_path_buf();
            writer.write_all(b"partial").await.unwrap();
            assert!(path.exists());
            writer.abort().await;
        }
        assert!(!path.exists(), "abort 必须删除半截文件");
    }
}

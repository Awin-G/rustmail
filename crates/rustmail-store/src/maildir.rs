//! Maildir 布局、文件名规范与原子落盘。
//!
//! 目录布局见 [`crate`] 文档；本模块只做文件系统层，不碰 SQLite。
//!
//! # 文件名
//!
//! ```text
//! <uid>.<unix_secs>.M<micros>P<pid>Q<seq>.<host>,S=<size>[:2,<letters>]
//! ```
//!
//! - `uid` 前缀是 UID 的**权威来源**（索引可丢弃、可重建）。
//! - `,S=<size>` 记录 `RFC822.SIZE`（物理字节，CRLF 原样）。
//! - `:2,<letters>` 只在 `cur/` 存在（标准 Maildir 语义：`new/` 里的文件不带 info）；
//!   映射 `S→\Seen`、`R→\Answered`、`F→\Flagged`、`T→\Deleted`、`D→\Draft`。
//! - `,F=` / `,W=` 为旧系统与未来扩展预留，解析时忽略、不生成。
//!
//! # 崩溃安全
//!
//! 落盘顺序固定为 **写 `tmp/` → `fsync(file)` → `rename(new/)` → `fsync(new/)`**。
//! `new/` 中出现的文件一定是完整文件；索引失败或进程被杀由校准补录。

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::error::{Result, StoreError};
use crate::flags::Flags;
use crate::fsync::FsyncOps;

/// Maildir 根目录名（INBOX）。
pub const MAILDIR_DIR: &str = "Maildir";
/// 本系统私有元数据目录名。
pub const META_DIR: &str = ".rustmail";
/// INBOX 的逻辑名。
pub const INBOX: &str = "INBOX";
/// 新用户默认创建的邮箱（`special_use` 与 `docs/architecture/storage.md` §2 一致）。
pub const DEFAULT_MAILBOXES: &[(&str, &str)] = &[
    ("Sent", "\\Sent"),
    ("Drafts", "\\Drafts"),
    ("Trash", "\\Trash"),
    ("Junk", "\\Junk"),
    ("Archive", "\\Archive"),
];
/// Maildir 扫描批大小上限（内存纪律：一次最多 512 个目录项，见 `docs/architecture/memory-budget.md`）。
pub const SCAN_BATCH: usize = 512;

/// 单个邮件所在的 Maildir 子目录。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MaildirDir {
    /// `cur/`：已被会话认领，文件名带 `:2,` info。
    Cur,
    /// `new/`：新到、尚未被任何会话认领（`\Recent` 候选）。
    New,
}

/// 一次扫描读到的磁盘条目（只含元数据，不含正文）。
#[derive(Debug, Clone)]
pub struct DiskEntry {
    pub dir: MaildirDir,
    pub filename: String,
    pub path: PathBuf,
    /// 文件名里能恢复出的 UID；仅当文件名符合本系统规范（含 `,S=`）时可用。
    pub uid: Option<u32>,
    pub size: u64,
    pub flags: Flags,
    /// 文件名是否带 `:2,` info（`cur/` 为 true；`new/` 与外部文件名可能为 false）。
    pub has_flags_info: bool,
    pub modified: SystemTime,
}

/// 文件名解析结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedFilename {
    /// 第一个 `.` 前的数字（不保证是本系统规范）。
    pub uid: Option<u32>,
    /// `,S=` 后的物理字节数。
    pub size: Option<u64>,
    /// `:2,` 后的 flags。
    pub flags: Flags,
    /// 是否带 `:2,` info。
    pub has_info: bool,
}

impl ParsedFilename {
    /// 只有同时解析出 UID 与 `,S=` 才是本系统生成的规范文件名，
    /// 此时 UID 可作权威来源；外部工具的文件名（如 Python Maildir 的
    /// `<secs>.<pid>.<host>`）不满足，必须由索引分配新 UID。
    pub fn canonical_uid(&self) -> Option<u32> {
        match (self.uid, self.size) {
            (Some(uid), Some(_)) => Some(uid),
            _ => None,
        }
    }
}

/// 解析文件名（对任意输入都不 panic）。
pub fn parse_filename(filename: &str) -> ParsedFilename {
    let (base, info) = match filename.rfind(":2,") {
        Some(idx) => (&filename[..idx], Some(&filename[idx + 3..])),
        None => (filename, None),
    };
    let mut segments = base.split(',');
    let head = segments.next().unwrap_or_default();
    let uid = head
        .split('.')
        .next()
        .and_then(|first| first.parse::<u32>().ok());
    let mut size = None;
    for token in segments {
        if let Some(value) = token.strip_prefix("S=") {
            size = value.parse::<u64>().ok();
        }
        // `W=`（virtual size）与 `F=`（旧系统 flags 扩展）当前忽略；
        // flag 以 `:2,` 为准，避免两套表示冲突。
    }
    ParsedFilename {
        uid,
        size,
        flags: info.map(Flags::from_maildir_letters).unwrap_or_default(),
        has_info: info.is_some(),
    }
}

/// 生成 Maildir 文件名所需的上下文（host / pid / 时间 / 进程内序号）。
#[derive(Debug, Clone)]
pub struct FilenameContext {
    pub host: String,
    pub pid: u32,
    pub now: SystemTime,
    pub seq: u64,
}

impl FilenameContext {
    /// 用当前进程/时间构造；`seq` 由调用方（Store）保证唯一。
    pub fn new(host: impl Into<String>, seq: u64) -> Self {
        Self {
            host: host.into(),
            pid: std::process::id(),
            now: SystemTime::now(),
            seq,
        }
    }
}

/// 生成规范正文文件名；`in_new` 为 true 时不带 info（标准 Maildir `new/` 语义）。
pub fn canonical_filename(
    uid: u32,
    size: u64,
    flags: Flags,
    ctx: &FilenameContext,
    in_new: bool,
) -> String {
    let secs = crate::unix_secs(ctx.now);
    let micros = ctx
        .now
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_micros())
        .unwrap_or(0);
    let base = format!(
        "{uid}.{secs}.M{micros}P{}Q{}.{},S={size}",
        ctx.pid,
        ctx.seq,
        sanitize_host(&ctx.host)
    );
    if in_new {
        base
    } else {
        with_flags(&base, flags, false)
    }
}

/// 生成 `tmp/` 中的唯一临时文件名（不含 UID，不暴露任何索引状态）。
pub fn tmp_filename(ctx: &FilenameContext) -> String {
    let secs = crate::unix_secs(ctx.now);
    let micros = ctx
        .now
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_micros())
        .unwrap_or(0);
    format!(
        "{secs}.M{micros}P{}Q{}.{}",
        ctx.pid,
        ctx.seq,
        sanitize_host(&ctx.host)
    )
}

/// 只替换文件名的 `:2,` info 段（保留 UID / 时间 / `,S=`），**绝不重写正文**。
///
/// `in_new` 为 true 时去掉 info，用于 `cur/ → new/` 的回归（正常流程不出现）。
pub fn with_flags(filename: &str, flags: Flags, in_new: bool) -> String {
    let base = match filename.rfind(":2,") {
        Some(idx) => &filename[..idx],
        None => filename,
    };
    if in_new {
        base.to_string()
    } else {
        format!("{base}:2,{}", flags.persistent().to_maildir_letters())
    }
}

fn sanitize_host(host: &str) -> String {
    let mut out: String = host
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_') {
                ch
            } else {
                '_'
            }
        })
        .take(63)
        .collect();
    if out.is_empty() {
        out.push_str("localhost");
    }
    out
}

/// 校验用户名（路径穿越防护 + 长度上限）。
pub fn validate_user(user: &str) -> Result<()> {
    if user.is_empty() || user.len() > 64 {
        return Err(StoreError::InvalidUser(format!(
            "长度必须在 1..=64 字节: {user:?}"
        )));
    }
    if user == "." || user == ".." || user.starts_with('.') {
        return Err(StoreError::InvalidUser(user.to_string()));
    }
    if !user
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+' | b'@'))
    {
        return Err(StoreError::InvalidUser(user.to_string()));
    }
    Ok(())
}

/// 规范化 IMAP 邮箱名并校验（路径穿越 / Maildir 分隔符冲突）。
///
/// - `INBOX` 大小写不敏感，统一为 `INBOX`；
/// - `INBOX/` 前缀被剥掉（`INBOX/Sent` 与顶层 `Sent` 是同一 Maildir++ 目录）；
/// - 逻辑层级用 `/`，磁盘层级用 `.`，因此层级内不允许 `.`；
/// - 拒绝 `: * % \`、控制字符、`.`/`..`、空层级、前后导 `/`。
pub fn normalize_mailbox_name(name: &str) -> Result<String> {
    if name.is_empty() {
        return Err(StoreError::InvalidMailboxName("邮箱名不能为空".into()));
    }
    if name.len() > 255 {
        return Err(StoreError::InvalidMailboxName(format!(
            "邮箱名超过 255 字节: {}",
            name.len()
        )));
    }
    if name.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(StoreError::InvalidMailboxName(
            "邮箱名含控制字符".to_string(),
        ));
    }
    if name.contains(['\\', ':', '*', '%']) {
        return Err(StoreError::InvalidMailboxName(format!(
            "邮箱名含非法字符（\\ : * %）: {name:?}"
        )));
    }
    if name.eq_ignore_ascii_case(INBOX) {
        return Ok(INBOX.to_string());
    }
    let body = match name.get(..6) {
        Some(prefix) if prefix.eq_ignore_ascii_case("INBOX/") => &name[6..],
        _ => name,
    };
    if body.is_empty() {
        return Err(StoreError::InvalidMailboxName(name.to_string()));
    }
    if body.starts_with('/') || body.ends_with('/') {
        return Err(StoreError::InvalidMailboxName(format!(
            "邮箱名不能以 / 开头或结尾: {name:?}"
        )));
    }
    let mut parts = Vec::new();
    for part in body.split('/') {
        if part.is_empty() {
            return Err(StoreError::InvalidMailboxName(format!(
                "邮箱名含空层级: {name:?}"
            )));
        }
        if part == "." || part == ".." {
            return Err(StoreError::InvalidMailboxName(format!(
                "邮箱名含 . 或 .. 层级: {name:?}"
            )));
        }
        if part.starts_with('.') {
            return Err(StoreError::InvalidMailboxName(format!(
                "层级不能以 . 开头（与 Maildir++ 目录冲突）: {name:?}"
            )));
        }
        if part.contains('.') {
            return Err(StoreError::InvalidMailboxName(format!(
                "层级不能包含 .（磁盘用 . 作层级分隔符）: {name:?}"
            )));
        }
        if part.len() > 64 {
            return Err(StoreError::InvalidMailboxName(format!(
                "单个层级超过 64 字节: {part:?}"
            )));
        }
        parts.push(part);
    }
    Ok(parts.join("/"))
}

/// 逻辑邮箱名 → Maildir 磁盘目录名（INBOX 为根；其余 `.Foo.Bar`）。
pub fn mailbox_disk_name(mailbox: &str) -> String {
    if mailbox == INBOX {
        String::new()
    } else {
        format!(".{}", mailbox.replace('/', "."))
    }
}

/// Maildir 磁盘目录名 → 逻辑邮箱名；不是合法邮箱目录返回 `None`。
pub fn mailbox_name_from_disk(disk: &str) -> Option<String> {
    let rest = disk.strip_prefix('.')?;
    if rest.is_empty() {
        return None;
    }
    let parts: Vec<&str> = rest.split('.').collect();
    if parts.iter().any(|part| part.is_empty()) {
        return None;
    }
    Some(parts.join("/"))
}

/// 兼容旧名：`ensure_mailbox(base, user, mailbox)` 的便捷入口。
pub fn ensure_mailbox(base: impl AsRef<Path>, user: &str, mailbox_name: &str) -> Result<PathBuf> {
    let layout = MaildirLayout::new(base.as_ref(), user)?;
    layout.ensure_user()?;
    layout.ensure_mailbox(mailbox_name)
}

/// 某个邮箱的四个路径。
#[derive(Debug, Clone)]
pub struct MailboxPaths {
    pub root: PathBuf,
    pub cur: PathBuf,
    pub new: PathBuf,
    pub tmp: PathBuf,
}

/// 每用户 Maildir 布局（纯路径计算 + 目录创建）。
#[derive(Debug, Clone)]
pub struct MaildirLayout {
    user_dir: PathBuf,
    maildir_root: PathBuf,
    meta_dir: PathBuf,
}

impl MaildirLayout {
    /// 由 base（如 `/var/mail`）与用户构造；不做 IO。
    pub fn new(base: impl AsRef<Path>, user: &str) -> Result<Self> {
        validate_user(user)?;
        let user_dir = base.as_ref().join(user);
        let maildir_root = user_dir.join(MAILDIR_DIR);
        let meta_dir = user_dir.join(META_DIR);
        Ok(Self {
            user_dir,
            maildir_root,
            meta_dir,
        })
    }

    pub fn user_dir(&self) -> &Path {
        &self.user_dir
    }

    pub fn root(&self) -> &Path {
        &self.maildir_root
    }

    pub fn meta_dir(&self) -> &Path {
        &self.meta_dir
    }

    pub fn index_db_path(&self) -> PathBuf {
        self.meta_dir.join("index.db")
    }

    pub fn uidvalidity_path(&self) -> PathBuf {
        self.meta_dir.join("uidvalidity")
    }

    /// 创建用户目录、INBOX 的 `cur/new/tmp` 与私有元数据目录，全部 0700。
    pub fn ensure_user(&self) -> Result<()> {
        create_dir_mode(&self.user_dir, 0o700)?;
        create_dir_mode(&self.maildir_root, 0o700)?;
        for sub in ["cur", "new", "tmp"] {
            create_dir_mode(&self.maildir_root.join(sub), 0o700)?;
        }
        create_dir_mode(&self.meta_dir, 0o700)?;
        Ok(())
    }

    /// 创建指定邮箱的 Maildir 结构（幂等），返回邮箱根路径。
    pub fn ensure_mailbox(&self, mailbox: &str) -> Result<PathBuf> {
        let mailbox = normalize_mailbox_name(mailbox)?;
        let paths = self.mailbox_paths(&mailbox)?;
        create_dir_mode(&paths.root, 0o700)?;
        for dir in [&paths.cur, &paths.new, &paths.tmp] {
            create_dir_mode(dir, 0o700)?;
        }
        Ok(paths.root)
    }

    /// 计算邮箱路径（不创建目录）。
    pub fn mailbox_paths(&self, mailbox: &str) -> Result<MailboxPaths> {
        let mailbox = normalize_mailbox_name(mailbox)?;
        let root = if mailbox == INBOX {
            self.maildir_root.clone()
        } else {
            self.maildir_root.join(mailbox_disk_name(&mailbox))
        };
        Ok(MailboxPaths {
            cur: root.join("cur"),
            new: root.join("new"),
            tmp: root.join("tmp"),
            root,
        })
    }

    /// 邮箱根目录（INBOX → `Maildir/`；其余 → `Maildir/.Foo`）。
    pub fn mailbox_root(&self, mailbox: &str) -> Result<PathBuf> {
        Ok(self.mailbox_paths(mailbox)?.root)
    }

    /// `DELETE` 的暂存区：`<user>/.rustmail/trash`（与 Maildir 同一文件系统，rename 原子）。
    pub fn trash_dir(&self) -> PathBuf {
        self.meta_dir.join("trash")
    }

    /// 列出磁盘上所有邮箱（INBOX + `.X.Y` 目录），按名字排序。
    pub fn list_names(&self) -> Result<Vec<String>> {
        let mut names = vec![INBOX.to_string()];
        let entries = match fs::read_dir(&self.maildir_root) {
            Ok(entries) => entries,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(names),
            Err(err) => return Err(StoreError::io(&self.maildir_root, err)),
        };
        for entry in entries {
            let entry = entry.map_err(|err| StoreError::io(&self.maildir_root, err))?;
            let file_type = entry
                .file_type()
                .map_err(|err| StoreError::io(entry.path(), err))?;
            if !file_type.is_dir() {
                continue;
            }
            let Some(disk_name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if let Some(name) = mailbox_name_from_disk(&disk_name) {
                names.push(name);
            }
        }
        names.sort();
        names.dedup();
        Ok(names)
    }

    /// 流式扫描 `cur/` + `new/`：每批最多 [`SCAN_BATCH`] 个 [`DiskEntry`]。
    ///
    /// 不一次性收集全部文件名（内存纪律）。回调**不应**在扫描期间做同目录 rename，
    /// 需要移动文件时先记录、扫描结束后统一执行（`crate::reconcile` 即如此）。
    /// 返回扫描的文件总数。
    pub fn scan_batched<F>(&self, mailbox: &str, consume: F) -> Result<usize>
    where
        F: FnMut(&[DiskEntry]) -> Result<()>,
    {
        self.scan_batched_since(mailbox, None, consume)
    }

    /// 按 mtime 增量的版本：只回调 `modified >= since` 的文件。
    ///
    /// 用于增量扫描（例如后台任务只看最近变化）；**删除检测仍需**全量比对目录项，
    /// 因此校准路径用 [`Self::scan_batched`]（回调收到全部文件，但每批 ≤512 项）。
    pub fn scan_batched_since<F>(
        &self,
        mailbox: &str,
        since: Option<SystemTime>,
        mut consume: F,
    ) -> Result<usize>
    where
        F: FnMut(&[DiskEntry]) -> Result<()>,
    {
        let paths = self.mailbox_paths(mailbox)?;
        let mut total = 0usize;
        let mut batch: Vec<DiskEntry> = Vec::with_capacity(SCAN_BATCH);
        for (dir, dir_path) in [
            (MaildirDir::Cur, paths.cur.as_path()),
            (MaildirDir::New, paths.new.as_path()),
        ] {
            let read_dir = match fs::read_dir(dir_path) {
                Ok(read_dir) => read_dir,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => return Err(StoreError::io(dir_path, err)),
            };
            for entry in read_dir {
                let entry = entry.map_err(|err| StoreError::io(dir_path, err))?;
                let file_type = entry
                    .file_type()
                    .map_err(|err| StoreError::io(entry.path(), err))?;
                if !file_type.is_file() {
                    continue;
                }
                let Ok(filename) = entry.file_name().into_string() else {
                    continue;
                };
                let metadata = match entry.metadata() {
                    Ok(metadata) => metadata,
                    Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                    Err(err) => return Err(StoreError::io(entry.path(), err)),
                };
                let modified = metadata.modified().unwrap_or(UNIX_EPOCH);
                if since.is_some_and(|since| modified < since) {
                    continue;
                }
                let parsed = parse_filename(&filename);
                batch.push(DiskEntry {
                    dir,
                    path: entry.path(),
                    uid: parsed.canonical_uid(),
                    size: metadata.len(),
                    flags: parsed.flags,
                    has_flags_info: parsed.has_info,
                    modified,
                    filename,
                });
                total += 1;
                if batch.len() >= SCAN_BATCH {
                    consume(&batch)?;
                    batch.clear();
                }
            }
        }
        if !batch.is_empty() {
            consume(&batch)?;
        }
        Ok(total)
    }

    /// 定位某封邮件的当前文件：先按索引文件名找 `cur/`、`new/`，再按 UID 前缀兜底
    /// （flag rename 与索引更新之间崩溃时，文件名可能短暂不一致）。
    pub fn find_message_file(
        &self,
        mailbox: &str,
        filename: &str,
        uid: u32,
    ) -> Result<Option<(MaildirDir, PathBuf)>> {
        let paths = self.mailbox_paths(mailbox)?;
        for (dir, dir_path) in [(MaildirDir::Cur, &paths.cur), (MaildirDir::New, &paths.new)] {
            let candidate = dir_path.join(filename);
            if candidate.is_file() {
                return Ok(Some((dir, candidate)));
            }
        }
        let prefix = format!("{uid}.");
        for (dir, dir_path) in [(MaildirDir::Cur, &paths.cur), (MaildirDir::New, &paths.new)] {
            let read_dir = match fs::read_dir(dir_path) {
                Ok(read_dir) => read_dir,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => return Err(StoreError::io(dir_path, err)),
            };
            for entry in read_dir {
                let entry = entry.map_err(|err| StoreError::io(dir_path, err))?;
                let name = entry.file_name();
                let Some(name) = name.to_str() else { continue };
                if name.starts_with(&prefix) {
                    return Ok(Some((dir, entry.path())));
                }
            }
        }
        Ok(None)
    }

    /// 清理 `tmp/` 中超过 `max_age` 的残文件（APPEND 中断 / 崩溃遗留），返回清理数。
    pub fn cleanup_tmp(&self, mailbox: &str, max_age: Duration) -> Result<usize> {
        let paths = self.mailbox_paths(mailbox)?;
        let read_dir = match fs::read_dir(&paths.tmp) {
            Ok(read_dir) => read_dir,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(0),
            Err(err) => return Err(StoreError::io(&paths.tmp, err)),
        };
        let now = SystemTime::now();
        let mut removed = 0usize;
        for entry in read_dir {
            let entry = entry.map_err(|err| StoreError::io(&paths.tmp, err))?;
            let metadata = match entry.metadata() {
                Ok(metadata) => metadata,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => return Err(StoreError::io(entry.path(), err)),
            };
            if !metadata.is_file() {
                continue;
            }
            let age = metadata
                .modified()
                .ok()
                .and_then(|mtime| now.duration_since(mtime).ok())
                .unwrap_or_default();
            if age >= max_age {
                match fs::remove_file(entry.path()) {
                    Ok(()) => removed += 1,
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                    Err(err) => return Err(StoreError::io(entry.path(), err)),
                }
            }
        }
        Ok(removed)
    }
}

/// `tmp/` 中已 fsync、等待 rename 到 `new/` 的完整文件。
#[derive(Debug, Clone)]
pub struct PendingFile {
    pub path: PathBuf,
    pub size: u64,
}

/// 流式 Maildir 写入器：写 `tmp/`，`finish()` 做 `fsync`。
///
/// 未 `finish()` 就被 Drop（写失败 / 任务取消）时会删除临时文件；已 `finish()` 的
/// [`PendingFile`] 由调用方负责 rename，崩溃时由 tmp reaper 清理。
///
/// `fsync` 可注入（[`FsyncOps`]）：生产为 `None` = 真实 `fsync`；测试可注入计数 / 故障。
pub struct MaildirWriter {
    file: Option<File>,
    path: PathBuf,
    size: u64,
    max_size: u64,
    fsync: Option<Arc<dyn FsyncOps>>,
}

impl std::fmt::Debug for MaildirWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MaildirWriter")
            .field("path", &self.path)
            .field("size", &self.size)
            .field("max_size", &self.max_size)
            .field("fsync", &self.fsync.as_ref().map(|_| "<injected>"))
            .finish_non_exhaustive()
    }
}

impl MaildirWriter {
    /// 在 `tmp/` 创建临时文件（`O_CREAT|O_EXCL`，0600），使用系统 `fsync`。
    pub fn create(path: PathBuf, max_size: u64) -> Result<Self> {
        Self::create_with_sync(path, max_size, None)
    }

    /// 同上，但文件 `fsync` 走注入实现（测试计数 / 故障注入）。
    pub fn create_with_sync(
        path: PathBuf,
        max_size: u64,
        fsync: Option<Arc<dyn FsyncOps>>,
    ) -> Result<Self> {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|err| StoreError::io(&path, err))?;
        set_file_mode(&path, 0o600)?;
        Ok(Self {
            file: Some(file),
            path,
            size: 0,
            max_size,
            fsync,
        })
    }

    /// 追加一块数据；超过 `max_size` 立即报错（流式，内存只占这一块）。
    pub fn write_chunk(&mut self, chunk: &[u8]) -> Result<()> {
        let new_size = self.size.saturating_add(chunk.len() as u64);
        if new_size > self.max_size {
            return Err(StoreError::MessageTooLarge {
                limit: self.max_size,
                actual: new_size,
            });
        }
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| StoreError::CorruptIndex("writer 已 finish".to_string()))?;
        file.write_all(chunk)
            .map_err(|err| StoreError::io(&self.path, err))?;
        self.size = new_size;
        Ok(())
    }

    /// 一次性写入（便捷入口；大邮件应使用 [`Self::write_chunk`]）。
    pub fn write_all(&mut self, bytes: &[u8]) -> Result<()> {
        self.write_chunk(bytes)
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// 设置 mtime（让 INTERNALDATE 在索引丢失时仍可从文件恢复）并 `fsync(file)`。
    pub fn finish(mut self, internaldate: Option<i64>) -> Result<PendingFile> {
        let file = self
            .file
            .take()
            .ok_or_else(|| StoreError::CorruptIndex("writer 已 finish".to_string()))?;
        if let Some(timestamp) = internaldate {
            set_mtime(&file, &self.path, timestamp)?;
        }
        match &self.fsync {
            Some(ops) => ops
                .sync_file(&file, &self.path)
                .map_err(|err| StoreError::io(&self.path, err))?,
            None => file
                .sync_all()
                .map_err(|err| StoreError::io(&self.path, err))?,
        }
        drop(file);
        Ok(PendingFile {
            path: std::mem::take(&mut self.path),
            size: self.size,
        })
    }
}

impl Drop for MaildirWriter {
    fn drop(&mut self) {
        if self.file.take().is_some() {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn set_mtime(file: &File, path: &Path, timestamp: i64) -> Result<()> {
    if timestamp <= 0 {
        return Ok(());
    }
    let Ok(secs) = u64::try_from(timestamp) else {
        return Ok(());
    };
    let Some(time) = UNIX_EPOCH.checked_add(Duration::from_secs(secs)) else {
        return Ok(());
    };
    let times = fs::FileTimes::new().set_modified(time);
    file.set_times(times)
        .map_err(|err| StoreError::io(path, err))
}

/// `fsync` 目录（保证 rename 目录项持久化）。
pub(crate) fn fsync_dir(path: &Path) -> Result<()> {
    let dir = File::open(path).map_err(|err| StoreError::io(path, err))?;
    dir.sync_all().map_err(|err| StoreError::io(path, err))
}

/// 原子替换写：临时文件 → fsync → rename → fsync 目录。
///
/// 用于 `.rustmail/uidvalidity`；索引本身由 SQLite WAL 保证。
pub(crate) fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| StoreError::CorruptIndex(format!("路径无父目录: {}", path.display())))?;
    let filename = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("meta");
    let tmp = parent.join(format!(".{filename}.tmp.{}", std::process::id()));
    let result = (|| {
        let mut file = private_file(&tmp)?;
        file.write_all(bytes)
            .map_err(|err| StoreError::io(&tmp, err))?;
        file.sync_all().map_err(|err| StoreError::io(&tmp, err))?;
        drop(file);
        fs::rename(&tmp, path).map_err(|err| StoreError::io(path, err))?;
        fsync_dir(parent)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

fn private_file(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path).map_err(|err| StoreError::io(path, err))
}

pub(crate) fn create_dir_mode(path: &Path, mode: u32) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = DirBuilder::new();
        builder.recursive(true).mode(mode);
        match builder.create(path) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(StoreError::io(path, err)),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
        fs::create_dir_all(path).map_err(|err| StoreError::io(path, err))?;
    }
    set_file_mode(path, mode)
}

pub(crate) fn set_file_mode(path: &Path, mode: u32) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let metadata = fs::metadata(path).map_err(|err| StoreError::io(path, err))?;
        let mut permissions = metadata.permissions();
        permissions.set_mode(mode);
        fs::set_permissions(path, permissions).map_err(|err| StoreError::io(path, err))?;
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
    Ok(())
}

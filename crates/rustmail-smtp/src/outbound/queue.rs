//! 出站队列的磁盘状态机（`docs/architecture/queue.md` §1、`docs/protocol/smtp-extensions.md` §8.4）。
//!
//! ```text
//! <spool>/tmp/       写入中（不进入状态机）
//! <spool>/queue/     待投递（<id>.eml + <id>.meta.json）
//! <spool>/active/    投递中（rename 进来，独占消费）
//! <spool>/deferred/  等重试（meta.next_attempt_at）
//! <spool>/failed/    永久失败（TTL + 上限由 worker 清理）
//! ```
//!
//! 所有状态迁移都只用 `rename(2)`（同文件系统原子），**不**原地改队列状态；
//! 元数据更新先写 `<id>.meta.json.tmp` → `fsync` → `rename` 覆盖，保证崩溃后
//! 看到的 meta 要么是旧值要么是新值。投递语义 at-least-once（`queue.md` §1）。
//!
//! 阻塞文件 IO：本模块所有函数都是同步的，由 worker 放进 `spawn_blocking`
//! （`AGENTS.md` §3 禁止在 async 上下文做阻塞 IO）。

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

/// 队列项所在子目录（状态）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum QueueState {
    Queue,
    Active,
    Deferred,
    Failed,
}

impl QueueState {
    pub fn dir_name(self) -> &'static str {
        match self {
            Self::Queue => "queue",
            Self::Active => "active",
            Self::Deferred => "deferred",
            Self::Failed => "failed",
        }
    }

    pub fn as_str(self) -> &'static str {
        self.dir_name()
    }

    /// `queue`/`deferred` 里的条目是调度候选；`active` 是正在消费；`failed` 终态。
    pub fn is_pending(self) -> bool {
        matches!(self, Self::Queue | Self::Deferred)
    }
}

/// 上次失败的分类，决定 `4xx → deferred`、`5xx → failed`、网络错误 → deferred。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureKind {
    Deferred,
    Permanent,
    Network,
    Dns,
    Tls,
    Policy,
    Expired,
}

impl FailureKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Deferred => "deferred",
            Self::Permanent => "permanent",
            Self::Network => "network",
            Self::Dns => "dns",
            Self::Tls => "tls",
            Self::Policy => "policy",
            Self::Expired => "expired",
        }
    }

    fn parse(text: &str) -> Self {
        match text {
            "permanent" => Self::Permanent,
            "network" => Self::Network,
            "dns" => Self::Dns,
            "tls" => Self::Tls,
            "policy" => Self::Policy,
            "expired" => Self::Expired,
            _ => Self::Deferred,
        }
    }

    /// 该分类是否意味着“重试也不会成功”。
    pub fn is_permanent(self) -> bool {
        matches!(self, Self::Permanent | Self::Policy | Self::Expired)
    }
}

/// `meta.json` 里的 `last_error`：兼容旧系统的纯字符串形式。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueError {
    pub kind: FailureKind,
    pub reply_code: Option<u16>,
    pub enhanced_status: Option<String>,
    pub smtp_text: String,
}

impl QueueError {
    pub fn new(kind: FailureKind, smtp_text: impl Into<String>) -> Self {
        Self {
            kind,
            reply_code: None,
            enhanced_status: None,
            smtp_text: smtp_text.into(),
        }
    }

    pub fn with_reply(
        kind: FailureKind,
        code: u16,
        enhanced_status: Option<String>,
        smtp_text: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            reply_code: Some(code),
            enhanced_status,
            smtp_text: smtp_text.into(),
        }
    }

    pub fn to_json(&self) -> Value {
        let mut map = Map::new();
        map.insert("kind".into(), Value::String(self.kind.as_str().into()));
        map.insert("smtp_text".into(), Value::String(self.smtp_text.clone()));
        if let Some(code) = self.reply_code {
            map.insert("reply_code".into(), Value::from(code));
        }
        if let Some(status) = self.enhanced_status.as_ref() {
            map.insert("enhanced_status".into(), Value::String(status.clone()));
        }
        Value::Object(map)
    }

    fn from_json(value: &Value) -> Option<Self> {
        match value {
            Value::String(text) => Some(Self::new(FailureKind::Network, text.clone())),
            Value::Object(map) => {
                let text = map
                    .get("smtp_text")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                Some(Self {
                    kind: map
                        .get("kind")
                        .and_then(Value::as_str)
                        .map(FailureKind::parse)
                        .unwrap_or(FailureKind::Deferred),
                    reply_code: map
                        .get("reply_code")
                        .and_then(Value::as_u64)
                        .and_then(|code| u16::try_from(code).ok()),
                    enhanced_status: map
                        .get("enhanced_status")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    smtp_text: text.to_string(),
                })
            }
            _ => None,
        }
    }

    /// 审计/日志用的单行描述，例如 `550 5.1.1 no such user`。
    pub fn summary(&self) -> String {
        match (self.reply_code, self.enhanced_status.as_ref()) {
            (Some(code), Some(status)) => format!("{code} {status} {}", self.smtp_text),
            (Some(code), None) => format!("{code} {}", self.smtp_text),
            (None, Some(status)) => format!("{status} {}", self.smtp_text),
            (None, None) => self.smtp_text.clone(),
        }
    }
}

/// MTA-STS 策略快照（记录投递时用的是哪一版策略，`smtp-extensions.md` §8.4）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicySnapshot {
    pub id: String,
    pub mode: String,
}

/// 原消息的 DSN 参数（`RFC 3461`）。当前入站路径尚未记录 ORCPT，字段保留为可空。
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DsnParams {
    pub ret: Option<String>,
    pub envid: Option<String>,
    pub notify: Vec<String>,
    pub orcpt: Vec<String>,
}

/// 队列项元数据（`queue.md` §2 的字段 + `smtp-extensions.md` §8.4 要求补充的字段）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueEntry {
    pub id: String,
    /// 信封发件人，保留尖括号形式；空反向路径为 `<>`。
    pub mail_from: String,
    pub rcpt_to: Vec<String>,
    pub size: u64,
    pub created_at: i64,
    pub first_attempt_at: i64,
    pub next_attempt_at: i64,
    pub attempts: u32,
    /// 首次临时失败（首次进入 `deferred/`）的时间；`None` 表示还没失败过。
    /// 延迟警告的 `delayed_notify_after_secs` 以它为起点（只用 meta，不额外读盘）。
    pub first_failure_at: Option<i64>,
    /// 最近一次发出 delayed 通知的时间；持久化保证重启不重复。
    pub delayed_notified_at: Option<i64>,
    /// 已发出的 delayed 通知次数（与 `delayed_notify_max_per_message` 比较）。
    pub delayed_notified_count: u32,
    /// 本系统生成的退信深度；0 表示普通消息，1 表示第一代退信。
    pub bounce_depth: u32,
    pub last_error: Option<QueueError>,
    /// `plain` / `tls_ok` / `tls_verify_failed` / `policy_blocked`。
    pub tls_status: Option<String>,
    pub tls_failure_reason: Option<String>,
    pub policy_snapshot: Option<PolicySnapshot>,
    pub is_dsn: bool,
    pub dsn_params: Option<DsnParams>,
}

impl QueueEntry {
    /// 新入队条目：首次投递立即到期（`next_attempt_at = created_at`）。
    pub fn new(
        id: impl Into<String>,
        mail_from: impl Into<String>,
        rcpt_to: impl IntoIterator<Item = impl Into<String>>,
        size: u64,
        created_at: i64,
    ) -> Self {
        let mail_from = mail_from.into();
        Self {
            id: id.into(),
            mail_from,
            rcpt_to: rcpt_to.into_iter().map(Into::into).collect(),
            size,
            created_at,
            first_attempt_at: 0,
            next_attempt_at: created_at,
            attempts: 0,
            first_failure_at: None,
            delayed_notified_at: None,
            delayed_notified_count: 0,
            bounce_depth: 0,
            last_error: None,
            tls_status: None,
            tls_failure_reason: None,
            policy_snapshot: None,
            is_dsn: false,
            dsn_params: None,
        }
    }

    /// 空反向路径判定（RFC 5321 §4.5.5：`MAIL FROM:<>`）。
    ///
    /// 兼容旧格式（可能存空串或 `<>`）与带尖括号形式。
    pub fn is_null_sender(&self) -> bool {
        let trimmed = self.mail_from.trim();
        trimmed.is_empty() || trimmed == "<>"
    }

    /// 取出信箱地址（去掉尖括号）；空反向路径返回 `None`。
    pub fn sender_address(&self) -> Option<&str> {
        if self.is_null_sender() {
            return None;
        }
        Some(
            self.mail_from
                .trim()
                .trim_start_matches('<')
                .trim_end_matches('>'),
        )
    }

    /// 生成退信时记录：原消息是退信时 `is_dsn` 由入站线头或 meta 决定。
    pub fn mark_bounce_of(&mut self, original: &QueueEntry) {
        self.bounce_depth = original.bounce_depth.saturating_add(1);
        self.is_dsn = true;
    }

    /// 序列化为 `meta.json`（字段顺序稳定，便于审计与 diff）。
    pub fn encode(&self) -> Result<Vec<u8>, MetaError> {
        let mut map = Map::new();
        map.insert("id".into(), Value::String(self.id.clone()));
        map.insert("mail_from".into(), Value::String(self.mail_from.clone()));
        map.insert(
            "rcpt_to".into(),
            Value::Array(self.rcpt_to.iter().cloned().map(Value::String).collect()),
        );
        map.insert("size".into(), Value::from(self.size));
        map.insert("created_at".into(), Value::from(self.created_at));
        map.insert(
            "first_attempt_at".into(),
            Value::from(self.first_attempt_at),
        );
        map.insert("next_attempt_at".into(), Value::from(self.next_attempt_at));
        map.insert("attempts".into(), Value::from(self.attempts));
        insert_i64_or_null(&mut map, "first_failure_at", self.first_failure_at);
        insert_i64_or_null(&mut map, "delayed_notified_at", self.delayed_notified_at);
        map.insert(
            "delayed_notified_count".into(),
            Value::from(self.delayed_notified_count),
        );
        map.insert("bounce_depth".into(), Value::from(self.bounce_depth));
        map.insert(
            "null_reverse_path".into(),
            Value::Bool(self.is_null_sender()),
        );
        map.insert("is_dsn".into(), Value::Bool(self.is_dsn));
        if let Some(error) = self.last_error.as_ref() {
            map.insert("last_error".into(), error.to_json());
        } else {
            map.insert("last_error".into(), Value::Null);
        }
        if let Some(status) = self.tls_status.as_ref() {
            map.insert("tls_status".into(), Value::String(status.clone()));
        }
        if let Some(reason) = self.tls_failure_reason.as_ref() {
            map.insert("tls_failure_reason".into(), Value::String(reason.clone()));
        }
        if let Some(policy) = self.policy_snapshot.as_ref() {
            let mut snapshot = Map::new();
            snapshot.insert("id".into(), Value::String(policy.id.clone()));
            snapshot.insert("mode".into(), Value::String(policy.mode.clone()));
            map.insert("policy_snapshot".into(), Value::Object(snapshot));
        }
        if let Some(params) = self.dsn_params.as_ref() {
            let mut dsn = Map::new();
            if let Some(ret) = params.ret.as_ref() {
                dsn.insert("ret".into(), Value::String(ret.clone()));
            }
            if let Some(envid) = params.envid.as_ref() {
                dsn.insert("envid".into(), Value::String(envid.clone()));
            }
            dsn.insert(
                "notify".into(),
                Value::Array(params.notify.iter().cloned().map(Value::String).collect()),
            );
            dsn.insert(
                "orcpt".into(),
                Value::Array(params.orcpt.iter().cloned().map(Value::String).collect()),
            );
            map.insert("dsn_params".into(), Value::Object(dsn));
        }
        let mut bytes = serde_json::to_vec_pretty(&Value::Object(map))
            .map_err(|err| MetaError::Corrupt(err.to_string()))?;
        bytes.push(b'\n');
        Ok(bytes)
    }

    /// 解析 `meta.json`；兼容旧格式（`last_error` 为字符串、缺新字段）。
    pub fn decode(bytes: &[u8]) -> Result<Self, MetaError> {
        let value: Value =
            serde_json::from_slice(bytes).map_err(|err| MetaError::Corrupt(err.to_string()))?;
        let Value::Object(map) = value else {
            return Err(MetaError::Corrupt("meta 不是 JSON 对象".into()));
        };
        let id = string_field(&map, "id")?;
        let mail_from = map
            .get("mail_from")
            .and_then(Value::as_str)
            .unwrap_or("<>")
            .to_string();
        let rcpt_to = map
            .get("rcpt_to")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect::<Vec<_>>()
            })
            .ok_or(MetaError::MissingField("rcpt_to"))?;
        let created_at = i64_field(&map, "created_at")?;
        let next_attempt_at = map
            .get("next_attempt_at")
            .and_then(Value::as_i64)
            .unwrap_or(created_at);
        let first_attempt_at = map
            .get("first_attempt_at")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let attempts = map
            .get("attempts")
            .and_then(Value::as_u64)
            .map(|value| u32::try_from(value).unwrap_or(u32::MAX))
            .unwrap_or(0);
        let first_failure_at = map.get("first_failure_at").and_then(Value::as_i64);
        let delayed_notified_at = map.get("delayed_notified_at").and_then(Value::as_i64);
        let delayed_notified_count = map
            .get("delayed_notified_count")
            .and_then(Value::as_u64)
            .map(|value| u32::try_from(value).unwrap_or(u32::MAX))
            .unwrap_or(0);
        let bounce_depth = map
            .get("bounce_depth")
            .and_then(Value::as_u64)
            .map(|value| u32::try_from(value).unwrap_or(u32::MAX))
            .unwrap_or(0);
        let last_error = map.get("last_error").and_then(QueueError::from_json);
        let policy_snapshot = map
            .get("policy_snapshot")
            .and_then(Value::as_object)
            .and_then(|snapshot| {
                Some(PolicySnapshot {
                    id: snapshot.get("id")?.as_str()?.to_string(),
                    mode: snapshot.get("mode")?.as_str()?.to_string(),
                })
            });
        let dsn_params = map.get("dsn_params").and_then(Value::as_object).map(|dsn| {
            let strings = |key: &str| {
                dsn.get(key)
                    .and_then(Value::as_array)
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(Value::as_str)
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default()
            };
            DsnParams {
                ret: dsn.get("ret").and_then(Value::as_str).map(str::to_string),
                envid: dsn.get("envid").and_then(Value::as_str).map(str::to_string),
                notify: strings("notify"),
                orcpt: strings("orcpt"),
            }
        });
        Ok(Self {
            id,
            mail_from,
            rcpt_to,
            size: map.get("size").and_then(Value::as_u64).unwrap_or_default(),
            created_at,
            first_attempt_at,
            next_attempt_at,
            attempts,
            first_failure_at,
            delayed_notified_at,
            delayed_notified_count,
            bounce_depth,
            last_error,
            tls_status: map
                .get("tls_status")
                .and_then(Value::as_str)
                .map(str::to_string),
            tls_failure_reason: map
                .get("tls_failure_reason")
                .and_then(Value::as_str)
                .map(str::to_string),
            policy_snapshot,
            is_dsn: map.get("is_dsn").and_then(Value::as_bool).unwrap_or(false),
            dsn_params,
        })
    }
}

/// `Option<i64>` 字段：有值时写数字，无值时写 `null`（字段稳定出现，便于审计）。
fn insert_i64_or_null(map: &mut Map<String, Value>, key: &'static str, value: Option<i64>) {
    map.insert(key.into(), value.map(Value::from).unwrap_or(Value::Null));
}

fn string_field(map: &Map<String, Value>, key: &'static str) -> Result<String, MetaError> {
    map.get(key)
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or(MetaError::MissingField(key))
}

fn i64_field(map: &Map<String, Value>, key: &'static str) -> Result<i64, MetaError> {
    map.get(key)
        .and_then(Value::as_i64)
        .ok_or(MetaError::MissingField(key))
}

/// `meta.json` 解析错误。
#[derive(Debug, thiserror::Error)]
pub enum MetaError {
    #[error("meta.json 缺少字段 `{0}`")]
    MissingField(&'static str),
    #[error("meta.json 内容损坏: {0}")]
    Corrupt(String),
}

/// 磁盘上的一项（meta + 正文路径）。
#[derive(Debug, Clone)]
pub struct StoredItem {
    pub entry: QueueEntry,
    pub state: QueueState,
    pub eml_path: PathBuf,
    pub meta_path: PathBuf,
}

/// 已用 `rename` 独占认领的条目（正文与 meta 都在 `active/`）。
#[derive(Debug, Clone)]
pub struct ClaimedItem {
    pub entry: QueueEntry,
    pub eml_path: PathBuf,
    pub meta_path: PathBuf,
}

impl ClaimedItem {
    pub fn id(&self) -> &str {
        &self.entry.id
    }
}

/// spool 目录访问器（不持有打开的文件；每次操作按需 rename/unlink）。
#[derive(Debug, Clone)]
pub struct QueueStore {
    root: PathBuf,
}

impl QueueStore {
    /// 创建所有状态目录（权限 0700）。
    pub fn open(root: impl Into<PathBuf>) -> io::Result<Self> {
        let root = root.into();
        let store = Self { root };
        for state in [
            QueueState::Queue,
            QueueState::Active,
            QueueState::Deferred,
            QueueState::Failed,
        ] {
            store.create_dir(&store.dir(state))?;
        }
        store.create_dir(&store.root.join("tmp"))?;
        Ok(store)
    }

    fn create_dir(&self, dir: &Path) -> io::Result<()> {
        fs::create_dir_all(dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
        Ok(())
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn dir(&self, state: QueueState) -> PathBuf {
        self.root.join(state.dir_name())
    }

    pub fn tmp_dir(&self) -> PathBuf {
        self.root.join("tmp")
    }

    fn eml_path(&self, state: QueueState, id: &str) -> PathBuf {
        self.dir(state).join(format!("{id}.eml"))
    }

    fn meta_path(&self, state: QueueState, id: &str) -> PathBuf {
        self.dir(state).join(format!("{id}.meta.json"))
    }

    /// 发布一条新队列项（正文 + meta 先写 `tmp/`，`fsync` 后 rename 进 `queue/`）。
    ///
    /// 崩溃安全顺序与 `crate::delivery::spool` 入队一致：正文 fsync → meta fsync →
    /// rename → fsync(queue/)。返回正文路径。
    pub fn publish(&self, entry: &QueueEntry, body: &[u8]) -> io::Result<PathBuf> {
        let tmp_dir = self.tmp_dir();
        let eml_tmp = tmp_dir.join(format!("{}.eml", entry.id));
        let meta_tmp = tmp_dir.join(format!("{}.meta.json", entry.id));
        {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&eml_tmp)?;
            if let Err(err) = file.write_all(body).and_then(|()| file.sync_all()) {
                drop(file);
                let _ = fs::remove_file(&eml_tmp);
                return Err(err);
            }
        }
        let meta_bytes = entry
            .encode()
            .map_err(|err| io::Error::other(err.to_string()))?;
        {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&meta_tmp)?;
            if let Err(err) = file.write_all(&meta_bytes).and_then(|()| file.sync_all()) {
                drop(file);
                let _ = fs::remove_file(&eml_tmp);
                let _ = fs::remove_file(&meta_tmp);
                return Err(err);
            }
        }
        let eml_dest = self.eml_path(QueueState::Queue, &entry.id);
        let meta_dest = self.meta_path(QueueState::Queue, &entry.id);
        fs::rename(&eml_tmp, &eml_dest)?;
        if let Err(err) = fs::rename(&meta_tmp, &meta_dest) {
            let _ = fs::remove_file(&eml_dest);
            let _ = fs::remove_file(&meta_tmp);
            return Err(err);
        }
        fsync_dir(&self.dir(QueueState::Queue))?;
        Ok(eml_dest)
    }

    /// 读取某个状态目录下的全部完整条目（缺正文或 meta 的半截项会被忽略并告警）。
    pub fn list(&self, state: QueueState) -> io::Result<Vec<StoredItem>> {
        let dir = self.dir(state);
        let mut items = Vec::new();
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            let Some(id) = name.strip_suffix(".meta.json") else {
                continue;
            };
            let eml_path = self.eml_path(state, id);
            let meta_path = path.clone();
            let meta_bytes = match fs::read(&meta_path) {
                Ok(bytes) => bytes,
                Err(err) => {
                    tracing::warn!(path = %meta_path.display(), error = %err, "读取队列 meta 失败");
                    continue;
                }
            };
            match QueueEntry::decode(&meta_bytes) {
                Ok(entry) => {
                    if !eml_path.exists() {
                        tracing::warn!(id, "meta 存在但正文缺失，跳过");
                        continue;
                    }
                    items.push(StoredItem {
                        entry,
                        state,
                        eml_path,
                        meta_path,
                    });
                }
                Err(err) => {
                    tracing::warn!(path = %meta_path.display(), error = %err, "队列 meta 解析失败，跳过");
                }
            }
        }
        items.sort_by(|a, b| {
            a.entry
                .next_attempt_at
                .cmp(&b.entry.next_attempt_at)
                .then_with(|| a.entry.id.cmp(&b.entry.id))
        });
        Ok(items)
    }

    /// 列出 `queue/` 与 `deferred/` 中已到期（`next_attempt_at <= now`）的条目。
    pub fn list_due(&self, now: i64) -> io::Result<Vec<StoredItem>> {
        let mut items = self.list(QueueState::Queue)?;
        items.extend(self.list(QueueState::Deferred)?);
        items.retain(|item| item.entry.next_attempt_at <= now);
        items.sort_by(|a, b| {
            a.entry
                .next_attempt_at
                .cmp(&b.entry.next_attempt_at)
                .then_with(|| a.entry.id.cmp(&b.entry.id))
        });
        Ok(items)
    }

    /// 把 `queue/` 或 `deferred/` 里的条目 `rename` 到 `active/`（独占认领）。
    ///
    /// 返回 `None` 表示另一个 worker/进程序列已经认领（rename 失败）。
    pub fn claim(&self, item: &StoredItem) -> io::Result<Option<ClaimedItem>> {
        let source = self.dir(item.state);
        let target = self.dir(QueueState::Active);
        let id = &item.entry.id;
        let eml_dest = target.join(format!("{id}.eml"));
        let meta_dest = target.join(format!("{id}.meta.json"));
        if fs::rename(&item.eml_path, &eml_dest).is_err() {
            return Ok(None);
        }
        if let Err(err) = fs::rename(&item.meta_path, &meta_dest) {
            // 正文已经进了 active，把它退回原状态，避免出现“半截认领”。
            let _ = fs::rename(&eml_dest, &item.eml_path);
            return Err(err);
        }
        fsync_dir(&target)?;
        fsync_dir(&source)?;
        Ok(Some(ClaimedItem {
            entry: item.entry.clone(),
            eml_path: eml_dest,
            meta_path: meta_dest,
        }))
    }

    /// 把认领项提交到目标状态（`deferred` / `failed` / `active` 原样更新）。
    ///
    /// 先原子更新 meta（`active/<id>.meta.json`），再 `rename` 两个文件到目标目录，
    /// 最后 `fsync` 目录。目标为 [`QueueState::Active`] 时只更新 meta。
    pub fn commit(
        &self,
        claimed: ClaimedItem,
        entry: &QueueEntry,
        target: QueueState,
    ) -> io::Result<PathBuf> {
        let active_dir = self.dir(QueueState::Active);
        let meta_tmp = active_dir.join(format!("{}.meta.json.tmp", entry.id));
        let meta_bytes = entry
            .encode()
            .map_err(|err| io::Error::other(err.to_string()))?;
        {
            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&meta_tmp)?;
            file.write_all(&meta_bytes)?;
            file.sync_all()?;
        }
        fs::rename(&meta_tmp, &claimed.meta_path)?;
        if target == QueueState::Active {
            fsync_dir(&active_dir)?;
            return Ok(claimed.eml_path);
        }
        let target_dir = self.dir(target);
        let eml_dest = target_dir.join(format!("{}.eml", entry.id));
        let meta_dest = target_dir.join(format!("{}.meta.json", entry.id));
        fs::rename(&claimed.eml_path, &eml_dest)?;
        if let Err(err) = fs::rename(&claimed.meta_path, &meta_dest) {
            let _ = fs::rename(&eml_dest, &claimed.eml_path);
            return Err(err);
        }
        fsync_dir(&target_dir)?;
        fsync_dir(&active_dir)?;
        Ok(eml_dest)
    }

    /// 投递成功：删除 `active/` 里的正文与 meta。
    pub fn remove(&self, claimed: ClaimedItem) -> io::Result<()> {
        let mut result = fs::remove_file(&claimed.eml_path);
        if result.is_ok() {
            result = fs::remove_file(&claimed.meta_path);
        }
        fsync_dir(&self.dir(QueueState::Active))?;
        result
    }

    /// `queue/` + `deferred/` + `active/` 的条目数（`max_queue_items` 保护用）。
    pub fn pending_count(&self) -> io::Result<usize> {
        let mut count = 0;
        for state in [QueueState::Queue, QueueState::Deferred, QueueState::Active] {
            for entry in fs::read_dir(self.dir(state))? {
                let path = entry?.path();
                if path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.ends_with(".meta.json"))
                {
                    count += 1;
                }
            }
        }
        Ok(count)
    }

    /// 启动时恢复 `active/` 崩溃残留：`attempts += 1`，到期入 `queue/`，未到期入 `deferred/`。
    ///
    /// 投递语义 at-least-once：已经在 `active/` 的条目说明上次进程在投递过程中崩溃，
    /// 没有成功投递的证据，只能重投（`smtp-extensions.md` §8.4 C7 第 3 条）。
    pub fn recover_active(&self, now: i64) -> io::Result<usize> {
        let mut recovered = 0;
        for item in self.list(QueueState::Active)? {
            let claimed = match self.claim(&item)? {
                Some(claimed) => claimed,
                None => continue,
            };
            let mut entry = claimed.entry.clone();
            entry.attempts = entry.attempts.saturating_add(1);
            if entry.first_attempt_at == 0 {
                entry.first_attempt_at = now;
            }
            let target = if entry.next_attempt_at > now {
                QueueState::Deferred
            } else {
                QueueState::Queue
            };
            tracing::warn!(
                id = %entry.id,
                attempts = entry.attempts,
                target = target.as_str(),
                "恢复 active/ 崩溃残留队列项"
            );
            self.commit(claimed, &entry, target)?;
            recovered += 1;
        }
        Ok(recovered)
    }

    /// `failed/` 清理：先按 TTL（`created_at + ttl_secs <= now`）删除，再按数量上限删最旧的。
    pub fn cleanup_failed(&self, now: i64, ttl_secs: i64, max_items: usize) -> io::Result<usize> {
        let mut items = self.list(QueueState::Failed)?;
        let mut removed = 0;
        let mut retained = Vec::new();
        for item in items.drain(..) {
            if item.entry.created_at.saturating_add(ttl_secs) <= now {
                let claimed = ClaimedItem {
                    entry: item.entry.clone(),
                    eml_path: item.eml_path,
                    meta_path: item.meta_path,
                };
                // failed/ 里的条目不在 active/，直接删除文件。
                let _ = fs::remove_file(&claimed.eml_path);
                if fs::remove_file(&claimed.meta_path).is_ok() {
                    removed += 1;
                }
            } else {
                retained.push(item);
            }
        }
        if retained.len() > max_items {
            retained.sort_by_key(|item| item.entry.created_at);
            let excess = retained.len() - max_items;
            for item in retained.drain(..excess) {
                let _ = fs::remove_file(&item.eml_path);
                if fs::remove_file(&item.meta_path).is_ok() {
                    removed += 1;
                }
            }
        }
        if removed > 0 {
            fsync_dir(&self.dir(QueueState::Failed))?;
        }
        Ok(removed)
    }

    /// 清掉 `tmp/` 里超过 `older_than_secs` 的残留（写入中断的临时文件）。
    pub fn cleanup_tmp(&self, now: i64, older_than_secs: i64) -> io::Result<usize> {
        let mut removed = 0;
        for entry in fs::read_dir(self.tmp_dir())? {
            let entry = entry?;
            let path = entry.path();
            let Ok(metadata) = entry.metadata() else {
                continue;
            };
            let modified = metadata
                .modified()
                .ok()
                .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|duration| duration.as_secs() as i64)
                .unwrap_or(now);
            if modified.saturating_add(older_than_secs) <= now && fs::remove_file(&path).is_ok() {
                removed += 1;
            }
        }
        Ok(removed)
    }
}

/// 目录 `fsync`（Linux 上 rename 持久化依赖它）。
pub fn fsync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

#[cfg(test)]
#[path = "queue_tests.rs"]
mod tests;

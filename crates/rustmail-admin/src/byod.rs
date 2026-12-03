//! 自带域名（BYOD）存储：`admin.db.user_domains`。
//!
//! 完整设计（状态机、路由、DKIM、安全注意、运维）见 `docs/architecture/byod.md`；
//! 本模块只负责**数据与状态机**，不含 DNS 查询（校验在二进制层的适配器里做），
//! 也不决定 HTTP 错误码（[`ByodError`] 由 web 层统一映射）。
//!
//! # 表
//!
//! ```sql
//! user_domains(id, user_id, domain UNIQUE, status, verify_token,
//!              dkim_private_pem, dkim_public_b64, reject_reason,
//!              created_at, updated_at)
//! ```
//!
//! `status ∈ {pending_verify, pending_approval, active, rejected}`；表在
//! `crate::db` 的 `CREATE TABLE IF NOT EXISTS` 里，**不升 `user_version`**（增量表）。
//!
//! # 私钥边界
//!
//! - 只有 [`ByodStore::add`]（生成）写入、[`ByodStore::dkim_private_pem`]（签名前读取）
//!   读出一列 `dkim_private_pem`；
//! - [`StoredDomain`] **没有**私钥字段，`Debug` 可安全打印；查询列固定写成 `COLUMNS`，
//!   禁止 `SELECT *` 把私钥带进上层结构；
//! - 数据库文件权限由 [`AdminDb::open`] 固定为 `0600`（本文件不含日志输出）。
//!
//! # 路由缓存
//!
//! SMTP 的 `RCPT`/`MAIL FROM` 会对同一个域高频查询，本模块缓存**整张表的投影**
//! （域 → 归属 + 状态），TTL 5 秒 + 任何写操作立即失效：审批/删除后路由**立刻**变化，
//! 跨进程改动（例如以后加的 CLI）最迟 5 秒收敛。
//!
//! # 并发
//!
//! 状态迁移都是**带状态条件的单条 UPDATE**（`WHERE status = ?`）：两个并发的
//! `verify` 只有一个能成功，另一个拿到 [`ByodError::InvalidState`]（`docs/architecture/byod.md` §7）。

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use rand::RngCore as _;
use rusqlite::{Row, params};
use rustmail_mailauth::PrivateKey;
use rustmail_web::backend::{ByodError, ByodStatus};
use rustmail_web::timefmt::Ts;

use crate::db::AdminDb;
use crate::util::{cap_chars, now_unix};

/// 已生效状态（路由、发信、签名都以它为准）。
pub const STATUS_ACTIVE: &str = "active";
/// 待管理员审批。
pub const STATUS_PENDING_APPROVAL: &str = "pending_approval";
/// 待 TXT 校验（新建后的初始状态）。
pub const STATUS_PENDING_VERIFY: &str = "pending_verify";
/// 管理员驳回。
pub const STATUS_REJECTED: &str = "rejected";

/// 每域独立 DKIM 密钥的 selector（用户域名统一用它，DNS 记录名 `<selector>._domainkey.<domain>`）。
pub const BYOD_DKIM_SELECTOR: &str = "byod";
/// 生成的 DKIM RSA 位数（生产固定 2048，`ByodSettings::dkim_key_bits` 仅供测试降档提速）。
pub const BYOD_DKIM_BITS: usize = 2048;
/// 路由缓存 TTL：跨进程写入最迟 5 秒生效（本进程写操作会立即失效）。
const ROUTE_CACHE_TTL: Duration = Duration::from_secs(5);
/// 验证 token 的随机字节数（hex 后 64 字符）。
pub const VERIFY_TOKEN_BYTES: usize = 32;
/// 驳回原因的最大字符数（防单条记录无限膨胀）。
pub const REJECT_REASON_MAX_CHARS: usize = 512;

/// 查询列：**刻意不含** `dkim_private_pem`。
const COLUMNS: &str = "id, user_id, domain, status, verify_token, dkim_public_b64, \
                       reject_reason, created_at, updated_at";

/// BYOD 运行配置（由二进制层从 `[byod]` + `server.*` 映射）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ByodSettings {
    /// 总开关；关闭时所有写/读入口返回 [`ByodError::Disabled`]（web 层映射 501）。
    pub enabled: bool,
    /// 每账号上限（含未生效记录）。
    pub max_domains_per_user: u32,
    /// 验证 TXT 前缀。
    pub verify_txt_prefix: String,
    /// 本站内置域（`server.domains`）与主机名：不允许用户认领或其子域。
    pub reserved_domains: Vec<String>,
    /// 生成的 DKIM RSA 位数（生产 2048；测试可降到 1024 提速）。
    pub dkim_key_bits: usize,
}

impl Default for ByodSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            max_domains_per_user: 1,
            verify_txt_prefix: "_rustmail-verify".to_string(),
            reserved_domains: Vec::new(),
            dkim_key_bits: BYOD_DKIM_BITS,
        }
    }
}

/// 一条自有域名（**不含**私钥）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredDomain {
    pub id: String,
    pub user: String,
    pub domain: String,
    pub status: ByodStatus,
    /// 验证 token（用户要写进 DNS，非秘密）。
    pub verify_token: String,
    /// DKIM 公钥的 `p=` 值（base64 SPKI）。
    pub dkim_public_b64: String,
    pub reject_reason: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl StoredDomain {
    /// 创建时间（wire 形态）。
    pub fn created_ts(&self) -> Ts {
        Ts(self.created_at)
    }

    /// 更新时间（wire 形态）。
    pub fn updated_ts(&self) -> Ts {
        Ts(self.updated_at)
    }
}

/// 路由投影：只保留 SMTP 判定需要的字段（缓存里的类型）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainRoute {
    pub user: String,
    pub status: ByodStatus,
}

/// 路由缓存快照。
type RouteSnapshot = Arc<HashMap<String, DomainRoute>>;

/// BYOD 存储（线程安全；内部 `AdminDb` 单连接串行化 + 路由缓存）。
#[derive(Debug)]
pub struct ByodStore {
    db: Arc<AdminDb>,
    settings: ByodSettings,
    cache: RwLock<Option<(Instant, RouteSnapshot)>>,
}

impl ByodStore {
    /// 构造（不读库；首个查询才加载缓存）。
    pub fn new(db: Arc<AdminDb>, settings: ByodSettings) -> Arc<Self> {
        Arc::new(Self {
            db,
            settings,
            cache: RwLock::new(None),
        })
    }

    /// 运行配置（web 层需要 `max_domains_per_user` / `verify_txt_prefix`）。
    pub fn settings(&self) -> &ByodSettings {
        &self.settings
    }

    /// 功能是否启用。
    pub fn enabled(&self) -> bool {
        self.settings.enabled
    }

    /// 每账号上限。
    pub fn max_domains_per_user(&self) -> u32 {
        self.settings.max_domains_per_user
    }

    /// 验证 TXT 前缀。
    pub fn verify_txt_prefix(&self) -> &str {
        &self.settings.verify_txt_prefix
    }

    fn ensure_enabled(&self) -> Result<(), ByodError> {
        if self.settings.enabled {
            Ok(())
        } else {
            Err(ByodError::Disabled)
        }
    }

    /// 失效路由缓存（任何写操作后调用）。
    fn invalidate(&self) {
        if let Ok(mut cache) = self.cache.write() {
            *cache = None;
        }
    }

    /// 当前路由投影（域 → 归属 + 状态），带 5 秒缓存。
    fn snapshot(&self) -> Result<RouteSnapshot, ByodError> {
        if let Ok(cache) = self.cache.read()
            && let Some((at, snapshot)) = cache.as_ref()
            && at.elapsed() < ROUTE_CACHE_TTL
        {
            return Ok(Arc::clone(snapshot));
        }
        let rows = {
            let conn = self.db.lock();
            let mut stmt = conn
                .prepare("SELECT domain, user_id, status FROM user_domains")
                .map_err(|err| ByodError::Internal(err.to_string()))?;
            let mapped = stmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                })
                .map_err(|err| ByodError::Internal(err.to_string()))?;
            mapped
                .collect::<Result<Vec<_>, _>>()
                .map_err(|err| ByodError::Internal(err.to_string()))?
        };
        let mut map: HashMap<String, DomainRoute> = HashMap::with_capacity(rows.len());
        for (domain, user, status) in rows {
            if let Some(status) = ByodStatus::parse(&status) {
                map.insert(domain, DomainRoute { user, status });
            }
        }
        let snapshot: RouteSnapshot = Arc::new(map);
        if let Ok(mut cache) = self.cache.write() {
            *cache = Some((Instant::now(), Arc::clone(&snapshot)));
        }
        Ok(snapshot)
    }

    /// 单个域的路由结论（`None` = 不是自有域名）。
    pub fn routing(&self, domain: &str) -> Result<Option<DomainRoute>, ByodError> {
        let key = normalize_lookup(domain);
        Ok(self.snapshot()?.get(&key).cloned())
    }

    /// 某账号全部**已生效**的自有域（`MAIL FROM` 授权用，排序稳定）。
    pub fn active_domains_for(&self, user: &str) -> Result<Vec<String>, ByodError> {
        let snapshot = self.snapshot()?;
        let mut domains: Vec<String> = snapshot
            .iter()
            .filter(|(_, route)| route.user == user && route.status.is_active())
            .map(|(domain, _)| domain.clone())
            .collect();
        domains.sort();
        Ok(domains)
    }

    /// 某账号的全部域名（按创建时间升序）。
    pub fn list_for_user(&self, user: &str) -> Result<Vec<StoredDomain>, ByodError> {
        let conn = self.db.lock();
        let mut stmt = conn
            .prepare(&format!(
                "SELECT {COLUMNS} FROM user_domains WHERE user_id = ?1 \
                 ORDER BY created_at, rowid"
            ))
            .map_err(internal)?;
        let rows = stmt
            .query_map(params![user], row_to_domain)
            .map_err(internal)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(internal)
    }

    /// 管理员视角：待审批（`pending_approval`，按提交时间升序）。
    pub fn list_pending_approval(&self) -> Result<Vec<StoredDomain>, ByodError> {
        let conn = self.db.lock();
        let mut stmt = conn
            .prepare(&format!(
                "SELECT {COLUMNS} FROM user_domains WHERE status = ?1 \
                 ORDER BY updated_at, rowid"
            ))
            .map_err(internal)?;
        let rows = stmt
            .query_map(params![STATUS_PENDING_APPROVAL], row_to_domain)
            .map_err(internal)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(internal)
    }

    /// 当前账号的单个域名（他人域名视为不存在，不泄露存在性）。
    pub fn get_for_user(&self, user: &str, id: &str) -> Result<StoredDomain, ByodError> {
        self.get(Some(user), id)?.ok_or(ByodError::NotFound)
    }

    /// 管理员按 ID 读取（不存在 → `NotFound`）。
    pub fn get_by_id(&self, id: &str) -> Result<StoredDomain, ByodError> {
        self.get(None, id)?.ok_or(ByodError::NotFound)
    }

    fn get(&self, user: Option<&str>, id: &str) -> Result<Option<StoredDomain>, ByodError> {
        let conn = self.db.lock();
        let sql = match user {
            Some(_) => format!("SELECT {COLUMNS} FROM user_domains WHERE id = ?1 AND user_id = ?2"),
            None => format!("SELECT {COLUMNS} FROM user_domains WHERE id = ?1"),
        };
        let mut stmt = conn.prepare(&sql).map_err(internal)?;
        let mut rows = match user {
            Some(user) => stmt.query(params![id, user]),
            None => stmt.query(params![id]),
        }
        .map_err(internal)?;
        match rows.next().map_err(internal)? {
            Some(row) => Ok(Some(row_to_domain(row).map_err(internal)?)),
            None => Ok(None),
        }
    }

    /// 新增自有域名：校验格式/上限/内置域，生成 token 与**该域独立**的 DKIM 密钥。
    ///
    /// 重 RSA 密钥生成（2048 位）在调用方的 `spawn_blocking` 里执行。
    pub fn add(&self, user: &str, raw_domain: &str) -> Result<StoredDomain, ByodError> {
        self.ensure_enabled()?;
        let domain = normalize_domain(raw_domain)?;
        if self.is_reserved(&domain) {
            return Err(ByodError::InvalidDomain(format!(
                "{domain} 属于本站内置域名，不能作为自有域名认领"
            )));
        }
        // 先看是否已被任意账号占用（给出更准确的 409，而不是撞 UNIQUE 再猜）。
        if self.domain_owner(&domain)?.is_some() {
            return Err(ByodError::DomainTaken(domain));
        }
        let max = i64::from(self.settings.max_domains_per_user.max(1));
        if self.count_for_user(user)? >= max as u64 {
            return Err(ByodError::Limit {
                max: self.settings.max_domains_per_user,
            });
        }

        let key = PrivateKey::generate_rsa(self.settings.dkim_key_bits)
            .map_err(|err| ByodError::Internal(format!("DKIM 密钥生成失败: {err}")))?;
        // `Zeroizing<String>`：drop 时清零；不打印、不返回。
        let pem = key
            .to_pkcs8_pem()
            .map_err(|err| ByodError::Internal(format!("DKIM 私钥导出失败: {err}")))?;
        let public = key
            .dns_txt_record()
            .map_err(|err| ByodError::Internal(format!("DKIM 公钥导出失败: {err}")))?;
        let public_b64 = public
            .strip_prefix("v=DKIM1; k=rsa; p=")
            .unwrap_or(public.as_str())
            .to_string();

        let id = format!("d_{}", random_hex(8));
        let token = random_hex(VERIFY_TOKEN_BYTES);
        let now = now_unix();
        // 上限判定与插入放进**同一条**语句：单连接串行化下天然原子，
        // 并发 adds 不会把某账号的域名数顶过 `max_domains_per_user`。
        let changed = {
            let conn = self.db.lock();
            conn.execute(
                "INSERT INTO user_domains (id, user_id, domain, status, verify_token, \
                 dkim_private_pem, dkim_public_b64, reject_reason, created_at, updated_at) \
                 SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, ?8, ?8 \
                 WHERE (SELECT COUNT(*) FROM user_domains WHERE user_id = ?2) < ?9",
                params![
                    id,
                    user,
                    domain,
                    STATUS_PENDING_VERIFY,
                    token,
                    pem.as_str(),
                    public_b64,
                    now,
                    max
                ],
            )
            .map_err(|err| match err {
                rusqlite::Error::SqliteFailure(code, _)
                    if code.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    ByodError::DomainTaken(domain.clone())
                }
                other => ByodError::Internal(other.to_string()),
            })?
        };
        if changed == 0 {
            // 插入条件不满足：要么并发下上限已满，要么同域刚被别的账号抢到。
            return match self.domain_owner(&domain)? {
                Some(_) => Err(ByodError::DomainTaken(domain)),
                None => Err(ByodError::Limit {
                    max: self.settings.max_domains_per_user,
                }),
            };
        }
        self.invalidate();
        self.get_by_id(&id)
    }

    /// 待校验记录（状态必须是 `pending_verify`，否则 `InvalidState`）。
    pub fn pending_verify_record(&self, user: &str, id: &str) -> Result<StoredDomain, ByodError> {
        self.ensure_enabled()?;
        let domain = self.get_for_user(user, id)?;
        if matches!(domain.status, ByodStatus::PendingVerify) {
            Ok(domain)
        } else {
            Err(ByodError::InvalidState {
                status: domain.status,
            })
        }
    }

    /// TXT 校验通过：`pending_verify` → `pending_approval`。
    pub fn mark_verified(&self, user: &str, id: &str) -> Result<StoredDomain, ByodError> {
        self.ensure_enabled()?;
        self.transition(
            id,
            Some(user),
            &[ByodStatus::PendingVerify],
            ByodStatus::PendingApproval,
            None,
        )
    }

    /// 管理员批准：`pending_approval` → `active`。
    pub fn approve(&self, id: &str) -> Result<StoredDomain, ByodError> {
        self.ensure_enabled()?;
        self.transition(
            id,
            None,
            &[ByodStatus::PendingApproval],
            ByodStatus::Active,
            None,
        )
    }

    /// 管理员驳回：`pending_verify` / `pending_approval` → `rejected`。
    pub fn reject(&self, id: &str, reason: &str) -> Result<StoredDomain, ByodError> {
        self.ensure_enabled()?;
        let reason = cap_chars(reason.trim(), REJECT_REASON_MAX_CHARS);
        self.transition(
            id,
            None,
            &[ByodStatus::PendingVerify, ByodStatus::PendingApproval],
            ByodStatus::Rejected,
            Some(reason),
        )
    }

    /// 用户删除未生效记录（`active` 不可删）。
    pub fn delete_for_user(&self, user: &str, id: &str) -> Result<(), ByodError> {
        self.ensure_enabled()?;
        let current = self.get_for_user(user, id)?;
        if current.status.is_active() {
            return Err(ByodError::InvalidState {
                status: current.status,
            });
        }
        let changed = {
            let conn = self.db.lock();
            conn.execute(
                "DELETE FROM user_domains WHERE id = ?1 AND user_id = ?2 AND status != ?3",
                params![id, user, STATUS_ACTIVE],
            )
            .map_err(internal)?
        };
        self.invalidate();
        if changed == 0 {
            // 竞态：读到的还是未生效，删除前已被管理员批准成 active（或行已不存在）。
            let latest = self.get_for_user(user, id)?;
            return Err(ByodError::InvalidState {
                status: latest.status,
            });
        }
        Ok(())
    }

    /// 账号删除时清理其自有域名（逻辑外键级联；队列/路由随缓存失效立刻停用）。
    pub fn remove_for_user(&self, user: &str) -> Result<(), ByodError> {
        let conn = self.db.lock();
        conn.execute("DELETE FROM user_domains WHERE user_id = ?1", params![user])
            .map_err(internal)?;
        drop(conn);
        self.invalidate();
        Ok(())
    }

    /// **只给 DKIM 签名器**读取该域私钥（PKCS#8 PEM）；未生效/不存在返回 `None`。
    ///
    /// 调用方必须在 `spawn_blocking` 里调用；返回值不得进入日志/HTTP 响应。
    pub fn dkim_private_pem(&self, domain: &str) -> Result<Option<String>, ByodError> {
        let key = normalize_lookup(domain);
        let conn = self.db.lock();
        let mut stmt = conn
            .prepare("SELECT dkim_private_pem FROM user_domains WHERE domain = ?1 AND status = ?2")
            .map_err(internal)?;
        let mut rows = stmt.query(params![key, STATUS_ACTIVE]).map_err(internal)?;
        match rows.next().map_err(internal)? {
            Some(row) => Ok(Some(row.get::<_, String>(0).map_err(internal)?)),
            None => Ok(None),
        }
    }

    fn count_for_user(&self, user: &str) -> Result<u64, ByodError> {
        let conn = self.db.lock();
        conn.query_row(
            "SELECT COUNT(*) FROM user_domains WHERE user_id = ?1",
            params![user],
            |row| row.get::<_, i64>(0),
        )
        .map(|count| count.max(0) as u64)
        .map_err(internal)
    }

    fn domain_owner(&self, domain: &str) -> Result<Option<String>, ByodError> {
        let conn = self.db.lock();
        let mut stmt = conn
            .prepare("SELECT user_id FROM user_domains WHERE domain = ?1")
            .map_err(internal)?;
        let mut rows = stmt.query(params![domain]).map_err(internal)?;
        match rows.next().map_err(internal)? {
            Some(row) => Ok(Some(row.get::<_, String>(0).map_err(internal)?)),
            None => Ok(None),
        }
    }

    /// 内置域判定：等于内置域，或是其子域（`foo.example.com`）都拒绝。
    fn is_reserved(&self, domain: &str) -> bool {
        self.settings.reserved_domains.iter().any(|reserved| {
            let reserved = normalize_lookup(reserved);
            !reserved.is_empty()
                && (domain == reserved || domain.ends_with(&format!(".{reserved}")))
        })
    }

    /// 带状态条件的状态迁移：并发下只有一个能成功（`docs/architecture/byod.md` §7）。
    fn transition(
        &self,
        id: &str,
        user: Option<&str>,
        from: &[ByodStatus],
        to: ByodStatus,
        reject_reason: Option<String>,
    ) -> Result<StoredDomain, ByodError> {
        let current = self.get(user, id)?.ok_or(ByodError::NotFound)?;
        if !from.contains(&current.status) {
            return Err(ByodError::InvalidState {
                status: current.status,
            });
        }
        let changed = {
            let conn = self.db.lock();
            let now = now_unix();
            match (user, reject_reason.as_deref()) {
                (Some(user), _) => conn.execute(
                    "UPDATE user_domains SET status = ?1, updated_at = ?2 \
                     WHERE id = ?3 AND user_id = ?4 AND status = ?5",
                    params![to.as_str(), now, id, user, current.status.as_str()],
                ),
                (None, Some(reason)) => conn.execute(
                    "UPDATE user_domains SET status = ?1, updated_at = ?2, reject_reason = ?3 \
                     WHERE id = ?4 AND status = ?5",
                    params![to.as_str(), now, reason, id, current.status.as_str()],
                ),
                (None, None) => conn.execute(
                    "UPDATE user_domains SET status = ?1, updated_at = ?2 \
                     WHERE id = ?3 AND status = ?4",
                    params![to.as_str(), now, id, current.status.as_str()],
                ),
            }
            .map_err(internal)?
        };
        self.invalidate();
        if changed == 0 {
            // 竞态：读取之后、更新之前状态被别的请求改了（或行被删了）。
            let latest = self.get(user, id)?.ok_or(ByodError::NotFound)?;
            return Err(ByodError::InvalidState {
                status: latest.status,
            });
        }
        self.get(user, id)?.ok_or(ByodError::NotFound)
    }
}

/// 行 → [`StoredDomain`]（查询列见 `COLUMNS`，不含私钥）。
fn row_to_domain(row: &Row<'_>) -> rusqlite::Result<StoredDomain> {
    let status: String = row.get(3)?;
    Ok(StoredDomain {
        id: row.get(0)?,
        user: row.get(1)?,
        domain: row.get(2)?,
        status: ByodStatus::parse(&status).unwrap_or(ByodStatus::Rejected),
        verify_token: row.get(4)?,
        dkim_public_b64: row.get(5)?,
        reject_reason: row.get(6)?,
        created_at: row.get(7)?,
        updated_at: row.get(8)?,
    })
}

fn internal(err: rusqlite::Error) -> ByodError {
    ByodError::Internal(err.to_string())
}

/// 域名规范化（小写、去末尾点）——用于查询键，不做合法性校验。
fn normalize_lookup(domain: &str) -> String {
    let trimmed = domain.trim();
    // 只去掉**一个**末尾点（RFC 5321 §2.3.5 的 FQDN 写法）；`example.org..` 仍是非法输入。
    let trimmed = trimmed.strip_suffix('.').unwrap_or(trimmed);
    trimmed.to_ascii_lowercase()
}

/// 严格校验并规范化用户提交的域名（`docs/architecture/byod.md` §4.2）。
///
/// 只接受 ASCII 的 LDH 域名（不做 IDNA 转换，见文档的运维注意）：
/// 至少两级、每级 1..=63 字节、字母数字与 `-`、不以 `-` 开头/结尾。
pub fn normalize_domain(raw: &str) -> Result<String, ByodError> {
    let domain = normalize_lookup(raw);
    if domain.is_empty() {
        return Err(ByodError::InvalidDomain("不能为空".to_string()));
    }
    if domain.len() > 253 {
        return Err(ByodError::InvalidDomain(
            "超过 253 字节上限（RFC 1035 §2.3.4）".to_string(),
        ));
    }
    if !domain.is_ascii() {
        return Err(ByodError::InvalidDomain(
            "只支持 ASCII 域名（暂不支持 IDNA/国际化域名）".to_string(),
        ));
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return Err(ByodError::InvalidDomain(
            "必须是完整域名（至少两级，例如 example.com）".to_string(),
        ));
    }
    for label in labels {
        if label.is_empty() || label.len() > 63 {
            return Err(ByodError::InvalidDomain(
                "每一级标签长度必须在 1..=63 字节".to_string(),
            ));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(ByodError::InvalidDomain(
                "标签不能以 - 开头或结尾（RFC 1035 §2.3.1）".to_string(),
            ));
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err(ByodError::InvalidDomain(
                "只允许字母、数字、- 与 .（不允许下划线/空格/其它字符）".to_string(),
            ));
        }
    }
    Ok(domain)
}

/// 随机 hex（token / id）：`bytes` 个随机字节 → `2*bytes` 个十六进制字符。
fn random_hex(bytes: usize) -> String {
    let mut buffer = vec![0u8; bytes];
    rand::rngs::OsRng.fill_bytes(&mut buffer);
    let mut out = String::with_capacity(bytes * 2);
    for byte in buffer {
        out.push(hex_digit(byte >> 4));
        out.push(hex_digit(byte & 0x0f));
    }
    out
}

fn hex_digit(value: u8) -> char {
    match value {
        0..=9 => char::from(b'0' + value),
        _ => char::from(b'a' + value - 10),
    }
}

#[cfg(test)]
mod tests;

//! 当前账号自助接口（`/api/me/*`）。
//!
//! 角色基线（`docs/architecture/security.md` §2、`docs/architecture/web-api.md` §3）：
//!
//! - 全部 handler 只取 `Session`（已登录即可，**不要求管理员**）：普通账号只能看到、
//!   只能改**自己**的数据；目标账号一律取自会话，客户端不能指定；
//! - 状态变更（PATCH/POST/DELETE）由 `Session` 提取器统一校验 `Origin` 与
//!   `X-CSRF-Token`，与其它写接口一致；
//! - 密码校验走 `UserAdmin::authenticate`（web 层永远看不到哈希）；
//! - 改密的当前密码校验也受 **per-IP 令牌桶 + 独立 LoginGate 键**保护（审计 A-6）：
//!   会话被盗时不能靠无限次猜当前密码完成接管；
//! - 改密后撤销该账号**其它**会话，当前会话保留（前端无需重新登录；被撤销的其它
//!   客户端必须重新登录 —— 这正是"改密即踢掉其它设备"的产品语义）。
//!
//! 端点一览（契约见 `docs/architecture/web-api.md` §3.4–§3.9）：
//!
//! | 方法/路径 | 说明 |
//! |---|---|
//! | `GET /api/me` | 当前账号档案（含 `login_names`，主名排第一） |
//! | `PATCH /api/me` | 改展示名 |
//! | `POST /api/me/password` | 先校验当前密码再改密 |
//! | `GET /api/me/client-config` | 邮件客户端配置（IMAP/SMTP/域名选择） |
//! | `GET /api/me/dns-guide` | DNS 记录模板（MX/SPF/DKIM/DMARC） |
//! | `GET/POST /api/me/login-names` | 查看 / 新增附加登录名 |
//! | `DELETE /api/me/login-names/{name}` | 删除附加登录名（主名不可删） |

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};

use super::ServerInfo;
use crate::AppState;
use crate::backend::AuthDecision;
use crate::backend::types::{
    AuditResult, User, UserPatch, validate_display_name, validate_password,
};
use crate::error::{ApiError, ApiResult, code};
use crate::extract::ApiJson;
use crate::guard::{self, Session};
use crate::ratelimit::{AuthGateError, IpAuthVerdict};
use crate::reqctx::ClientIp;
use crate::session::LoginGate;
use crate::timefmt::Ts;

// ---------------------------------------------------------------------------
// 当前账号档案
// ---------------------------------------------------------------------------

/// `GET /api/me` / `PATCH /api/me` 的响应。
///
/// `csrf_token` 与 `server` 是前端会话恢复必需的既有字段（刷新页面后重新拿到 CSRF
/// token，不落 localStorage）；其余为账号自助页的数据。
#[derive(Debug, Serialize)]
pub struct MePayload {
    pub username: String,
    pub display_name: Option<String>,
    pub is_admin: bool,
    pub quota_mib: u64,
    pub quota_used_bytes: u64,
    pub created_at: Ts,
    /// 全部登录名：主名排第一，其后为附加名（按创建顺序）。
    pub login_names: Vec<String>,
    pub csrf_token: String,
    pub server: ServerInfo,
}

/// `GET /api/me`
pub async fn get(State(state): State<AppState>, session: Session) -> Json<MePayload> {
    Json(build_me(&state, &session).await)
}

/// `PATCH /api/me` 的请求体：只允许改展示名（配额/管理员标记由管理员改）。
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfilePatch {
    /// 必填且非空：清空展示名走管理员 `PATCH /api/users/{id}`（`display_name: null`）。
    #[serde(default)]
    pub display_name: Option<String>,
}

/// `PATCH /api/me`
pub async fn update(
    State(state): State<AppState>,
    session: Session,
    ClientIp(ip): ClientIp,
    ApiJson(req): ApiJson<ProfilePatch>,
) -> ApiResult<Json<MePayload>> {
    let raw = req
        .display_name
        .ok_or_else(|| ApiError::bad_request("display_name: 不能为空"))?;
    let display_name = validate_display_name(Some(&raw))
        .map_err(validation)?
        .ok_or_else(|| ApiError::bad_request("display_name: 不能为空"))?;

    let user = state
        .backends()
        .users
        .update_user(
            &session.user.id,
            UserPatch {
                display_name: Some(Some(display_name)),
                ..Default::default()
            },
        )
        .await?;
    guard::audit(
        &state,
        &session.user.username,
        "account.profile",
        Some(session.user.id.clone()),
        ip.map(|i| i.to_string()),
        AuditResult::Success,
        Some("修改自己的展示名".to_string()),
    )
    .await;
    Ok(Json(
        build_me(&state, &session_with_user(&session, user)).await,
    ))
}

// ---------------------------------------------------------------------------
// 改密
// ---------------------------------------------------------------------------

/// `POST /api/me/password` 的请求体。
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelfPasswordChange {
    pub current_password: String,
    pub new_password: String,
}

/// `POST /api/me/password`
///
/// 成功 `204`：当前密码错误 `400 invalid_credentials`，新密码不满足策略
/// `400 validation_error`，尝试过于频繁 `429 rate_limited`，认证后端繁忙
/// `503 service_unavailable`。
///
/// 当前密码校验的防护（安全审计 A-6）：
/// - **per-IP 令牌桶**：与登录共用同一个桶（改密猜测也消耗 IP 预算）；
/// - **独立 LoginGate 键** `me-password|<主名>|<IP>`：连续错当前密码达到阈值后
///   直接 429（锁定时长与登录一致），**不写** `"管理面板登录失败"`（fail2ban 规则
///   只针对登录接口，改密失败不应把来源 IP 送进黑名单）；
/// - **认证并发闸门**：与登录共用 argon2id 槽位，不能靠改密接口绕过 A-1 的并发上限。
///
/// 成功后撤销该账号**其它**会话、保留当前会话（`revoke_user_except`）：被改密的
/// 账号在其它设备上立即失效，而改密者本人不必重新登录。
pub async fn change_password(
    State(state): State<AppState>,
    session: Session,
    ClientIp(ip): ClientIp,
    ApiJson(req): ApiJson<SelfPasswordChange>,
) -> ApiResult<StatusCode> {
    validate_password(&req.new_password).map_err(validation)?;
    if req.current_password.is_empty() || req.current_password.len() > 256 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            code::INVALID_CREDENTIALS,
            "当前密码不正确",
        ));
    }

    // per-IP 令牌桶：改密猜测同样消耗 IP 预算（未知/错误一视同仁）。
    if let IpAuthVerdict::Limited { retry_after_secs } = state.ip_auth().check_and_consume(ip) {
        crate::metrics::record_auth_ip_limited();
        return Err(ApiError::rate_limited(retry_after_secs));
    }
    // 独立 LoginGate 键：按"主名 + IP"计数，与登录限速互不污染。
    let key = format!(
        "me-password|{}|{}",
        session.user.username,
        ClientIp(ip).as_key()
    );
    if let LoginGate::Blocked { retry_after_secs } = state.limiter().check(&key) {
        return Err(ApiError::rate_limited(retry_after_secs));
    }

    // 与登录共用认证并发闸门（排队超时 503，不堆阻塞线程）。
    let _gate = match state
        .auth_gate()
        .acquire(state.config().auth_wait_timeout)
        .await
    {
        Ok(permit) => permit,
        Err(AuthGateError::Busy) => {
            crate::metrics::record_auth_busy();
            return Err(ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                code::SERVICE_UNAVAILABLE,
                "认证服务繁忙，请稍后重试",
            ));
        }
    };

    let decision = state
        .backends()
        .users
        .authenticate(&session.user.username, &req.current_password)
        .await?;
    if !matches!(decision, AuthDecision::User(_)) {
        state.limiter().record_failure(&key);
        tracing::warn!(
            event = "me_password_failure",
            user = %session.user.username,
            peer_ip = %ClientIp(ip).as_key(),
            "自助改密：当前密码校验失败"
        );
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            code::INVALID_CREDENTIALS,
            "当前密码不正确",
        ));
    }
    state.limiter().record_success(&key);
    state
        .backends()
        .users
        .set_password(&session.user.id, &req.new_password)
        .await?;
    // 自助改密：保留当前会话，撤销同一账号的其它会话（其它客户端需要重新登录）。
    let revoked = state
        .sessions()
        .revoke_user_except(&session.user.id, &session.session.token);
    guard::audit(
        &state,
        &session.user.username,
        "account.password",
        Some(session.user.id.clone()),
        ip.map(|i| i.to_string()),
        AuditResult::Success,
        Some(format!("修改自己的密码（撤销其它 {revoked} 个会话）")),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// 邮件客户端配置
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
pub struct ClientConfigPayload {
    pub username: String,
    pub login_names: Vec<String>,
    pub domains: Vec<DomainChoice>,
    pub imap: ClientEndpoint,
    pub smtp: ClientEndpoint,
    pub smtp_ssl: ClientEndpoint,
}

/// 域名选择项：`selected=true` 的是推荐用户使用的主域（本阶段固定取配置第一个）。
#[derive(Debug, Serialize)]
pub struct DomainChoice {
    pub domain: String,
    /// 目前只有 `builtin`（用户自带域名 P3 才启用）。
    pub kind: &'static str,
    pub selected: bool,
}

#[derive(Debug, Serialize)]
pub struct ClientEndpoint {
    pub host: String,
    pub port: u16,
    /// `ssl`（隐式 TLS）或 `starttls`。
    pub security: &'static str,
}

/// `GET /api/me/client-config`
pub async fn client_config(
    State(state): State<AppState>,
    session: Session,
) -> Json<ClientConfigPayload> {
    let config = state.config();
    let host = config.hostname.clone();
    let mut domains: Vec<DomainChoice> = config
        .mail_client
        .domains
        .iter()
        .enumerate()
        .map(|(index, domain)| DomainChoice {
            domain: domain.clone(),
            kind: "builtin",
            selected: index == 0,
        })
        .collect();
    // 已有 `active` 的自有域名（BYOD）也作为可选发件地址展示；`kind = "byod"`。
    // 未接线/未启用（501）/后端故障时静默跳过：client-config 的主流程不能因此 500。
    if let Some(byod) = state.byod_backend()
        && let Ok(owned) = byod.list_domains(&session.user.username).await
    {
        for domain in owned.into_iter().filter(|domain| domain.status.is_active()) {
            domains.push(DomainChoice {
                domain: domain.domain,
                kind: "byod",
                selected: false,
            });
        }
    }
    Json(ClientConfigPayload {
        username: session.user.username.clone(),
        login_names: login_names_of(&state, &session.user).await,
        domains,
        imap: ClientEndpoint {
            host: host.clone(),
            port: config.mail_client.imap_port,
            security: "ssl",
        },
        smtp: ClientEndpoint {
            host: host.clone(),
            port: config.mail_client.smtp_port,
            security: "starttls",
        },
        smtp_ssl: ClientEndpoint {
            host,
            port: config.mail_client.smtps_port,
            security: "ssl",
        },
    })
}

// ---------------------------------------------------------------------------
// DNS 记录指引
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
pub struct DnsGuidePayload {
    pub records: Vec<DnsRecord>,
}

/// 一条 DNS 记录。`value=null` 表示该值当前取不到（例如未配置 DKIM 私钥、
/// 解析不出服务器公网 IP），前端应隐藏该行。
#[derive(Debug, Serialize)]
pub struct DnsRecord {
    #[serde(rename = "type")]
    pub record_type: &'static str,
    pub name: String,
    pub value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub priority: Option<u16>,
    pub note: &'static str,
}

/// `GET /api/me/dns-guide`
///
/// 静态模板 + 配置注入：主机名取 `server.hostname`，IP 取二进制层启动期解析出的
/// 公网 IPv4，DKIM 公钥是**从私钥算出的 DNS TXT 公钥**（私钥永不出进程）。
pub async fn dns_guide(State(state): State<AppState>, _session: Session) -> Json<DnsGuidePayload> {
    let config = state.config();
    let hostname = config.hostname.trim().trim_end_matches('.');
    let domain = config.mail_client.domains.first().map(String::as_str);
    let record_name = if config.mail_client.dkim_selector.is_empty() {
        "_domainkey".to_string()
    } else {
        format!("{}._domainkey", config.mail_client.dkim_selector)
    };

    Json(DnsGuidePayload {
        records: vec![
            DnsRecord {
                record_type: "MX",
                name: "@".to_string(),
                value: (!hostname.is_empty()).then(|| format!("{hostname}.")),
                priority: Some(10),
                note: "收信",
            },
            DnsRecord {
                record_type: "TXT",
                name: "@".to_string(),
                value: config
                    .mail_client
                    .server_ip
                    .as_ref()
                    .map(|ip| format!("v=spf1 ip4:{ip} -all")),
                priority: None,
                note: "SPF",
            },
            DnsRecord {
                record_type: "TXT",
                name: record_name,
                value: config.mail_client.dkim_public_key.clone(),
                priority: None,
                note: "DKIM",
            },
            DnsRecord {
                record_type: "TXT",
                name: "_dmarc".to_string(),
                value: domain.map(|domain| format!("v=DMARC1; p=none; rua=mailto:admin@{domain}")),
                priority: None,
                note: "DMARC",
            },
        ],
    })
}

// ---------------------------------------------------------------------------
// 附加登录名
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
pub struct LoginNamesPayload {
    /// 主名排第一，其后为附加名（按创建顺序）。
    pub login_names: Vec<String>,
    /// 每账号登录名总数上限（含主名）。
    pub max_login_names: u32,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewLoginName {
    pub name: String,
}

/// `GET /api/me/login-names`
pub async fn list_login_names(
    State(state): State<AppState>,
    session: Session,
) -> ApiResult<Json<LoginNamesPayload>> {
    let backend = require_login_names(&state)?;
    let names = backend
        .list_login_names(&session.user.username)
        .await
        .map_err(login_name_error)?;
    Ok(Json(LoginNamesPayload {
        login_names: normalize_login_names(&session.user.username, names),
        max_login_names: backend.max_login_names(),
    }))
}

/// `POST /api/me/login-names`
pub async fn add_login_name(
    State(state): State<AppState>,
    session: Session,
    ClientIp(ip): ClientIp,
    ApiJson(req): ApiJson<NewLoginName>,
) -> ApiResult<(StatusCode, Json<LoginNamesPayload>)> {
    let backend = require_login_names(&state)?;
    let added = req.name.trim().to_ascii_lowercase();
    backend
        .add_login_name(&session.user.username, &req.name)
        .await
        .map_err(login_name_error)?;
    let names = backend
        .list_login_names(&session.user.username)
        .await
        .map_err(login_name_error)?;
    let login_names = normalize_login_names(&session.user.username, names);
    guard::audit(
        &state,
        &session.user.username,
        "account.login_name.add",
        Some(added.clone()),
        ip.map(|i| i.to_string()),
        AuditResult::Success,
        Some(format!("新增登录名 {added}")),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(LoginNamesPayload {
            login_names,
            max_login_names: backend.max_login_names(),
        }),
    ))
}

/// `DELETE /api/me/login-names/{name}`
pub async fn remove_login_name(
    State(state): State<AppState>,
    session: Session,
    ClientIp(ip): ClientIp,
    Path(name): Path<String>,
) -> ApiResult<StatusCode> {
    let backend = require_login_names(&state)?;
    backend
        .remove_login_name(&session.user.username, &name)
        .await
        .map_err(login_name_error)?;
    guard::audit(
        &state,
        &session.user.username,
        "account.login_name.remove",
        Some(name.clone()),
        ip.map(|i| i.to_string()),
        AuditResult::Success,
        Some(format!("删除登录名 {name}")),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// 内部辅助
// ---------------------------------------------------------------------------

async fn build_me(state: &AppState, session: &Session) -> MePayload {
    let user = &session.user;
    MePayload {
        username: user.username.clone(),
        display_name: user.display_name.clone(),
        is_admin: user.is_admin,
        quota_mib: user.quota_mib,
        quota_used_bytes: user.quota_used_bytes,
        created_at: user.created_at,
        login_names: login_names_of(state, user).await,
        csrf_token: session.session.csrf.clone(),
        server: ServerInfo::from_state(state),
    }
}

/// 返回更新后的用户，同时保留原会话（`csrf_token` 不变）。
fn session_with_user(session: &Session, user: User) -> Session {
    Session {
        user,
        session: session.session.clone(),
    }
}

/// 账号全部登录名；后端未接线或读取失败时退回"只有主名"，不影响 `/api/me` 主流程。
async fn login_names_of(state: &AppState, user: &User) -> Vec<String> {
    let Some(backend) = state.login_names_backend() else {
        return vec![user.username.clone()];
    };
    match backend.list_login_names(&user.username).await {
        Ok(names) => normalize_login_names(&user.username, names),
        Err(err) => {
            tracing::warn!(
                event = "login_names_unavailable",
                user = %user.username,
                error = %err,
                "读取登录名失败，/api/me 退回只显示主名"
            );
            vec![user.username.clone()]
        }
    }
}

/// 主名强制排第一、去空、去重（不信任后端返回顺序）。
fn normalize_login_names(primary: &str, mut names: Vec<String>) -> Vec<String> {
    names.retain(|name| !name.is_empty() && name != primary);
    let mut deduped = Vec::with_capacity(names.len() + 1);
    deduped.push(primary.to_string());
    for name in names {
        if !deduped.iter().any(|existing| existing == &name) {
            deduped.push(name);
        }
    }
    deduped
}

fn require_login_names(state: &AppState) -> ApiResult<&dyn crate::backend::LoginNameAdmin> {
    state.login_names_backend().ok_or_else(|| {
        ApiError::not_implemented("附加登录名功能未接线：二进制层未注入 LoginNameAdmin 后端")
    })
}

fn login_name_error(err: crate::backend::LoginNameError) -> ApiError {
    use crate::backend::LoginNameError as E;
    match err {
        E::Exists(name) => ApiError::conflict(format!("登录名已被占用：{name}")),
        E::Limit { max } => ApiError::new(
            StatusCode::CONFLICT,
            code::LOGIN_NAME_LIMIT,
            format!("登录名数量已达上限（{max} 个，含主名）"),
        ),
        E::PrimaryNotRemovable(name) => ApiError::new(
            StatusCode::FORBIDDEN,
            code::PRIMARY_NOT_REMOVABLE,
            format!("主登录名不可删除：{name}"),
        ),
        E::NotFound(name) => ApiError::not_found(format!("该账号下没有这个登录名：{name}")),
        E::UserNotFound(_) => ApiError::not_found("账号不存在"),
        E::Invalid(message) => ApiError::bad_request(format!("name: {message}")),
        E::Internal(detail) => ApiError::internal("服务内部错误").with_internal(detail),
    }
}

fn validation(err: crate::backend::types::ValidationError) -> ApiError {
    ApiError::bad_request(format!("{}: {}", err.field, err.message))
}

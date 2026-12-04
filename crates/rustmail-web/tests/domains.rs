//! 自带域名（BYOD）的 HTTP 契约测试（`/api/me/domains*`、`/api/admin/domains*`）。
//!
//! 覆盖 `docs/architecture/byod.md` §4 的契约：
//! 角色鉴权（非管理员 403、未登录 401、功能未接线 501）、列表/新增/校验/删除、
//! 管理员待审批列表/批准/驳回、状态机错误码（`domain_limit`、`invalid_domain_state`、
//! `verify_failed`）、归属隔离、响应里**不含私钥**。

mod common;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use rustmail_web::backend::mem::{DEMO_ADMIN, DEMO_ALICE, DEMO_ALICE_PASSWORD, DEMO_PASSWORD};
use rustmail_web::backend::{ByodAdmin, ByodDomain, ByodError, ByodStatus};
use rustmail_web::timefmt::Ts;
use serde_json::json;

use common::*;

const DOMAIN: &str = "custom.example";

// ---------------------------------------------------------------------------
// 测试用 BYOD 后端（内存状态机；DNS 用 `txt` map 模拟）
// ---------------------------------------------------------------------------

struct DemoByod {
    state: Mutex<State>,
}

struct State {
    rows: Vec<Row>,
    /// 模拟 DNS：验证记录名 → TXT 值。
    txt: HashMap<String, String>,
    max: u32,
    prefix: String,
}

#[derive(Clone)]
struct Row {
    id: String,
    username: String,
    domain: String,
    status: ByodStatus,
    token: String,
    reason: Option<String>,
    seq: i64,
}

impl DemoByod {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State {
                rows: Vec::new(),
                txt: HashMap::new(),
                max: 1,
                prefix: "_rustmail-verify".to_string(),
            }),
        })
    }

    fn publish_txt(&self, domain: &str, value: &str) {
        let mut state = self.state.lock().unwrap();
        let name = format!("{}.{domain}", state.prefix);
        state.txt.insert(name, value.to_string());
    }

    fn token_of(&self, id: &str) -> String {
        let state = self.state.lock().unwrap();
        state
            .rows
            .iter()
            .find(|row| row.id == id)
            .map(|row| row.token.clone())
            .expect("测试行必须存在")
    }

    fn seed_pending_approval(&self, username: &str, domain: &str) -> String {
        let mut state = self.state.lock().unwrap();
        state.rows.push(Row {
            id: "d_seed".to_string(),
            username: username.to_string(),
            domain: domain.to_string(),
            status: ByodStatus::PendingApproval,
            token: "seed-token".to_string(),
            reason: None,
            seq: 1,
        });
        "d_seed".to_string()
    }

    fn payload(row: &Row, prefix: &str) -> ByodDomain {
        let dns = rustmail_web::backend::byod_dns_records(
            &row.domain,
            &row.token,
            &format!("PUBLICKEY{}", row.id),
            &rustmail_web::backend::ByodDnsContext {
                mx_host: "mail.test.example".to_string(),
                spf_ip: Some("192.0.2.10".to_string()),
                selector: "byod".to_string(),
                verify_prefix: prefix.to_string(),
            },
        );
        ByodDomain {
            id: row.id.clone(),
            domain: row.domain.clone(),
            username: row.username.clone(),
            status: row.status,
            reject_reason: row.reason.clone(),
            verify_name: format!("{prefix}.{}", row.domain),
            verify_token: row.token.clone(),
            verified: ByodDomain::verified_for(row.status),
            dns,
            created_at: Ts(row.seq),
            updated_at: Ts(row.seq),
        }
    }

    fn normalize(raw: &str) -> Result<String, ByodError> {
        let domain = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if domain.len() < 4
            || !domain.contains('.')
            || !domain
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
            || domain.bytes().any(|b| b == b'_')
        {
            return Err(ByodError::InvalidDomain("格式不合法".to_string()));
        }
        Ok(domain)
    }
}

#[async_trait::async_trait]
impl ByodAdmin for DemoByod {
    async fn list_domains(&self, actor: &str) -> Result<Vec<ByodDomain>, ByodError> {
        let state = self.state.lock().unwrap();
        Ok(state
            .rows
            .iter()
            .filter(|row| row.username == actor)
            .map(|row| Self::payload(row, &state.prefix))
            .collect())
    }

    async fn add_domain(&self, actor: &str, domain: &str) -> Result<ByodDomain, ByodError> {
        let domain = Self::normalize(domain)?;
        let mut state = self.state.lock().unwrap();
        if state.rows.iter().any(|row| row.domain == domain) {
            return Err(ByodError::DomainTaken(domain));
        }
        let owned = state
            .rows
            .iter()
            .filter(|row| row.username == actor)
            .count();
        if owned >= state.max as usize {
            return Err(ByodError::Limit { max: state.max });
        }
        let seq = state.rows.len() as i64 + 1;
        let row = Row {
            id: format!("d_{seq}"),
            username: actor.to_string(),
            domain,
            status: ByodStatus::PendingVerify,
            token: format!("token-{seq}"),
            reason: None,
            seq,
        };
        state.rows.push(row.clone());
        Ok(Self::payload(&row, &state.prefix))
    }

    async fn verify_domain(&self, actor: &str, id: &str) -> Result<ByodDomain, ByodError> {
        let mut state = self.state.lock().unwrap();
        let prefix = state.prefix.clone();
        let Some(index) = state
            .rows
            .iter()
            .position(|row| row.id == id && row.username == actor)
        else {
            return Err(ByodError::NotFound);
        };
        let status = state.rows[index].status;
        if status != ByodStatus::PendingVerify {
            return Err(ByodError::InvalidState { status });
        }
        let name = format!("{prefix}.{}", state.rows[index].domain);
        let token = state.rows[index].token.clone();
        let txt = state.txt.get(&name).cloned();
        match txt {
            None => Err(ByodError::VerifyFailed(format!(
                "{name} 没有 TXT 记录：请先添加值为 {token} 的 TXT 记录"
            ))),
            Some(value) if value != token => Err(ByodError::VerifyFailed(format!(
                "TXT 值不匹配：{name} 期望 {token}，实际 {value}"
            ))),
            Some(_) => {
                state.rows[index].status = ByodStatus::PendingApproval;
                Ok(Self::payload(&state.rows[index], &prefix))
            }
        }
    }

    async fn delete_domain(&self, actor: &str, id: &str) -> Result<(), ByodError> {
        let mut state = self.state.lock().unwrap();
        let Some(index) = state
            .rows
            .iter()
            .position(|row| row.id == id && row.username == actor)
        else {
            return Err(ByodError::NotFound);
        };
        if state.rows[index].status.is_active() {
            return Err(ByodError::InvalidState {
                status: state.rows[index].status,
            });
        }
        state.rows.remove(index);
        Ok(())
    }

    async fn list_pending_approval(&self) -> Result<Vec<ByodDomain>, ByodError> {
        let state = self.state.lock().unwrap();
        Ok(state
            .rows
            .iter()
            .filter(|row| row.status.is_pending_approval())
            .map(|row| Self::payload(row, &state.prefix))
            .collect())
    }

    async fn approve_domain(&self, _admin: &str, id: &str) -> Result<ByodDomain, ByodError> {
        let mut state = self.state.lock().unwrap();
        let prefix = state.prefix.clone();
        let Some(row) = state.rows.iter_mut().find(|row| row.id == id) else {
            return Err(ByodError::NotFound);
        };
        if !row.status.is_pending_approval() {
            return Err(ByodError::InvalidState { status: row.status });
        }
        row.status = ByodStatus::Active;
        Ok(Self::payload(row, &prefix))
    }

    async fn reject_domain(
        &self,
        _admin: &str,
        id: &str,
        reason: &str,
    ) -> Result<ByodDomain, ByodError> {
        let mut state = self.state.lock().unwrap();
        let prefix = state.prefix.clone();
        let Some(row) = state.rows.iter_mut().find(|row| row.id == id) else {
            return Err(ByodError::NotFound);
        };
        let reason = reason.trim();
        if reason.is_empty() {
            return Err(ByodError::InvalidDomain("驳回原因不能为空".to_string()));
        }
        if row.status.is_active() {
            return Err(ByodError::InvalidState { status: row.status });
        }
        row.status = ByodStatus::Rejected;
        row.reason = Some(reason.to_string());
        Ok(Self::payload(row, &prefix))
    }

    fn max_domains_per_user(&self) -> u32 {
        self.state.lock().unwrap().max
    }

    fn verify_txt_prefix(&self) -> &str {
        "_rustmail-verify"
    }
}

// ---------------------------------------------------------------------------
// 夹具
// ---------------------------------------------------------------------------

async fn alice(app: &axum::Router) -> (String, String) {
    login_as(app, DEMO_ALICE, DEMO_ALICE_PASSWORD).await
}

async fn admin(app: &axum::Router) -> (String, String) {
    login_as(app, DEMO_ADMIN, DEMO_PASSWORD).await
}

/// 用 BYOD 后端构造应用。
fn build_byod() -> (axum::Router, Arc<DemoByod>) {
    let byod = DemoByod::new();
    let (app, _) = build_with(test_config(), Some(byod.clone()));
    (app, byod)
}

// ---------------------------------------------------------------------------
// 鉴权与接线
// ---------------------------------------------------------------------------

#[tokio::test]
async fn endpoints_return_501_when_not_wired() {
    let (app, _) = build(test_config());
    let (token, csrf) = alice(&app).await;
    let auth = Some((token.as_str(), csrf.as_str()));
    let (admin_token, admin_csrf) = admin(&app).await;
    let admin_auth = Some((admin_token.as_str(), admin_csrf.as_str()));
    for request in [
        get("/api/me/domains", auth),
        get("/api/admin/domains", admin_auth),
    ] {
        let response = send(&app, request).await;
        assert_error(&response, StatusCode::NOT_IMPLEMENTED, "not_implemented");
    }
    let response = send(
        &app,
        post("/api/me/domains", json!({"domain": DOMAIN}), auth),
    )
    .await;
    assert_error(&response, StatusCode::NOT_IMPLEMENTED, "not_implemented");
}

#[tokio::test]
async fn unauthenticated_requests_are_rejected() {
    let (app, _) = build_byod();
    for request in [
        get("/api/me/domains", None),
        get("/api/admin/domains", None),
    ] {
        let response = send(&app, request).await;
        assert_error(&response, StatusCode::UNAUTHORIZED, "unauthenticated");
    }
}

#[tokio::test]
async fn non_admin_cannot_access_admin_domain_endpoints() {
    let (app, byod) = build_byod();
    let id = byod.seed_pending_approval(DEMO_ALICE, DOMAIN);
    let (token, csrf) = alice(&app).await;
    let auth = Some((token.as_str(), csrf.as_str()));
    let response = send(&app, get("/api/admin/domains", auth)).await;
    assert_error(&response, StatusCode::FORBIDDEN, "forbidden");
    let response = send(
        &app,
        post(&format!("/api/admin/domains/{id}/approve"), json!({}), auth),
    )
    .await;
    assert_error(&response, StatusCode::FORBIDDEN, "forbidden");
}

// ---------------------------------------------------------------------------
// 用户自助
// ---------------------------------------------------------------------------

#[tokio::test]
async fn list_returns_limits_and_empty_items() {
    let (app, _) = build_byod();
    let (token, csrf) = alice(&app).await;
    let response = send(&app, get("/api/me/domains", Some((&token, &csrf)))).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    let body = response.json();
    assert_eq!(body["items"], json!([]));
    assert_eq!(body["max_domains_per_user"], 1);
    assert_eq!(body["verify_txt_prefix"], "_rustmail-verify");
}

#[tokio::test]
async fn add_domain_returns_pending_records_without_private_material() {
    let (app, _) = build_byod();
    let (token, csrf) = alice(&app).await;
    let response = send(
        &app,
        post(
            "/api/me/domains",
            json!({"domain": "  Custom.Example. "}),
            Some((&token, &csrf)),
        ),
    )
    .await;
    assert_eq!(response.status, StatusCode::CREATED, "{}", response.text());
    let body = response.json();
    assert_eq!(body["domain"], DOMAIN, "必须规范化");
    assert_eq!(body["username"], DEMO_ALICE);
    assert_eq!(body["status"], "pending_verify");
    assert_eq!(body["verified"], false);
    assert_eq!(body["verify_name"], format!("_rustmail-verify.{DOMAIN}"));
    let dns = body["dns"].as_array().expect("dns 必须是数组");
    assert_eq!(dns.len(), 5, "MX/SPF/DKIM/DMARC/verify TXT");
    let kinds: Vec<&str> = dns
        .iter()
        .map(|record| record["type"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, vec!["MX", "TXT", "TXT", "TXT", "TXT"]);
    assert!(
        body.get("dkim_private_pem").is_none(),
        "响应里不允许出现私钥字段"
    );
    let text = response.text().to_lowercase();
    assert!(!text.contains("private"), "响应不得含私钥材料: {text}");
    // 用户列表能看到刚提交的记录。
    let list = send(&app, get("/api/me/domains", Some((&token, &csrf))))
        .await
        .json();
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    assert_eq!(list["items"][0]["id"], body["id"]);
}

#[tokio::test]
async fn invalid_duplicate_and_over_limit_domains_are_rejected() {
    let (app, _) = build_byod();
    let (token, csrf) = alice(&app).await;
    let auth = Some((token.as_str(), csrf.as_str()));

    let response = send(
        &app,
        post("/api/me/domains", json!({"domain": "not-a-domain"}), auth),
    )
    .await;
    assert_error(&response, StatusCode::BAD_REQUEST, "validation_error");

    let response = send(
        &app,
        post("/api/me/domains", json!({"domain": DOMAIN}), auth),
    )
    .await;
    assert_eq!(response.status, StatusCode::CREATED);

    // 重复（即使大小写不同）→ 409 conflict。
    let response = send(
        &app,
        post("/api/me/domains", json!({"domain": "CUSTOM.example"}), auth),
    )
    .await;
    assert_error(&response, StatusCode::CONFLICT, "conflict");

    // 上限 1（DemoByod 配置）→ 409 domain_limit。
    let response = send(
        &app,
        post("/api/me/domains", json!({"domain": "second.example"}), auth),
    )
    .await;
    assert_error(&response, StatusCode::CONFLICT, "domain_limit");
}

#[tokio::test]
async fn verify_reports_txt_failure_and_success() {
    let (app, byod) = build_byod();
    let (token, csrf) = alice(&app).await;
    let auth = Some((token.as_str(), csrf.as_str()));
    let created = send(
        &app,
        post("/api/me/domains", json!({"domain": DOMAIN}), auth),
    )
    .await
    .json();
    let id = created["id"].as_str().unwrap().to_string();

    // 还没配 TXT → 400 verify_failed，message 要指出记录名。
    let response = send(
        &app,
        post(&format!("/api/me/domains/{id}/verify"), json!({}), auth),
    )
    .await;
    assert_error(&response, StatusCode::BAD_REQUEST, "verify_failed");
    assert!(
        response.json()["message"]
            .as_str()
            .unwrap()
            .contains("_rustmail-verify"),
        "错误信息要给出记录名: {}",
        response.text()
    );

    // 配上错误值 → 仍然 verify_failed。
    byod.publish_txt(DOMAIN, "wrong-value");
    let response = send(
        &app,
        post(&format!("/api/me/domains/{id}/verify"), json!({}), auth),
    )
    .await;
    assert_error(&response, StatusCode::BAD_REQUEST, "verify_failed");
    assert!(response.text().contains("不匹配"), "{}", response.text());

    // 正确的 token → pending_approval。
    let expected = byod.token_of(&id);
    byod.publish_txt(DOMAIN, &expected);
    let response = send(
        &app,
        post(&format!("/api/me/domains/{id}/verify"), json!({}), auth),
    )
    .await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    let body = response.json();
    assert_eq!(body["status"], "pending_approval");
    assert_eq!(body["verified"], true);

    // 重复验证 → 409 invalid_domain_state（已不是 pending_verify）。
    let response = send(
        &app,
        post(&format!("/api/me/domains/{id}/verify"), json!({}), auth),
    )
    .await;
    assert_error(&response, StatusCode::CONFLICT, "invalid_domain_state");
}

#[tokio::test]
async fn user_cannot_touch_another_users_domain() {
    let (app, byod) = build_byod();
    let id = byod.seed_pending_approval(DEMO_ADMIN, DOMAIN);
    let (token, csrf) = alice(&app).await;
    let auth = Some((token.as_str(), csrf.as_str()));
    // 他人域名一律 404（不泄露存在性）。
    let response = send(
        &app,
        post(&format!("/api/me/domains/{id}/verify"), json!({}), auth),
    )
    .await;
    assert_error(&response, StatusCode::NOT_FOUND, "not_found");
    let response = send(
        &app,
        delete(&format!("/api/me/domains/{id}"), (&token, &csrf)),
    )
    .await;
    assert_error(&response, StatusCode::NOT_FOUND, "not_found");
    // 列表里也看不到。
    let list = send(&app, get("/api/me/domains", auth)).await.json();
    assert!(list["items"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn delete_pending_allowed_but_active_forbidden() {
    let (app, byod) = build_byod();
    let (token, csrf) = alice(&app).await;
    let auth = Some((token.as_str(), csrf.as_str()));

    // 未生效可删。
    let created = send(
        &app,
        post("/api/me/domains", json!({"domain": DOMAIN}), auth),
    )
    .await
    .json();
    let id = created["id"].as_str().unwrap().to_string();
    let response = send(
        &app,
        delete(&format!("/api/me/domains/{id}"), (&token, &csrf)),
    )
    .await;
    assert_eq!(response.status, StatusCode::NO_CONTENT);

    // 已生效不可删（用户需联系管理员下线）。
    let created = send(
        &app,
        post(
            "/api/me/domains",
            json!({"domain": "another.example"}),
            auth,
        ),
    )
    .await
    .json();
    let id = created["id"].as_str().unwrap().to_string();
    byod.publish_txt("another.example", &byod.token_of(&id));
    send(
        &app,
        post(&format!("/api/me/domains/{id}/verify"), json!({}), auth),
    )
    .await;
    let (admin_token, admin_csrf) = admin(&app).await;
    let approved = send(
        &app,
        post(
            &format!("/api/admin/domains/{id}/approve"),
            json!({}),
            Some((&admin_token, &admin_csrf)),
        ),
    )
    .await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.text());
    let response = send(
        &app,
        delete(&format!("/api/me/domains/{id}"), (&token, &csrf)),
    )
    .await;
    assert_error(&response, StatusCode::CONFLICT, "invalid_domain_state");
}

// ---------------------------------------------------------------------------
// 管理员审批
// ---------------------------------------------------------------------------

#[tokio::test]
async fn admin_lists_pending_and_approves_domain() {
    let (app, byod) = build_byod();
    let (token, csrf) = alice(&app).await;
    let auth = Some((token.as_str(), csrf.as_str()));
    let created = send(
        &app,
        post("/api/me/domains", json!({"domain": DOMAIN}), auth),
    )
    .await
    .json();
    let id = created["id"].as_str().unwrap().to_string();
    byod.publish_txt(DOMAIN, &byod.token_of(&id));
    let verified = send(
        &app,
        post(&format!("/api/me/domains/{id}/verify"), json!({}), auth),
    )
    .await;
    assert_eq!(verified.status, StatusCode::OK, "{}", verified.text());

    let (admin_token, admin_csrf) = admin(&app).await;
    let admin_auth = Some((admin_token.as_str(), admin_csrf.as_str()));
    let pending = send(&app, get("/api/admin/domains", admin_auth)).await;
    assert_eq!(pending.status, StatusCode::OK, "{}", pending.text());
    let body = pending.json();
    let items = body["items"].as_array().expect("必须有 items");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["id"], id);
    assert_eq!(items[0]["domain"], DOMAIN);
    assert_eq!(items[0]["username"], DEMO_ALICE);
    assert_eq!(items[0]["status"], "pending_approval");
    assert_eq!(
        items[0]["verify_name"],
        format!("_rustmail-verify.{DOMAIN}"),
        "待审批列表要包含 TXT 校验记录"
    );

    let approved = send(
        &app,
        post(
            &format!("/api/admin/domains/{id}/approve"),
            json!({}),
            admin_auth,
        ),
    )
    .await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.text());
    assert_eq!(approved.json()["status"], "active");

    // 生效后用户列表状态变化，且不再出现在待审批列表。
    let list = send(&app, get("/api/me/domains", auth)).await.json();
    assert_eq!(list["items"][0]["status"], "active");

    // `/api/me/client-config` 应把已生效自有域列为可选发件地址（`kind = "byod"`）。
    let client = send(&app, get("/api/me/client-config", auth)).await;
    assert_eq!(client.status, StatusCode::OK, "{}", client.text());
    let client = client.json();
    let byod_choice = client["domains"]
        .as_array()
        .unwrap()
        .iter()
        .find(|choice| choice["kind"] == "byod")
        .expect("client-config 必须包含已生效的自有域");
    assert_eq!(byod_choice["domain"], DOMAIN);
    assert_eq!(byod_choice["selected"], false);
    let pending = send(&app, get("/api/admin/domains", admin_auth))
        .await
        .json();
    assert!(pending["items"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn admin_rejects_with_reason_and_user_sees_it() {
    let (app, byod) = build_byod();
    let (token, csrf) = alice(&app).await;
    let auth = Some((token.as_str(), csrf.as_str()));
    let created = send(
        &app,
        post("/api/me/domains", json!({"domain": DOMAIN}), auth),
    )
    .await
    .json();
    let id = created["id"].as_str().unwrap().to_string();
    byod.publish_txt(DOMAIN, &byod.token_of(&id));
    send(
        &app,
        post(&format!("/api/me/domains/{id}/verify"), json!({}), auth),
    )
    .await;

    let (admin_token, admin_csrf) = admin(&app).await;
    let response = send(
        &app,
        post(
            &format!("/api/admin/domains/{id}/reject"),
            json!({"reason": "  域名所有权存疑  "}),
            Some((&admin_token, &admin_csrf)),
        ),
    )
    .await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    assert_eq!(response.json()["status"], "rejected");

    let list = send(&app, get("/api/me/domains", auth)).await.json();
    assert_eq!(list["items"][0]["status"], "rejected");
    assert_eq!(list["items"][0]["reject_reason"], "域名所有权存疑");

    // 空原因 → 400。
    let second = byod.seed_pending_approval(DEMO_ALICE, "second.example");
    let response = send(
        &app,
        post(
            &format!("/api/admin/domains/{second}/reject"),
            json!({"reason": "   "}),
            Some((&admin_token, &admin_csrf)),
        ),
    )
    .await;
    assert_error(&response, StatusCode::BAD_REQUEST, "validation_error");
}

#[tokio::test]
async fn approve_unknown_or_wrong_state_domain_fails() {
    let (app, _) = build_byod();
    let (admin_token, admin_csrf) = admin(&app).await;
    let auth = Some((admin_token.as_str(), admin_csrf.as_str()));
    let response = send(
        &app,
        post("/api/admin/domains/d_missing/approve", json!({}), auth),
    )
    .await;
    assert_error(&response, StatusCode::NOT_FOUND, "not_found");
    // 非 pending_approval 的状态（手工 seed 可直接造一个 active 行以外的情况）。
    let byod = DemoByod::new();
    let (app, _) = build_with(test_config(), Some(byod.clone()));
    let (admin_token, admin_csrf) = admin(&app).await;
    let auth = Some((admin_token.as_str(), admin_csrf.as_str()));
    let created = send(
        &app,
        post("/api/me/domains", json!({"domain": DOMAIN}), auth),
    )
    .await
    .json();
    let id = created["id"].as_str().unwrap().to_string();
    let response = send(
        &app,
        post(&format!("/api/admin/domains/{id}/approve"), json!({}), auth),
    )
    .await;
    assert_error(&response, StatusCode::CONFLICT, "invalid_domain_state");
}

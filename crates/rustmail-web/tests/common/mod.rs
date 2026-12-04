//! 集成测试公共夹具（不是独立测试文件，不会被当作测试二进制）。
#![allow(dead_code)]

// ---------------------------------------------------------------------------
// 测试夹具
// ---------------------------------------------------------------------------

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use rustmail_web::backend::Backends;
use rustmail_web::backend::mem::MemoryBackend;
use rustmail_web::{AppState, MailClientConfig, WebConfig, router};
use serde_json::{Value, json};
use tower::ServiceExt;

pub fn test_config() -> WebConfig {
    WebConfig {
        hostname: "mail.test.example".to_string(),
        cookie_secure: false,
        hsts: false,
        mail_client: MailClientConfig {
            domains: vec!["test.example".to_string(), "mail.test.example".to_string()],
            imap_port: 993,
            smtp_port: 587,
            smtps_port: 465,
            server_ip: Some("192.0.2.10".to_string()),
            dkim_selector: "default".to_string(),
            // 只用于契约测试的假公钥：真实值来自 DKIM 私钥导出的 DNS TXT。
            dkim_public_key: Some(
                "v=DKIM1; k=rsa; p=TESTONLYPUBLICKEYMATERIAL0000000000000000000000000".to_string(),
            ),
        },
        ..WebConfig::default()
    }
}

pub fn build(config: WebConfig) -> (Router, Arc<MemoryBackend>) {
    build_with(config, None)
}

/// 构造应用并可选注入自带域名（BYOD）后端。
pub fn build_with(
    config: WebConfig,
    byod: Option<Arc<dyn rustmail_web::backend::ByodAdmin>>,
) -> (Router, Arc<MemoryBackend>) {
    let backend = Arc::new(MemoryBackend::demo());
    let mut state = AppState::new(
        config,
        Backends {
            users: backend.clone(),
            routing: backend.clone(),
            queue: backend.clone(),
            stats: backend.clone(),
            audit: backend.clone(),
            filters: backend.clone(),
        },
    )
    // 测试夹具默认接线自助/全局规则/登录名归一后端；未接线路径由单独用例覆盖。
    // `with_login_resolver` 与二进制层装配一致（安全审计 A-4：限速键用主名）。
    .with_login_names(backend.clone())
    .with_global_filters(backend.clone())
    .with_login_resolver(backend.clone());
    if let Some(byod) = byod {
        state = state.with_byod(byod);
    }
    (router(state), backend)
}

pub struct Resp {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

impl Resp {
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or_else(|e| {
            panic!(
                "响应不是 JSON（{}）：{} / {:?}",
                e,
                String::from_utf8_lossy(&self.body),
                self.status
            )
        })
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).to_string()
    }

    pub fn header(&self, name: &str) -> Option<String> {
        self.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    }
}

pub async fn send(app: &Router, request: Request<Body>) -> Resp {
    let response = app.clone().oneshot(request).await.expect("请求执行失败");
    let status = response.status();
    let headers = response.headers().clone();
    let body = to_bytes(response.into_body(), 8 * 1024 * 1024)
        .await
        .expect("读取响应体失败")
        .to_vec();
    Resp {
        status,
        headers,
        body,
    }
}

/// 构造请求；`auth` 为 `(session_token, csrf_token)`。
pub fn request(
    method: Method,
    path: &str,
    body: Option<Value>,
    auth: Option<(&str, &str)>,
) -> Request<Body> {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some((token, csrf)) = auth {
        builder = builder
            .header(header::COOKIE, format!("rustmail_session={token}"))
            .header("x-csrf-token", csrf);
    }
    match body {
        Some(value) => builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(value.to_string()))
            .expect("构造请求失败"),
        None => builder.body(Body::empty()).expect("构造请求失败"),
    }
}

pub fn get(path: &str, auth: Option<(&str, &str)>) -> Request<Body> {
    request(Method::GET, path, None, auth)
}

pub fn post(path: &str, body: Value, auth: Option<(&str, &str)>) -> Request<Body> {
    request(Method::POST, path, Some(body), auth)
}

pub fn patch(path: &str, body: Value, auth: (&str, &str)) -> Request<Body> {
    request(Method::PATCH, path, Some(body), Some(auth))
}

pub fn delete(path: &str, auth: (&str, &str)) -> Request<Body> {
    request(Method::DELETE, path, None, Some(auth))
}

/// 登录并返回 `(session_token, csrf_token)`。
pub async fn login_as(app: &Router, username: &str, password: &str) -> (String, String) {
    let response = send(
        app,
        post(
            "/api/login",
            json!({"username": username, "password": password}),
            None,
        ),
    )
    .await;
    assert_eq!(
        response.status,
        StatusCode::OK,
        "登录失败：{}",
        response.text()
    );
    let token = response
        .header("set-cookie")
        .expect("缺少 Set-Cookie")
        .split(';')
        .next()
        .unwrap()
        .trim_start_matches("rustmail_session=")
        .to_string();
    let body = response.json();
    (token, body["csrf_token"].as_str().unwrap().to_string())
}

pub fn assert_error(response: &Resp, status: StatusCode, code: &str) {
    assert_eq!(response.status, status, "{}", response.text());
    let body = response.json();
    assert_eq!(body["code"], code, "{}", response.text());
    assert!(
        body["message"].as_str().is_some_and(|m| !m.is_empty()),
        "错误响应必须有 message"
    );
    assert!(
        body["request_id"].as_str().is_some_and(|r| !r.is_empty()),
        "错误响应必须有 request_id"
    );
    assert_eq!(
        response.header("x-request-id").as_deref(),
        body["request_id"].as_str(),
        "响应头 X-Request-Id 必须与 body 一致"
    );
}

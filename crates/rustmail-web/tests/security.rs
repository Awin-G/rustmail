//! 认证、CSRF、会话、限速、安全响应头、请求体上限与 /metrics 本机限制。

mod common;

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use rustmail_web::backend::Backends;
use rustmail_web::backend::mem::{
    DEMO_ADMIN, DEMO_ALICE, DEMO_ALICE_PASSWORD, DEMO_PASSWORD, MemoryBackend,
};
use rustmail_web::reqctx::ClientIp;
use rustmail_web::{AppState, WebConfig};
use serde_json::json;

use common::*;

// ---------------------------------------------------------------------------
// 认证
// ---------------------------------------------------------------------------

#[tokio::test]
async fn login_sets_cookie_and_returns_csrf() {
    let (app, _) = build(test_config());
    let response = send(
        &app,
        post(
            "/api/login",
            json!({"username": DEMO_ADMIN, "password": DEMO_PASSWORD}),
            None,
        ),
    )
    .await;
    assert_eq!(response.status, StatusCode::OK);
    let cookie = response.header("set-cookie").expect("必须下发会话 Cookie");
    assert!(cookie.contains("HttpOnly"));
    assert!(cookie.contains("SameSite=Strict"));
    assert!(cookie.contains("Path=/"));
    assert!(cookie.contains("Max-Age="));
    assert!(!cookie.contains("Secure"), "测试配置关闭了 Secure");
    let body = response.json();
    assert_eq!(body["user"]["username"], "admin");
    assert_eq!(body["user"]["is_admin"], true);
    assert_eq!(body["server"]["hostname"], "mail.test.example");
    assert_eq!(body["csrf_token"].as_str().unwrap().len(), 64);
    assert!(body["user"]["created_at"].as_str().unwrap().ends_with('Z'));
}

#[tokio::test]
async fn login_failures_use_uniform_error() {
    let (app, _) = build(test_config());
    for (user, pass) in [("admin", "wrong-password"), ("ghost", "whatever")] {
        let response = send(
            &app,
            post(
                "/api/login",
                json!({"username": user, "password": pass}),
                None,
            ),
        )
        .await;
        assert_error(&response, StatusCode::UNAUTHORIZED, "invalid_credentials");
    }
}

#[tokio::test]
async fn login_is_rate_limited_after_failures() {
    let config = WebConfig {
        login_max_failures: 2,
        login_window: Duration::from_secs(60),
        login_lockout: Duration::from_secs(5),
        ..test_config()
    };
    let (app, _) = build(config);
    for _ in 0..2 {
        let response = send(
            &app,
            post(
                "/api/login",
                json!({"username": "admin", "password": "bad"}),
                None,
            ),
        )
        .await;
        assert_eq!(response.status, StatusCode::UNAUTHORIZED);
    }
    let blocked = send(
        &app,
        post(
            "/api/login",
            json!({"username": "admin", "password": DEMO_PASSWORD}),
            None,
        ),
    )
    .await;
    assert_error(&blocked, StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    assert!(blocked.header("retry-after").is_some());
}

#[tokio::test]
async fn me_requires_session() {
    let (app, _) = build(test_config());
    let response = send(&app, get("/api/me", None)).await;
    assert_error(&response, StatusCode::UNAUTHORIZED, "unauthenticated");
}

#[tokio::test]
async fn me_returns_user_and_csrf() {
    let (app, _) = build(test_config());
    let (token, csrf) = login_as(&app, "admin", DEMO_PASSWORD).await;
    let response = send(&app, get("/api/me", Some((&token, &csrf)))).await;
    assert_eq!(response.status, StatusCode::OK);
    let body = response.json();
    assert_eq!(body["username"], "admin");
    assert_eq!(body["login_names"][0], "admin");
    assert_eq!(body["csrf_token"], csrf);
}

#[tokio::test]
async fn logout_requires_csrf_and_invalidates_session() {
    let (app, _) = build(test_config());
    let (token, csrf) = login_as(&app, "admin", DEMO_PASSWORD).await;

    let missing = send(&app, request(Method::POST, "/api/logout", None, None)).await;
    assert_error(&missing, StatusCode::UNAUTHORIZED, "unauthenticated");

    let no_csrf = send(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/logout")
            .header(header::COOKIE, format!("rustmail_session={token}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_error(&no_csrf, StatusCode::FORBIDDEN, "csrf_invalid");

    let ok = send(
        &app,
        request(Method::POST, "/api/logout", None, Some((&token, &csrf))),
    )
    .await;
    assert_eq!(ok.status, StatusCode::NO_CONTENT);
    assert!(
        ok.header("set-cookie")
            .unwrap_or_default()
            .contains("Max-Age=0")
    );

    let after = send(&app, get("/api/me", Some((&token, &csrf)))).await;
    assert_error(&after, StatusCode::UNAUTHORIZED, "unauthenticated");
}

/// 安全审计 B-1：非管理员账号即使登录成功，也只能访问 `/api/me`、`/api/logout`；
/// 所有管理 API 必须 403（此前 `AdminSession` 不校验 `is_admin`，任意邮箱账号可接管面板）。
#[tokio::test]
async fn non_admin_session_is_forbidden_from_admin_api() {
    let (app, _) = build(test_config());
    let (token, csrf) = login_as(&app, DEMO_ALICE, DEMO_ALICE_PASSWORD).await;

    let me = send(&app, get("/api/me", Some((&token, &csrf)))).await;
    assert_eq!(me.status, StatusCode::OK, "{}", me.text());
    assert_eq!(me.json()["is_admin"], false);

    let attempts = [
        ("GET", "/api/users", None),
        ("POST", "/api/users", Some(json!({"username": "evil"}))),
        ("PATCH", "/api/users/1", Some(json!({"is_admin": true}))),
        ("GET", "/api/audit", None),
        ("GET", "/api/queue", None),
        ("GET", "/api/stats", None),
        ("GET", "/api/metrics", None),
        ("GET", "/api/domains", None),
        ("POST", "/api/domains", Some(json!({"name": "evil.test"}))),
        ("DELETE", "/api/aliases/x", None),
    ];
    for (method, path, body) in attempts {
        let req = request(method.parse().unwrap(), path, body, Some((&token, &csrf)));
        let response = send(&app, req).await;
        assert_error(&response, StatusCode::FORBIDDEN, "forbidden");
    }

    // 自我提权必须被拒，且不能改出管理员会话。
    let promote = send(
        &app,
        patch("/api/users/1", json!({"is_admin": true}), (&token, &csrf)),
    )
    .await;
    assert_error(&promote, StatusCode::FORBIDDEN, "forbidden");

    // 管理员仍能正常访问，确认限制不是误伤。
    let (admin_token, admin_csrf) = login_as(&app, DEMO_ADMIN, DEMO_PASSWORD).await;
    let users = send(&app, get("/api/users", Some((&admin_token, &admin_csrf)))).await;
    assert_eq!(users.status, StatusCode::OK, "{}", users.text());
}

#[tokio::test]
async fn csrf_required_for_mutations() {
    let (app, _) = build(test_config());
    let (token, _csrf) = login_as(&app, "admin", DEMO_PASSWORD).await;
    let response = send(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/users")
            .header(header::COOKIE, format!("rustmail_session={token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"username": "newbie", "password": "newbie12345"}).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_error(&response, StatusCode::FORBIDDEN, "csrf_invalid");
}

#[tokio::test]
async fn cross_origin_mutations_are_rejected() {
    let (app, _) = build(test_config());
    let (token, csrf) = login_as(&app, "admin", DEMO_PASSWORD).await;
    let response = send(
        &app,
        Request::builder()
            .method(Method::PATCH)
            .uri("/api/users/u_2")
            .header(header::COOKIE, format!("rustmail_session={token}"))
            .header("x-csrf-token", &csrf)
            .header(header::ORIGIN, "https://evil.example")
            .header(header::HOST, "mail.test.example")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({"quota_mib": 10}).to_string()))
            .unwrap(),
    )
    .await;
    assert_error(&response, StatusCode::FORBIDDEN, "origin_mismatch");
}

#[tokio::test]
async fn expired_session_is_rejected() {
    let config = WebConfig {
        session_ttl: Duration::from_millis(40),
        ..test_config()
    };
    let (app, _) = build(config);
    let (token, csrf) = login_as(&app, "admin", DEMO_PASSWORD).await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    let response = send(&app, get("/api/me", Some((&token, &csrf)))).await;
    assert_error(&response, StatusCode::UNAUTHORIZED, "unauthenticated");
}

#[tokio::test]
async fn metrics_only_loopback() {
    let (app, _) = build(test_config());
    for path in ["/metrics", "/api/metrics"] {
        let mut local = get(path, None);
        local
            .extensions_mut()
            .insert(ClientIp(Some(IpAddr::V4(Ipv4Addr::LOCALHOST))));
        let ok = send(&app, local).await;
        assert_eq!(ok.status, StatusCode::OK, "{path}");
        assert_eq!(
            ok.header("content-type").unwrap(),
            "text/plain; version=0.0.4; charset=utf-8"
        );
        assert!(ok.text().contains("rustmail_build_info"));
        assert!(ok.text().contains("rustmail_queue_depth"));

        let mut remote = get(path, None);
        remote
            .extensions_mut()
            .insert(ClientIp(Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)))));
        let denied = send(&app, remote).await;
        assert_error(&denied, StatusCode::FORBIDDEN, "forbidden");
    }
}

// ---------------------------------------------------------------------------
// 静态资源 / 错误格式 / 请求体上限
// ---------------------------------------------------------------------------

#[tokio::test]
async fn spa_and_security_headers() {
    let (app, _) = build(test_config());
    let response = send(&app, get("/", None)).await;
    assert_eq!(response.status, StatusCode::OK);
    assert!(
        response
            .header("content-type")
            .unwrap()
            .starts_with("text/html"),
        "根路径应返回前端 HTML"
    );
    let csp = response.header("content-security-policy").unwrap();
    assert!(csp.contains("script-src 'self'"));
    assert!(csp.contains("style-src-attr 'unsafe-inline'"));
    let script_directive = csp
        .split(';')
        .map(str::trim)
        .find(|part| part.starts_with("script-src"))
        .expect("必须有 script-src");
    assert!(
        !script_directive.contains("unsafe-inline"),
        "脚本绝不放开 inline: {script_directive}"
    );
    assert_eq!(
        response.header("x-content-type-options").unwrap(),
        "nosniff"
    );
    assert_eq!(response.header("x-frame-options").unwrap(), "DENY");
    assert_eq!(response.header("referrer-policy").unwrap(), "no-referrer");
    assert!(response.header("x-request-id").is_some());
    assert!(
        response.header("etag").is_some(),
        "静态资源应带 ETag 以便协商缓存"
    );
}

#[tokio::test]
async fn unknown_api_route_stays_json() {
    let (app, _) = build(test_config());
    let response = send(&app, get("/api/nope", None)).await;
    assert_error(&response, StatusCode::NOT_FOUND, "not_found");
    assert_eq!(
        response.header("content-type").unwrap(),
        "application/json; charset=utf-8"
    );
}

#[tokio::test]
async fn oversized_payload_is_rejected() {
    let (app, _) = build(test_config());
    let huge = json!({
        "username": "admin",
        "password": "x".repeat(70 * 1024),
        "padding": "y".repeat(70 * 1024)
    });
    let response = send(&app, post("/api/login", huge, None)).await;
    assert_error(
        &response,
        StatusCode::PAYLOAD_TOO_LARGE,
        "payload_too_large",
    );
}

#[tokio::test]
async fn malformed_json_is_rejected() {
    let (app, _) = build(test_config());
    let response = send(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/login")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from("{not json"))
            .unwrap(),
    )
    .await;
    assert_error(&response, StatusCode::BAD_REQUEST, "invalid_json_payload");
}

#[tokio::test]
async fn request_id_is_echoed() {
    let (app, _) = build(test_config());
    let response = send(
        &app,
        Request::builder()
            .uri("/api/health")
            .header("x-request-id", "trace-abc_123")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.header("x-request-id").unwrap(), "trace-abc_123");
    assert_eq!(response.json()["hostname"], "mail.test.example");
}

// ---------------------------------------------------------------------------
// 真实 socket：验证 ConnectInfo(回环) → /metrics 放行
// ---------------------------------------------------------------------------

#[tokio::test]
async fn metrics_over_real_loopback_socket() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let backend = Arc::new(MemoryBackend::demo());
    let state = AppState::new(
        test_config(),
        Backends {
            users: backend.clone(),
            routing: backend.clone(),
            queue: backend.clone(),
            stats: backend.clone(),
            audit: backend.clone(),
            filters: backend,
        },
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        rustmail_web::serve_listener(state, listener, async move {
            let _ = rx.await;
        })
        .await
        .expect("管理 API 退出异常");
    });

    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw);
    assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
    assert!(text.contains("rustmail_build_info"));
    assert!(text.contains("rustmail_connections{type=\"imap_active\"}"));

    // 同一进程再取一次首页，确认内嵌前端真的能出 HTML（构建产物或占位页）。
    let mut page = tokio::net::TcpStream::connect(addr).await.unwrap();
    page.write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut raw = Vec::new();
    page.read_to_end(&mut raw).await.unwrap();
    let page_text = String::from_utf8_lossy(&raw);
    assert!(page_text.starts_with("HTTP/1.1 200 OK"), "{page_text}");
    assert!(page_text.contains("text/html"));
    assert!(page_text.contains("rustmail"));

    let _ = tx.send(());
    tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("优雅退出超时")
        .expect("server task panic");
}

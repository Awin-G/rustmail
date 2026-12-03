//! 认证加固回归（安全审计 A-1 / A-3 / A-4 / A-6，HTTP 级）：
//!
//! - A-1：面板认证并发闸门 —— N 并发登录被串行到闸门容量内，不让阻塞池/内存被
//!   未认证请求打爆；闸门排队超时返回 `503 service_unavailable`，不死锁；
//! - A-1：per-IP 令牌桶 —— 与用户名无关，未知用户名不能比已知更便宜；
//! - A-4：限速键用归一后的主名 —— `alice` / `ALICE` / `alice@域` / 附加登录名同一个桶；
//! - A-3：旧密码命中消耗 per-IP 预算、但**不**累加账号失败（不会 429 于账号锁）；
//! - A-6：`/api/me/password` 的当前密码校验接同一套 per-IP 桶与独立 LoginGate 键。
//!
//! 这些都是**契约级**断言（状态码 / 拒绝码 / 并发峰值 / 后端调用次数），不测内存
//! 绝对值 —— 实际 `VmHWM` 依赖分配器与 cgroup，CI 里不可复现。

mod common;

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use rustmail_web::AppState;
use rustmail_web::WebConfig;
use rustmail_web::backend::mem::{
    DEMO_ADMIN, DEMO_ALICE, DEMO_ALICE_PASSWORD, DEMO_PASSWORD, MemoryBackend,
};
use rustmail_web::backend::types::{NewUser, Page, User, UserListQuery, UserPatch};
use rustmail_web::backend::{AuthDecision, BackendError, Backends, LoginNameAdmin, UserAdmin};
use rustmail_web::ratelimit::{AuthGate, AuthGateError, AuthPermit};
use rustmail_web::reqctx::ClientIp;
use serde_json::json;

use common::*;

const TEST_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
const OTHER_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8));

// ---------------------------------------------------------------------------
// 测试替身：计数/慢速认证后端
// ---------------------------------------------------------------------------

/// 认证后端替身：记录同时在飞行的 `authenticate` 数与峰值。
///
/// 用 `sleep` 模拟 `spawn_blocking` 里的 argon2id 耗时（不在测试里真烧 CPU/内存），
/// 用来断言 web 层确实把调用串行到了闸门容量以内。
struct CountingUsers {
    delay: Duration,
    in_flight: AtomicUsize,
    peak: AtomicUsize,
    calls: AtomicUsize,
    decision: Decision,
}

#[derive(Clone, Copy)]
enum Decision {
    Rejected,
    Stale,
}

impl CountingUsers {
    fn new(delay: Duration, decision: Decision) -> Self {
        Self {
            delay,
            in_flight: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
            calls: AtomicUsize::new(0),
            decision,
        }
    }
}

#[async_trait]
impl UserAdmin for CountingUsers {
    async fn list_users(&self, _query: &UserListQuery) -> Result<Page<User>, BackendError> {
        Err(BackendError::Unsupported("测试替身".into()))
    }

    async fn get_user(&self, _id: &str) -> Result<Option<User>, BackendError> {
        Err(BackendError::Unsupported("测试替身".into()))
    }

    async fn create_user(&self, _req: NewUser) -> Result<User, BackendError> {
        Err(BackendError::Unsupported("测试替身".into()))
    }

    async fn update_user(&self, _id: &str, _patch: UserPatch) -> Result<User, BackendError> {
        Err(BackendError::Unsupported("测试替身".into()))
    }

    async fn delete_user(&self, _id: &str) -> Result<(), BackendError> {
        Err(BackendError::Unsupported("测试替身".into()))
    }

    async fn set_password(&self, _id: &str, _password: &str) -> Result<(), BackendError> {
        Err(BackendError::Unsupported("测试替身".into()))
    }

    async fn authenticate(
        &self,
        _username: &str,
        _password: &str,
    ) -> Result<AuthDecision, BackendError> {
        let current = self.in_flight.fetch_add(1, Ordering::AcqRel) + 1;
        self.peak.fetch_max(current, Ordering::AcqRel);
        self.calls.fetch_add(1, Ordering::Relaxed);
        tokio::time::sleep(self.delay).await;
        self.in_flight.fetch_sub(1, Ordering::AcqRel);
        Ok(match self.decision {
            Decision::Rejected => AuthDecision::Rejected,
            Decision::Stale => AuthDecision::StalePassword,
        })
    }
}

/// 测试用闸门：与生产 `PanelAuthGate` 同契约（信号量 + 有界等待 + 超时 Busy）。
struct TestGate {
    semaphore: Arc<tokio::sync::Semaphore>,
    max_waiting: usize,
    waiting: AtomicUsize,
}

impl TestGate {
    fn new(limit: usize) -> Self {
        Self {
            semaphore: Arc::new(tokio::sync::Semaphore::new(limit.max(1))),
            max_waiting: 32,
            waiting: AtomicUsize::new(0),
        }
    }

    /// 测试里手动占住一个槽位（制造"槽位全满"）。
    fn hold(&self) -> tokio::sync::OwnedSemaphorePermit {
        self.semaphore
            .clone()
            .try_acquire_owned()
            .expect("槽位应空闲")
    }
}

#[async_trait]
impl AuthGate for TestGate {
    async fn acquire(&self, timeout: Duration) -> Result<AuthPermit, AuthGateError> {
        if let Ok(permit) = self.semaphore.clone().try_acquire_owned() {
            return Ok(AuthPermit::new(permit));
        }
        if self.waiting.fetch_add(1, Ordering::AcqRel) >= self.max_waiting {
            self.waiting.fetch_sub(1, Ordering::AcqRel);
            return Err(AuthGateError::Busy);
        }
        let result = tokio::time::timeout(timeout, self.semaphore.clone().acquire_owned()).await;
        self.waiting.fetch_sub(1, Ordering::AcqRel);
        match result {
            Ok(Ok(permit)) => Ok(AuthPermit::new(permit)),
            _ => Err(AuthGateError::Busy),
        }
    }
}

// ---------------------------------------------------------------------------
// 夹具
// ---------------------------------------------------------------------------

fn state_with_users(
    config: WebConfig,
    users: Arc<dyn UserAdmin>,
    gate: Arc<dyn AuthGate>,
) -> AppState {
    let mem = Arc::new(MemoryBackend::demo());
    AppState::new(
        config,
        Backends {
            users,
            routing: mem.clone(),
            queue: mem.clone(),
            stats: mem.clone(),
            audit: mem.clone(),
            filters: mem,
        },
    )
    .with_auth_gate(gate)
}

fn router_with_users(
    config: WebConfig,
    users: Arc<dyn UserAdmin>,
    gate: Arc<dyn AuthGate>,
) -> Router {
    rustmail_web::router(state_with_users(config, users, gate))
}

/// 从指定 IP 发请求（`ClientIp` 由测试显式注入，等价于生产里 nginx 反代 + XFF）。
fn from_ip(request: Request<Body>, ip: IpAddr) -> Request<Body> {
    let mut request = request;
    request.extensions_mut().insert(ClientIp(Some(ip)));
    request
}

fn login(username: &str, password: &str) -> Request<Body> {
    common::request(
        Method::POST,
        "/api/login",
        Some(json!({"username": username, "password": password})),
        None,
    )
}

/// 小桶配置：`burst` 次突发、几乎不补充（避免测试依赖真实时间）。
fn small_bucket(burst: u32) -> WebConfig {
    WebConfig {
        login_ip_burst: burst,
        login_ip_refill_per_sec: 0.000_001,
        ..test_config()
    }
}

// ---------------------------------------------------------------------------
// A-1 / A-3：per-IP 令牌桶
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ip_bucket_limits_unknown_usernames_before_argon2() {
    // 未知用户名不能便宜：burst 之后的第 4 次直接 429，不再进认证后端。
    let (app, _) = build(WebConfig {
        login_max_failures: 100,
        ..small_bucket(3)
    });
    for i in 0..3 {
        let response = send(
            &app,
            from_ip(login(&format!("ghost{i}"), "bad-password"), TEST_IP),
        )
        .await;
        assert_error(&response, StatusCode::UNAUTHORIZED, "invalid_credentials");
    }
    let limited = send(&app, from_ip(login("ghost3", "bad-password"), TEST_IP)).await;
    assert_error(&limited, StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    assert!(
        limited.header("retry-after").is_some(),
        "限流必须给 Retry-After"
    );
}

#[tokio::test]
async fn ip_bucket_is_shared_by_known_and_unknown_users() {
    // 已知账号错密码与未知账号共用同一个 IP 桶：未知用户名不能更便宜。
    let (app, _) = build(WebConfig {
        login_max_failures: 100,
        ..small_bucket(2)
    });
    let first = send(
        &app,
        from_ip(login(DEMO_ADMIN, "definitely-wrong"), TEST_IP),
    )
    .await;
    assert_eq!(first.status, StatusCode::UNAUTHORIZED);
    let second = send(&app, from_ip(login("no-such-user", "whatever"), TEST_IP)).await;
    assert_eq!(second.status, StatusCode::UNAUTHORIZED);
    // 桶已空：连**正确**密码也要先被 IP 限流（保护的是后端，不是某个账号）。
    let third = send(&app, from_ip(login(DEMO_ADMIN, DEMO_PASSWORD), TEST_IP)).await;
    assert_error(&third, StatusCode::TOO_MANY_REQUESTS, "rate_limited");
}

#[tokio::test]
async fn ip_bucket_is_per_ip() {
    let (app, _) = build(WebConfig {
        login_max_failures: 100,
        ..small_bucket(1)
    });
    let a = send(&app, from_ip(login("ghost", "bad-password"), TEST_IP)).await;
    assert_eq!(a.status, StatusCode::UNAUTHORIZED);
    let a_again = send(&app, from_ip(login("ghost", "bad-password"), TEST_IP)).await;
    assert_error(&a_again, StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    // 另一个 IP 不受影响（同 IP 才共享桶）。
    let b = send(&app, from_ip(login("ghost", "bad-password"), OTHER_IP)).await;
    assert_eq!(b.status, StatusCode::UNAUTHORIZED);
}

// ---------------------------------------------------------------------------
// A-1：并发闸门
// ---------------------------------------------------------------------------

#[tokio::test]
async fn concurrent_logins_are_serialized_by_auth_gate() {
    // 8 个并发未知用户名登录，闸门容量 2：认证后端同时在飞行的调用必须 ≤ 2。
    let users = Arc::new(CountingUsers::new(
        Duration::from_millis(30),
        Decision::Rejected,
    ));
    let gate = Arc::new(TestGate::new(2));
    let app = router_with_users(
        WebConfig {
            login_max_failures: 100,
            login_ip_burst: 100,
            ..test_config()
        },
        users.clone(),
        gate,
    );

    let mut tasks = Vec::new();
    for i in 0..8 {
        let app = app.clone();
        tasks.push(tokio::spawn(async move {
            send(
                &app,
                from_ip(login(&format!("ghost{i}"), "bad-password"), TEST_IP),
            )
            .await
        }));
    }
    for task in tasks {
        let response = task.await.expect("任务不得 panic");
        assert_eq!(
            response.status,
            StatusCode::UNAUTHORIZED,
            "闸门内排队后仍应正常返回凭据错误：{}",
            response.text()
        );
    }
    assert_eq!(users.calls.load(Ordering::Relaxed), 8, "每个请求都要被处理");
    assert!(
        users.peak.load(Ordering::Relaxed) <= 2,
        "并发认证峰值必须 ≤ 闸门容量 2，实际 {}",
        users.peak.load(Ordering::Relaxed)
    );
}

#[tokio::test]
async fn auth_gate_timeout_returns_service_unavailable() {
    // 槽位被占满且排队超时 → 503 service_unavailable（不是 500、不是挂死）。
    let users = Arc::new(CountingUsers::new(
        Duration::from_millis(10),
        Decision::Rejected,
    ));
    let gate = Arc::new(TestGate::new(1));
    let app = router_with_users(
        WebConfig {
            login_max_failures: 100,
            login_ip_burst: 100,
            auth_wait_timeout: Duration::from_millis(30),
            ..test_config()
        },
        users.clone(),
        Arc::clone(&gate) as Arc<dyn AuthGate>,
    );

    let held = gate.hold();
    let started = std::time::Instant::now();
    let busy = send(&app, from_ip(login("ghost", "bad-password"), TEST_IP)).await;
    assert_error(
        &busy,
        StatusCode::SERVICE_UNAVAILABLE,
        "service_unavailable",
    );
    assert!(
        started.elapsed() >= Duration::from_millis(30),
        "必须先排队到超时"
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "必须超时返回，不能死锁"
    );
    assert_eq!(
        users.calls.load(Ordering::Relaxed),
        0,
        "排队超时的请求不得进入认证后端"
    );

    // 释放槽位后恢复正常（闸门不粘滞）。
    drop(held);
    let ok = send(&app, from_ip(login("ghost", "bad-password"), TEST_IP)).await;
    assert_eq!(ok.status, StatusCode::UNAUTHORIZED);
    assert_eq!(users.calls.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn without_gate_concurrency_is_unbounded_negative_control() {
    // 负向对照（red→green 的"red"侧）：闸门是唯一把并发压住的东西。
    // 不注入闸门（`UnlimitedGate`）时，8 个并发请求会全部同时进入认证后端 ——
    // 这正是审计 A-1 的原始状态（16 并发 × 19 MiB → 生产 200M OOM）。
    let users = Arc::new(CountingUsers::new(
        Duration::from_millis(30),
        Decision::Rejected,
    ));
    let app = router_with_users(
        WebConfig {
            login_max_failures: 100,
            login_ip_burst: 100,
            ..test_config()
        },
        users.clone(),
        Arc::new(rustmail_web::ratelimit::UnlimitedGate),
    );

    let mut tasks = Vec::new();
    for i in 0..8 {
        let app = app.clone();
        tasks.push(tokio::spawn(async move {
            send(
                &app,
                from_ip(login(&format!("ghost{i}"), "bad-password"), TEST_IP),
            )
            .await
        }));
    }
    for task in tasks {
        let _ = task.await.expect("任务不得 panic");
    }
    assert!(
        users.peak.load(Ordering::Relaxed) > 2,
        "没有闸门时并发必须无界（对照注入闸门后的峰值 ≤ 2），实际 {}",
        users.peak.load(Ordering::Relaxed)
    );
}

// ---------------------------------------------------------------------------
// A-4：限速键归一
// ---------------------------------------------------------------------------

#[tokio::test]
async fn login_rate_key_shared_across_domain_and_case_variants() {
    // `alice` / `ALICE` / `alice@test.example` 必须共享同一个限速桶。
    let (app, _) = build(WebConfig {
        login_max_failures: 2,
        login_window: Duration::from_secs(60),
        login_lockout: Duration::from_secs(5),
        login_ip_burst: 100,
        ..test_config()
    });
    for username in [DEMO_ALICE, "ALICE"] {
        let response = send(&app, from_ip(login(username, "definitely-wrong"), TEST_IP)).await;
        assert_error(&response, StatusCode::UNAUTHORIZED, "invalid_credentials");
    }
    // 第 3 次换 `@域` 写法：如果键没归一，这里会是 401（新桶）。
    let variant = send(
        &app,
        from_ip(login("alice@test.example", "definitely-wrong"), TEST_IP),
    )
    .await;
    assert_error(&variant, StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    // 别的账号不受影响（键仍按账号区分）。
    let other = send(
        &app,
        from_ip(login(DEMO_ADMIN, "definitely-wrong"), TEST_IP),
    )
    .await;
    assert_eq!(other.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn login_rate_key_uses_primary_name_for_login_names() {
    // 附加登录名归一成主名：`alice` 与 `alice-alt` 共享同一个限速桶（A-4）。
    let (app, backend) = build(WebConfig {
        login_max_failures: 2,
        login_window: Duration::from_secs(60),
        login_lockout: Duration::from_secs(5),
        login_ip_burst: 100,
        ..test_config()
    });
    backend
        .add_login_name(DEMO_ALICE, "alice-alt")
        .await
        .expect("添加附加登录名");

    let first = send(
        &app,
        from_ip(login(DEMO_ALICE, "definitely-wrong"), TEST_IP),
    )
    .await;
    assert_eq!(first.status, StatusCode::UNAUTHORIZED);
    let second = send(
        &app,
        from_ip(login("alice-alt", "definitely-wrong"), TEST_IP),
    )
    .await;
    assert_eq!(second.status, StatusCode::UNAUTHORIZED);
    // 第 3 次无论用主名还是附加登录名都命中同一个（已锁的）键。
    let third = send(&app, from_ip(login("alice-alt@test.example", "x"), TEST_IP)).await;
    assert_error(&third, StatusCode::TOO_MANY_REQUESTS, "rate_limited");
}

// ---------------------------------------------------------------------------
// A-3：旧密码只消耗 per-IP 预算，不累加账号失败
// ---------------------------------------------------------------------------

#[tokio::test]
async fn stale_password_consumes_ip_budget_without_account_lockout() {
    // 后端恒返回"历史密码"：账号级失败计数被跳过（LoginGate 阈值 2 不会触发），
    // 但 per-IP token 照常消耗 → 第 3 次被 IP 桶拒绝，且不会再进认证后端。
    let users = Arc::new(CountingUsers::new(
        Duration::from_millis(1),
        Decision::Stale,
    ));
    let app = router_with_users(
        WebConfig {
            login_max_failures: 2,
            login_window: Duration::from_secs(60),
            login_lockout: Duration::from_secs(5),
            ..small_bucket(2)
        },
        users.clone(),
        Arc::new(TestGate::new(2)),
    );

    for _ in 0..2 {
        let response = send(&app, from_ip(login("alice", "old-password"), TEST_IP)).await;
        // 关键：是 401（不应答 429）——证明旧密码没有累加账号失败计数。
        assert_error(&response, StatusCode::UNAUTHORIZED, "invalid_credentials");
    }
    assert_eq!(users.calls.load(Ordering::Relaxed), 2);

    let limited = send(&app, from_ip(login("alice", "old-password"), TEST_IP)).await;
    assert_error(&limited, StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    assert_eq!(
        users.calls.load(Ordering::Relaxed),
        2,
        "IP 桶拒绝必须发生在认证后端之前（不打 argon2id）"
    );
}

// ---------------------------------------------------------------------------
// A-6：自助改密的限速
// ---------------------------------------------------------------------------

#[tokio::test]
async fn me_password_is_rate_limited_after_wrong_current_password() {
    let (app, _) = build(WebConfig {
        login_max_failures: 2,
        login_window: Duration::from_secs(60),
        login_lockout: Duration::from_secs(5),
        login_ip_burst: 100,
        ..test_config()
    });
    let (token, csrf) = login_as(&app, DEMO_ALICE, DEMO_ALICE_PASSWORD).await;
    let body = json!({"current_password": "definitely-wrong", "new_password": "new password 123"});
    for _ in 0..2 {
        let response = send(
            &app,
            common::request(
                Method::POST,
                "/api/me/password",
                Some(body.clone()),
                Some((&token, &csrf)),
            ),
        )
        .await;
        assert_error(&response, StatusCode::BAD_REQUEST, "invalid_credentials");
    }
    let blocked = send(
        &app,
        common::request(
            Method::POST,
            "/api/me/password",
            Some(body.clone()),
            Some((&token, &csrf)),
        ),
    )
    .await;
    assert_error(&blocked, StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    assert!(blocked.header("retry-after").is_some());
    // 当前密码仍然有效（改密失败不影响登录）。
    let (_, _) = login_as(&app, DEMO_ALICE, DEMO_ALICE_PASSWORD).await;
}

#[tokio::test]
async fn me_password_shares_ip_bucket_with_login() {
    // 改密猜测与登录共用 per-IP 桶：登录耗掉 1 个 token 后只剩 2 个。
    let (app, _) = build(WebConfig {
        login_max_failures: 100,
        ..small_bucket(3)
    });
    let (token, csrf) = login_as(&app, DEMO_ALICE, DEMO_ALICE_PASSWORD).await;
    let wrong = json!({"current_password": "definitely-wrong", "new_password": "new password 123"});
    for expected in [StatusCode::BAD_REQUEST, StatusCode::BAD_REQUEST] {
        let response = send(
            &app,
            common::request(
                Method::POST,
                "/api/me/password",
                Some(wrong.clone()),
                Some((&token, &csrf)),
            ),
        )
        .await;
        assert_eq!(response.status, expected, "{}", response.text());
    }
    let limited = send(
        &app,
        common::request(
            Method::POST,
            "/api/me/password",
            Some(wrong.clone()),
            Some((&token, &csrf)),
        ),
    )
    .await;
    // 桶空：第 3 次改密尝试被 per-IP 桶拒绝（与登录共用同一桶）。
    assert_error(&limited, StatusCode::TOO_MANY_REQUESTS, "rate_limited");
}
